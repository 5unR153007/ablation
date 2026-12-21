"""
window_analyzer.py: LLM-native bulk disassembly window for stripped ELF RE.

Motivation: per-instruction disassembly calls fragment LLM context across dozens of
round trips. This module dumps a configurable-size window (default 1536 bytes) centered
on any target VA, resolves PLT call targets and .rodata strings inline, and marks
function start heuristics (endbr64, CET stub patterns). One call = one annotated
chunk the LLM can pattern-match in a single pass.

Core workflow:
    wa = WindowAnalyzer.from_path('/path/to/binary')
    lines = wa.dump(va=0x41366, window=1536)
    # lines is a list of annotated instruction strings

    # Or dump to formatted text block:
    text = wa.dump_text(va=0x41366, window=1536)

Annotation format per instruction line:
    0x41366: call 0x3000          ; PLT -> target_func
    0x41371: lea  rdi, [rip+0x...]  ; "==diff==> %s:%d loading cli context fail"
    0x41290: endbr64               ; [FUNC_START]

The module reuses XRefGraph's PLT and string resolution when available.
"""

from __future__ import annotations

import contextlib
import re
import struct
import warnings
from pathlib import Path
from types import SimpleNamespace
from typing import Dict, List, Optional, Tuple

import capstone

try:
    import lief
    _LIEF_OK = True
except ImportError:
    _LIEF_OK = False

_RIP_RE = re.compile(r'\[rip [+-] (0x[0-9a-f]+)\]')
_ARM32_PC_RE = re.compile(r'\[pc,\s*#(-?(?:0x[0-9a-fA-F]+|\d+))\]')
_ENDBR64 = bytes([0xf3, 0x0f, 0x1e, 0xfa])
_STD_R2_SAVE = 0xF8410018  # std r2, 0x18(r1) in LE storage — ppc64le ELFv2 TOC save
_MAX_TEXT_SCAN_WORDS = 4_000_000  # ~16 MB .text; guard against adversarially large sections


class _M88kDisassembler:
    def __init__(self, decoder):
        self.decoder = decoder
        self.detail = False
        self.skipdata = False

    def disasm(self, data, address):
        for offset in range(0, len(data) - len(data) % 4, 4):
            word = struct.unpack_from('>I', data, offset)[0]
            insn = self.decoder.decode_word(word, address + offset)
            yield SimpleNamespace(
                address=insn.address,
                mnemonic=insn.mnemonic,
                op_str=insn.op_str.strip(),
                bytes=insn.raw.to_bytes(4, 'big'),
                size=4,
                branch_target=insn.branch_target,
                is_call=insn.is_call,
            )


class _Ia64Disassembler:
    def __init__(self, decoder):
        self.decoder = decoder
        self.detail = False
        self.skipdata = False

    def disasm(self, data, address):
        # IA-64 bundles are 16-byte aligned; snap offset to 16-byte bundle stride
        aligned_len = len(data) - (len(data) % 16)
        for offset in range(0, aligned_len, 16):
            bundle = data[offset : offset + 16]
            for insn in self.decoder.decode_bundle(bundle, address + offset):
                yield SimpleNamespace(
                    address=insn.address,
                    mnemonic=insn.mnemonic,
                    op_str=insn.op_str.strip(),
                    bytes=bundle[: insn.size],
                    size=insn.size,
                    branch_target=insn.branch_target,
                    is_call=insn.is_call,
                )


class _PaRiscDisassembler:
    def __init__(self, decoder):
        self.decoder = decoder
        self.detail = False
        self.skipdata = False

    def disasm(self, data, address):
        for offset in range(0, len(data) - len(data) % 4, 4):
            instruction = self.decoder.decode(struct.unpack_from('>I', data, offset)[0], address + offset)
            yield SimpleNamespace(
                address=instruction.address,
                mnemonic=instruction.mnemonic,
                op_str=instruction.operands.strip(),
                bytes=instruction.word.to_bytes(4, 'big'),
                size=4,
                branch_target=instruction.branch_target,
                is_call=instruction.is_call,
            )


class _AlphaDisassembler:
    def __init__(self, decoder):
        self.decoder = decoder
        self.detail = False
        self.skipdata = False

    def disasm(self, data, address):
        for offset in range(0, len(data) - len(data) % 4, 4):
            instruction = self.decoder.decode(struct.unpack_from('<I', data, offset)[0], address + offset)
            yield SimpleNamespace(
                address=instruction.va,
                mnemonic=instruction.mnemonic,
                op_str=instruction.operands.strip(),
                bytes=instruction.raw.to_bytes(4, 'little'),
                size=4,
                branch_target=instruction.target_va,
                is_call=instruction.is_call,
            )


class _VaxDisassembler:
    def __init__(self, decoder, entry_mask_vas=None):
        self.decoder = decoder
        self.entry_mask_vas = set(entry_mask_vas or ())
        self.detail = False
        self.skipdata = False

    def disasm(self, data, address):
        mask_offs = {va - address for va in self.entry_mask_vas if address <= va < address + len(data)}
        for instruction in self.decoder.decode_range(data, address, entry_mask_offsets=mask_offs):
            yield SimpleNamespace(
                address=instruction.va,
                mnemonic=instruction.mnemonic,
                op_str=instruction.operands.strip(),
                bytes=instruction.raw_bytes,
                size=instruction.size,
                branch_target=instruction.target_va if instruction.target_va is not None else instruction.indirect_va,
                is_call=instruction.is_call,
            )


class _S390Disassembler:
    def __init__(self, decoder):
        self.decoder = decoder
        self.detail = False
        self.skipdata = False

    def disasm(self, data, address):
        pos = 0
        n = len(data)
        while pos + 2 <= n:
            try:
                insn = self.decoder.decode(data, pos)
                size = max(2, len(insn.data))
                yield SimpleNamespace(
                    address=address + pos,
                    mnemonic=insn.mnemonic,
                    op_str=insn.operands.strip(),
                    bytes=insn.data,
                    size=size,
                    branch_target=(address + insn.target) if insn.target is not None else None,
                    is_call=(insn.mnemonic.lower() in ('bal', 'balr', 'bas', 'basr', 'bras', 'brasl')),
                )
                pos += size
            except Exception:
                raw = data[pos : pos + 2]
                yield SimpleNamespace(
                    address=address + pos,
                    mnemonic='.half',
                    op_str=f'0x{int.from_bytes(raw, "big"):04x}',
                    bytes=raw,
                    size=2,
                    branch_target=None,
                    is_call=False,
                )
                pos += 2


class _Tns16Disassembler:
    def __init__(self, code_spaces=None, pep_map=None):
        self.code_spaces = list(code_spaces or ())
        self.pep_map = dict(pep_map or {})
        self.detail = False
        self.skipdata = False

    def _space_for_offset(self, foff: int):
        for cs in self.code_spaces:
            if cs.file_offset <= foff < cs.file_offset + 0x20000:
                return cs
        return None

    def disasm(self, data, address):
        from ablation.tandem.tns_isa import decode_tns_word

        for offset in range(0, len(data) - len(data) % 2, 2):
            va = address + offset
            w = struct.unpack_from('>H', data, offset)[0]
            cs = self._space_for_offset(va)
            word_addr = ((va - cs.file_offset) // 2) if cs is not None else (va // 2)
            insn = decode_tns_word(w, word_addr & 0xFFFF, va)
            target_va = None
            op_str = insn.operands
            if insn.pep_target is not None and cs is not None:
                resolved = self.pep_map.get((cs.index, insn.pep_target))
                if resolved is not None:
                    target_va, callee_name = resolved
                    op_str = f"pep[{insn.pep_target}] ({callee_name})"
            yield SimpleNamespace(
                address=va,
                mnemonic=insn.mnemonic,
                op_str=op_str,
                bytes=w.to_bytes(2, 'big'),
                size=2,
                branch_target=target_va,
                is_call=(insn.category == 'call'),
            )


class _PpcAsDisassembler:
    def __init__(self):
        self.detail = False
        self.skipdata = False

    def disasm(self, data, address):
        from ablation.ibm_timi.ppc_as import decode_ppc_instruction

        for offset in range(0, len(data) - len(data) % 4, 4):
            va = address + offset
            w = struct.unpack_from('>I', data, offset)[0]
            dec = decode_ppc_instruction(w, va)
            mnem = str(dec['mnemonic'])
            ops = str(dec['operand_text'])
            target = None
            if mnem == 'bl':
                li = w & 0x03FFFFFC
                if li & 0x02000000:
                    li -= 0x04000000
                target = va + li
            yield SimpleNamespace(
                address=va,
                mnemonic=mnem,
                op_str=ops,
                bytes=w.to_bytes(4, 'big'),
                size=4,
                branch_target=target,
                is_call=(mnem in ('bl', 'bctrl')),
            )


@contextlib.contextmanager
def _quiet_lief_scope():
    """Silence noisy LIEF C++ logs and Python enum warnings (e.g. PT_SEQUENT, Tandem SHT_LOPROC)."""
    with warnings.catch_warnings():
        warnings.filterwarnings(
            "ignore",
            message=r".*is not a valid (?:TYPE|SHT|SECTION_TYPES|TYPES).*",
            category=RuntimeWarning,
        )
        if _LIEF_OK and hasattr(lief, "logging") and hasattr(lief.logging, "level_scope"):
            _off_lvl = getattr(lief.logging.LEVEL, "OFF", lief.logging.LEVEL.CRITICAL)
            with lief.logging.level_scope(_off_lvl):
                yield
        else:
            yield


def _is_i386_coff_header(data: bytes) -> bool:
    if len(data) < 20 or data[:4] == b'\x7fELF' or data[:2] == b'MZ':
        return False
    from ablation.dynix.coff import is_i386_coff
    return is_i386_coff(data)


def _is_flexos_286_header(data: bytes) -> bool:
    if len(data) < 128 or data[:4] == b'\x7fELF' or data[:2] == b'MZ':
        return False
    from ablation.flexos.cmd286 import is_flexos_286
    return is_flexos_286(data)


def _is_x86_rom_header(data: bytes) -> bool:
    if len(data) < 128 or data[:4] == b'\x7fELF' or data[:2] == b'MZ':
        return False
    from ablation.rom.option_rom import is_option_rom
    from ablation.rom.x86_rom import is_x86_reset_vector_rom
    return is_option_rom(data) or is_x86_reset_vector_rom(data)


def _is_chrp_boot_header(data: bytes) -> bool:
    if len(data) < 52 or data[:6] != b'\x7fELF\x01\x02':
        return False
    if int.from_bytes(data[18:20], 'big') != 20 or int.from_bytes(data[48:50], 'big') != 0:
        return False
    from ablation.powerfw.chrp import is_chrp_boot_image
    return is_chrp_boot_image(data)


def _is_alpha_pe_header(data: bytes) -> bool:
    if len(data) < 0x40 or data[:2] != b'MZ':
        return False
    from ablation.alpha.pe import is_alpha_pe
    return is_alpha_pe(data)


def _is_os2_ne_header(data: bytes) -> bool:
    if len(data) < 0x40 or data[:2] != b'MZ':
        return False
    lfanew = struct.unpack_from('<I', data, 0x3C)[0]
    return 0x40 <= lfanew <= len(data) - 64 and data[lfanew:lfanew + 2] == b'NE'


def _is_os2_lx_header(data: bytes) -> bool:
    if len(data) < 0x40 or data[:2] != b'MZ':
        return False
    lfanew = struct.unpack_from('<I', data, 0x3C)[0]
    return 0x40 <= lfanew <= len(data) - 0xC4 and data[lfanew:lfanew + 2] in (b'LX', b'LE')


def _is_dos_mz_header(data: bytes) -> bool:
    if len(data) < 0x40 or data[:2] != b'MZ':
        return False
    from ablation.rom.dos_mz import is_dos_mz_exe
    return is_dos_mz_exe(data)


def _is_dos_sys_header(data: bytes) -> bool:
    if len(data) < 22 or data[:2] == b'MZ' or data[:4] == b'\x7fELF':
        return False
    from ablation.rom.dos_sys import is_dos_sys
    return is_dos_sys(data)


def _is_sunos_aout_header(data: bytes) -> bool:
    from ablation.sunos import is_sunos_sparc_aout
    return is_sunos_sparc_aout(data)


def _is_zos_s390_header(data: bytes) -> bool:
    return len(data) >= 0x78 and data[:8] == b'\xc9\xc5\xe6\xd7\xd3\xd4\xc8\x40'


def _is_ibm_timi_header(data: bytes) -> Optional[str]:
    if len(data) < 0x400 or data[0x222:0x224] != b'\x02\x01':
        return None
    from ablation.ibm_timi.program import recover_program
    try:
        rec = recover_program(data, '<memory>')
        return 'timi_opm' if hasattr(rec, 'disassemble') else 'ppc_as'
    except Exception:
        return None


def _is_tandem_code100_header(data: bytes) -> bool:
    if len(data) < 0x2000 or data[:4] == b'\x7fELF' or data[:2] == b'MZ':
        return False
    from ablation.tandem.tns import parse_tns_code100
    try:
        s = parse_tns_code100(data, source='<memory>')
        return bool(s.binder_parsed and s.code_spaces)
    except Exception:
        return False


def _is_openvms_header(data: bytes) -> Optional[str]:
    if len(data) >= 512:
        if data[:4] == b'\x03\x00\x00\x00' and data[0x34:0x38] in (b'\x01\x00\x00\x00', b'\x02\x00\x00\x00'):
            from ablation.vms.image import is_openvms_eihd

            if is_openvms_eihd(data):
                return 'alpha'
        if data[12:14] == b'02' and data[12:16].isdigit() and data[16] in (1, 2):
            from ablation.vms.image import is_openvms_vax_ihd

            if is_openvms_vax_ihd(data):
                return 'vax'
    return None


def _is_m88k_coff_header(data: bytes) -> bool:
    return len(data) >= 20 and data[:2] == b'\x01\x6d'


def _is_mips64_elf_isa(data: bytes) -> bool:
    """Detect ELF32 MIPS-III/IV/V/64 or SGI N32 ABI (EF_MIPS_ABI2) requiring CS_MODE_MIPS64."""
    if len(data) < 40 or data[:4] != b'\x7fELF':
        return False
    ei_class = data[4]
    if ei_class == 2:
        return True
    if ei_class != 1:
        return False
    bo = '>' if data[5] == 2 else '<'
    e_machine = struct.unpack_from(bo + 'H', data, 18)[0]
    if e_machine != 8:  # EM_MIPS
        return False
    e_flags = struct.unpack_from(bo + 'I', data, 36)[0]
    ef_mips_abi2 = 0x00000020
    ef_mips_arch = e_flags & 0xF0000000
    # MIPS-III (0x20000000), MIPS-IV (0x30000000), MIPS-V (0x40000000),
    # MIPS64 (0x60000000), MIPS64R2 (0x80000000) use 64-bit opcodes (sd/ld/daddu).
    return bool(e_flags & ef_mips_abi2) or ef_mips_arch in (
        0x20000000,
        0x30000000,
        0x40000000,
        0x60000000,
        0x80000000,
    )


def _elf_arch(data: bytes) -> str:
    """Return arch string from ELF e_machine or XCOFF/SOM/ECOFF/OpenVMS magic, respecting byte order."""
    if len(data) >= 128 and data[:2] in (b'\x02\x0b', b'\x02\x10', b'\x02\x11', b'\x02\x14') and data[2:4] in (b'\x01\x04', b'\x01\x07', b'\x01\x08', b'\x01\x0b', b'\x01\x0d', b'\x01\x0e'):
        return 'pa-risc'
    if len(data) >= 24 and data[:2] == b'\x83\x01':
        return 'alpha'
    if _is_alpha_pe_header(data):
        return 'alpha'
    if _is_os2_ne_header(data):
        return 'x86_16'
    if _is_os2_lx_header(data):
        return 'x86_32'
    if _is_dos_mz_header(data):
        return 'x86_16'
    if _is_sunos_aout_header(data):
        return 'sparc'
    if len(data) >= 32 and data[:4] != b'\x7fELF' and data[:2] != b'MZ':
        try:
            from ablation.parsers.palmos_prc import is_palmos_prc
            if is_palmos_prc(data):
                return 'm68k'
        except Exception:
            pass
        try:
            from ablation.analyzers.rtos_objects import is_bsd_m68k_aout, is_coff_obj, _COFF_OBJ_MACHINES
            if is_bsd_m68k_aout(data):
                return 'm68k'
            if is_coff_obj(data):
                mach = struct.unpack_from('<H', data, 0)[0]
                return _COFF_OBJ_MACHINES.get(mach, 'sh3')
        except Exception:
            pass
    if _is_zos_s390_header(data):
        return 's390'
    timi_arch = _is_ibm_timi_header(data)
    if timi_arch is not None:
        return timi_arch
    vms_arch = _is_openvms_header(data)
    if vms_arch is not None:
        return vms_arch
    if len(data) < 20:
        return 'x86_64'
    if data[:2] == b'\x01\xdf':   # XCOFF32
        return 'ppc32'
    if data[:2] in (b'\x01\xf7', b'\x01\xef'):   # XCOFF64 (0x01F7 + legacy AIX 4.3/5.1 0x01EF)
        return 'ppc64'
    if _is_i386_coff_header(data):
        return 'x86_32'
    if _is_flexos_286_header(data):
        return 'x86_16'
    if _is_x86_rom_header(data):
        return 'x86_16'
    if _is_dos_sys_header(data):
        return 'x86_16'
    if _is_m88k_coff_header(data):
        return 'm88k'
    if len(data) >= 0x40 and data[:2] == b'MZ':
        e_lfanew = struct.unpack_from('<I', data, 0x3C)[0]
        if 0x40 <= e_lfanew <= len(data) - 6 and data[e_lfanew:e_lfanew + 4] == b'PE\x00\x00':
            pe_mach = struct.unpack_from('<H', data, e_lfanew + 4)[0]
            if pe_mach in (0x01C0, 0x01C2, 0x01C4):
                return 'arm32'
            if pe_mach == 0xAA64:
                return 'arm64'
            if pe_mach in (0x0162, 0x0166, 0x0168, 0x0266, 0x0366, 0x0466):
                return 'mips32'
            if pe_mach in (0x01A2, 0x01A3, 0x01A4):
                return 'sh3'
            if pe_mach in (0x01A6, 0x01A8):
                return 'sh4'
            if pe_mach == 0x014C:
                return 'x86_32'
            if pe_mach == 0x8664:
                return 'x86_64'
    if data[:4] != b'\x7fELF':
        if _is_tandem_code100_header(data):
            return 'tns16'
        return 'x86_64'
    ei_data = data[5]  # ELFDATA2LSB=1, ELFDATA2MSB=2
    bo = '>' if ei_data == 2 else '<'
    e_machine = struct.unpack_from(bo + 'H', data, 18)[0]
    if e_machine == 5:     # EM_88K (Motorola 88000 / Data General AViiON)
        return 'm88k'
    if e_machine == 8:     # EM_MIPS
        return 'mips32' if data[4] == 1 else 'mips64'
    if e_machine in (2, 18):  # EM_SPARC / EM_SPARC32PLUS
        return 'sparc'
    if e_machine == 43:    # EM_SPARCV9
        return 'sparc64'
    if e_machine == 15:    # EM_PARISC
        return 'pa-risc'
    if e_machine == 22:    # EM_S390
        return 's390'
    if e_machine == 183:   # EM_AARCH64
        return 'arm64'
    if e_machine == 40:    # EM_ARM
        return 'arm32'
    if e_machine == 3:     # EM_386
        return 'x86_32'
    if e_machine == 20:    # EM_PPC
        return 'ppc32'
    if e_machine == 21:    # EM_PPC64
        return 'ppc64le' if ei_data == 1 else 'ppc64'
    if e_machine == 50:    # EM_IA_64 (Intel Itanium / IPF)
        return 'ia64'
    if e_machine in (189, 0xBAAB):  # EM_MICROBLAZE (Xilinx MicroBlaze)
        return 'microblaze'
    if e_machine == 224:   # EM_AMDGPU (AMD ROCm / HIP GPU HSACO)
        return 'amdgpu'
    return 'x86_64'


def _parse_rip_target(insn_addr: int, insn_size: int, op_str: str) -> Optional[int]:
    m = _RIP_RE.search(op_str)
    if not m:
        return None
    disp = int(m.group(1), 16)
    if '-' in op_str and '[rip -' in op_str:
        disp = -disp
    return insn_addr + insn_size + disp


# ── Pseudo-C register lifter ──────────────────────────────────────────────────

_ARG_REGS_64 = ['rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9']
_ARG_REGS_32 = ['edi', 'esi', 'edx', 'ecx', 'r8d', 'r9d']
_ALL_REGS_64 = _ARG_REGS_64 + ['rax', 'rbx', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15']
# Mapping 32-bit sub-registers to their 64-bit canonical names
_REG32_TO_64 = {
    'eax': 'rax', 'ecx': 'rcx', 'edx': 'rdx', 'ebx': 'rbx',
    'esi': 'rsi', 'edi': 'rdi', 'esp': 'rsp', 'ebp': 'rbp',
    'r8d': 'r8', 'r9d': 'r9', 'r10d': 'r10', 'r11d': 'r11',
    'r12d': 'r12', 'r13d': 'r13', 'r14d': 'r14', 'r15d': 'r15',
}
_REG16_TO_64 = {
    'ax': 'rax', 'cx': 'rcx', 'dx': 'rdx', 'bx': 'rbx',
    'si': 'rsi', 'di': 'rdi', 'sp': 'rsp', 'bp': 'rbp',
}
_REG8_TO_64 = {
    'al': 'rax', 'cl': 'rcx', 'dl': 'rdx', 'bl': 'rbx',
    'sil': 'rsi', 'dil': 'rdi', 'r8b': 'r8', 'r9b': 'r9',
}

def _canonical_reg(name: str) -> Optional[str]:
    if name in _ALL_REGS_64:
        return name
    if name in _REG32_TO_64:
        return _REG32_TO_64[name]
    if name in _REG16_TO_64:
        return _REG16_TO_64[name]
    if name in _REG8_TO_64:
        return _REG8_TO_64[name]
    return None


def _lift_to_pseudo_c(annotated_lines: List[str]) -> List[str]:
    """
    Parse annotated WindowAnalyzer dump lines and emit pseudo-C for each CALL.

    Register state is tracked forward; each CALL line emits a call expression
    with resolved argument names.  String annotations ('; "..."') from the dump
    are used as the value for that register.

    Format of input lines (from WindowAnalyzer.dump()):
        0x41366: lea  rdi, [rip+0x...]  ; "cmd_%s"
        0x4136d: call 0x3000            ; PLT -> system
    """
    # reg → display string (e.g. '"cmd_%s"', '0x80', 'local_10', 'argv_1', '?')
    state: Dict[str, str] = {}
    out: List[str] = []
    branch_mnems = {'jmp', 'je', 'jne', 'jg', 'jge', 'jl', 'jle', 'ja', 'jae',
                    'jb', 'jbe', 'jz', 'jnz', 'js', 'jns', 'jo', 'jno', 'jp',
                    'jnp', 'jecxz', 'jrcxz', 'loop', 'loope', 'loopne'}

    for line in annotated_lines:
        line = line.strip()
        if ':' not in line:
            continue

        # Parse: "0xVADDR: mnemonic operands  ; annotation"
        colon_pos = line.index(':')
        try:
            addr = int(line[:colon_pos], 16)
        except ValueError:
            continue
        rest = line[colon_pos + 1:].strip()

        # Split annotation
        annotation = ''
        if ';' in rest:
            semi_pos = rest.index(';')
            annotation = rest[semi_pos + 1:].strip()
            rest = rest[:semi_pos].strip()

        parts = rest.split(None, 1)
        if not parts:
            continue
        mnem = parts[0].lower()
        ops = parts[1].strip() if len(parts) > 1 else ''

        # ── CALL ──────────────────────────────────────────────────────────────
        if mnem in ('call', 'bl', 'blr'):
            # Resolve function name from annotation
            func_name = ops
            if 'PLT ->' in annotation:
                func_name = annotation.split('PLT ->')[1].split('|')[0].strip().rstrip('"').rstrip()
            elif annotation and not annotation.startswith('"'):
                func_name = annotation.split('|')[0].strip()

            # Build arg list from state at this point
            arg_vals = []
            for reg in _ARG_REGS_64:
                val = state.get(reg, '')
                if val and val != '?':
                    arg_vals.append(val)
                else:
                    break  # stop at first unknown arg (conservative)

            args_str = ', '.join(arg_vals) if arg_vals else '...'
            out.append(f'[{addr:#x}] {func_name}({args_str})')

            # After call: rax = return value; caller-saved regs clobbered
            for reg in ['rax', 'rcx', 'rdx', 'rsi', 'rdi', 'r8', 'r9', 'r10', 'r11']:
                state.pop(reg, None)
            state['rax'] = f'retval_{func_name.split("@")[0]}'
            continue

        # ── MOV / MOVZX / MOVSX ───────────────────────────────────────────────
        if mnem in ('mov', 'movq', 'movzx', 'movsx', 'movsxd'):
            dst, _, src = ops.partition(',')
            dst = dst.strip()
            src = src.strip()
            canonical = _canonical_reg(dst)
            if canonical is None:
                continue
            # Determine value
            val = _resolve_val(src, annotation, state)
            state[canonical] = val
            continue

        # ── LEA ───────────────────────────────────────────────────────────────
        if mnem == 'lea':
            dst, _, src = ops.partition(',')
            dst = dst.strip()
            src = src.strip()
            canonical = _canonical_reg(dst)
            if canonical is None:
                continue
            if annotation.startswith('"'):
                # string annotation — use the string
                val = annotation.split('"')[1] if '"' in annotation else annotation
                state[canonical] = f'"{val}"'
            elif 'rbp' in src or 'rsp' in src:
                # stack local
                val = _stack_name(src)
                state[canonical] = val
            elif 'rip' in src:
                state[canonical] = annotation if annotation else src
            else:
                state[canonical] = src
            continue

        # ── PUSH ──────────────────────────────────────────────────────────────
        if mnem == 'push':
            canonical = _canonical_reg(ops.strip())
            if canonical:
                state['__push__'] = state.get(canonical, '?')
            continue

        # ── XOR reg, reg (zeroing idiom) ──────────────────────────────────────
        if mnem == 'xor':
            dst, _, src = ops.partition(',')
            dst = dst.strip(); src = src.strip()
            if dst == src:
                canonical = _canonical_reg(dst)
                if canonical:
                    state[canonical] = '0'
            continue

        # ── Branches invalidate state (conservative) ──────────────────────────
        if mnem in branch_mnems:
            for reg in list(state.keys()):
                state[reg] = '?'
            continue

    return out


def _resolve_val(src: str, annotation: str, state: Dict[str, str]) -> str:
    """Resolve a MOV source operand to a display string."""
    # Immediate
    if src.startswith('0x') or (src.lstrip('-').isdigit() and src.lstrip('-')):
        return src
    # String annotation from a prior LEA/MOV that loaded rip+...
    if annotation.startswith('"'):
        inner = annotation.strip('"').strip()
        return f'"{inner}"'
    # Register
    canonical = _canonical_reg(src)
    if canonical:
        return state.get(canonical, canonical)
    # Stack local
    if '[rbp' in src or '[rsp' in src:
        return _stack_name(src)
    # rip-relative (should have annotation)
    if '[rip' in src:
        return annotation if annotation else src
    return src


def _stack_name(mem_expr: str) -> str:
    """Convert [rbp-0x10] → local_10, [rbp+0x10] → arg_10, etc."""
    mem_expr = mem_expr.strip().lstrip('[').rstrip(']').strip()
    for base in ('rbp', 'rsp', 'ebp', 'esp'):
        if base in mem_expr:
            rest = mem_expr.replace(base, '').strip()
            if not rest:
                return f'{base}_0'
            sign = '-' if rest.startswith('-') else '+'
            offset = rest.lstrip('+-').strip()
            prefix = 'local' if sign == '-' else 'arg'
            return f'{prefix}_{offset.lstrip("0x") or "0"}'
    return mem_expr


# ── Main class ────────────────────────────────────────────────────────────────

class WindowAnalyzer:
    """
    Bulk window disassembler with inline PLT + string annotation.

    Attributes:
        plt     : va -> symbol name for PLT stubs
        strings : va -> string content for .rodata references
    """

    def __init__(self, data: bytes, base_va: int = 0, path: str = ""):
        self.data = data
        self.base_va = base_va
        self.path = path
        self.arch: str = _elf_arch(data)
        self.plt: Dict[int, str] = {}
        self.strings: Dict[int, str] = {}
        self._text_start: int = 0
        self._text_end: int = 0
        self._md: Optional[capstone.Cs] = None
        self._md_thumb: Optional[capstone.Cs] = None
        self._direct_calls: List[Tuple[int, int, str]] = []
        self._sections = []
        self._macho = None
        self._thumb_funcs = set()
        self._som = None
        self._alpha = None
        self._alpha_pe = None
        self._vms = None
        self._coff = None
        self._flex286 = None
        self._tns100 = None
        self._tns_pep_map: Dict[Tuple[int, int], Tuple[int, str]] = {}
        self._m88k_decoder = None
        self._sym_names: Dict[int, str] = {}
        self._vms_proc_names: Dict[int, str] = {}
        self._vms_calls: Dict[int, Tuple[int, str]] = {}
        self._alpha_got_calls: Dict[int, Tuple[int, str]] = {}
        self._func_starts = set()
        if self.arch == 'pa-risc' and data and data[:4] != b'\x7fELF':
            self._load_som()
        elif data and _is_openvms_header(data) is not None:
            self._load_openvms_image()
        elif self.arch == 'alpha' and data and _is_alpha_pe_header(data):
            self._load_alpha_pe()
        elif self.arch == 'alpha' and data:
            self._load_alpha_ecoff()
        elif data and _is_os2_ne_header(data):
            self._load_os2_ne()
        elif data and _is_os2_lx_header(data):
            self._load_os2_lx()
        elif data and _is_dos_mz_header(data):
            self._load_dos_mz()
        elif data and _is_sunos_aout_header(data):
            self._load_sunos_aout()
        elif self.arch == 'm68k' and data and self._is_palmos_prc_data(data):
            self._load_palmos_prc()
        elif self.arch == 'm68k' and data:
            self._load_bsd_m68k_aout()
        elif data and len(data) >= 60 and data[:4] != b'\x7fELF' and data[:2] != b'MZ' and self._is_coff_obj_data(data):
            self._load_coff_obj()
        elif data and _is_zos_s390_header(data):
            self._load_zos_s390()
        elif self.arch in ('ppc_as', 'timi_opm') and data:
            self._load_ibm_timi()
        elif self.arch == 'tns16' and data:
            self._load_tandem_code100()
        elif data and _is_i386_coff_header(data):
            self._load_i386_coff()
        elif self.arch == 'x86_16' and data and _is_flexos_286_header(data):
            self._load_flexos_286()
        elif self.arch == 'x86_16' and data and _is_x86_rom_header(data):
            self._load_x86_rom()
        elif self.arch == 'x86_16' and data and _is_dos_sys_header(data):
            self._load_dos_sys()
        elif data and _is_chrp_boot_header(data):
            self._load_chrp_boot()
        elif self.arch == 'm88k' and data:
            self._load_m88k()
        elif self.arch == 'amdgpu' and data and data[:4] == b'\x7fELF':
            self._load_amdgpu()
        elif self.arch == 'ia64' and data and data[:4] == b'\x7fELF':
            self._load_ia64()
        elif self.arch in ('mips32', 'mips64') and data and data[:4] == b'\x7fELF':
            self._load_mips()
        elif data and len(data) >= 28 and self._is_macho_data(data):
            self._load_macho()
        elif _LIEF_OK and data:
            self._load_lief()

    @classmethod
    def from_path(cls, path: str) -> "WindowAnalyzer":
        data = Path(path).read_bytes()
        inst = cls(data, path=path)
        return inst

    @classmethod
    def from_bflt(cls, ctx) -> "WindowAnalyzer":
        from ablation.analyzers.bflt_context import BfltBinaryContext
        if not isinstance(ctx, BfltBinaryContext):
            raise TypeError("ctx must be a BfltBinaryContext")
        inst = cls(ctx.memory_image, base_va=ctx.base_va, path=ctx.path)
        inst.arch = 'arm32'
        inst._text_start = ctx.base_va + 0x40
        inst._text_end = ctx.base_va + ctx.source_image.data_start
        inst.plt = dict(ctx.plt)
        inst.strings = dict(ctx.strings)
        inst._sections = []
        inst._is_pie = False
        return inst

    def _load_m88k(self) -> None:
        import os
        import tempfile
        from ablation.analyzers.binary_context import _extract_strings_into
        from ablation.analyzers.insn_m88k import M88kDecoder

        binary = None
        is_elf = self.data[:4] == b'\x7fELF'
        try:
            with tempfile.NamedTemporaryFile(delete=False, suffix='.elf' if is_elf else '.coff') as stream:
                stream.write(self.data)
                tmp_path = stream.name
            try:
                if is_elf:
                    from ablation.core.elf_m88k_parser import parse as parse_m88k
                else:
                    from ablation.core.coff_m88k_parser import parse as parse_m88k
                binary = parse_m88k(tmp_path)
            finally:
                os.unlink(tmp_path)
        except Exception:
            self._m88k_decoder = M88kDecoder()
            return

        self.base_va = int(getattr(binary, 'text_start', 0) or 0)
        self._is_pie = False
        self.plt = dict(getattr(binary, 'plt', {}) or {})
        flat = bytearray()
        self._sections = []
        for section in getattr(binary, 'sections', ()):
            sdata = getattr(section, 'data', b'') or b''
            if not sdata:
                continue
            off = len(flat)
            flat.extend(sdata)
            self._sections.append((int(section.vaddr), off, len(sdata)))
            if getattr(section, 'name', '') in ('.rodata', '.data') or getattr(section, 'is_data', False):
                _extract_strings_into(sdata, int(section.vaddr), self.strings)
        text = getattr(binary, 'text', None)
        if text is not None:
            self._text_start = int(text.vaddr)
            self._text_end = int(text.vaddr) + int(text.size)
        if flat:
            self.data = bytes(flat)
        try:
            self._m88k_decoder = M88kDecoder(binary)
            self._func_starts = set(self._m88k_decoder.function_starts())
        except Exception:
            self._m88k_decoder = M88kDecoder()
            self._func_starts = set()
        entry = int(getattr(binary, 'entry', 0) or 0)
        if entry:
            self._func_starts.add(entry)
            self._sym_names[entry] = '_m88k_entry'
        for nm, eva in (getattr(binary, 'exports', None) or {}).items():
            if eva and nm:
                self._sym_names[eva] = nm
                if text is not None and text.contains_va(eva) and (eva & 3) == 0:
                    self._func_starts.add(eva)

    def _load_amdgpu(self) -> None:
        from ablation.analyzers.amdgpu_elf import parse_amdgpu_elf

        try:
            img = parse_amdgpu_elf(self.data, source=self.path or '<memory>')
        except Exception:
            return
        self.base_va = img.base_va
        self._is_pie = False
        self._text_start = img.text_va
        self._text_end = img.text_va + img.text_size
        self._sections = [
            (s.vaddr, s.offset, s.size)
            for s in img.sections
            if s.size > 0 and s.vaddr > 0 and s.sh_type != 8 and s.offset + s.size <= len(self.data)
        ]
        self.plt = {}
        self._sym_names = {va: nm for nm, va in img.exports.items()}
        self.strings = dict(img.strings)
        self._func_starts = set(img.func_starts)

    def _load_ia64(self) -> None:
        from ablation.analyzers.insn_ia64 import Ia64Decoder, parse_ia64_elf

        try:
            img = parse_ia64_elf(self.data, source=self.path or '<memory>')
        except Exception:
            self._ia64_decoder = Ia64Decoder()
            return

        self.base_va = img.base_va
        self._is_pie = False
        self._text_start = img.text_va
        self._text_end = img.text_va + img.text_size
        self._sections = [
            (s.vaddr, s.offset, s.size)
            for s in img.sections
            if s.size > 0 and s.vaddr > 0 and s.sh_type != 8 and s.offset + s.size <= len(self.data)
        ]
        self.plt = dict(img.plt)
        for nm, va in img.exports.items():
            self.plt.setdefault(va, nm)
            self._sym_names.setdefault(va, nm)
        self.strings = dict(img.strings)
        self._func_starts = set(img.func_starts)
        self._ia64_decoder = Ia64Decoder()

    def _load_som(self) -> None:
        from ablation.hpux import parse_som
        from ablation.analyzers.binary_context import _extract_strings_into

        self._som = parse_som(self.data, self.path or '<memory>')
        self.base_va = self._som.exec_header['exec_tmem']
        self._text_start = self.base_va
        self._text_end = self.base_va + self._som.exec_header['exec_tsize']
        self._is_pie = False
        self._sections = [
            (section.va, section.file_offset, section.initialized_size)
            for section in self._som.subspaces
        ]
        self._func_starts = {item.start for item in self._som.unwind} | {self._som.entry}
        export_names = {e.name for e in self._som.exports if e.name}
        export_vas: Dict[str, int] = {e.name: e.value for e in self._som.exports if e.name and e.type == 3}
        for sym in self._som.symbols:
            if not (sym.name and sym.va):
                continue
            if sym.type_name in ('STUB', 'MILLICODE'):
                self.plt.setdefault(sym.va, sym.name)
            elif not sym.name.startswith('$') and sym.type_name in ('CODE', 'ENTRY', 'PRI_PROG', 'SEC_PROG'):
                self._func_starts.add(sym.va)
                self._sym_names.setdefault(sym.va, sym.name)
        ext_hits = 0
        for item in self._som.plt:
            symbol = self._som.import_for_plt(item)
            if (
                item.proc_addr
                and item.proc_addr < 0xFFFFFF00
                and symbol is not None
                and symbol.type == 3
                and symbol.external
                and symbol.name
            ):
                self.plt[item.proc_addr] = symbol.name
                ext_hits += 1
        if ext_hits == 0:
            for item in self._som.plt:
                symbol = self._som.import_for_plt(item)
                if (
                    item.proc_addr
                    and item.proc_addr < 0xFFFFFF00
                    and symbol is not None
                    and symbol.name
                    and symbol.type == 3
                    and symbol.name not in export_names
                ):
                    self.plt[item.proc_addr] = symbol.name
        for item in self._som.plt:
            symbol = self._som.import_for_plt(item)
            if (
                item.proc_addr
                and item.proc_addr < 0xFFFFFF00
                and symbol is not None
                and symbol.name
                and symbol.type == 3
                and item.proc_addr not in self.plt
                and export_vas.get(symbol.name) != item.proc_addr
            ):
                self.plt[item.proc_addr] = symbol.name
        for section in self._som.subspaces:
            if section.name in ('$LIT$', '$DATA$', '$STATICDATA$', '$SHORTDATA$', '$SHORTSTATICDATA$') and section.initialized_size:
                _extract_strings_into(self.data[section.file_offset:section.file_offset + section.initialized_size], section.va, self.strings)

    def _load_alpha_ecoff(self) -> None:
        from ablation.alpha import parse_alpha_ecoff
        from ablation.analyzers.binary_context import _extract_strings_into

        self._alpha = parse_alpha_ecoff(self.data, self.path or '<memory>')
        self.base_va = self._alpha.aout_header['text_start'] if self._alpha.aout_header else 0
        text = self._alpha.section('.text')
        if text is not None:
            self._text_start = text.vaddr
            self._text_end = text.end_va
        self._is_pie = self._alpha.is_shared_library
        self._sections = [
            (sec.vaddr, sec.file_offset, sec.size)
            for sec in self._alpha.sections if sec.has_file_data
        ]
        self._func_starts = {p.begin_va for p in self._alpha.procedures} | set(self._alpha.hdrr_pdr_addrs)
        if self._alpha.entry:
            self._func_starts.add(self._alpha.entry)
        for ext in self._alpha.hdrr_externals:
            if ext.name and ext.value and ext.st in (6, 14):
                self.plt.setdefault(ext.value, ext.name)
        for proc in self._alpha.procedures:
            if proc.name and proc.begin_va:
                self._sym_names.setdefault(proc.begin_va, proc.name)
        for sym in self._alpha.dynsym:
            if not sym.name:
                continue
            if sym.got_va:
                self.plt[sym.got_va] = sym.name
            if sym.is_undefined:
                if sym.value:
                    self.plt[sym.value] = sym.name
            elif sym.is_function and sym.value:
                self.plt.setdefault(sym.value, sym.name)
        for sec in self._alpha.sections:
            if sec.name in ('.rdata', '.rconst', '.data', '.sdata') and sec.has_file_data:
                _extract_strings_into(self.data[sec.file_offset:sec.file_offset + sec.size], sec.vaddr, self.strings)

    def _load_alpha_pe(self) -> None:
        from ablation.alpha.pe import parse_alpha_pe
        from ablation.analyzers.binary_context import _extract_strings_into

        self._alpha_pe = parse_alpha_pe(self.data, self.path or '<memory>')
        self.base_va = self._alpha_pe.image_base
        exec_secs = self._alpha_pe.executable_sections()
        if exec_secs:
            self._text_start = exec_secs[0].vaddr
            self._text_end = exec_secs[0].vaddr + min(exec_secs[0].virtual_size or exec_secs[0].raw_size, exec_secs[0].raw_size)
        self._is_pie = self._alpha_pe.is_dll
        self._sections = [
            (sec.vaddr, sec.raw_offset, sec.raw_size)
            for sec in self._alpha_pe.sections if sec.raw_size > 0
        ]
        self._func_starts = {p.begin_va for p in self._alpha_pe.procedures}
        if self._alpha_pe.entry_va:
            self._func_starts.add(self._alpha_pe.entry_va)
        for imp in self._alpha_pe.imports:
            self.plt[imp.iat_va] = imp.label
        for exp in self._alpha_pe.exports:
            if exp.name and not exp.forwarder:
                self.plt.setdefault(exp.vaddr, exp.name)
        for sec in self._alpha_pe.sections:
            if not sec.is_executable and sec.raw_size > 0 and sec.raw_offset + sec.raw_size <= len(self.data):
                _extract_strings_into(self.data[sec.raw_offset:sec.raw_offset + sec.raw_size], sec.vaddr, self.strings)

    def _load_openvms_image(self) -> None:
        from ablation.vms.image import parse_openvms_image
        from ablation.analyzers.binary_context import _extract_strings_into

        self._vms = parse_openvms_image(self.data, self.path or '<memory>')
        code_secs = self._vms.code_sections()
        if code_secs:
            self.base_va = code_secs[0].vaddr
            self._text_start = code_secs[0].vaddr
            self._text_end = code_secs[-1].end_va
        self._is_pie = self._vms.image_type == 2
        self._sections = [
            (sec.vaddr, sec.file_offset, sec.file_size)
            for sec in self._vms.sections if sec.has_file_data
        ]
        self._func_starts = {p.code_va for p in self._vms.procedures}
        self._vms_proc_names = {p.code_va: p.name for p in self._vms.procedures if p.name}
        if self._vms.entry_code_va is not None:
            self._func_starts.add(self._vms.entry_code_va)
        for imp in self._vms.imports:
            self.plt.setdefault(imp.slot_va, imp.label)
        for proc in self._vms.procedures:
            if proc.name and not proc.name.startswith('sub_'):
                self.plt.setdefault(proc.code_va, proc.name)
        for c in self._vms.call_sites():
            tva = c.target_va if c.target_va is not None else c.indirect_va
            if tva is not None and c.target_name:
                self._vms_calls[c.va] = (tva, c.target_name)
        for sec in self._vms.sections:
            if sec.has_file_data and not sec.is_fixup and (not sec.is_code or self._vms.arch == 'vax'):
                _extract_strings_into(
                    self.data[sec.file_offset:sec.file_offset + sec.file_size],
                    sec.vaddr,
                    self.strings,
                )

    def _load_i386_coff(self) -> None:
        from ablation.dynix.coff import parse_i386_coff
        from ablation.analyzers.binary_context import _extract_strings_into

        self._coff = parse_i386_coff(self.data, self.path or '<memory>')
        self.base_va = self._coff.text_start or min(
            (s.vaddr for s in self._coff.sections if s.vaddr), default=0
        )
        self._is_pie = False
        self._sections = [
            (sec.vaddr, sec.scnptr, sec.size)
            for sec in self._coff.sections
            if not sec.is_bss and not sec.is_info and sec.vaddr != 0 and sec.scnptr != 0 and sec.size > 0
        ]
        text_secs = [sec for sec in self._coff.sections if sec.is_text and sec.data]
        if text_secs:
            self._text_start = text_secs[0].vaddr
            self._text_end = text_secs[-1].vaddr + len(text_secs[-1].data)

        for sec in self._coff.sections:
            if sec.name in ('.data', '.rdata', '.rodata', '.sdata') and sec.data:
                _extract_strings_into(sec.data, sec.vaddr, self.strings)
        if not self.strings:
            for sec in text_secs:
                _extract_strings_into(sec.data, sec.vaddr, self.strings)

        text_ranges = [(sec.vaddr, sec.vaddr + len(sec.data), sec.data) for sec in text_secs]

        def _in_text(va: int) -> Optional[int]:
            for tv0, tv1, sec_bytes in text_ranges:
                if tv0 <= va < tv1:
                    return sec_bytes[va - tv0]
            return None

        starts = set()
        if self._coff.entry_va and _in_text(self._coff.entry_va) is not None:
            starts.add(self._coff.entry_va)
        for sym in self._coff.symbols:
            if not sym.name or not sym.value:
                continue
            if sym.is_undefined:
                self.plt.setdefault(sym.value, sym.name)
            elif sym.is_function or (sym.is_external and _in_text(sym.value) is not None):
                self._sym_names.setdefault(sym.value, sym.name)
                starts.add(sym.value)

        for tv0, _tv1, sec_bytes in text_ranges:
            for pat in (b'\x55\x8b\xec', b'\x55\x89\xe5'):
                pos = 0
                while True:
                    idx = sec_bytes.find(pat, pos)
                    if idx < 0:
                        break
                    starts.add(tv0 + idx)
                    pos = idx + 1

        _VALID_LEAF_OPCODES = (
            0x55, 0x53, 0x56, 0x57, 0x50, 0x51, 0x52,
            0x83, 0x81, 0x8B, 0x8D, 0xB8, 0x31, 0x33, 0xC3, 0xE9, 0xEB,
        )
        for tv0, _tv1, sec_bytes in text_ranges:
            n_sec = len(sec_bytes)
            for pos in range(max(0, n_sec - 4)):
                if sec_bytes[pos] != 0xE8:
                    continue
                disp = struct.unpack_from('<i', sec_bytes, pos + 1)[0]
                target = (tv0 + pos + 5 + disp) & 0xFFFFFFFF
                first_byte = _in_text(target)
                if first_byte is not None and (target in starts or first_byte in _VALID_LEAF_OPCODES):
                    starts.add(target)

        self._func_starts = starts

    def _load_flexos_286(self) -> None:
        from ablation.flexos.cmd286 import parse_flexos_286
        from ablation.analyzers.binary_context import _extract_strings_into

        self._flex286 = parse_flexos_286(self.data, self.path or '<memory>')
        self.base_va = 0
        self._is_pie = False
        self._sections = []
        va_cursor = 0
        for grp in self._flex286.groups:
            if grp.group_type in (1, 9) and grp.data:
                self._sections.append((va_cursor, grp.file_offset, len(grp.data)))
                va_cursor += len(grp.data)
        self._text_start = 0
        self._text_end = len(self._flex286.code_bytes)

        for grp in self._flex286.groups:
            if grp.group_type in (2, 3, 8) and grp.data:
                seg_va = (grp.base_paragraph * 16) if grp.base_paragraph else (0x10000 + grp.file_offset)
                _extract_strings_into(grp.data, seg_va, self.strings)
        if not self.strings and self._flex286.code_bytes:
            _extract_strings_into(self._flex286.code_bytes, 0, self.strings)

        code = self._flex286.code_bytes
        n_code = len(code)
        entry = self._flex286.entry_offset if 0 <= self._flex286.entry_offset < n_code else 0
        starts = {entry} if n_code > 0 else set()
        for rec in self._flex286.rll_records:
            if rec.name:
                self.plt.setdefault(rec.offset, rec.name)
                if rec.kind == 'entry' and 0 <= rec.offset < n_code:
                    self._sym_names.setdefault(rec.offset, rec.name)
                    starts.add(rec.offset)

        for pat in (b'\x55\x8b\xec', b'\x55\x89\xe5'):
            pos = entry
            while True:
                idx = code.find(pat, pos)
                if idx < 0:
                    break
                starts.add(idx)
                pos = idx + 1
        for pos in range(entry, max(entry, n_code - 3)):
            if code[pos] == 0xC8 and code[pos + 3] == 0x00:
                starts.add(pos)

        _VALID_16_OPCODES = (
            0x55, 0xC8, 0x53, 0x56, 0x57, 0x50, 0x51, 0x52,
            0x83, 0x81, 0x8B, 0xB8, 0x31, 0x33, 0xC3, 0xCB, 0xE9, 0xEB,
        )
        for pos in range(entry, max(entry, n_code - 2)):
            if code[pos] != 0xE8:
                continue
            disp16 = struct.unpack_from('<h', code, pos + 1)[0]
            target = (pos + 3 + disp16) & 0xFFFF
            if entry <= target < n_code and (target in starts or code[target] in _VALID_16_OPCODES):
                starts.add(target)

        self._func_starts = starts

    def _load_x86_rom(self) -> None:
        from ablation.analyzers.binary_context import _extract_strings_into
        from ablation.rom.option_rom import is_option_rom, parse_option_rom
        from ablation.rom.x86_rom import parse_x86_rom

        self.base_va = 0
        self._is_pie = False
        starts = set()
        if is_option_rom(self.data):
            bundle = parse_option_rom(self.data, source=self.path or '<memory>')
            code_len = bundle.images[0].declared_size if bundle.images else len(self.data)
            self._sections = [(0, 0, code_len)]
            self._text_start = 0
            self._text_end = code_len
            _extract_strings_into(self.data[:code_len], 0, self.strings)
            for img in bundle.images:
                starts.add(img.file_offset + img.init_entry_offset)
                self._sym_names[img.file_offset + img.init_entry_offset] = f'_rom{img.index}_init'
                if img.init_jump_target is not None:
                    starts.add(img.file_offset + img.init_jump_target)
                    self._sym_names[img.file_offset + img.init_jump_target] = f'_rom{img.index}_init_target'
        else:
            rom = parse_x86_rom(self.data, source=self.path or '<memory>', max_insns=8)
            self._sections = [(0, 0, len(self.data))]
            self._text_start = 0
            self._text_end = len(self.data)
            _extract_strings_into(self.data, 0, self.strings)
            starts.add(rom.reset_vector.file_offset)
            self._sym_names[rom.reset_vector.file_offset] = '_rom_reset_vector'
            if rom.reset_vector.target_file_offset is not None:
                starts.add(rom.reset_vector.target_file_offset)
                self._sym_names[rom.reset_vector.target_file_offset] = '_rom_reset_entry'
            if rom.offset0_disasm:
                starts.add(0)
                self._sym_names[0] = '_rom_offset0_entry'
        self._func_starts = starts

    def _load_chrp_boot(self) -> None:
        from ablation.analyzers.binary_context import _extract_strings_into
        from ablation.powerfw.chrp import parse_chrp_boot_image

        chrp = parse_chrp_boot_image(self.data, source=self.path or '<memory>', decompress_kernel=False)
        self.base_va = chrp.entry_va
        self._is_pie = False
        self._sym_names[chrp.entry_va] = '_chrp_entry'
        starts = {chrp.entry_va}
        self._sections = []
        for ph in chrp.program_headers:
            if ph.p_type == 1 and ph.p_filesz > 0:
                end_off = min(len(self.data), ph.p_offset + ph.p_filesz)
                if chrp.bosboot is not None and ph.p_offset < chrp.bosboot.kernel_offset < end_off:
                    end_off = chrp.bosboot.kernel_offset
                seg_len = max(0, end_off - ph.p_offset)
                self._sections.append((ph.p_vaddr, ph.p_offset, seg_len))
                if ph.p_vaddr <= chrp.entry_va < ph.p_vaddr + seg_len:
                    self._text_start = ph.p_vaddr
                    self._text_end = ph.p_vaddr + seg_len
                    stub = self.data[ph.p_offset : ph.p_offset + seg_len]
                    _extract_strings_into(stub, ph.p_vaddr, self.strings)
                    for wi in range(len(stub) // 4):
                        w = struct.unpack_from('>I', stub, wi * 4)[0]
                        if w == 0x7C0802A6:
                            starts.add(ph.p_vaddr + wi * 4)
        self._func_starts = starts

    def _load_os2_ne(self) -> None:
        from ablation.analyzers.binary_context import _extract_strings_into
        from ablation.os2.ne import parse_ne

        ne = parse_ne(self.data, source=self.path or '<memory>')
        self.base_va = 0
        self._is_pie = False
        self._sections = []
        starts = set()
        entry_cs = int(ne.header.get('entry_cs', 0) or 0)
        entry_ip = int(ne.header.get('entry_ip', 0) or 0)
        if entry_cs > 0:
            eva = (entry_cs << 16) | entry_ip
            starts.add(eva)
            self._sym_names[eva] = '_ne_entry'
        for exp in ne.exports:
            if exp.segment > 0:
                eva = (exp.segment << 16) | (exp.offset & 0xFFFF)
                starts.add(eva)
                self._sym_names[eva] = exp.name or f'ord_{exp.ordinal}'
        first_code = None
        for seg in ne.segments:
            if seg.file_offset <= 0 or seg.file_size <= 0 or seg.file_offset >= len(self.data):
                continue
            seg_va = seg.index << 16
            seg_len = min(seg.file_size, len(self.data) - seg.file_offset)
            self._sections.append((seg_va, seg.file_offset, seg_len))
            _extract_strings_into(self.data[seg.file_offset : seg.file_offset + seg_len], seg_va, self.strings)
            if 'CODE' in seg.flag_names and first_code is None:
                first_code = (seg_va, seg_va + seg_len)
        if first_code is not None:
            self._text_start, self._text_end = first_code

        # S116-GAP-4: Mirror BinaryContext._build_os2_ne deterministic import PLT slots (0x7F000000+)
        ord_idx = None
        if ne.header.get('target_os_name') == 'OS2_1X':
            try:
                from ablation.os2.ordinals import Os2ExportIndex
                ord_idx = Os2ExportIndex(include_system_tables=True)
            except Exception:
                ord_idx = None
        imp_slot: Dict[str, int] = {}
        next_plt = 0x7F000000
        for rel in ne.relocations:
            if rel.target_type in (1, 2) or rel.target_type_name in ('IMPORTORDINAL', 'IMPORTNAME'):
                mod = rel.module_name or f'mod{rel.target_word1}'
                resolved_sym = None
                if rel.import_name:
                    resolved_sym = rel.import_name
                elif ord_idx is not None and rel.import_ordinal is not None:
                    resolved_sym = ord_idx.resolve(mod, rel.import_ordinal).name
                sym = resolved_sym or (
                    f'@{rel.import_ordinal}' if rel.import_ordinal is not None else f'@{rel.target_word2}'
                )
                label = f'{mod}.{sym}'
                if label not in imp_slot:
                    imp_slot[label] = next_plt
                    self.plt[next_plt] = label
                    next_plt += 4

        self._func_starts = starts

    def _load_os2_lx(self) -> None:
        from ablation.analyzers.binary_context import _extract_strings_into
        from ablation.os2.lx import parse_lx, reconstruct_lx_object_bytes

        lx = parse_lx(self.data, source=self.path or '<memory>')
        exec_objs = [o for o in lx.objects if 'EXECUTABLE' in o.flag_names]
        if exec_objs and not any((o.flags & 0x2000) for o in exec_objs):
            self.arch = 'x86_16'
        obj_by_idx = {o.index: o for o in lx.objects}
        self.base_va = min((o.reloc_base_addr for o in lx.objects if o.reloc_base_addr), default=0x10000)
        self._is_pie = False
        starts = set()
        eip_obj = int(lx.header.get('eip_object', 0) or 0)
        eip_off = int(lx.header.get('eip', 0) or 0)
        if eip_obj in obj_by_idx:
            eva = obj_by_idx[eip_obj].reloc_base_addr + eip_off
            starts.add(eva)
            self._sym_names[eva] = '_lx_entry'
        for ent in lx.entries:
            if ent.object_index in obj_by_idx and ent.kind in ('entry16', 'entry32', 'callgate286'):
                eva = obj_by_idx[ent.object_index].reloc_base_addr + ent.offset
                starts.add(eva)
                self._sym_names[eva] = ent.name or f'ord_{ent.ordinal}'
        # S118-GAP-4A: Reconstruct contiguous object buffers using EXEPACK2/ITERDATA1 page decompression
        flat = bytearray()
        self._sections = []
        first_code = None
        for obj in lx.objects:
            if obj.page_table_entries <= 0:
                continue
            obj_off = len(flat)
            raw_obj = reconstruct_lx_object_bytes(self.data, lx, obj)
            flat.extend(raw_obj)
            obj_len = len(raw_obj)
            self._sections.append((obj.reloc_base_addr, obj_off, obj_len))
            _extract_strings_into(raw_obj, obj.reloc_base_addr, self.strings)
            if 'EXECUTABLE' in obj.flag_names and first_code is None:
                first_code = (obj.reloc_base_addr, obj.reloc_base_addr + obj_len)
        if flat:
            self.data = bytes(flat)
        if first_code is not None:
            self._text_start, self._text_end = first_code

        # S116-GAP-3: Mirror BinaryContext._build_os2_lx deterministic import PLT slots (0x7F000000+)
        try:
            from ablation.os2.ordinals import Os2ExportIndex, resolve_lx_imports

            ord_idx = Os2ExportIndex(include_system_tables=True)
            resolved = resolve_lx_imports(lx, ord_idx)
            imp_slot: Dict[str, int] = {}
            next_plt = 0x7F000000
            for item in resolved.get('imports', []):
                mod = item.get('module', '')
                sym = (
                    item.get('resolved_name')
                    or item.get('name')
                    or (f"@{item.get('ordinal')}" if item.get('ordinal') is not None else '')
                )
                if mod and sym:
                    label = f'{mod}.{sym}'
                    if label not in imp_slot:
                        imp_slot[label] = next_plt
                        self.plt[next_plt] = label
                        next_plt += 4
            for fix in lx.fixups:
                if fix.target_type not in (1, 2):
                    continue
                mod = fix.module_name or f'mod{fix.object_or_module_index}'
                if fix.target_type == 2 and fix.import_name:
                    sym = fix.import_name
                else:
                    ord_num = fix.target_offset_or_ordinal
                    res_name = ord_idx.resolve(mod, ord_num).name if ord_num is not None else None
                    sym = res_name or (f'@{ord_num}' if ord_num is not None else '')
                if sym:
                    label = f'{mod}.{sym}'
                    if label not in imp_slot:
                        imp_slot[label] = next_plt
                        self.plt[next_plt] = label
                        next_plt += 4
        except Exception:
            pass

        self._func_starts = starts

    def _load_dos_mz(self) -> None:
        from ablation.analyzers.binary_context import _extract_strings_into
        from ablation.rom.dos_mz import parse_dos_mz

        mz = parse_dos_mz(self.data, source=self.path or '<memory>')
        self.base_va = 0
        self._is_pie = False
        img_end = min(len(self.data), mz.declared_image_bytes) if mz.declared_image_bytes > mz.header_bytes else len(self.data)
        img_len = max(0, img_end - mz.header_bytes)
        self._sections = [(0, mz.header_bytes, img_len)]
        self._text_start = 0
        self._text_end = img_len
        _extract_strings_into(self.data[mz.header_bytes : img_end], 0, self.strings)
        entry = ((mz.init_cs & 0xFFFF) * 16 + mz.init_ip) & 0xFFFFF
        self._func_starts = {entry} if 0 <= entry < img_len else set()
        if 0 <= entry < img_len:
            self._sym_names[entry] = '_mz_entry'

    def _load_sunos_aout(self) -> None:
        from ablation.analyzers.binary_context import _extract_strings_into
        from ablation.sunos import parse_aout

        aout = parse_aout(self.data, self.path or '<memory>')
        self.base_va = aout.text_base
        self._is_pie = False
        self._sections = [(aout.text_base, aout.text_file_offset, aout.header.text_size)]
        self._text_start = aout.code_start_va
        self._text_end = aout.text_base + aout.header.text_size
        if aout.data_bytes:
            _extract_strings_into(aout.data_bytes, aout.data_base, self.strings)
        starts = {aout.header.entry} if aout.header.entry else set()
        for sym in aout.symbols:
            if (sym.type & 0x1E) == 0x04 and sym.name:
                starts.add(sym.value)
                self._sym_names[sym.value] = sym.name
                self.plt[sym.value] = sym.name
        if not aout.symbols:
            starts.update(aout.sparc_prologue_vas())
        self._func_starts = starts

    def _load_dos_sys(self) -> None:
        from ablation.analyzers.binary_context import _extract_strings_into
        from ablation.rom.dos_sys import parse_dos_sys

        img = parse_dos_sys(self.data, source=self.path or '<memory>')
        self.base_va = 0
        self._is_pie = False
        self._sections = [(0, 0, len(self.data))]
        self._text_start = 18
        self._text_end = len(self.data)
        _extract_strings_into(self.data, 0, self.strings)
        starts = set()
        for idx, drv in enumerate(img.drivers):
            tag = drv.device_name or f'drv{idx}'
            if 0 < drv.strategy_offset < len(self.data):
                starts.add(drv.strategy_offset)
                self._sym_names[drv.strategy_offset] = f'{tag}_strategy'
            if 0 < drv.interrupt_offset < len(self.data):
                starts.add(drv.interrupt_offset)
                self._sym_names[drv.interrupt_offset] = f'{tag}_interrupt'
        self._func_starts = starts

    def _load_zos_s390(self) -> None:
        from ablation.analyzers.binary_context import _extract_strings_into
        from ablation.ibm_zos.functions import recover_functions
        from ablation.ibm_zos.loadmodule import parse_load_image

        img = parse_load_image(self.data, Path(self.path).name if self.path else '<memory>')
        rec = recover_functions(img, include_cfg=False)
        self.data = img.text
        self.base_va = 0
        self._is_pie = False
        self._sections = [(0, 0, len(img.text))]
        self._text_start = 0
        self._text_end = len(img.text)
        _extract_strings_into(img.text, 0, self.strings)
        starts = {img.entry_rva} if 0 <= img.entry_rva < len(img.text) else set()
        if 0 <= img.entry_rva < len(img.text):
            self._sym_names[img.entry_rva] = '_zos_entry'
        for fn in rec.functions:
            starts.add(fn.entry_rva)
            if fn.name:
                self._sym_names[fn.entry_rva] = fn.name
                self.plt[fn.entry_rva] = fn.name
        self._func_starts = starts

    def _load_ibm_timi(self) -> None:
        from ablation.analyzers.binary_context import _extract_strings_into
        from ablation.ibm_timi.program import recover_program

        rec = recover_program(self.data, Path(self.path).name if self.path else '<memory>')
        self.base_va = rec.code_start
        self._is_pie = False
        code_len = max(0, rec.code_end - rec.code_start + 1)
        self._sections = [(rec.code_start, rec.code_start, code_len)]
        self._text_start = rec.code_start
        self._text_end = rec.code_end + 1
        _extract_strings_into(self.data, 0, self.strings)
        starts = {rec.code_start}
        self._sym_names[rec.code_start] = rec.object_header.name
        if hasattr(rec, 'disassemble_ppc'):
            try:
                ppc_res = rec.disassemble_ppc(self.data)
                for proc in ppc_res.get('procedures', []):
                    pstart = int(proc['code_start'])
                    starts.add(pstart)
                    pname = f"{rec.object_header.name}_pep" if proc.get('is_pep') else f"{rec.object_header.name}_proc_{proc['procedure_index']}"
                    self._sym_names[pstart] = pname
            except Exception:
                pass
        self._func_starts = starts

    def _load_tandem_code100(self) -> None:
        from ablation.analyzers.binary_context import _extract_strings_into
        from ablation.tandem.tns import parse_tns_code100

        summary = parse_tns_code100(self.data, source=self.path or '<memory>')
        self._tns100 = summary
        self.base_va = 0
        self._is_pie = False
        self._sections = [(0, 0, len(self.data))]
        cs_map = {cs.index: cs for cs in summary.code_spaces}
        if summary.code_spaces:
            self._text_start = summary.code_spaces[0].file_offset
            self._text_end = summary.code_spaces[-1].file_offset + 0x20000
        starts = set()
        for proc in summary.defined_procedures:
            cs = cs_map.get(proc.code_space)
            if cs is None:
                continue
            va = cs.file_offset + proc.entry_word_addr * 2
            starts.add(va)
            self._sym_names[va] = proc.name
            self.plt[va] = proc.name
            self._tns_pep_map[(proc.code_space, proc.pep_index)] = (va, proc.name)
        _extract_strings_into(self.data, 0, self.strings)
        self._func_starts = starts

    def _load_mips(self) -> None:
        from elftools.elf.elffile import ELFFile
        from io import BytesIO

        elf = ELFFile(BytesIO(self.data))
        loads = [segment for segment in elf.iter_segments() if segment.header.p_type == 'PT_LOAD']
        self.base_va = min((segment.header.p_vaddr for segment in loads), default=0)
        self._is_pie = elf.header.e_type == 'ET_DYN'
        self._mips_sections = list(elf.iter_sections())
        text = elf.get_section_by_name('.text')
        if text is not None:
            self._text_start = text.header.sh_addr
            self._text_end = text.header.sh_addr + text.header.sh_size
        for section in self._mips_sections:
            if section.header.sh_type == 'SHT_DYNSYM':
                for symbol in section.iter_symbols():
                    if symbol.name and symbol.entry.st_value:
                        self.plt[symbol.entry.st_value] = symbol.name
        # Tandem NonStop Code 700 MIPS32-BE SRL (.entry.vector + .tandem_ginfo)
        if len(self.data) >= 52 and self.data[4] == 1 and self.data[5] == 2:
            try:
                from ablation.tandem.tns import parse_tnsr_code700_tables

                tables = parse_tnsr_code700_tables(self.data)
            except Exception:
                tables = None
            if tables is not None:
                for imp in tables.imports:
                    if imp.target_va and imp.name:
                        self.plt.setdefault(imp.target_va, imp.name)
                for exp in tables.exports:
                    if exp.text_va:
                        self._func_starts.add(exp.text_va)
                        if exp.name:
                            self._sym_names.setdefault(exp.text_va, exp.name)
                            self.plt.setdefault(exp.text_va, exp.name)
                    if exp.entry_vec_va and exp.name:
                        self.plt.setdefault(exp.entry_vec_va, exp.name)
        from ablation.analyzers.binary_context import _extract_strings_into
        for sec_name in ('.rodata', '.rodata1', '.rdata', '.data.rel.ro', '.data1', '.data'):
            rodata = elf.get_section_by_name(sec_name)
            if rodata is None:
                continue
            contents = rodata.data()
            if contents:
                _extract_strings_into(contents, rodata.header.sh_addr, self.strings)

    @staticmethod
    def _is_macho_data(data: bytes) -> bool:
        from ablation.analyzers.macho_loader import is_macho_or_fat

        return is_macho_or_fat(data)

    def _load_macho(self) -> None:
        from ablation.analyzers.macho_loader import parse_macho

        try:
            img = parse_macho(self.data, source=self.path or "<memory>")
        except Exception:
            return
        self._macho = img
        self.data = img.slice_bytes
        self.arch = img.arch
        self.base_va = img.text_vmaddr
        self._is_pie = False
        self._sections = [(s.addr, s.offset, s.size) for s in img.sections if s.size > 0 and s.offset > 0]
        text_sec = img.get_section("__TEXT", "__text")
        if text_sec is not None:
            self._text_start = text_sec.addr
            self._text_end = text_sec.addr + text_sec.size
        self.plt = dict(img.plt)
        self.strings = dict(img.strings)
        self._sym_names = {va: nm for nm, va in img.exports.items()}
        self._func_starts = set(img.func_starts)

    def _load_lief(self) -> None:
        # XCOFF: use xcoff_parser directly (LIEF does not support XCOFF)
        if self.data[:2] in (b'\x01\xdf', b'\x01\xf7', b'\x01\xef'):
            self._load_xcoff()
            return

        try:
            with _quiet_lief_scope():
                binary = lief.parse(self.data)
        except Exception:
            return
        if not binary:
            return
        if isinstance(binary, lief.PE.Binary):
            self._load_pe(binary)
            return
        if not isinstance(binary, lief.ELF.Binary):
            return

        try:
            from io import BytesIO
            from elftools.elf.elffile import ELFFile
            elf = ELFFile(BytesIO(self.data))
            self._sections = [
                (section['sh_addr'], section['sh_offset'], section['sh_size'])
                for section in elf.iter_sections()
            ]
        except Exception:
            self._sections = []
        self.base_va = binary.imagebase
        # ET_DYN (PIE executable or shared object): file offsets == VAs for the
        # first PT_LOAD, so the fallback in _va_to_offset must use `va` not
        # `va - base_va`.  Track this so _va_to_offset can choose correctly.
        self._is_pie = "DYN" in str(binary.header.file_type)

        # Locate .text bounds
        text_sec = binary.get_section(".text")
        if text_sec:
            self._text_start = text_sec.virtual_address
            self._text_end = text_sec.virtual_address + text_sec.size

        # Build PLT map via .rela.plt -> .plt.sec stubs
        self._build_plt(binary)

        # Build .rodata string map
        self._build_strings(binary)

        # Record Thumb-2 entries for ARM32 ELF binaries (from .dynsym & .ARM.exidx)
        if self.arch == 'arm32':
            try:
                for sym in binary.dynamic_symbols:
                    if sym.value and (sym.value & 1):
                        self._thumb_funcs.add(sym.value & ~1)
                exidx = binary.get_section(".ARM.exidx")
                tsec = binary.get_section(".text")
                if exidx and tsec and exidx.size >= 8:
                    ex_data = bytes(exidx.content)
                    ex_va = int(exidx.virtual_address)
                    td = bytes(tsec.content)
                    tva = int(tsec.virtual_address)
                    for ei in range(0, len(ex_data) - 7, 8):
                        w0 = struct.unpack_from("<I", ex_data, ei)[0]
                        prel31 = w0 & 0x7FFFFFFF
                        if prel31 & 0x40000000:
                            prel31 -= 0x80000000
                        fva = (ex_va + ei + prel31) & 0xFFFFFFFF
                        off = fva - tva
                        if 0 <= off <= len(td) - 4:
                            hw0, hw1 = struct.unpack_from("<HH", td, off)
                            if hw1 != 0xE92D and (
                                (hw0 & 0xFE00) == 0xB400
                                or hw0 == 0xE92D
                                or (hw0 & 0xF800) == 0x4800
                                or hw0 == 0xF8DF
                            ):
                                self._thumb_funcs.add(fva)
            except Exception:
                pass

    def _load_xcoff(self) -> None:
        """Populate text bounds, plt, and strings from an XCOFF binary.

        XCOFF .o files are relocatable: .text lives at vaddr=0 but at a
        non-zero file offset.  Remap self.data to a VA-image so that
        dump_text(va=0, ...) reads real .text bytes rather than the file header.
        """
        try:
            from ablation.core.xcoff_parser import parse as xcoff_parse
            xb = xcoff_parse(self.path or '<mem>', self.data)
        except Exception:
            return

        # Build a VA-mapped image from XCOFF loadable sections only.
        # Non-loadable sections (.pad, .loader, .debug, .typchk, .except, .info) often carry
        # vaddr=0; copying them over a flat VA image clobbers low-VA .text (e.g. AIX 3.2/4.1
        # executables where .text starts at vaddr=0x200 and .debug is 0x36cd2 bytes at vaddr=0).
        _NON_LOADABLE_XCOFF = frozenset({
            ".pad", ".loader", ".debug", ".typchk", ".except", ".info", ".ovrflo",
        })
        if xb.sections:
            loadable = [
                s for s in xb.sections
                if s.size > 0
                and s.data
                and (s.name or "").strip().lower() not in _NON_LOADABLE_XCOFF
                and not (s.name or "").strip().lower().startswith(".dw")
            ]
            all_zero_vaddr = bool(loadable) and all(s.vaddr == 0 for s in loadable)

            if all_zero_vaddr and loadable:
                # Assign VAs sequentially by scnptr order (physical file order)
                ordered = sorted(loadable, key=lambda s: s.offset)
                va = 0
                for sec in ordered:
                    sec.vaddr = va
                    va += sec.size

            tsec_ref = xb.text
            t_start = tsec_ref.vaddr if tsec_ref else 0
            t_end = (tsec_ref.vaddr + tsec_ref.size) if tsec_ref else 0
            # Filter out segment-relative vaddr=0 .data sections that overlap a non-zero-VA .text
            non_overlapping = []
            for s in loadable:
                if tsec_ref is not None and s is not tsec_ref and t_start > 0:
                    s_end = s.vaddr + len(s.data)
                    if not (s_end <= t_start or s.vaddr >= t_end):
                        continue
                non_overlapping.append(s)

            max_va = max((s.vaddr + len(s.data) for s in non_overlapping), default=0)
            if 0 < max_va <= 64 * 1024 * 1024:
                image = bytearray(max_va)
                # Copy non-.text loadable sections first, then .text last so .text is never clobbered
                for sec in non_overlapping:
                    if sec is not tsec_ref:
                        image[sec.vaddr : sec.vaddr + len(sec.data)] = sec.data
                if tsec_ref is not None and tsec_ref.data and tsec_ref.size > 0:
                    image[tsec_ref.vaddr : tsec_ref.vaddr + len(tsec_ref.data)] = tsec_ref.data
                self.data = bytes(image)
                self.base_va = 0
                self._sections = [(s.vaddr, s.vaddr, len(s.data)) for s in non_overlapping]
            else:
                # High-VA XCOFF64 (e.g. 0x100000000): map directly to file offsets
                self._sections = [
                    (s.vaddr, s.offset, s.size)
                    for s in loadable
                    if s.size > 0 and s.offset > 0
                ]
                self.base_va = xb.text.vaddr if xb.text else 0
                self._is_pie = False

        tsec = xb.text
        if tsec:
            self._text_start = tsec.vaddr
            self._text_end   = tsec.vaddr + tsec.size

        # Export VA -> name and AIX glink stub PLT entries for annotation
        from ablation.core.xcoff_parser import resolve_glink_plt
        for glink_va, imp_name in resolve_glink_plt(xb).items():
            self.plt[glink_va] = imp_name
        for sym in xb.exports:
            va = sym.code_va if sym.code_va else sym.va
            if sym.name:
                self._sym_names.setdefault(va, sym.name)

        # Strings from .data, .rodata/.rdata, and embedded XCOFF .text string pools
        from ablation.analyzers.binary_context import (
            _extract_embedded_text_strings_into,
            _extract_strings_into,
        )

        for sec in xb.sections:
            if not sec.data:
                continue
            sname = (sec.name or "").strip().lower()
            if sname in (".data", ".rodata", ".rdata", ".sdata", ".const"):
                _extract_strings_into(sec.data, sec.vaddr, self.strings)
            elif sname == ".text":
                _extract_embedded_text_strings_into(sec.data, sec.vaddr, self.strings, min_len=6)

    def _load_pe(self, binary) -> None:
        """Populate WindowAnalyzer sections, IAT/thunks, exports, and strings from a PE binary."""
        from ablation.analyzers.binary_context import _alias_pe_iat_thunks, _extract_strings_into

        base = int(binary.optional_header.imagebase)
        self.base_va = base
        self._is_pie = False
        self._sections = [
            (base + int(s.virtual_address), int(s.offset), int(s.size))
            for s in binary.sections
            if int(s.size) > 0
        ]
        for sec in binary.sections:
            if sec.characteristics & 0x20000000:
                self._text_start = base + int(sec.virtual_address)
                self._text_end = self._text_start + int(sec.size)
                break
        try:
            for imp in binary.imports:
                dll = getattr(imp, "name", "") or "dll"
                for entry in imp.entries:
                    if not entry.iat_address:
                        continue
                    nm = entry.name or (f"{dll}!ord_{entry.ordinal}" if getattr(entry, "is_ordinal", False) else "")
                    if nm:
                        self.plt[base + entry.iat_address] = nm
        except Exception:
            pass
        _alias_pe_iat_thunks(self.arch, base, binary, self.plt)
        try:
            exp = binary.get_export()
            if exp is not None:
                for entry in exp.entries:
                    if entry.name and entry.address:
                        va = base + entry.address
                        self._sym_names[va] = entry.name
                        self._func_starts.add(va)
        except Exception:
            pass
        for sec_name in (".rdata", ".data"):
            try:
                sec = binary.get_section(sec_name)
                if sec:
                    _extract_strings_into(bytes(sec.content), base + int(sec.virtual_address), self.strings)
            except Exception:
                pass

    def _build_plt_parisc(self, binary) -> None:
        with _quiet_lief_scope():
            try:
                for rel in binary.pltgot_relocations:
                    if rel.has_symbol and rel.symbol.name:
                        self.plt[int(rel.address)] = rel.symbol.name.split('@')[0]
            except Exception:
                pass
            try:
                for sym in binary.symbols:
                    if sym.name and sym.value and str(getattr(sym, 'type', '')).endswith('FUNC'):
                        self._sym_names[int(sym.value)] = sym.name.split('@')[0]
                        self._func_starts.add(int(sym.value))
            except Exception:
                pass

    def _build_plt_s390(self, binary) -> None:
        got_to_sym: Dict[int, str] = {}
        ordered_syms: List[str] = []
        is_64 = len(self.data) >= 5 and self.data[4] == 2
        with _quiet_lief_scope():
            try:
                rela_plt = binary.get_section(".rela.plt")
                if rela_plt is not None:
                    raw = bytes(rela_plt.content)
                    step = 24 if is_64 else 12
                    for off in range(0, len(raw) - step + 1, step):
                        if is_64:
                            r_offset, r_info = struct.unpack_from(">QQ", raw, off)
                            sym_idx = r_info >> 32
                        else:
                            r_offset, r_info = struct.unpack_from(">II", raw, off)
                            sym_idx = r_info >> 8
                        try:
                            sym = binary.dynamic_symbols[sym_idx]
                            if sym.name:
                                clean = sym.name.split('@')[0]
                                got_to_sym[r_offset] = clean
                                ordered_syms.append(clean)
                        except Exception:
                            pass
            except Exception:
                pass
            if not got_to_sym:
                try:
                    for rel in binary.pltgot_relocations:
                        if rel.has_symbol and rel.symbol.name:
                            clean = rel.symbol.name.split('@')[0]
                            got_to_sym[int(rel.address)] = clean
                            ordered_syms.append(clean)
                except Exception:
                    pass
        plt_sec = binary.get_section(".plt")
        if plt_sec is not None and got_to_sym:
            pdata = bytes(plt_sec.content)
            pva = int(plt_sec.virtual_address)
            for off in range(32, len(pdata) - 5, 2):
                if pdata[off] == 0xC0 and pdata[off + 1] == 0x10:
                    disp = struct.unpack_from(">i", pdata, off + 2)[0]
                    stub_va = pva + off
                    got_va = stub_va + disp * 2
                    if got_va in got_to_sym:
                        self.plt[stub_va] = got_to_sym[got_va]
            # S118-GAP-1: 31-bit s390 ELF32 PLT uses 32-byte stubs (`l %r1, disp(%r12); br %r1`)
            if not self.plt and ordered_syms and len(pdata) >= 32 + len(ordered_syms) * 32:
                for idx, sym_name in enumerate(ordered_syms):
                    self.plt[pva + 32 + idx * 32] = sym_name
        with _quiet_lief_scope():
            try:
                for sym in binary.symbols:
                    if sym.name and sym.value and str(getattr(sym, 'type', '')).endswith('FUNC'):
                        self._sym_names[int(sym.value)] = sym.name.split('@')[0]
                        self._func_starts.add(int(sym.value))
            except Exception:
                pass

    @staticmethod
    def _is_palmos_prc_data(data: bytes) -> bool:
        try:
            from ablation.parsers.palmos_prc import is_palmos_prc
            return is_palmos_prc(data)
        except Exception:
            return False

    def _load_palmos_prc(self) -> None:
        from ablation.analyzers.binary_context import _extract_strings_into
        from ablation.parsers.palmos_prc import parse_palmos_prc

        prc = parse_palmos_prc(self.data, source=self.path or '<memory>')
        self.arch = 'm68k'
        self.base_va = 0
        self._is_pie = False
        self._sections = []
        first_code = True
        for res in prc.resources:
            if res.size <= 0 or res.offset + res.size > len(self.data):
                continue
            self._sections.append((res.offset, res.offset, res.size))
            if res.res_type == 'code' and res.res_id >= 1:
                self._func_starts.add(res.offset)
                self._sym_names[res.offset] = f'code_{res.res_id}'
                if first_code:
                    self._text_start = res.offset
                    self._text_end = res.offset + res.size
                    first_code = False
            elif res.res_type in ('tSTR', 'tSTL', 'tAIN', 'tver', 'tFRM', 'Talt', 'data'):
                _extract_strings_into(self.data[res.offset:res.offset + res.size], res.offset, self.strings)

    @staticmethod
    def _is_coff_obj_data(data: bytes) -> bool:
        try:
            from ablation.analyzers.rtos_objects import is_coff_obj
            return is_coff_obj(data)
        except Exception:
            return False

    def _load_bsd_m68k_aout(self) -> None:
        from ablation.analyzers.rtos_objects import parse_bsd_m68k_aout

        img = parse_bsd_m68k_aout(self.data, source=self.path or '<memory>')
        self.arch = 'm68k'
        self.base_va = img.text_va
        self._is_pie = False
        flat = img.text_bytes + img.data_bytes
        self._sections = [(img.text_va, 0, len(img.text_bytes))]
        if img.data_bytes:
            self._sections.append((img.data_va, len(img.text_bytes), len(img.data_bytes)))
        self.data = flat
        self._text_start = img.text_va
        self._text_end = img.text_va + len(img.text_bytes)
        self.plt = dict(img.plt)
        self.strings = dict(img.strings)
        self._func_starts = set(img.func_starts)
        for nm, va in img.exports.items():
            self._sym_names[va] = nm

    def _load_coff_obj(self) -> None:
        from ablation.analyzers.rtos_objects import parse_coff_obj

        img = parse_coff_obj(self.data, source=self.path or '<memory>')
        self.arch = img.arch
        self.base_va = img.text_start
        self._is_pie = False
        self._sections = list(img.sections)
        self.data = img.flat_image
        self._text_start = img.text_start
        self._text_end = img.text_end
        self.plt = dict(img.plt)
        self.strings = dict(img.strings)
        self._func_starts = set(img.func_starts)
        for nm, va in img.exports.items():
            self._sym_names[va] = nm

    def _build_plt(self, binary) -> None:
        if self.arch in ('sparc', 'sparc64'):
            self._build_plt_sparc(binary)
            return
        if self.arch == 'pa-risc':
            self._build_plt_parisc(binary)
            return
        if self.arch == 's390':
            self._build_plt_s390(binary)
            return
        if self.arch == 'arm32':
            self._build_plt_arm32(binary)
            return
        if self.arch == 'ppc64le':
            self._build_plt_ppc64le_elfv2(binary)
            return
        if self.arch == 'ppc64':
            self._build_plt_ppc64be_elfv1(binary)
            return
        if self.arch == 'ppc32':
            self._build_plt_ppc32_bss(binary)
            return
        # Map: GOT VA -> symbol name from .rela.plt (ELF64) or .rel.plt (ELF32)
        got_to_sym: Dict[int, str] = {}
        try:
            rela_plt = binary.get_section(".rela.plt")
            if rela_plt:
                rela_data = bytes(rela_plt.content)
                for off in range(0, len(rela_data), 24):
                    if off + 24 > len(rela_data):
                        break
                    r_offset, r_info = struct.unpack_from("<QQ", rela_data, off)
                    sym_idx = r_info >> 32
                    try:
                        sym = binary.dynamic_symbols[sym_idx]
                        got_to_sym[r_offset] = sym.name
                    except (IndexError, Exception):
                        pass
        except Exception:
            pass

        # ELF32: .rel.plt uses 8-byte records (no addend): r_offset(4), r_info(4)
        if self.arch == 'x86_32' and not got_to_sym:
            try:
                rel_plt = binary.get_section(".rel.plt")
                if rel_plt:
                    rel_data = bytes(rel_plt.content)
                    for off in range(0, len(rel_data), 8):
                        if off + 8 > len(rel_data):
                            break
                        r_offset, r_info = struct.unpack_from("<II", rel_data, off)
                        sym_idx = r_info >> 8
                        try:
                            sym = binary.dynamic_symbols[sym_idx]
                            got_to_sym[r_offset] = sym.name
                        except (IndexError, Exception):
                            pass
            except Exception:
                pass

        if self.arch == 'arm64':
            self._build_plt_arm64(binary, got_to_sym)
            return

        if self.arch == 'x86_32':
            self._build_plt_x86_32(binary, got_to_sym)
            return

        # Walk .plt.sec: each entry = endbr64 (4) + jmp [rip+disp] (6) or similar
        for sec_name in (".plt.sec", ".plt", ".plt.got"):
            try:
                sec = binary.get_section(sec_name)
            except Exception:
                sec = None
            if not sec:
                continue
            sec_data = bytes(sec.content)
            sec_va = sec.virtual_address
            for off in range(0, len(sec_data), 16):
                stub_va = sec_va + off
                chunk = sec_data[off:off + 16]
                if len(chunk) < 6:
                    break
                # CET stub: f3 0f 1e fa ff 25 xx xx xx xx
                start = 0
                if chunk[:4] == _ENDBR64:
                    start = 4
                if len(chunk) < start + 6:
                    continue
                if chunk[start:start + 2] == b'\xff\x25':  # jmp [rip+disp]
                    disp = struct.unpack_from("<i", chunk, start + 2)[0]
                    got_va = stub_va + start + 6 + disp
                    if got_va in got_to_sym:
                        self.plt[stub_va] = got_to_sym[got_va]
                elif chunk[start:start + 2] == b'\xff\xa3':  # jmp [rbx+disp] unlikely
                    pass

    def _build_plt_sparc(self, binary) -> None:
        try:
            rela_plt = binary.get_section('.rela.plt')
            if rela_plt is not None:
                raw = bytes(rela_plt.content)
                is_64 = (self.arch == 'sparc64')
                step = 24 if is_64 else 12
                for off in range(0, len(raw) - step + 1, step):
                    if is_64:
                        r_offset, r_info = struct.unpack_from('>QQ', raw, off)
                        sym_idx = r_info >> 32
                    else:
                        r_offset, r_info = struct.unpack_from('>II', raw, off)
                        sym_idx = r_info >> 8
                    try:
                        sym = binary.dynamic_symbols[sym_idx]
                        if sym.name:
                            self.plt[r_offset] = sym.name.split('@')[0]
                    except Exception:
                        pass
        except Exception:
            pass
        if not self.plt:
            try:
                for rel in binary.relocations:
                    if rel.has_symbol and rel.symbol.name and 'JMP_SLOT' in str(getattr(rel, 'type', '')):
                        self.plt[int(rel.address)] = rel.symbol.name.split('@')[0]
            except Exception:
                pass
        # S122-GAP-5: Mirror SPARC ET_REL .rela.text R_SPARC_WPLT30 / WDISP30 synthetic external PLTs
        if not self.plt:
            try:
                ft_str = str(getattr(binary.header, 'file_type', ''))
            except Exception:
                ft_str = ''
            if ft_str.endswith('.REL') or ft_str == 'REL':
                ext_base = 0xFFFFFFFE00000000 if self.arch == 'sparc64' else 0xFE000000
                ext_by_name: Dict[str, int] = {}
                try:
                    for rel in binary.relocations:
                        rsec = getattr(rel, 'section', None)
                        if rsec is None or getattr(rsec, 'name', '') != '.text':
                            continue
                        rtype = str(getattr(rel, 'type', ''))
                        if 'WPLT30' not in rtype and 'WDISP30' not in rtype:
                            continue
                        sym = getattr(rel, 'symbol', None)
                        if sym is None or not getattr(sym, 'name', ''):
                            continue
                        sym_sec = getattr(sym, 'section', None)
                        if sym_sec is not None and getattr(sym_sec, 'name', '') == '.text':
                            continue
                        nm = sym.name.split('@')[0]
                        if nm not in ext_by_name:
                            tva = ext_base + len(ext_by_name) * 4
                            ext_by_name[nm] = tva
                            self.plt[tva] = nm
                except Exception:
                    pass

    def _build_plt_arm32(self, binary) -> None:
        from ablation.analyzers.binary_context import extract_arm32_plt
        self.plt.update(extract_arm32_plt(binary))

    def _build_plt_x86_32(self, binary, got_to_sym: Dict[int, str]) -> None:
        # i386 PLT: 16-byte stubs supporting both non-PIC (`ff 25 <abs32>`) and
        # PIC shared-library (`ff a3 <disp32>`, jmp dword ptr [ebx + disp32]),
        # with optional CET `endbr32` (f3 0f 1e fb) prefix.
        got_base: Optional[int] = None
        try:
            if _LIEF_OK:
                pltgot_entry = binary.get(lief.ELF.DynamicEntry.TAG.PLTGOT)
                if pltgot_entry is not None and int(pltgot_entry.value) > 0:
                    got_base = int(pltgot_entry.value)
        except Exception:
            pass
        if got_base is None:
            for gname in (".got.plt", ".got"):
                try:
                    gsec = binary.get_section(gname)
                except Exception:
                    gsec = None
                if gsec is not None and int(gsec.virtual_address) > 0:
                    got_base = int(gsec.virtual_address)
                    break

        _ENDBR32 = b'\xf3\x0f\x1e\xfb'
        for sec_name in (".plt.sec", ".plt", ".plt.got"):
            try:
                sec = binary.get_section(sec_name)
            except Exception:
                sec = None
            if not sec:
                continue
            sec_data = bytes(sec.content)
            sec_va = sec.virtual_address
            start_off = 16 if sec_name == ".plt" else 0
            for off in range(start_off, len(sec_data), 16):
                stub_va = sec_va + off
                chunk = sec_data[off:off + 16]
                if len(chunk) < 6:
                    break
                pos = 4 if chunk[:4] == _ENDBR32 else 0
                if len(chunk) < pos + 6:
                    continue
                op = chunk[pos:pos + 2]
                # Non-PIC JMP [abs_addr]: ff 25 xx xx xx xx
                if op == b'\xff\x25':
                    got_va = struct.unpack_from("<I", chunk, pos + 2)[0]
                    if got_va in got_to_sym:
                        self.plt[stub_va] = got_to_sym[got_va]
                # PIC ET_DYN JMP [ebx + disp32]: ff a3 xx xx xx xx
                elif op == b'\xff\xa3' and got_base is not None:
                    disp = struct.unpack_from("<i", chunk, pos + 2)[0]
                    got_va = (got_base + disp) & 0xFFFFFFFF
                    if got_va in got_to_sym:
                        self.plt[stub_va] = got_to_sym[got_va]

        # Mirror BinaryContext ET_REL i386 .rel.text R_386_PC32/R_386_PLT32 synthetic PLTs
        if not self.plt:
            try:
                ft_str = str(getattr(binary.header, 'file_type', ''))
            except Exception:
                ft_str = ''
            if ft_str.endswith('.REL') or ft_str == 'REL':
                text_sec = None
                try:
                    text_sec = binary.get_section('.text')
                except Exception:
                    text_sec = None
                if text_sec is not None:
                    t_data = bytes(text_sec.content)
                    t_va = int(text_sec.virtual_address)
                    ext_base = 0xFE000000
                    ext_by_name: Dict[str, int] = {}
                    try:
                        for rel in binary.relocations:
                            rsec = getattr(rel, 'section', None)
                            if rsec is not None and getattr(rsec, 'name', '') != '.text':
                                continue
                            rtype = str(getattr(rel, 'type', ''))
                            if 'PC32' not in rtype and 'PLT32' not in rtype:
                                continue
                            rel_addr = int(rel.address)
                            rel_off = rel_addr - t_va
                            if rel_off < 1 or rel_off + 4 > len(t_data):
                                continue
                            if t_data[rel_off - 1] not in (0xE8, 0xE9):
                                continue
                            sym = getattr(rel, 'symbol', None)
                            if sym is None:
                                continue
                            snm = getattr(sym, 'name', '') or ''
                            if not snm:
                                continue
                            ssec = getattr(sym, 'section', None)
                            if ssec is not None and getattr(ssec, 'name', '') == '.text':
                                continue
                            if snm not in ext_by_name:
                                tva = ext_base + len(ext_by_name) * 4
                                ext_by_name[snm] = tva
                                self.plt[tva] = snm
                    except Exception:
                        pass

    def _build_plt_arm64(self, binary, got_to_sym: Dict[int, str]) -> None:
        # ARM64 PLT stub: adrp x16, page / ldr x17, [x16, #off] / br x17 (12 bytes, padded to 16)
        # GOT VA = ADRP page result + LDR immediate offset
        try:
            plt_sec = binary.get_section(".plt")
        except Exception:
            plt_sec = None
        if not plt_sec:
            return

        sec_data = bytes(plt_sec.content)
        sec_va = plt_sec.virtual_address
        # PLT[0] is the lazy-binding trampoline; skip it
        for i in range(1, len(sec_data) // 16):
            off = i * 16
            stub_va = sec_va + off
            if off + 16 > len(sec_data):
                break
            w0, w1, w2, w3 = struct.unpack_from("<IIII", sec_data, off)
            # ARM64 PLT stub: ADRP x16 / LDR x17, [x16, #imm] / ADD x16, x16, #imm / BR x17
            # ADRP x16: (w & 0x9f00001f) == 0x90000010
            if (w0 & 0x9f00001f) != 0x90000010:
                continue
            # LDR x17, [x16, #imm12]: 64-bit unsigned-offset, Rn=x16, Rt=x17
            if (w1 & 0xFFC003FF) != 0xF9400211:
                continue
            # BR x17 is the 4th instruction (w3)
            if w3 != 0xD61F0220:
                continue
            # Decode ADRP imm: sign-extend 21-bit (immhi:immlo) << 12
            immlo = (w0 >> 29) & 0x3
            immhi = (w0 >> 5) & 0x7ffff
            imm21 = (immhi << 2) | immlo
            if imm21 & (1 << 20):
                imm21 -= (1 << 21)
            adrp_page = (stub_va & ~0xfff) + (imm21 << 12)
            # Decode LDR imm12 (scaled by 8 for 64-bit loads)
            ldr_imm12 = (w1 >> 10) & 0xfff
            got_slot_va = adrp_page + ldr_imm12 * 8
            if got_slot_va in got_to_sym:
                self.plt[stub_va] = got_to_sym[got_slot_va]

    def _build_plt_ppc32_bss(self, binary) -> None:
        """BSS PLT for PPC32/PPC64 SYSV ABI.

        Stubs are written at load time by glibc, not stored in the ELF file.
        Recover stub_va → symbol by correlating .rela.plt entry order with BL
        targets in .text that land in the .plt VA range.  Stub size is always
        8 bytes (2 words) for the glibc SYSV PPC32 BSS PLT; resolver_size is
        inferred as (first_observed_consecutive_stub_va - plt_va).  The algorithm
        is correct when stub index 0 is called from .text (the common case in
        firmware with many imports).
        """
        bo = '>' if (len(self.data) > 5 and self.data[5] == 2) else '<'

        # 1. Build index -> sym_name and direct r_offset map from .rela.plt (Elf32_Rela)
        index_to_sym: List[str] = []
        direct_slots: Dict[int, str] = {}
        try:
            rela_plt = binary.get_section('.rela.plt')
            if rela_plt is None:
                return
            rela_data = bytes(rela_plt.content)
            dyn_syms = list(binary.dynamic_symbols)
            for off in range(0, len(rela_data), 12):
                if off + 12 > len(rela_data):
                    break
                r_offset, r_info, _ = struct.unpack_from(bo + 'III', rela_data, off)
                sym_idx = r_info >> 8
                r_type = r_info & 0xFF
                try:
                    sym = dyn_syms[sym_idx] if sym_idx < len(dyn_syms) else None
                    sname = sym.name if sym and sym.name else ''
                    index_to_sym.append(sname)
                    if sname and r_type == 21:  # R_PPC_JMP_SLOT
                        direct_slots[r_offset] = sname
                except Exception:
                    index_to_sym.append('')
        except Exception:
            return
        if not index_to_sym:
            return

        # 2. Scan .text for PPC32 Secure-PLT call stubs (both non-PIC `lis r11; lwz r11; mtctr r11; bctr`
        # and PIC `-fPIC` `lwz r11, disp(r30); mtctr r11; bctr` resolved via caller `mflr r30; addis; addi`)
        # before falling back to classic BSS-PLT direct `.plt` slot VAs.
        secure_hits = 0
        try:
            text_sec = binary.get_section('.text')
            if text_sec is not None and int(text_sec.size) >= 12 and direct_slots:
                text_data = bytes(text_sec.content)
                text_va = int(text_sec.virtual_address)
                n_bytes = len(text_data)
                r30_stubs: Dict[int, int] = {}
                r30_inits: List[Tuple[int, int]] = []
                for i in range(0, n_bytes - 11, 4):
                    w0, w1, w2 = struct.unpack_from(bo + 'III', text_data, i)
                    # Non-PIC Secure-PLT: lis r11, HI; lwz r11, LO(r11); mtctr r11; bctr
                    if (
                        i + 16 <= n_bytes
                        and (w0 & 0xFFFF0000) == 0x3D600000
                        and (w1 & 0xFFFF0000) == 0x816B0000
                        and w2 == 0x7D6903A6
                    ):
                        w3 = struct.unpack_from(bo + 'I', text_data, i + 12)[0]
                        if w3 == 0x4E800420:
                            hi = w0 & 0xFFFF
                            lo = w1 & 0xFFFF
                            if hi >= 0x8000:
                                hi -= 0x10000
                            if lo >= 0x8000:
                                lo -= 0x10000
                            slot_va = ((hi << 16) + lo) & 0xFFFFFFFF
                            sname = direct_slots.get(slot_va)
                            if sname:
                                self.plt[text_va + i] = sname
                                secure_hits += 1
                    # PIC Secure-PLT: lwz r11, disp16(r30); mtctr r11; bctr
                    elif (w0 & 0xFFFF0000) == 0x817E0000 and w1 == 0x7D6903A6 and w2 == 0x4E800420:
                        disp = w0 & 0xFFFF
                        if disp >= 0x8000:
                            disp -= 0x10000
                        r30_stubs[text_va + i] = disp
                    # S122-GAP-4: Caller PIC r30 setup (allowing GCC -O2 scheduling between mflr/addis/addi)
                    elif w0 == 0x7FC802A6:
                        hi_val = None
                        lo_val = None
                        lim = min(n_bytes - 3, i + 52)
                        for j in range(i + 4, lim, 4):
                            wj = struct.unpack_from(bo + 'I', text_data, j)[0]
                            if wj == 0x7FC802A6:
                                break
                            if hi_val is None and (wj & 0xFFFF0000) == 0x3FDE0000:
                                hi_val = wj & 0xFFFF
                                if hi_val >= 0x8000:
                                    hi_val -= 0x10000
                            elif lo_val is None and (wj & 0xFFFF0000) == 0x3BDE0000:
                                lo_val = wj & 0xFFFF
                                if lo_val >= 0x8000:
                                    lo_val -= 0x10000
                            if hi_val is not None and lo_val is not None:
                                r30_val = (text_va + i + (hi_val << 16) + lo_val) & 0xFFFFFFFF
                                r30_inits.append((text_va + i, r30_val))
                                break

                if r30_stubs and r30_inits:
                    import bisect as _bisect

                    r30_vas = [p[0] for p in r30_inits]
                    for i in range(0, n_bytes - 3, 4):
                        w = struct.unpack_from(bo + 'I', text_data, i)[0]
                        if (w & 0xFC000003) != 0x48000001:  # BL
                            continue
                        li = (w >> 2) & 0xFFFFFF
                        if li >= 0x800000:
                            li -= 0x1000000
                        site_va = text_va + i
                        tgt_va = (site_va + li * 4) & 0xFFFFFFFF
                        disp = r30_stubs.get(tgt_va)
                        if disp is None or tgt_va in self.plt:
                            continue
                        idx_r = _bisect.bisect_right(r30_vas, site_va) - 1
                        if idx_r >= 0:
                            slot_va = (r30_inits[idx_r][1] + disp) & 0xFFFFFFFF
                            sname = direct_slots.get(slot_va)
                            if sname:
                                self.plt[tgt_va] = sname
                                secure_hits += 1
        except Exception:
            pass
        if secure_hits:
            return

        # 3. Classic BSS-PLT fallback: .plt is SHT_NOBITS (stubs written at load time by glibc)
        try:
            plt_sec = binary.get_section('.plt')
        except Exception:
            return
        if plt_sec is None:
            return
        plt_va = int(plt_sec.virtual_address)
        plt_size = int(plt_sec.size)
        if plt_size > 0:
            direct_hits = 0
            for slot_va, sym_name in direct_slots.items():
                if plt_va <= slot_va < plt_va + plt_size:
                    self.plt[slot_va] = sym_name
                    direct_hits += 1
            if direct_hits:
                return
        stub_size = 8
        plt_est_end = plt_va + 512 + len(index_to_sym) * stub_size

        # 3. Scan .text for BL targets in [plt_va, plt_est_end)
        try:
            text_sec = binary.get_section('.text')
        except Exception:
            return
        if text_sec is None:
            return
        text_data = bytes(text_sec.content)
        if not text_data:
            return
        text_va = text_sec.virtual_address
        bl_targets: set = set()
        for i in range(0, len(text_data) - 3, 4):
            w = struct.unpack_from(bo + 'I', text_data, i)[0]
            if (w & 0xFC000003) != 0x48000001:  # BL (opcode 18, AA=0, LK=1)
                continue
            li = (w >> 2) & 0xFFFFFF
            if li >= 0x800000:
                li -= 0x1000000
            target_va = text_va + i + li * 4
            if plt_va <= target_va < plt_est_end:
                bl_targets.add(target_va)
        if not bl_targets:
            return

        # 4. Find first stub VA: smallest BL target T where T+stub_size is also observed.
        #    That T is stub index 0 (assuming it is called from .text).
        sorted_t = sorted(bl_targets)
        target_set = set(sorted_t)
        first_stub_va = None
        for t in sorted_t:
            if (t + stub_size) in target_set:
                first_stub_va = t
                break
        if first_stub_va is None:
            return  # no consecutive stub pair observed; cannot determine index 0

        # 5. Map each rela.plt index to its stub VA
        resolver_size = first_stub_va - plt_va
        for idx, sym_name in enumerate(index_to_sym):
            if sym_name:
                self.plt[plt_va + resolver_size + idx * stub_size] = sym_name

    def _build_plt_ppc64le_elfv2(self, binary) -> None:
        """PLT stub resolver for ppc64le ELFv2 (OpenPOWER Linux, POWER8+).

        ELFv2 places PLT stubs in .text, not in .plt (which is NOBITS at runtime).
        Each stub is four instructions:
            std  r2, 0x18(r1)   ; save TOC
            ld   r12, OFF(r2)   ; load function pointer from GOT via TOC offset
            mtctr r12           ; move to CTR
            bctr                ; branch

        TOC_BASE = .got_va + 0x8000 (ppc64le ELFv2 ABI convention).
        Stubs are identified by the ld r12, OFF(r2) pattern; the stub VA is
        the preceding std r2 instruction (which callers branch to).
        """
        got_to_sym: Dict[int, str] = {}
        try:
            for rel in binary.relocations:
                if rel.symbol and rel.symbol.name:
                    got_to_sym[rel.address] = rel.symbol.name.split('@')[0]
        except Exception:
            return
        if not got_to_sym:
            return

        code_secs = [s for s in (binary.get_section('.text'), binary.get_section('.init')) if s is not None]
        if not code_secs:
            return

        # S122-GAP-2: IBM POWER10 ISA 3.1 PC-relative prefixed ELFv2 PLT stubs (`-mpcrel`,
        # no TOC / .got required): pld r12, disp34@pcrel; mtctr r12; bctr
        for sec in code_secs:
            text_data = bytes(sec.content)
            if len(text_data) < 16:
                continue
            text_va = sec.virtual_address
            limit = min(len(text_data) - 15, _MAX_TEXT_SCAN_WORDS * 4)
            for off in range(0, limit, 4):
                w0, w1, w2, w3 = struct.unpack_from('<IIII', text_data, off)
                if (
                    (w0 & 0xFFFC0000) == 0x04100000
                    and (w1 & 0xFFFF0000) == 0xE5800000
                    and w2 == 0x7D8903A6
                    and w3 == 0x4E800420
                ):
                    d0 = w0 & 0x3FFFF
                    if d0 & 0x20000:
                        d0 -= 0x40000
                    disp34 = (d0 << 16) | (w1 & 0xFFFF)
                    stub_va = text_va + off
                    sym = got_to_sym.get(stub_va + disp34)
                    if sym:
                        self.plt[stub_va] = sym

        got_sec = binary.get_section('.got')
        if got_sec is None:
            return
        toc_base = got_sec.virtual_address + 0x8000

        for sec in code_secs:
            text_data = bytes(sec.content)
            if not text_data:
                continue
            text_va = sec.virtual_address
            n = min(len(text_data) // 4, _MAX_TEXT_SCAN_WORDS)

            for i in range(1, n):
                word = struct.unpack_from('<I', text_data, i * 4)[0]
                # ld r12, OFF(r2) [small-TOC] OR ld r12, LO(r12) [medium/large-TOC]:
                # opcode 58 (0x3A), RT=12, DS-form, XO=0
                if (word >> 26) != 58 or ((word >> 21) & 0x1F) != 12 or (word & 0x3) != 0:
                    continue
                ra = (word >> 16) & 0x1F
                ds_raw = (word >> 2) & 0x3FFF
                if ds_raw & 0x2000:
                    ds_raw -= 0x4000
                disp = ds_raw * 4
                if ra == 2:
                    # 4-instruction small-TOC ELFv2 stub:
                    #   std r2, 0x18(r1) ; ld r12, OFF(r2) ; mtctr r12 ; bctr
                    prev = struct.unpack_from('<I', text_data, (i - 1) * 4)[0]
                    if prev != _STD_R2_SAVE:
                        continue
                    got_va = toc_base + disp
                    sym = got_to_sym.get(got_va)
                    if sym:
                        self.plt[text_va + (i - 1) * 4] = sym
                elif ra == 12 and i >= 2:
                    # 5-instruction medium/large-TOC ELFv2 stub (e.g. ROCm 7.x ppc64le):
                    #   std r2, 0x18(r1) ; addis r12, r2, HI ; ld r12, LO(r12) ; mtctr r12 ; bctr
                    prev1 = struct.unpack_from('<I', text_data, (i - 1) * 4)[0]
                    prev2 = struct.unpack_from('<I', text_data, (i - 2) * 4)[0]
                    if prev2 != _STD_R2_SAVE or (prev1 & 0xFFFF0000) != 0x3D820000:
                        continue
                    hi = prev1 & 0xFFFF
                    if hi >= 0x8000:
                        hi -= 0x10000
                    got_va = toc_base + (hi << 16) + disp
                    sym = got_to_sym.get(got_va)
                    if sym:
                        self.plt[text_va + (i - 2) * 4] = sym

    def _build_plt_ppc64be_elfv1(self, binary) -> None:
        """PLT call-stub & .opd descriptor resolver for PPC64 Big-Endian ELFv1."""
        got_to_sym: Dict[int, str] = {}
        try:
            rela_plt = binary.get_section('.rela.plt')
            if rela_plt:
                rela_data = bytes(rela_plt.content)
                for off in range(0, len(rela_data) - 23, 24):
                    r_offset, r_info = struct.unpack_from('>QQ', rela_data, off)
                    sym_idx = r_info >> 32
                    try:
                        sym = binary.dynamic_symbols[sym_idx]
                        if sym.name:
                            got_to_sym[r_offset] = sym.name.split('@')[0]
                    except Exception:
                        pass
        except Exception:
            pass

        r2: Optional[int] = None
        opd_va = opd_end = 0
        opd_bytes = b""
        try:
            opd = binary.get_section('.opd')
            if opd:
                opd_bytes = bytes(opd.content)
                opd_va = int(opd.virtual_address)
                opd_end = opd_va + len(opd_bytes)
                if len(opd_bytes) >= 16:
                    r2 = struct.unpack_from('>Q', opd_bytes, 8)[0]
        except Exception:
            pass
        if r2 is None:
            try:
                got = binary.get_section('.got')
                if got:
                    r2 = int(got.virtual_address) + 0x8000
            except Exception:
                pass

        text_sec = binary.get_section('.text')
        if text_sec is None:
            return
        text_data = bytes(text_sec.content)
        text_va = int(text_sec.virtual_address)
        text_end = text_va + len(text_data)

        # Dereference .opd export descriptors so WindowAnalyzer resolves real .text symbols
        if opd_bytes:
            try:
                for sym in binary.dynamic_symbols:
                    if sym.name and sym.value and opd_va <= int(sym.value) <= opd_end - 8:
                        code_va = struct.unpack_from('>Q', opd_bytes, int(sym.value) - opd_va)[0]
                        if text_va <= code_va < text_end:
                            clean_nm = sym.name.split('@')[0]
                            self._sym_names.setdefault(code_va, clean_nm)
                            self._func_starts.add(code_va)
            except Exception:
                pass

        if not got_to_sym or r2 is None or len(text_data) < 20:
            return

        def _is_tail(pos: int) -> bool:
            if pos + 4 > len(text_data):
                return False
            w = struct.unpack_from('>I', text_data, pos)[0]
            if w == 0x4E800420:
                return True
            if w == 0x28220000 and pos + 12 <= len(text_data):
                w_bc = struct.unpack_from('>I', text_data, pos + 4)[0]
                w_b = struct.unpack_from('>I', text_data, pos + 8)[0]
                if (w_bc & 0xFC0007FE) == 0x4C000420 and (w_b & 0xFC000003) == 0x48000000:
                    return True
            return False

        for off in range(0, len(text_data) - 19, 4):
            w0 = struct.unpack_from('>I', text_data, off)[0]
            if (w0 & 0xFFFF0000) == 0x3D820000 and len(text_data) - off >= 28:
                w1 = struct.unpack_from('>I', text_data, off + 4)[0]
                w2 = struct.unpack_from('>I', text_data, off + 8)[0]
                if (w1 & 0xFFFF0000) == 0xF8410000 and (w2 & 0xFFFF0000) in (0xE96C0000, 0xE98C0000):
                    w3 = struct.unpack_from('>I', text_data, off + 12)[0]
                    w4 = struct.unpack_from('>I', text_data, off + 16)[0]
                    ok = False
                    if (w3 & 0xFFFF0000) == 0xE84C0000 and w4 in (0x7D6903A6, 0x7D8903A6):
                        w5 = struct.unpack_from('>I', text_data, off + 20)[0]
                        if ((w5 & 0xFFFF0000) == 0xE96C0000 and _is_tail(off + 24)) or _is_tail(off + 20):
                            ok = True
                    elif w3 in (0x7D6903A6, 0x7D8903A6) and (w4 & 0xFFFF0000) == 0xE84C0000 and _is_tail(off + 20):
                        ok = True
                    if ok:
                        hi = w0 & 0xFFFF
                        lo = w2 & 0xFFFF
                        if hi & 0x8000:
                            hi -= 0x10000
                        if lo & 0x8000:
                            lo -= 0x10000
                        sym = got_to_sym.get((r2 + (hi << 16) + lo) & 0xFFFFFFFFFFFFFFFF)
                        if sym:
                            self.plt[text_va + off] = sym
                        continue
            if (w0 & 0xFFFF0000) != 0xF8410000:
                continue
            w1 = struct.unpack_from('>I', text_data, off + 4)[0]
            w1_hi = w1 & 0xFFFF0000
            if w1_hi == 0xE9820000:
                w2 = struct.unpack_from('>I', text_data, off + 8)[0]
                w3 = struct.unpack_from('>I', text_data, off + 12)[0]
                if w2 != 0x7D8903A6 or (w3 & 0xFFFF0000) != 0xE8420000 or not _is_tail(off + 16):
                    continue
            elif w1_hi == 0xE9620000 and len(text_data) - off >= 24:
                w2 = struct.unpack_from('>I', text_data, off + 8)[0]
                w3 = struct.unpack_from('>I', text_data, off + 12)[0]
                w4 = struct.unpack_from('>I', text_data, off + 16)[0]
                if w2 != 0x7D6903A6:
                    continue
                if (w3 & 0xFFFF0000) == 0xE9620000 and (w4 & 0xFFFF0000) == 0xE8420000:
                    if not _is_tail(off + 20):
                        continue
                elif (w3 & 0xFFFF0000) == 0xE8420000:
                    if not _is_tail(off + 16):
                        continue
                else:
                    continue
            else:
                continue
            lo_s = w1 & 0xFFFF
            if lo_s & 0x8000:
                lo_s -= 0x10000
            sym = got_to_sym.get((r2 + lo_s) & 0xFFFFFFFFFFFFFFFF)
            if sym:
                self.plt[text_va + off] = sym

    def _build_strings(self, binary) -> None:
        seen_sec_names = set()
        sec_candidates = []
        for sec_name in (".rodata", ".rodata1", ".rdata", ".data.rel.ro", ".data1", ".data"):
            try:
                sec = binary.get_section(sec_name)
            except Exception:
                sec = None
            if sec is not None:
                seen_sec_names.add(sec_name)
                sec_candidates.append(sec)
        try:
            for sec in binary.sections:
                sname = getattr(sec, "name", "") or ""
                if sname not in seen_sec_names and (sname.startswith(".rodata.") or sname.startswith(".sdata")):
                    seen_sec_names.add(sname)
                    sec_candidates.append(sec)
        except Exception:
            pass
        for sec in sec_candidates:
            sec_data = bytes(sec.content)
            sec_va = sec.virtual_address
            i = 0
            while i < len(sec_data):
                start = i
                while i < len(sec_data) and 0x20 <= sec_data[i] < 0x7f:
                    i += 1
                if i - start >= 4:
                    s = sec_data[start:i].decode("ascii", errors="replace")
                    self.strings.setdefault(sec_va + start, s)
                else:
                    i = start + 1
        # S122-GAP-4: Match BinaryContext readable PT_LOAD fallback when .rodata/.data have 0 strings
        if not self.strings and _LIEF_OK:
            try:
                from ablation.analyzers.binary_context import _extract_strings_into
                for seg in binary.segments:
                    seg_type = str(getattr(seg, 'type', ''))
                    seg_flags = str(getattr(seg, 'flags', ''))
                    if 'LOAD' in seg_type and 'R' in seg_flags:
                        _extract_strings_into(bytes(seg.content), int(seg.virtual_address), self.strings)
            except Exception:
                pass

    def _cs(self):
        if self._md is None:
            if self.arch == 'pa-risc':
                if self._som is not None:
                    self._md = _PaRiscDisassembler(self._som.decoder)
                else:
                    from ablation.hpux.pa_risc import PaRiscDecoder
                    self._md = _PaRiscDisassembler(PaRiscDecoder())
            elif self.arch == 'alpha' and self._vms is not None:
                from ablation.alpha.decoder import AlphaDecoder

                self._md = _AlphaDisassembler(AlphaDecoder())
            elif self.arch == 'vax' and self._vms is not None:
                from ablation.vms.vax import VaxDecoder

                mask_vas = {p.code_va for p in self._vms.procedures if p.entry_mask is not None}
                self._md = _VaxDisassembler(VaxDecoder(), entry_mask_vas=mask_vas)
            elif self.arch == 'alpha' and self._alpha_pe is not None:
                self._md = _AlphaDisassembler(self._alpha_pe.decoder)
            elif self.arch == 'alpha':
                self._md = _AlphaDisassembler(self._alpha.decoder)
            elif self.arch == 's390':
                from ablation.ibm_zos.s390 import S390Decoder

                self._md = _S390Disassembler(S390Decoder())
            elif self.arch == 'tns16':
                spaces = self._tns100.code_spaces if self._tns100 is not None else ()
                self._md = _Tns16Disassembler(code_spaces=spaces, pep_map=self._tns_pep_map)
            elif self.arch in ('ppc_as', 'timi_opm'):
                self._md = _PpcAsDisassembler()
            elif self.arch in ('sparc', 'sparc64'):
                sp_mode = capstone.CS_MODE_BIG_ENDIAN | (capstone.CS_MODE_V9 if self.arch == 'sparc64' else 0)
                self._md = capstone.Cs(capstone.CS_ARCH_SPARC, sp_mode)
            elif self.arch == 'arm32':
                self._md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
            elif self.arch == 'arm64':
                self._md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
            elif self.arch == 'x86_32':
                self._md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
            elif self.arch == 'x86_16':
                self._md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
            elif self.arch == 'm88k':
                from ablation.analyzers.insn_m88k import M88kDecoder

                dec = self._m88k_decoder if self._m88k_decoder is not None else M88kDecoder()
                self._md = _M88kDisassembler(dec)
            elif self.arch == 'ia64':
                from ablation.analyzers.insn_ia64 import Ia64Decoder

                dec = getattr(self, '_ia64_decoder', None)
                if dec is None:
                    dec = Ia64Decoder()
                    self._ia64_decoder = dec
                self._md = _Ia64Disassembler(dec)
            elif self.arch in ('mips32', 'mips64'):
                use_mips64 = (self.arch == 'mips64') or _is_mips64_elf_isa(self.data)
                mode = capstone.CS_MODE_MIPS64 if use_mips64 else capstone.CS_MODE_MIPS32
                is_elf_be = self.data[:4] == b'\x7fELF' and len(self.data) > 5 and self.data[5] == 2
                endian = capstone.CS_MODE_BIG_ENDIAN if is_elf_be else capstone.CS_MODE_LITTLE_ENDIAN
                self._md = capstone.Cs(capstone.CS_ARCH_MIPS, mode | endian)
            elif self.arch == 'm68k':
                self._md = capstone.Cs(capstone.CS_ARCH_M68K, capstone.CS_MODE_BIG_ENDIAN | capstone.CS_MODE_M68K_040)
            elif self.arch in ('sh3', 'sh4'):
                sh_mode = capstone.CS_MODE_SH4A if self.arch == 'sh4' else capstone.CS_MODE_SH3
                self._md = capstone.Cs(capstone.CS_ARCH_SH, sh_mode | capstone.CS_MODE_LITTLE_ENDIAN)
            elif self.arch == 'ppc64le':
                self._md = capstone.Cs(capstone.CS_ARCH_PPC,
                                       capstone.CS_MODE_64 | capstone.CS_MODE_LITTLE_ENDIAN)
            elif self.arch in ('ppc32', 'ppc64'):
                ppc_mode = capstone.CS_MODE_32 if self.arch == 'ppc32' else capstone.CS_MODE_64
                self._md = capstone.Cs(capstone.CS_ARCH_PPC, ppc_mode | capstone.CS_MODE_BIG_ENDIAN)
            else:
                self._md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            self._md.detail = False
            if self.arch in ('arm32', 'sh3', 'sh4', 'mips32', 'mips64', 'm68k'):
                self._md.skipdata = True
        return self._md

    def _va_to_offset(self, va: int) -> int:
        if self.arch in ('mips32', 'mips64') and getattr(self, '_mips_sections', None):
            for section in self._mips_sections:
                start = section.header.sh_addr
                if start <= va < start + section.header.sh_size:
                    return section.header.sh_offset + va - start
            return va if getattr(self, '_is_pie', False) else va - self.base_va
        if not self.base_va and not self._sections:
            return va
        for s_va, s_off, s_sz in self._sections:
            if s_va <= va < s_va + s_sz:
                return s_off + (va - s_va)
        # PIE (ET_DYN): file offsets equal VAs in the first PT_LOAD segment, so
        # the correct fallback when no section matches is `va`, not `va - base_va`.
        # Non-PIE executables (ET_EXEC) with a fixed load address (e.g. 0x400000)
        # need `va - base_va` to convert back to a file offset.
        if getattr(self, '_is_pie', False):
            return va
        return va - self.base_va

    def _read_u32_le(self, va: int) -> Optional[int]:
        offset = self._va_to_offset(va)
        if offset < 0 or offset + 4 > len(self.data):
            return None
        return struct.unpack_from('<I', self.data, offset)[0]

    def dump(
        self,
        va: int,
        window: int = 1536,
        align_back: int = 0,
    ) -> List[str]:
        """
        Disassemble starting from `va` (or a prologue before it) and return
        annotated instruction strings.

        Args:
            va        : center/start VA to disassemble from
            window    : bytes to disassemble (default 1536 = 1.5KB)
            align_back: bytes before va to include.  When > 0, automatically
                        searches backward for an ENDBR64 / push-rbp prologue
                        marker within `align_back` bytes and starts there,
                        eliminating misaligned decode from raw-offset subtraction.
                        Pass align_back=0 to disable alignment and start exactly at va.

        The prologue search is arch-gated: x86_64 only (ENDBR64 → push rbp fallback).
        Other architectures fall back to the plain va − align_back offset.
        """
        if align_back > 0:
            # Auto-align: find the nearest function prologue instead of raw subtraction.
            # This is the "FunctionBoundaryAligner" fix wired into the CALL scan path.
            start_va = self.align_to_func_start(va, search_back=align_back)
            # Extend window so it always covers va (prologue may be further back than align_back).
            window = max(window, va - start_va + 64)
        else:
            start_va = va
        offset = self._va_to_offset(start_va)
        if offset < 0 or offset >= len(self.data):
            return [f"; no data at va=0x{start_va:x} offset=0x{offset:x}"]
        chunk = self.data[offset:offset + window]
        if not chunk:
            return [f"; no data at va=0x{start_va:x} offset=0x{offset:x}"]

        lines: List[str] = []
        self._direct_calls = []
        alpha_calls: Dict[int, dict] = {}
        if self.arch == 'alpha' and self._alpha_pe is not None and start_va % 4 == 0:
            alpha_calls = {
                c['va']: c for c in self._alpha_pe.call_sites(start_va, start_va + len(chunk))
            }
        elif self.arch == 'alpha' and self._alpha is not None and start_va % 4 == 0:
            alpha_calls = {
                c['va']: c for c in self._alpha.call_sites(start_va, start_va + len(chunk))
            }
        md = self._cs()
        if self.arch == 'arm32':
            use_thumb = bool(start_va & 1) or (start_va & ~1) in self._thumb_funcs
            if not use_thumb and len(chunk) >= 4:
                hw0, hw1 = struct.unpack_from('<HH', chunk, 0)
                if hw1 != 0xE92D and (
                    (hw0 & 0xFE00) == 0xB400
                    or hw0 == 0xE92D
                    or (hw0 & 0xF800) == 0x4800
                    or hw0 == 0xF8DF
                    or (len(self._thumb_funcs) >= 8)
                ):
                    use_thumb = True
            if use_thumb:
                start_va = start_va & ~1
                if self._md_thumb is None:
                    self._md_thumb = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
                    self._md_thumb.skipdata = True
                md = self._md_thumb
        for insn in md.disasm(chunk, start_va):
            mnemonic = insn.mnemonic
            op_str = insn.op_str
            addr = insn.address
            line = f"0x{addr:x}: {mnemonic:<8} {op_str}"
            annotations: List[str] = []

            # Mark function starts (x86_64: endbr64 probe; arm32/arm64: push/stp prologue)
            if self.arch == 'x86_64' and bytes(insn.bytes[:4]) == _ENDBR64:
                annotations.append("[FUNC_START]")
            elif self.arch in ('arm32', 'arm64') and mnemonic in ('push', 'stp', 'stmdb', 'stmfd'):
                if 'lr' in op_str.lower() or 'x29' in op_str.lower():
                    annotations.append("[FUNC_START?]")
            elif self.arch == 'pa-risc' and addr in self._func_starts:
                annotations.append("[FUNC_START?]")
            elif self.arch in ('alpha', 'vax') and self._vms is not None and addr in self._func_starts:
                nm = self._vms_proc_names.get(addr)
                annotations.append(f"[FUNC_START {nm}]" if nm else "[FUNC_START]")
            elif self.arch == 'alpha' and addr in self._func_starts:
                if self._alpha_pe is not None:
                    nm = self._alpha_pe.symbol_at_va(addr)
                else:
                    nm = self._alpha.symbol_at_va(addr) if self._alpha else None
                annotations.append(f"[FUNC_START {nm}]" if nm else "[FUNC_START]")
            elif self.arch in ('x86_32', 'x86_16', 'sparc', 'sparc64', 's390', 'tns16', 'ppc_as', 'timi_opm', 'm88k') and addr in self._func_starts:
                nm = self._sym_names.get(addr)
                annotations.append(f"[FUNC_START {nm}]" if nm else "[FUNC_START]")

            if self.arch in ('x86_64', 'x86_32', 'x86_16', 'sparc', 'sparc64'):
                call_mnems = {'call'}
            elif self.arch == 's390':
                call_mnems = {'bal', 'balr', 'bas', 'basr', 'bras', 'brasl'}
            elif self.arch == 'tns16':
                call_mnems = {'pcal', 'xcal'}
            elif self.arch in ('ppc64le', 'ppc_as'):
                call_mnems = {'bl', 'bctrl'}
            elif self.arch in ('mips32', 'mips64'):
                call_mnems = {'jal', 'jalr'}
            elif self.arch == 'pa-risc':
                call_mnems = {'b', 'bl', 'ble', 'bve'}
            elif self.arch == 'alpha':
                call_mnems = {'bsr', 'jsr', 'jsr_coroutine'}
            elif self.arch == 'm88k':
                call_mnems = {'bsr', 'jsr'}
            elif self.arch == 'vax':
                call_mnems = {'calls', 'callg', 'jsb', 'bsbb', 'bsbw'}
            else:
                call_mnems = {'bl', 'blx', 'blr'}
            if mnemonic.lower().split('.')[0] in call_mnems:
                if self._vms is not None:
                    if addr in self._vms_calls:
                        tva, tname = self._vms_calls[addr]
                        self._direct_calls.append((addr, tva, tname))
                        annotations.append(f"VMS -> {tname}")
                        target = None
                    else:
                        target = insn.branch_target if insn.is_call else None
                elif self.arch == 'pa-risc':
                    target = insn.branch_target if insn.is_call else None
                elif self.arch in ('s390', 'tns16', 'ppc_as', 'm88k'):
                    target = getattr(insn, 'branch_target', None) if getattr(insn, 'is_call', False) else None
                elif self.arch == 'alpha':
                    target = insn.branch_target if insn.is_call else None
                    if target is None and addr in alpha_calls:
                        ac = alpha_calls[addr]
                        if ac.get('got_va') and ac.get('name'):
                            target = ac['got_va']
                            self._direct_calls.append((addr, target, ac['name']))
                            annotations.append(f"GOT -> {ac['name']}")
                            target = None
                        elif ac.get('iat_va') and ac.get('name'):
                            target = ac['iat_va']
                            self._direct_calls.append((addr, target, ac['name']))
                            annotations.append(f"IAT -> {ac['name']}")
                            target = None
                else:
                    try:
                        target_text = op_str.strip().split(',')[0].strip().lstrip('#')
                        target = int(target_text, 0)
                    except ValueError:
                        target = None
                if target is not None:
                    self._direct_calls.append((addr, target, self.plt.get(target, '') or self._sym_names.get(target, '')))
                    if target in self.plt:
                        annotations.append(f"PLT -> {self.plt[target]}")
                    elif target in self._sym_names:
                        annotations.append(f"-> {self._sym_names[target]}")
                    elif target in self.strings:
                        annotations.append(f"-> {self.strings[target]!r}")

            if self.arch == 'x86_64' and mnemonic in ("lea", "mov") and "[rip" in op_str:
                rip_target = _parse_rip_target(addr, insn.size, op_str)
                if rip_target is not None and rip_target in self.strings:
                    s = self.strings[rip_target]
                    snippet = s[:64] + "..." if len(s) > 64 else s
                    annotations.append(f'"{snippet}"')
            elif self.arch == 'arm32' and mnemonic == 'ldr':
                match = _ARM32_PC_RE.search(op_str)
                if match:
                    literal = addr + 8 + int(match.group(1), 0)
                    pointer = self._read_u32_le(literal)
                    if pointer in self.strings:
                        s = self.strings[pointer]
                        snippet = s[:64] + "..." if len(s) > 64 else s
                        annotations.append(f'"{snippet}"')

            if annotations:
                line += "  ; " + " | ".join(annotations)
            lines.append(line)

        return lines

    def dump_text(
        self,
        va: int,
        window: int = 1536,
        align_back: int = 0,
        header: bool = True,
    ) -> str:
        """Return dump as a single formatted string block."""
        lines = self.dump(va, window=window, align_back=align_back)
        if header:
            tag = f"window: {window}B @ 0x{va:x} (back={align_back})"
            sep = "-" * len(tag)
            return "\n".join([sep, tag, sep] + lines)
        return "\n".join(lines)

    def find_func_starts(self, va: int, window: int = 1536, align_back: int = 0) -> List[int]:
        """Return VAs of function start candidates in the window."""
        starts = []
        for line in self.dump(va, window=window, align_back=align_back):
            if "[FUNC_START" in line:
                try:
                    addr_str = line.split(":")[0]
                    starts.append(int(addr_str, 16))
                except ValueError:
                    pass
        return starts

    def calls_in_window(self, va: int, window: int = 1536, align_back: int = 0) -> List[Tuple[int, int, str]]:
        """Return direct call sites, targets, and known PLT labels."""
        self._direct_calls = []
        self.dump(va, window=window, align_back=align_back)
        return list(self._direct_calls)

    def align_to_func_start(self, call_site_va: int, search_back: int = 512) -> int:
        """
        Search backward from `call_site_va` for a function prologue marker and
        return its VA. Resolves the garbled-disassembly problem: backward scanning
        from an arbitrary offset produces misaligned instruction decode.

        Prologue search order (x86_64):
          1. ENDBR64 (f3 0f 1e fa) — CET control-flow integrity marker, always aligned
          2. push rbp (55) — classic frame pointer prologue

        Returns `call_site_va - search_back` as a last-resort fallback (no alignment,
        same as plain dump) so callers always get a valid start VA.
        """
        if self.arch in ('arm32', 'arm64'):
            return call_site_va - search_back
        if self.arch in ('pa-risc', 'alpha', 'x86_16') or (self.arch == 'x86_32' and self._func_starts):
            candidates = [start for start in self._func_starts if call_site_va - search_back <= start <= call_site_va]
            return max(candidates) if candidates else call_site_va - search_back
        try:
            with open(self.path, 'rb') as f:
                raw = f.read()
        except OSError:
            return call_site_va - search_back

        va_base = self._load_va()
        call_off = call_site_va - va_base
        if call_off <= 0:
            return call_site_va - search_back
        search_start = max(0, call_off - search_back)
        window = raw[search_start:call_off]

        # Prefer ENDBR64 (guaranteed aligned on compilers that emit CET)
        _ENDBR64 = b'\xf3\x0f\x1e\xfa'
        pos = window.rfind(_ENDBR64)
        if pos >= 0:
            return va_base + search_start + pos

        # Fallback: rightmost `push rbp` (0x55) in the search window
        pos = window.rfind(b'\x55')
        if pos >= 0:
            return va_base + search_start + pos

        return call_site_va - search_back

    def dump_caller_context(
        self,
        call_site_va: int,
        search_back: int = 512,
        max_insns: int = 30,
    ) -> List[str]:
        """
        Convenience wrapper: disassemble the function containing `call_site_va`
        and return the last `max_insns` instructions.

        Delegates to dump(align_back=search_back) which now auto-aligns to the
        nearest function prologue (ENDBR64 / push rbp) in the search window.
        """
        lines = self.dump(call_site_va, window=search_back, align_back=search_back)
        return lines[-max_insns:] if len(lines) > max_insns else lines

    def dump_pseudo_c(
        self,
        va: int,
        window: int = 1536,
        align_back: int = 0,
    ) -> List[str]:
        """
        Produce simplified pseudo-C lines for each CALL instruction in the window.

        Tracks register state (rdi/rsi/rdx/rcx/r8/r9 + rax) forward through
        the annotated dump, then emits one pseudo-C line per CALL showing the
        resolved argument values.

        Single-basic-block only: no cross-BB tracking. Register state is
        carried linearly; any branch resets uncertain registers to '?'.

        Example output (from raw ASM):
            [0x41366] system("cmd_%s %s")   // ARG_REGS: rdi="cmd_%s %s"
            [0x413d2] snprintf(buf, 0x80, "%d: %s", local_10, arg_0)

        Returns a list of pseudo-C strings, one per annotated CALL.
        """
        raw_lines = self.dump(va, window=window, align_back=align_back)
        return _lift_to_pseudo_c(raw_lines)

    def dump_pseudo_c_text(
        self,
        va: int,
        window: int = 1536,
        align_back: int = 0,
    ) -> str:
        """Return dump_pseudo_c() as a single newline-joined string."""
        lines = self.dump_pseudo_c(va, window=window, align_back=align_back)
        return '\n'.join(lines) if lines else '(no calls in window)'

    def _load_va(self) -> int:
        """Return the load VA (first PT_LOAD p_vaddr) for file-offset arithmetic."""
        try:
            import lief as _lief
            with _quiet_lief_scope():
                binary = _lief.parse(self.path)
                if binary is None:
                    return 0
                for seg in binary.segments:
                    if str(getattr(seg, 'type', '')).endswith('LOAD') and seg.virtual_address:
                        return seg.virtual_address - seg.file_offset
        except Exception:
            pass
        return 0
