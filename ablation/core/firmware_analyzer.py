#!/usr/bin/env python3
"""
Firmware Analyzer Module
Synthesized from: Practical IoT Hacking (Ch. 9 Firmware Hacking, Ch. 7 UART/JTAG Exploitation)

Static analysis for embedded firmware images: filesystem signature scanning,
hardcoded credential extraction, entropy-based section classification, and
supply chain component version detection. Pure stdlib - no external dependencies.
"""

from bisect import bisect_right
import lzma
import zlib
import re
import math
import struct
import os
from pathlib import Path

from ablation.parsers.jffs2 import validate_jffs2_node_header


# ---------------------------------------------------------------------------
# Magic byte registry -> filesystem / compression type
# Ordered longest-match first to avoid prefix collisions.
# ---------------------------------------------------------------------------
FIRMWARE_MAGIC: dict[bytes, str] = {
    # Filesystem types
    b'\x73\x71\x73\x68': 'SquashFS_LE',       # sqsh LE v4
    b'\x68\x73\x71\x73': 'SquashFS_BE',       # hsqs BE v4
    b'\x71\x73\x71\x73': 'SquashFS_LEv3',     # qsqs LE v3
    b'\x55\x42\x49\x23': 'UBI',               # UBI volume image
    b'\x31\x18\x00\x00': 'JFFS2_LE',          # JFFS1/early little-endian marker
    b'\x00\x00\x18\x31': 'JFFS2_BE',          # JFFS1/early big-endian marker
    b'\x85\x19':         'JFFS2_LE',          # JFFS2 little-endian node marker
    b'\x19\x85':         'JFFS2',             # JFFS2 big-endian / generic marker
    b'070701':           'CPIO_newc',          # CPIO new ASCII (newc)
    b'070707':           'CPIO_odc',           # CPIO old ASCII
    b'070702':           'CPIO_newcCRC',       # CPIO newc with CRC
    # Archive / compression types
    b'PK\x03\x04':       'ZIP/APK',
    b'\x1f\x8b':         'gzip',
    b'BZh':              'bzip2',
    b'\xfd7zXZ\x00':     'xz',
    b'\xfd7zXZ':         'xz',
    b'\xd7\xc3\xab\x1e': 'LZMA_alone',        # raw LZMA (alone format)
    b'\x5d\x00\x00':     'LZMA',              # LZMA properties byte
    b'\x04\x22\x4d\x18': 'LZ4',
    b'\x28\xb5\x2f\xfd': 'zstd',
    # Executable / OS formats relevant inside firmware
    b'\x7fELF':          'ELF',
    b'uImage':           'uboot_legacy',       # U-Boot legacy image header
    b'\x27\x05\x19\x56': 'uboot_image',        # U-Boot magic
    b'\xd0\x0d\xfe\xed': 'FDT/DTB',           # Flattened Device Tree blob
    b'ANDROID!':         'Android_boot',
    b'\x41\x4e\x44\x52\x4f\x49\x44\x21': 'Android_boot',
}

# Filesystem types that mean "filesystem found = extractable content"
_EXTRACTABLE_FS = frozenset({
    'SquashFS_LE', 'SquashFS_BE', 'SquashFS_LEv3',
    'JFFS2', 'JFFS2_LE', 'JFFS2_BE',
    'UBI',
    'CPIO_newc', 'CPIO_odc', 'CPIO_newcCRC',
})

# Pre-sorted by descending key length for greedy match
_MAGIC_SORTED = sorted(FIRMWARE_MAGIC.items(), key=lambda kv: len(kv[0]), reverse=True)
_MAX_KEY_LEN = max(len(k) for k in FIRMWARE_MAGIC)

_ELF_NON_FS_SECTIONS = frozenset({
    '.text', '.init', '.fini', '.plt', '.plt.got', '.plt.sec',
    '.got', '.got.plt', '.eh_frame', '.eh_frame_hdr', '.gcc_except_table',
    '.symtab', '.strtab', '.shstrtab', '.dynsym', '.dynstr',
    '.gnu.hash', '.hash', '.gnu.version', '.gnu.version_r', '.comment',
})
_ELF_NON_FS_PREFIXES = ('.debug_', '.zdebug_', '.rela', '.rel.', '.note')
_SHT_NOBITS = 8
_PT_LOAD = 1
_JFFS2_NODE_MAGICS = frozenset({b'\x19\x85', b'\x85\x19'})
_JFFS1_LEGACY_MAGICS = frozenset({b'\x31\x18\x00\x00', b'\x00\x00\x18\x31'})


def _is_non_fs_elf_section(name: str) -> bool:
    return name in _ELF_NON_FS_SECTIONS or name.startswith(_ELF_NON_FS_PREFIXES)


def _elf_header_meta(data: bytes) -> tuple[int, str, int, int, int, int, int, int, int] | None:
    """Parse ELF32/ELF64 header fields with strict bounds checks."""
    n = len(data)
    if n < 52 or data[:4] != b'\x7fELF':
        return None
    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return None
    endian = '<' if ei_data == 1 else '>'
    if ei_class == 1:
        e_phoff, e_shoff = struct.unpack_from(f'{endian}II', data, 28)
        e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            f'{endian}5H', data, 42
        )
    else:
        if n < 64:
            return None
        e_phoff, e_shoff = struct.unpack_from(f'{endian}QQ', data, 32)
        e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            f'{endian}5H', data, 54
        )
    return (
        ei_class, endian,
        e_phoff, e_phentsize, e_phnum,
        e_shoff, e_shentsize, e_shnum, e_shstrndx,
    )


def _elf_section_ranges(data: bytes) -> list[tuple[str, int, int]]:
    """Return [(section_name, start_off, end_off), ...] for ELF32/ELF64 file sections."""
    meta = _elf_header_meta(data)
    if meta is None:
        return []
    ei_class, endian, _, _, _, e_shoff, e_shentsize, e_shnum, e_shstrndx = meta
    n = len(data)
    min_shent = 40 if ei_class == 1 else 64
    if e_shoff == 0 or e_shnum == 0 or e_shentsize < min_shent or e_shoff >= n:
        return []

    raw_sections: list[tuple[int, int, int, int]] = []
    max_entries = min(e_shnum, (n - e_shoff) // e_shentsize)
    fmt = f'{endian}6I' if ei_class == 1 else f'{endian}IIQQQQ'
    for idx in range(max_entries):
        off = e_shoff + idx * e_shentsize
        sh_name, sh_type, _, _, sh_offset, sh_size = struct.unpack_from(fmt, data, off)
        raw_sections.append((sh_name, sh_type, sh_offset, sh_size))

    shstrtab = b''
    if 0 <= e_shstrndx < len(raw_sections):
        _, st_type, st_off, st_size = raw_sections[e_shstrndx]
        if st_type != _SHT_NOBITS and 0 <= st_off < n and st_size > 0:
            shstrtab = data[st_off:min(n, st_off + st_size)]

    ranges: list[tuple[str, int, int]] = []
    for sh_name, sh_type, sh_offset, sh_size in raw_sections:
        if sh_type == _SHT_NOBITS or sh_size == 0:
            continue
        if sh_offset < 0 or sh_offset >= n:
            continue
        end = min(n, sh_offset + sh_size)
        if end <= sh_offset:
            continue
        name = ''
        if shstrtab and 0 <= sh_name < len(shstrtab):
            nul = shstrtab.find(b'\x00', sh_name)
            raw_name = shstrtab[sh_name:] if nul == -1 else shstrtab[sh_name:nul]
            name = raw_name.decode('utf-8', errors='replace')
        ranges.append((name, sh_offset, end))
    return ranges


def _elf_segment_ranges(data: bytes) -> list[tuple[int, int]]:
    """Return [(start_off, end_off), ...] for ELF32/ELF64 PT_LOAD segments."""
    meta = _elf_header_meta(data)
    if meta is None:
        return []
    ei_class, endian, e_phoff, e_phentsize, e_phnum, _, _, _, _ = meta
    n = len(data)
    min_phent = 32 if ei_class == 1 else 56
    if e_phoff == 0 or e_phnum == 0 or e_phentsize < min_phent or e_phoff >= n:
        return []

    ranges: list[tuple[int, int]] = []
    max_entries = min(e_phnum, (n - e_phoff) // e_phentsize)
    for idx in range(max_entries):
        off = e_phoff + idx * e_phentsize
        if ei_class == 1:
            p_type, p_offset, _, _, p_filesz = struct.unpack_from(f'{endian}5I', data, off)
        else:
            p_type, _, p_offset, _, _, p_filesz = struct.unpack_from(f'{endian}IIQQQQ', data, off)
        if p_type != _PT_LOAD or p_filesz == 0:
            continue
        if p_offset < 0 or p_offset >= n:
            continue
        end = min(n, p_offset + p_filesz)
        if end > p_offset:
            ranges.append((p_offset, end))
    return ranges


def _merge_ranges(ranges: list[tuple[int, int]]) -> tuple[list[tuple[int, int]], list[int]]:
    if not ranges:
        return [], []
    ordered = sorted(ranges)
    merged: list[tuple[int, int]] = [ordered[0]]
    for start, end in ordered[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            merged[-1] = (prev_start, max(prev_end, end))
        else:
            merged.append((start, end))
    return merged, [s for s, _ in merged]


def _offset_in_ranges(offset: int, merged: list[tuple[int, int]], starts: list[int]) -> bool:
    if not merged:
        return False
    idx = bisect_right(starts, offset) - 1
    return idx >= 0 and offset < merged[idx][1]


# ---------------------------------------------------------------------------
# 1. Signature scanning
# ---------------------------------------------------------------------------

def _is_valid_gzip_header(data: bytes, offset: int) -> bool:
    """Validate candidate 2-byte gzip magic (`1f 8b`) to prevent x86/MicroBlaze opcode noise."""
    if offset + 18 > len(data):
        return False
    # CM must be 8 (DEFLATE), reserved flag bits (5..7) must be 0, XFL must be 0/2/4
    if data[offset + 2] != 0x08:
        return False
    flg = data[offset + 3]
    if flg & 0xE0:
        return False
    if data[offset + 8] not in (0, 2, 4):
        return False
    chunk = data[offset : min(len(data), offset + 512)]
    try:
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out = dec.decompress(chunk, 64)
        return len(out) >= 8 or (dec.eof and len(out) >= 1)
    except zlib.error:
        return False


def _is_valid_squashfs_header(data: bytes, offset: int, magic: bytes) -> bool:
    """Validate SquashFS superblock version and block size before flagging HIGH."""
    if offset + 96 > len(data):
        return False
    bo = ">" if magic == b"\x68\x73\x71\x73" else "<"
    block_size = struct.unpack_from(f"{bo}I", data, offset + 12)[0]
    s_major, s_minor = struct.unpack_from(f"{bo}HH", data, offset + 28)
    if s_major not in (3, 4) or s_minor > 16:
        return False
    if block_size < 4096 or block_size > (1024 * 1024) or (block_size & (block_size - 1)) != 0:
        return False
    return True


def _is_valid_lzma_header(data: bytes, offset: int) -> bool:
    """Validate a raw 13-byte LZMA_ALONE header (`5d 00 00 ...`) to prevent opcode false positives.

    Bytes ``5d 00 00`` occur frequently in x86 (``pop ebp; add [eax], al``), ARM, and
    MicroBlaze object code. Require a valid power-of-2 dictionary size (4 KiB..256 MiB),
    a plausible uncompressed size (unknown ``-1`` or ``1..512 MiB``), and a bounded
    probe decode via stdlib ``lzma.LZMADecompressor(format=FORMAT_ALONE)``.
    """
    if offset + 14 > len(data):
        return False
    prop = data[offset]
    if prop >= 225:
        return False
    dict_size = struct.unpack_from("<I", data, offset + 1)[0]
    if dict_size < 4096 or dict_size > (256 * 1024 * 1024) or (dict_size & (dict_size - 1)) != 0:
        return False
    uncomp_size = struct.unpack_from("<Q", data, offset + 5)[0]
    if uncomp_size != 0xFFFFFFFFFFFFFFFF and (uncomp_size == 0 or uncomp_size > 512 * 1024 * 1024):
        return False
    # Range coder first byte must be 0x00 per LZMA specification
    if data[offset + 13] != 0x00:
        return False
    chunk = data[offset : min(len(data), offset + 512)]
    try:
        dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
        out = dec.decompress(chunk, max_length=64)
        return len(out) >= 16 or (dec.eof and len(out) >= 1)
    except (lzma.LZMAError, EOFError, ValueError):
        return False


def scan_firmware_signatures(data: bytes) -> list:
    """
    Walk every byte offset, match against FIRMWARE_MAGIC.

    Returns list of dicts, max 100 hits, sorted by offset:
        {'offset': int, 'type': str, 'severity': 'HIGH'|'LOW'}

    Severity HIGH: extractable filesystem (SquashFS, CPIO, JFFS2, UBI)
    Severity LOW: compression wrappers, executables, misc
    """
    hits = []
    seen_offsets: set[int] = set()
    limit = len(data)
    is_elf = data[:4] == b'\x7fELF'
    is_xcoff = len(data) >= 2 and data[:2] in (b'\x01\xdf', b'\x01\xf7')
    is_pe = False
    if len(data) >= 0x40 and data[:2] == b'MZ':
        try:
            _pe_off = struct.unpack_from('<I', data, 0x3C)[0]
            is_pe = _pe_off + 4 <= len(data) and data[_pe_off:_pe_off + 4] == b'PE\x00\x00'
        except struct.error:
            is_pe = False
    non_fs_merged: list[tuple[int, int]] = []
    non_fs_starts: list[int] = []
    all_elf_merged: list[tuple[int, int]] = []
    all_elf_starts: list[int] = []
    if is_elf:
        sec_ranges = _elf_section_ranges(data)
        seg_ranges = _elf_segment_ranges(data)
        non_fs_merged, non_fs_starts = _merge_ranges(
            [(s, e) for name, s, e in sec_ranges if _is_non_fs_elf_section(name)]
        )
        all_elf_merged, all_elf_starts = _merge_ranges(
            [(s, e) for _, s, e in sec_ranges] + seg_ranges
        )

    for offset in range(limit):
        if offset in seen_offsets:
            continue
        window = data[offset:offset + _MAX_KEY_LEN]
        for magic, fs_type in _MAGIC_SORTED:
            mlen = len(magic)
            if window[:mlen] == magic:
                if magic == b'\x5d\x00\x00':
                    if not _is_valid_lzma_header(data, offset):
                        continue
                if magic == b'\x1f\x8b':
                    if not _is_valid_gzip_header(data, offset):
                        continue
                if magic in (b'\x73\x71\x73\x68', b'\x68\x73\x71\x73', b'\x71\x73\x71\x73'):
                    if not _is_valid_squashfs_header(data, offset, magic):
                        continue
                if magic in _JFFS2_NODE_MAGICS:
                    if validate_jffs2_node_header(data, offset) is None:
                        continue
                if is_elf and magic in _JFFS1_LEGACY_MAGICS:
                    if _offset_in_ranges(offset, all_elf_merged, all_elf_starts):
                        continue
                if (is_xcoff or is_pe) and magic in _JFFS1_LEGACY_MAGICS:
                    continue
                if is_elf and fs_type in _EXTRACTABLE_FS:
                    if _offset_in_ranges(offset, non_fs_merged, non_fs_starts):
                        continue
                severity = 'HIGH' if fs_type in _EXTRACTABLE_FS else 'LOW'
                hits.append({
                    'offset': offset,
                    'type': fs_type,
                    'severity': severity,
                })
                # skip past this match to reduce redundant hits at same region
                for skip in range(offset, min(offset + mlen, limit)):
                    seen_offsets.add(skip)
                break  # longest-match wins; don't double-report same offset

        if len(hits) >= 100:
            break

    return hits


# ---------------------------------------------------------------------------
# 2. String and credential extraction
# ---------------------------------------------------------------------------

# Compiled patterns - all bytes-level where applied against raw data slices
_RE_PASSWORD   = re.compile(rb'(?i)password\s*[=:]\s*(\S+)')
_RE_API_LINE   = re.compile(rb'(?i)(?:token|key|secret|api)[^\n]{0,80}')
_RE_TOKEN_VAL  = re.compile(rb'[A-Za-z0-9_\-]{32,64}')
_RE_IP         = re.compile(rb'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b')
_RE_URL        = re.compile(rb'https?://[^\s<>\'"]{8,200}')
_RE_PASSWD_ENT = re.compile(rb'[a-z_][a-z0-9_\-]{0,30}:[^:\n]{0,60}:\d+:\d+:')
_RE_BUSYBOX    = re.compile(rb'BusyBox v(\d+\.\d+[\.\d]*)')
_RE_OPENSSL    = re.compile(rb'OpenSSL (\d+\.\d+[\.\w]+)')
_RE_KERNEL     = re.compile(rb'Linux version (\d+\.\d+[\.\d\-\w]+)')
_RE_TELNET_MSG = re.compile(rb'(?i)telnet[d]?\b')
_RE_BACKDOOR   = re.compile(rb'(?i)(?:bind.?shell|backdoor|nc\s+-l|netcat\s+-l)')

_PEM_MARKERS = [
    b'-----BEGIN RSA PRIVATE KEY-----',
    b'-----BEGIN PRIVATE KEY-----',
    b'-----BEGIN EC PRIVATE KEY-----',
    b'-----BEGIN DSA PRIVATE KEY-----',
    b'-----BEGIN OPENSSH PRIVATE KEY-----',
]


def _extract_printable_strings(data: bytes, min_length: int) -> list[bytes]:
    """Extract contiguous printable ASCII runs of at least min_length bytes."""
    strings: list[bytes] = []
    buf: list[int] = []
    for b in data:
        if 0x20 <= b <= 0x7e:
            buf.append(b)
        else:
            if len(buf) >= min_length:
                strings.append(bytes(buf))
            buf = []
    if len(buf) >= min_length:
        strings.append(bytes(buf))
    return strings


def extract_firmware_strings(data: bytes, min_length: int = 8) -> dict:
    """
    Extract security-relevant strings from raw firmware bytes.

    Returns:
        {
          'passwords':      [str, ...],   # password=value occurrences
          'private_keys':   [str, ...],   # PEM private key markers
          'api_tokens':     [str, ...],   # 32-64 char tokens near key/secret/api
          'ips':            [str, ...],   # IPv4 addresses
          'urls':           [str, ...],   # http/https URLs
          'passwd_entries': [str, ...],   # /etc/passwd-format lines
          'supply_chain':   dict,         # component versions
          'debug_strings':  [str, ...],   # telnet / backdoor indicators
        }
    """
    passwords: list[str] = []
    private_keys: list[str] = []
    api_tokens: list[str] = []
    ips: list[str] = []
    urls: list[str] = []
    passwd_entries: list[str] = []
    supply_chain: dict[str, list[str]] = {
        'busybox': [],
        'openssl': [],
        'kernel': [],
    }
    debug_strings: list[str] = []

    # PEM private key scan (full data)
    for marker in _PEM_MARKERS:
        idx = 0
        while True:
            pos = data.find(marker, idx)
            if pos == -1:
                break
            private_keys.append(f'offset=0x{pos:08x} marker={marker.decode(errors="replace")}')
            idx = pos + len(marker)

    # Supply chain version strings
    for m in _RE_BUSYBOX.finditer(data):
        ver = m.group(1).decode(errors='replace')
        if ver not in supply_chain['busybox']:
            supply_chain['busybox'].append(ver)

    for m in _RE_OPENSSL.finditer(data):
        ver = m.group(1).decode(errors='replace')
        if ver not in supply_chain['openssl']:
            supply_chain['openssl'].append(ver)

    for m in _RE_KERNEL.finditer(data):
        ver = m.group(1).decode(errors='replace')
        if ver not in supply_chain['kernel']:
            supply_chain['kernel'].append(ver)

    # Debug / backdoor indicators
    for m in _RE_TELNET_MSG.finditer(data):
        ctx_start = max(0, m.start() - 20)
        ctx = data[ctx_start:m.end() + 40].decode(errors='replace').replace('\n', ' ')
        debug_strings.append(f'telnet_ref offset=0x{m.start():08x} ctx={ctx!r}')

    for m in _RE_BACKDOOR.finditer(data):
        ctx_start = max(0, m.start() - 10)
        ctx = data[ctx_start:m.end() + 30].decode(errors='replace').replace('\n', ' ')
        debug_strings.append(f'backdoor_ref offset=0x{m.start():08x} ctx={ctx!r}')

    # Pattern scan over printable strings
    printable = _extract_printable_strings(data, min_length)
    seen_ips: set[str] = set()
    seen_urls: set[str] = set()
    seen_passwd: set[str] = set()

    for s in printable:
        # Passwords
        for m in _RE_PASSWORD.finditer(s):
            val = m.group(0).decode(errors='replace')
            if val not in passwords:
                passwords.append(val)

        # API tokens
        for m in _RE_API_LINE.finditer(s):
            line = m.group(0)
            for tm in _RE_TOKEN_VAL.finditer(line):
                token = tm.group(0).decode(errors='replace')
                if token not in api_tokens:
                    api_tokens.append(token)

        # /etc/passwd entries
        for m in _RE_PASSWD_ENT.finditer(s):
            entry = m.group(0).decode(errors='replace')
            if entry not in seen_passwd:
                seen_passwd.add(entry)
                passwd_entries.append(entry)

    # IP addresses - scan full data (also binary context)
    for m in _RE_IP.finditer(data):
        ip = m.group(1).decode()
        if ip not in seen_ips and not ip.startswith('0.') and ip != '255.255.255.255':
            # Validate octets
            parts = ip.split('.')
            if all(0 <= int(p) <= 255 for p in parts):
                seen_ips.add(ip)
                ips.append(ip)

    # URLs - scan full data
    for m in _RE_URL.finditer(data):
        url = m.group(0).decode(errors='replace')
        if url not in seen_urls:
            seen_urls.add(url)
            urls.append(url)

    return {
        'passwords':      passwords,
        'private_keys':   private_keys,
        'api_tokens':     api_tokens,
        'ips':            ips,
        'urls':           urls,
        'passwd_entries': passwd_entries,
        'supply_chain':   supply_chain,
        'debug_strings':  debug_strings,
    }


# ---------------------------------------------------------------------------
# 3. Entropy analysis
# ---------------------------------------------------------------------------

def _shannon_entropy(block: bytes) -> float:
    """Shannon entropy (bits per byte) of a byte sequence."""
    if not block:
        return 0.0
    counts: dict[int, int] = {}
    for b in block:
        counts[b] = counts.get(b, 0) + 1
    length = len(block)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def _entropy_type(entropy: float) -> str:
    if entropy > 7.0:
        return 'compressed/encrypted'
    elif entropy >= 5.0:
        return 'data'
    else:
        return 'code/text'


def analyze_firmware_entropy(data: bytes, block_size: int = 1024) -> list:
    """
    Compute Shannon entropy per block, return only section-boundary blocks.

    A block is returned when its entropy differs from its neighbor by > 1.0
    (indicating a transition between regions of different content type).

    Returns list of dicts:
        {'offset': int, 'entropy': float, 'type': str}

    Types: 'compressed/encrypted' (>7.0), 'data' (5.0-7.0), 'code/text' (<5.0)
    """
    if not data:
        return []

    total = len(data)
    block_count = (total + block_size - 1) // block_size

    entropies: list[tuple[int, float]] = []
    for i in range(block_count):
        offset = i * block_size
        block = data[offset:offset + block_size]
        h = _shannon_entropy(block)
        entropies.append((offset, h))

    if len(entropies) == 0:
        return []

    result = []

    # Always include first block
    offset0, h0 = entropies[0]
    result.append({'offset': offset0, 'entropy': round(h0, 4), 'type': _entropy_type(h0)})

    for i in range(1, len(entropies)):
        prev_offset, prev_h = entropies[i - 1]
        curr_offset, curr_h = entropies[i]
        if abs(curr_h - prev_h) > 1.0:
            result.append({
                'offset': curr_offset,
                'entropy': round(curr_h, 4),
                'type': _entropy_type(curr_h),
            })

    # Always include last block if not already included
    last_offset, last_h = entropies[-1]
    if not result or result[-1]['offset'] != last_offset:
        result.append({'offset': last_offset, 'entropy': round(last_h, 4), 'type': _entropy_type(last_h)})

    return result


# ---------------------------------------------------------------------------
# 4. Backdoor account detection
# ---------------------------------------------------------------------------

def _detect_backdoor_accounts(passwd_entries: list[str]) -> list[str]:
    """
    Flag passwd entries with uid=0 but username != 'root' (hidden root).
    Pattern: username:hash:0:0:...
    """
    backdoors = []
    re_uid0 = re.compile(r'^([^:]+):[^:]*:0:0:')
    for entry in passwd_entries:
        m = re_uid0.match(entry)
        if m:
            username = m.group(1)
            if username != 'root':
                backdoors.append(f'uid=0 non-root account: {entry.strip()}')
    return backdoors


# ---------------------------------------------------------------------------
# 5. Top-level file scanner
# ---------------------------------------------------------------------------

def scan_firmware_file(filepath: str) -> dict:
    """
    Read a firmware image, run all analysis stages.

    Returns:
        {
          'filepath':        str,
          'size':            int,
          'signatures':      list,   # from scan_firmware_signatures
          'strings':         dict,   # from extract_firmware_strings
          'entropy_sections': list,  # from analyze_firmware_entropy
          'findings':        list,   # consolidated CRITICAL/HIGH findings
        }

    Finding severity:
        CRITICAL: private key PEM marker found
        HIGH: hardcoded password found
        HIGH: extractable filesystem (SquashFS/CPIO/JFFS2/UBI) found
        HIGH: backdoor account (uid=0, username != root)
        MEDIUM: known vulnerable component version string
        LOW: telnetd reference / bind-shell debug string
    """
    fp = Path(filepath)
    if not fp.exists():
        raise FileNotFoundError(f'firmware not found: {filepath}')

    with open(fp, 'rb') as fh:
        data = fh.read()

    size = len(data)

    signatures   = scan_firmware_signatures(data)
    strings      = extract_firmware_strings(data)
    entropy_secs = analyze_firmware_entropy(data)

    findings: list[dict] = []

    # CRITICAL: PEM private keys
    for pk in strings['private_keys']:
        findings.append({
            'severity': 'CRITICAL',
            'category': 'private_key',
            'detail':   pk,
        })

    # HIGH: hardcoded passwords
    for pw in strings['passwords']:
        findings.append({
            'severity': 'HIGH',
            'category': 'hardcoded_password',
            'detail':   pw,
        })

    # HIGH: extractable filesystems
    fs_found: set[str] = set()
    for sig in signatures:
        if sig['severity'] == 'HIGH' and sig['type'] not in fs_found:
            fs_found.add(sig['type'])
            findings.append({
                'severity': 'HIGH',
                'category': 'extractable_filesystem',
                'detail':   f'{sig["type"]} at offset 0x{sig["offset"]:08x}',
            })

    # HIGH: backdoor accounts (uid=0, non-root)
    backdoors = _detect_backdoor_accounts(strings['passwd_entries'])
    for bd in backdoors:
        findings.append({
            'severity': 'HIGH',
            'category': 'backdoor_account',
            'detail':   bd,
        })

    # MEDIUM: supply chain component versions (flagged as informational/medium)
    sc = strings['supply_chain']
    for component, versions in sc.items():
        for ver in versions:
            findings.append({
                'severity': 'MEDIUM',
                'category': 'supply_chain_component',
                'detail':   f'{component} version {ver}',
            })

    # LOW: debug / telnet / backdoor string references
    for ds in strings['debug_strings']:
        findings.append({
            'severity': 'LOW',
            'category': 'debug_string',
            'detail':   ds,
        })

    return {
        'filepath':         str(fp.resolve()),
        'size':             size,
        'signatures':       signatures,
        'strings':          strings,
        'entropy_sections': entropy_secs,
        'findings':         findings,
    }


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

if __name__ == '__main__':
    import sys
    import json

    if len(sys.argv) < 2:
        print('Usage: firmware_analyzer.py <firmware_file> [--json]')
        sys.exit(1)

    target = sys.argv[1]
    as_json = '--json' in sys.argv

    try:
        result = scan_firmware_file(target)
    except FileNotFoundError as e:
        print(f'Error: {e}', file=sys.stderr)
        sys.exit(1)

    if as_json:
        print(json.dumps(result, indent=2))
    else:
        print(f'File:  {result["filepath"]}')
        print(f'Size:  {result["size"]:,} bytes')
        print(f'\nSignatures ({len(result["signatures"])} hits):')
        for sig in result['signatures'][:20]:
            print(f'  0x{sig["offset"]:08x}  [{sig["severity"]:4s}]  {sig["type"]}')
        if len(result['signatures']) > 20:
            print(f'  ... and {len(result["signatures"]) - 20} more')

        print(f'\nEntropy sections ({len(result["entropy_sections"])} transitions):')
        for es in result['entropy_sections'][:10]:
            bar = '#' * int(es['entropy'])
            print(f'  0x{es["offset"]:08x}  H={es["entropy"]:.4f}  [{es["type"]}]  {bar}')

        print(f'\nFindings ({len(result["findings"])} total):')
        for finding in result['findings']:
            print(f'  [{finding["severity"]:8s}] {finding["category"]}: {finding["detail"][:100]}')
