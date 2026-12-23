"""Map DEX native declarations to JNI exports and registration tables."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Sequence, Tuple

from ablation.core.android_package import AndroidPackage, NativeLibrary
from ablation.core.apk_parser import DEXFile
from ablation.analyzers.dex_decompiler import DEXDecompiler, DEXMethod
from ablation.analyzers.elf_disassembler import ELFDisassembler


ABI_PRIORITY: Tuple[str, ...] = (
    "arm64-v8a",
    "x86_64",
    "armeabi-v7a",
    "armeabi",
    "x86",
    "riscv64",
)


def _abi_rank(abi: str) -> Tuple[int, str]:
    try:
        return (ABI_PRIORITY.index(abi), abi)
    except ValueError:
        return (len(ABI_PRIORITY), abi)


@dataclass
class JNIBinding:
    method_idx: int
    java_method: str
    library: str
    library_entry: str
    native_address: int
    native_name: str
    binding_kind: str
    confidence: str
    table_address: Optional[int] = None
    thumb: bool = False
    abi: str = ""
    dex_name: str = ""

    def to_dict(self) -> dict:
        result = asdict(self)
        result["native_address"] = self.native_address
        return result


@dataclass
class JavaNativeEdge:
    caller: str
    native_method: str
    library: str
    native_address: int
    cu_offset: int


@dataclass
class NativeEdge:
    source_address: int
    source_name: str
    target_address: int
    target_name: str
    library: str
    site: int
    target_library: str = ""
    cross_library: bool = False


@dataclass
class JNIGraph:
    bindings: List[JNIBinding] = field(default_factory=list)
    java_edges: List[JavaNativeEdge] = field(default_factory=list)
    native_edges: List[NativeEdge] = field(default_factory=list)
    unresolved_native_methods: List[str] = field(default_factory=list)
    ambiguous_registrations: List[dict] = field(default_factory=list)
    library_loads: List[dict] = field(default_factory=list)
    selected_abi: str = ""
    available_abis: List[str] = field(default_factory=list)
    dex_count: int = 0

    def to_dict(self) -> dict:
        return {
            "bindings": [asdict(binding) for binding in self.bindings],
            "java_to_native_edges": [asdict(edge) for edge in self.java_edges],
            "native_call_edges": [asdict(edge) for edge in self.native_edges],
            "unresolved_native_methods": self.unresolved_native_methods,
            "ambiguous_registrations": self.ambiguous_registrations,
            "library_loads": self.library_loads,
            "selected_abi": self.selected_abi,
            "available_abis": self.available_abis,
            "dex_count": self.dex_count,
            "summary": {
                "bindings": len(self.bindings),
                "java_to_native_edges": len(self.java_edges),
                "native_call_edges": len(self.native_edges),
                "cross_library_edges": sum(1 for edge in self.native_edges if edge.cross_library),
                "unresolved": len(self.unresolved_native_methods),
                "ambiguous": len(self.ambiguous_registrations),
                "dex_count": self.dex_count,
                "selected_abi": self.selected_abi,
            },
        }


def _jni_escape(value: str) -> str:
    result: List[str] = []
    for char in value:
        if char == "/":
            result.append("_")
        elif char == "_":
            result.append("_1")
        elif char == ";":
            result.append("_2")
        elif char == "[":
            result.append("_3")
        elif char.isalnum():
            result.append(char)
        else:
            result.append(f"_0{ord(char):04x}")
    return "".join(result)


def canonical_jni_names(method: DEXMethod) -> Tuple[str, str]:
    class_name = method.class_name[1:-1] if method.class_name.startswith("L") else method.class_name
    prefix = f"Java_{_jni_escape(class_name)}_{_jni_escape(method.name)}"
    overloaded = prefix + "__" + _jni_escape("".join(method.param_types))
    return prefix, overloaded


def _valid_descriptor(descriptor: str, position: int) -> int:
    while position < len(descriptor) and descriptor[position] == "[":
        position += 1
    if position >= len(descriptor):
        return -1
    if descriptor[position] in "ZBCSIFJDV":
        return position + 1
    if descriptor[position] == "L":
        end = descriptor.find(";", position + 1)
        return end + 1 if end > position + 1 else -1
    return -1


def valid_method_signature(signature: str) -> bool:
    if not signature.startswith("("):
        return False
    position = 1
    while position < len(signature) and signature[position] != ")":
        position = _valid_descriptor(signature, position)
        if position < 0:
            return False
    if position >= len(signature) or signature[position] != ")":
        return False
    return _valid_descriptor(signature, position + 1) == len(signature)


class APKJNIMapper:
    """Reconstruct static and dynamically registered JNI bridges in APK/XAPK files."""

    def __init__(
        self,
        package: AndroidPackage,
        abi: str = "",
        extra_libs: Optional[Sequence[str | Path]] = None,
    ) -> None:
        self.package = package
        self.abi = abi
        self.extra_libs: List[Path] = [Path(p) for p in (extra_libs or ())]
        self.decompilers: List[DEXDecompiler] = []
        self.methods: Dict[int, DEXMethod] = {}
        self.methods_by_descriptor: Dict[str, DEXMethod] = {}
        self.libraries: Dict[str, ELFDisassembler] = {}
        self.library_entries: Dict[str, str] = {}
        self.library_abis: Dict[str, str] = {}
        self.selected_abi: str = ""
        self.available_abis: List[str] = []
        self.class_loads: Dict[str, set] = {}
        self.graph = JNIGraph()

    @classmethod
    def from_path(
        cls,
        path: str | Path,
        abi: str = "",
        extra_libs: Optional[Sequence[str | Path]] = None,
    ) -> "APKJNIMapper":
        return cls(AndroidPackage.from_path(path), abi=abi, extra_libs=extra_libs)

    def close(self) -> None:
        self.package.close()

    def __enter__(self) -> "APKJNIMapper":
        return self

    def __exit__(self, *_) -> None:
        self.close()

    def _load_dex(self) -> None:
        dex_files: List[DEXFile] = []
        for apk in self.package.iter_apks():
            try:
                dex_files.extend(apk.iter_dex())
            finally:
                apk.close()
        self.graph.dex_count = len(dex_files)
        for dex in dex_files:
            decompiler = DEXDecompiler(dex)
            self.decompilers.append(decompiler)
            for method in decompiler.iter_native_methods():
                self.methods_by_descriptor[method.descriptor] = method
                if len(dex_files) == 1:
                    self.methods[method.method_idx] = method

    def _load_libraries(self) -> None:
        all_natives: List[NativeLibrary] = list(self.package.iter_native_libraries(abi=self.abi))
        abis = sorted({native.abi for native in all_natives if native.abi}, key=_abi_rank)
        self.available_abis = abis
        self.graph.available_abis = list(abis)
        if self.abi:
            self.selected_abi = self.abi
        elif abis:
            self.selected_abi = abis[0]
        else:
            self.selected_abi = ""
        self.graph.selected_abi = self.selected_abi

        chosen: Dict[str, NativeLibrary] = {}
        for native in all_natives:
            existing = chosen.get(native.name)
            if existing is None:
                chosen[native.name] = native
                continue
            # Prefer libraries from the selected primary ABI, then higher-priority ABI.
            if self.selected_abi:
                if native.abi == self.selected_abi and existing.abi != self.selected_abi:
                    chosen[native.name] = native
                    continue
                if existing.abi == self.selected_abi and native.abi != self.selected_abi:
                    continue
            if _abi_rank(native.abi) < _abi_rank(existing.abi):
                chosen[native.name] = native

        for name, native in chosen.items():
            self.libraries[name] = ELFDisassembler(native.data, name)
            self.library_entries[name] = f"{native.apk_name}!/{native.entry_path}"
            self.library_abis[name] = native.abi

        machine_to_abi = {
            "EM_AARCH64": "arm64-v8a",
            "EM_ARM": "armeabi-v7a",
            "EM_X86_64": "x86_64",
            "EM_386": "x86",
            "EM_RISCV": "riscv64",
        }
        for ext_path in self.extra_libs:
            if not ext_path.is_file():
                raise FileNotFoundError(f"External JNI library not found: {ext_path}")
            dis = ELFDisassembler.from_path(ext_path)
            inferred_abi = machine_to_abi.get(dis.machine, dis.architecture)
            if self.abi and inferred_abi != self.abi:
                continue
            self.libraries[ext_path.name] = dis
            self.library_entries[ext_path.name] = str(ext_path)
            self.library_abis[ext_path.name] = inferred_abi
            if inferred_abi and inferred_abi not in self.available_abis:
                self.available_abis = sorted(set(self.available_abis) | {inferred_abi}, key=_abi_rank)
                self.graph.available_abis = list(self.available_abis)
            if not self.selected_abi and inferred_abi:
                self.selected_abi = inferred_abi
                self.graph.selected_abi = inferred_abi

    def _record_library_loads(self) -> None:
        for decompiler in self.decompilers:
            for method in decompiler.iter_methods():
                if not method.code_off:
                    continue
                strings: Dict[int, str] = {}
                for insn in decompiler.instructions(method)[3]:
                    if insn.opcode in (0x1A, 0x1B) and insn.regs:
                        strings[insn.regs[0]] = decompiler.dex.string_at(insn.ref_idx)
                    elif insn.opcode in range(0x01, 0x0A) and len(insn.regs) >= 2 and insn.regs[1] in strings:
                        strings[insn.regs[0]] = strings[insn.regs[1]]
                    elif insn.opcode in (0x71, 0x77) and 0 <= insn.ref_idx < len(decompiler.dex._method_ids):
                        class_idx, _, name_idx = decompiler.dex._method_ids[insn.ref_idx]
                        if decompiler.dex.type_name(class_idx) != "Ljava/lang/System;":
                            continue
                        load_kind = decompiler.dex.string_at(name_idx)
                        if load_kind not in ("load", "loadLibrary") or not insn.regs:
                            continue
                        value = strings.get(insn.regs[0])
                        if not value:
                            continue
                        library = Path(value).name if load_kind == "load" else f"lib{value}.so"
                        self.class_loads.setdefault(method.class_name, set()).add(library)
                        self.graph.library_loads.append({
                            "caller": method.descriptor,
                            "library": library,
                            "argument": value,
                            "cu_offset": insn.cu_offset,
                        })

    def _bind_canonical(self, bound: Dict[Tuple[str, str], JNIBinding]) -> None:
        exports = [
            (library, symbol, address)
            for library in self.libraries.values()
            for symbol, address in library.exports().items()
            if symbol.startswith("Java_")
        ]
        for method in self.methods_by_descriptor.values():
            names = canonical_jni_names(method)
            matches = [(library, symbol, address) for library, symbol, address in exports if symbol in names]
            if not matches:
                continue
            if len(matches) > 1:
                self.graph.ambiguous_registrations.append({
                    "kind": "canonical",
                    "java_method": method.descriptor,
                    "candidates": [
                        {"library": library.name, "symbol": symbol, "native_address": address}
                        for library, symbol, address in matches
                    ],
                })
                continue
            library, symbol, address = matches[0]
            binding = JNIBinding(
                method_idx=method.method_idx,
                java_method=method.descriptor,
                library=library.name,
                library_entry=self.library_entries[library.name],
                native_address=address,
                native_name=symbol,
                binding_kind="canonical",
                confidence="exact" if symbol == names[1] else "name-only",
                abi=self.library_abis.get(library.name, ""),
                dex_name=method.dex_name,
            )
            bound[(library.name, method.descriptor)] = binding
            self.graph.bindings.append(binding)

    def _registration_records(self, library: ELFDisassembler) -> Iterator[Tuple[int, str, str, int, bool]]:
        import struct

        pointer_size = library.bits // 8
        record_size = pointer_size * 3
        unpack_fmt = ("<" if library.endian == "<" else ">") + ("Q" if pointer_size == 8 else "I")
        executable = library._exec_ranges
        if not executable:
            return
        min_exec = min(start for start, _ in executable)
        max_exec = max(end for _, end in executable)
        load_segs = library._load_segments
        if not load_segs:
            return
        min_va = min(start for start, _, _ in load_segs)
        max_va = max(end for _, end, _ in load_segs)
        is_arm32 = library.machine == "EM_ARM"
        raw_elf = library.data
        raw_len = len(raw_elf)
        relas = library.relative_relocations()

        for section in library.elf.iter_sections():
            if section.name not in (".rodata", ".data.rel.ro", ".data") or section["sh_size"] < record_size:
                continue
            base = section["sh_addr"]
            data = section.data()
            count = len(data) // pointer_size
            if count < 3:
                continue
            words = list(struct.unpack_from(f"{unpack_fmt[0]}{count}{unpack_fmt[1]}", data, 0))
            if relas:
                sec_end = base + count * pointer_size
                for rel_off, addend in relas.items():
                    if base <= rel_off < sec_end and (rel_off - base) % pointer_size == 0:
                        words[(rel_off - base) // pointer_size] = addend
            for idx in range(count - 2):
                function_ptr = words[idx + 2]
                function_address = function_ptr & ~1 if is_arm32 else function_ptr
                if not (min_exec <= function_address < max_exec):
                    continue
                name_ptr = words[idx]
                signature_ptr = words[idx + 1]
                if not (min_va <= name_ptr < max_va and min_va <= signature_ptr < max_va):
                    continue
                if not any(start <= function_address < end for start, end in executable):
                    continue
                sig_off = library.va_to_offset(signature_ptr)
                if sig_off is None or sig_off >= raw_len or raw_elf[sig_off] != 0x28:
                    continue
                try:
                    name = library.cstring_at_va(name_ptr, 256)
                    signature = library.cstring_at_va(signature_ptr, 512)
                except (ValueError, UnicodeDecodeError):
                    continue
                if not re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", name):
                    continue
                if valid_method_signature(signature):
                    thumb = is_arm32 and bool(function_ptr & 1)
                    yield base + idx * pointer_size, name, signature, function_address, thumb

    def _bind_dynamic(self, bound: Dict[Tuple[str, str], JNIBinding]) -> None:
        by_signature: Dict[str, List[DEXMethod]] = {}
        for method in self.methods_by_descriptor.values():
            key = f"{method.name}({''.join(method.param_types)}){method.return_type}"
            by_signature.setdefault(key, []).append(method)
        for library in self.libraries.values():
            record_stride = (library.bits // 8) * 3
            bound_class_at_addr: Dict[int, str] = {}
            pending_multi: List[Tuple[int, str, str, int, bool, List[DEXMethod]]] = []

            for table_address, name, signature, function_address, thumb in self._registration_records(library):
                candidates = by_signature.get(f"{name}{signature}", [])
                loaded = [method for method in candidates if library.name in self.class_loads.get(method.class_name, set())]
                if loaded:
                    candidates = loaded
                if len(candidates) == 0:
                    self.graph.ambiguous_registrations.append({
                        "library": library.name,
                        "table_address": table_address,
                        "name": name,
                        "signature": signature,
                        "native_address": function_address,
                        "candidates": [],
                    })
                    continue
                if len(candidates) > 1:
                    pending_multi.append((table_address, name, signature, function_address, thumb, candidates))
                    continue
                method = candidates[0]
                bound_class_at_addr[table_address] = method.class_name
                key = (library.name, method.descriptor)
                if key in bound:
                    continue
                native_sym = library.symbol_name(function_address)
                binding = JNIBinding(
                    method_idx=method.method_idx,
                    java_method=method.descriptor,
                    library=library.name,
                    library_entry=self.library_entries[library.name],
                    native_address=function_address,
                    native_name=native_sym,
                    binding_kind="JNINativeMethod",
                    confidence="exact-signature+loader" if loaded else "unique-signature",
                    table_address=table_address,
                    thumb=thumb,
                    abi=self.library_abis.get(library.name, ""),
                    dex_name=method.dex_name,
                )
                bound[key] = binding
                self.graph.bindings.append(binding)

            if not pending_multi:
                continue

            # Pass 2: Contiguous JNINativeMethod[] table-cluster disambiguation.
            # Records laid out consecutively (stride = 3 * pointer_size) belong to the
            # same static JNINativeMethod array passed to RegisterNatives(env, cls, ...).
            all_addrs = sorted(set(bound_class_at_addr.keys()) | {item[0] for item in pending_multi})
            cluster_class_by_addr: Dict[int, Optional[str]] = {}
            run: List[int] = []
            for addr in all_addrs:
                if not run or addr - run[-1] == record_stride:
                    run.append(addr)
                else:
                    classes = {bound_class_at_addr[a] for a in run if a in bound_class_at_addr}
                    inferred = next(iter(classes)) if len(classes) == 1 else None
                    for a in run:
                        cluster_class_by_addr[a] = inferred
                    run = [addr]
            if run:
                classes = {bound_class_at_addr[a] for a in run if a in bound_class_at_addr}
                inferred = next(iter(classes)) if len(classes) == 1 else None
                for a in run:
                    cluster_class_by_addr[a] = inferred

            for table_address, name, signature, function_address, thumb, candidates in pending_multi:
                resolved_method: Optional[DEXMethod] = None
                confidence = ""
                cluster_cls = cluster_class_by_addr.get(table_address)
                if cluster_cls is not None:
                    matched = [m for m in candidates if m.class_name == cluster_cls]
                    if len(matched) == 1:
                        resolved_method = matched[0]
                        confidence = "table-cluster-disambiguated"

                # Pass 3: .gnu_debugdata / ELF symbol namespace token disambiguation
                if resolved_method is None:
                    native_sym = library.symbol_name(function_address)
                    if native_sym and not native_sym.startswith("sub_"):
                        low_sym = native_sym.lower()
                        sym_hits: List[DEXMethod] = []
                        for m in candidates:
                            simple = m.class_name[1:-1].rsplit("/", 1)[-1].split("$")[-1].lower()
                            base_tok = re.sub(r"(nativeinterface|jni|bridge|service|impl)$", "", simple)
                            if len(base_tok) >= 4 and base_tok in low_sym:
                                sym_hits.append(m)
                        if len(sym_hits) == 1:
                            resolved_method = sym_hits[0]
                            confidence = "debugdata-symbol-disambiguated"

                if resolved_method is None:
                    self.graph.ambiguous_registrations.append({
                        "library": library.name,
                        "table_address": table_address,
                        "name": name,
                        "signature": signature,
                        "native_address": function_address,
                        "candidates": [method.descriptor for method in candidates],
                    })
                    continue

                key = (library.name, resolved_method.descriptor)
                if key in bound:
                    continue
                binding = JNIBinding(
                    method_idx=resolved_method.method_idx,
                    java_method=resolved_method.descriptor,
                    library=library.name,
                    library_entry=self.library_entries[library.name],
                    native_address=function_address,
                    native_name=library.symbol_name(function_address),
                    binding_kind="JNINativeMethod",
                    confidence=confidence,
                    table_address=table_address,
                    thumb=thumb,
                    abi=self.library_abis.get(library.name, ""),
                    dex_name=resolved_method.dex_name,
                )
                bound[key] = binding
                self.graph.bindings.append(binding)

    def _resolve_sibling_export(
        self,
        source_lib: ELFDisassembler,
        symbol_name: str,
    ) -> Optional[Tuple[ELFDisassembler, int]]:
        base_name = symbol_name.split("@", 1)[0]
        for other_name, other_lib in self.libraries.items():
            if other_name == source_lib.name or other_lib.machine != source_lib.machine:
                continue
            target_addr = other_lib.exports().get(base_name)
            if target_addr is not None:
                return other_lib, target_addr
        return None

    def _build_edges(self) -> None:
        bindings_by_descriptor: Dict[str, List[JNIBinding]] = {}
        for binding in self.graph.bindings:
            bindings_by_descriptor.setdefault(binding.java_method, []).append(binding)
        for decompiler in self.decompilers:
            for method in decompiler.iter_methods():
                if not method.code_off:
                    continue
                for call in decompiler.calls(method):
                    for binding in bindings_by_descriptor.get(call.target, []):
                        self.graph.java_edges.append(JavaNativeEdge(
                            caller=method.descriptor,
                            native_method=binding.java_method,
                            library=binding.library,
                            native_address=binding.native_address,
                            cu_offset=call.cu_offset,
                        ))
        seen_sibling_entries: set = set()
        for binding in self.graph.bindings:
            library = self.libraries[binding.library]
            for call in library.direct_calls(library.disassemble_function(binding.native_address, thumb=binding.thumb)):
                sibling = None
                if library.is_plt_address(call.target):
                    sibling = self._resolve_sibling_export(library, call.target_name)
                if sibling is not None:
                    sibling_lib, sibling_addr = sibling
                    self.graph.native_edges.append(NativeEdge(
                        source_address=binding.native_address,
                        source_name=binding.native_name,
                        target_address=sibling_addr,
                        target_name=call.target_name,
                        library=binding.library,
                        site=call.site,
                        target_library=sibling_lib.name,
                        cross_library=True,
                    ))
                    key = (sibling_lib.name, sibling_addr)
                    if key not in seen_sibling_entries:
                        seen_sibling_entries.add(key)
                        sibling_thumb = sibling_lib.is_thumb(sibling_addr)
                        for sub_call in sibling_lib.direct_calls(
                            sibling_lib.disassemble_function(sibling_addr, thumb=sibling_thumb)
                        ):
                            self.graph.native_edges.append(NativeEdge(
                                source_address=sibling_addr,
                                source_name=call.target_name,
                                target_address=sub_call.target,
                                target_name=sub_call.target_name,
                                library=sibling_lib.name,
                                site=sub_call.site,
                                target_library=sibling_lib.name,
                                cross_library=False,
                            ))
                else:
                    self.graph.native_edges.append(NativeEdge(
                        source_address=binding.native_address,
                        source_name=binding.native_name,
                        target_address=call.target,
                        target_name=call.target_name,
                        library=binding.library,
                        site=call.site,
                        target_library=binding.library,
                        cross_library=False,
                    ))

    def analyze(self) -> JNIGraph:
        self.decompilers = []
        self.methods = {}
        self.methods_by_descriptor = {}
        self.libraries = {}
        self.library_entries = {}
        self.library_abis = {}
        self.selected_abi = ""
        self.available_abis = []
        self.class_loads = {}
        self.graph = JNIGraph()
        self._load_dex()
        self._load_libraries()
        self._record_library_loads()
        bound: Dict[Tuple[str, str], JNIBinding] = {}
        self._bind_canonical(bound)
        self._bind_dynamic(bound)
        bound_methods = {binding.java_method for binding in self.graph.bindings}
        self.graph.unresolved_native_methods = [
            method.descriptor for method in self.methods_by_descriptor.values()
            if method.descriptor not in bound_methods
        ]
        self.graph.bindings.sort(key=lambda binding: (binding.library, binding.native_address, binding.java_method))
        self._build_edges()
        return self.graph
