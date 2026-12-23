"""Fixed-point multi-DEX taint analysis with ARM32/ARM64 cross-library JNI propagation."""

from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

import capstone

from ablation.analyzers.apk_jni_mapper import APKJNIMapper, JNIBinding
from ablation.analyzers.dex_decompiler import DEXDecompiler, DEXMethod
from ablation.analyzers.elf_disassembler import ELFDisassembler


@dataclass
class Origin:
    identifier: str
    kind: str
    method_idx: int
    method: str
    cu_offset: int


@dataclass
class DexCallTaint:
    caller_idx: int
    caller: str
    target_idx: int
    target: str
    cu_offset: int
    argument_origins: List[Set[str]]
    receiver_origins: Set[str]
    argument_regs: List[int]


@dataclass
class DexSinkTaint:
    caller_idx: int
    caller: str
    target_idx: int
    target: str
    kind: str
    cu_offset: int
    origins: Set[str]


@dataclass
class DexMethodFacts:
    returns: Set[str] = field(default_factory=set)
    calls: List[DexCallTaint] = field(default_factory=list)
    sinks: List[DexSinkTaint] = field(default_factory=list)
    field_writes: Dict[str, Set[str]] = field(default_factory=dict)
    fields_read: Set[str] = field(default_factory=set)


@dataclass
class CrossLayerFinding:
    source_kind: str
    source: str
    sink_kind: str
    sink: str
    java_path: List[str]
    native_path: List[str]
    confidence: str = "static-taint-candidate"


@dataclass
class CrossLayerReport:
    findings: List[CrossLayerFinding] = field(default_factory=list)
    native_entry_flows: List[dict] = field(default_factory=list)
    native_sink_surface: List[dict] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "findings": [asdict(finding) for finding in self.findings],
            "native_entry_flows": self.native_entry_flows,
            "native_sink_surface": self.native_sink_surface,
            "warnings": self.warnings,
            "summary": {
                "source_to_sink_candidates": len(self.findings),
                "native_entry_flows": len(self.native_entry_flows),
                "native_sink_surface": len(self.native_sink_surface),
            },
        }


_ENTRY_SOURCES = {
    "onReceive": ((1,), "ipc", ("Landroid/content/Context;", "Landroid/content/Intent;")),
    "onTransact": ((1,), "ipc", ("I", "Landroid/os/Parcel;")),
    "onActivityResult": ((2,), "ipc", ("I", "I", "Landroid/content/Intent;")),
    "onNewIntent": ((0,), "ipc", ("Landroid/content/Intent;",)),
    "onStartCommand": ((0,), "ipc", ("Landroid/content/Intent;",)),
    "onHandleIntent": ((0,), "ipc", ("Landroid/content/Intent;",)),
    "onHandleWork": ((0,), "ipc", ("Landroid/content/Intent;",)),
    "onBind": ((0,), "ipc", ("Landroid/content/Intent;",)),
    "onMessageReceived": ((0,), "ipc", ()),
    "query": ((0, 2, 3), "ipc", ("Landroid/net/Uri;",)),
    "call": ((0, 1, 2), "ipc", ("Ljava/lang/String;", "Ljava/lang/String;", "Landroid/os/Bundle;")),
    "insert": ((0, 1), "ipc", ("Landroid/net/Uri;", "Landroid/content/ContentValues;")),
    "update": ((0, 1, 2), "ipc", ("Landroid/net/Uri;", "Landroid/content/ContentValues;")),
    "delete": ((0, 1), "ipc", ("Landroid/net/Uri;",)),
    "onImageAvailable": ((0,), "camera", ()),
    "onAuthenticationSucceeded": ((0,), "biometric", ()),
}

_MAX_ORIGINS_PER_SLOT = 32

_SOURCE_METHODS = {
    "Ljava/io/InputStream;": (("read",), "network"),
    "Ljava/net/URLConnection;": (("getInputStream",), "network"),
    "Lokhttp3/ResponseBody;": (("bytes", "string", "byteStream"), "network"),
    "Lokhttp3/Response;": (("body",), "network"),
    "Landroid/media/ImageReader;": (("acquireLatestImage", "acquireNextImage"), "camera"),
    "Landroid/media/Image;": (("getPlanes",), "camera"),
    "Landroidx/camera/core/ImageProxy;": (("getPlanes", "getImage"), "camera"),
    "Landroid/hardware/biometrics/BiometricPrompt$AuthenticationResult;": (("getCryptoObject",), "biometric"),
    "Landroidx/biometric/BiometricPrompt$AuthenticationResult;": (("getCryptoObject",), "biometric"),
    "Landroid/os/Parcel;": (("read",), "ipc"),
}

_SINK_METHODS = {
    "Ljava/lang/Runtime;": (("exec",), "command"),
    "Ljava/lang/ProcessBuilder;": (("<init>",), "command"),
    "Ljavax/crypto/Cipher;": (("doFinal",), "crypto"),
    "Ljavax/crypto/Mac;": (("doFinal",), "crypto"),
    "Ljava/security/MessageDigest;": (("digest",), "crypto"),
    "Ljava/lang/System;": (("arraycopy",), "memory"),
    "Ljava/nio/ByteBuffer;": (("put",), "memory"),
    "Ljava/io/OutputStream;": (("write",), "network"),
}

_PASSTHROUGH_CLASSES = {
    "Ljava/lang/String;",
    "Ljava/lang/StringBuilder;",
    "Ljava/lang/StringBuffer;",
    "Ljava/lang/CharSequence;",
    "Ljava/nio/ByteBuffer;",
    "Ljava/util/Arrays;",
    "Landroid/net/Uri;",
    "Landroid/util/Base64;",
    "Lorg/json/JSONObject;",
    "Lorg/json/JSONArray;",
}

_NATIVE_SINKS = {
    "system": "command",
    "popen": "command",
    "execve": "command",
    "execl": "command",
    "execlp": "command",
    "execvp": "command",
    "dlopen": "command",
    "android_dlopen_ext": "command",
    "dlsym": "command",
    "memcpy": "memory",
    "memmove": "memory",
    "memset": "memory",
    "strcpy": "memory",
    "strncpy": "memory",
    "strlcpy": "memory",
    "strcat": "memory",
    "strncat": "memory",
    "strlcat": "memory",
    "sprintf": "memory",
    "snprintf": "memory",
    "vsprintf": "memory",
    "vsnprintf": "memory",
    "sscanf": "memory",
    "gets": "memory",
    "realloc": "memory",
    "__aeabi_memcpy": "memory",
    "__aeabi_memmove": "memory",
    "__memcpy_chk": "memory",
    "__memmove_chk": "memory",
    "__strcpy_chk": "memory",
    "__strncpy_chk2": "memory",
    "__strcat_chk": "memory",
    "__sprintf_chk": "memory",
    "__snprintf_chk": "memory",
    "__vsprintf_chk": "memory",
    "__vsnprintf_chk": "memory",
    "open": "device_io",
    "open64": "device_io",
    "openat": "device_io",
    "__open_2": "device_io",
    "ioctl": "device_io",
    "fopen": "device_io",
    "write": "device_io",
    "pwrite": "device_io",
    "read": "device_io",
    "pread": "device_io",
    "mmap": "device_io",
    "mprotect": "device_io",
    "chmod": "device_io",
    "chown": "device_io",
    "unlink": "device_io",
    "rename": "device_io",
    "socket": "network",
    "connect": "network",
    "send": "network",
    "sendto": "network",
    "sendmsg": "network",
    "recv": "network",
    "recvfrom": "network",
    "recvmsg": "network",
}

_NATIVE_PASSTHROUGH_HELPERS = {
    "strdup",
    "strndup",
    "strchr",
    "strrchr",
    "strstr",
    "memchr",
    "basename",
    "dirname",
    "atoi",
    "atol",
    "strtol",
    "strtoul",
    "strlen",
}

_ARM32_ALIASES = {
    "sb": "r9",
    "sl": "r10",
    "fp": "r11",
    "ip": "r12",
}


def _canon_reg(machine: str, name: Optional[str]) -> Optional[str]:
    if not name:
        return None
    low = name.lower()
    if machine == "EM_AARCH64":
        if low in ("xzr", "wzr", "sp", "wsp", "pc", "nzcv", "fpcr", "fpsr"):
            return None
        if low == "fp":
            return "x29"
        if low == "lr":
            return "x30"
        if len(low) >= 2 and low[0] in ("x", "w") and low[1:].isdigit():
            idx = int(low[1:])
            if 0 <= idx <= 30:
                return f"x{idx}"
        return None
    if machine == "EM_ARM":
        low = _ARM32_ALIASES.get(low, low)
        if low in ("sp", "lr", "pc", "cpsr", "apsr", "spsr"):
            return None
        if len(low) >= 2 and low[0] == "r" and low[1:].isdigit():
            idx = int(low[1:])
            if 0 <= idx <= 12:
                return f"r{idx}"
        return None
    return None


def _arg_registers(machine: str) -> Tuple[str, ...]:
    if machine == "EM_AARCH64":
        return ("x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7")
    if machine == "EM_ARM":
        return ("r0", "r1", "r2", "r3")
    return ()


def _stack_base_tag(machine: str, base_name: Optional[str]) -> Optional[str]:
    if not base_name:
        return None
    low = base_name.lower()
    if low == "sp":
        return "sp"
    if machine == "EM_AARCH64" and low in ("x29", "fp"):
        return "fp"
    if machine == "EM_ARM" and low in ("r11", "fp"):
        return "fp"
    return None


class CrossLayerTaintAnalyzer:
    """Propagate source tags through multi-DEX calls and bound ARM32/ARM64 JNI functions."""

    def __init__(self, mapper: APKJNIMapper, max_iterations: int = 6, native_depth: int = 3) -> None:
        self.mapper = mapper
        self.max_iterations = max_iterations
        self.native_depth = native_depth
        self.methods: Dict[str, DEXMethod] = {}
        self._method_decompiler: Dict[str, DEXDecompiler] = {}
        self.decompilers: List[DEXDecompiler] = []
        self.origins: Dict[str, Origin] = {}
        self.param_origins: Dict[str, List[Set[str]]] = {}
        self.return_origins: Dict[str, Set[str]] = {}
        self.field_origins: Dict[str, Set[str]] = {}
        self.facts: Dict[str, DexMethodFacts] = {}
        self.bindings: Dict[str, List[JNIBinding]] = {}
        self.adjacency: Dict[str, Set[str]] = {}
        self._reverse_callers: Dict[str, Set[str]] = {}
        self._field_readers: Dict[str, Set[str]] = {}
        self._field_cache: Dict[Tuple[int, int], str] = {}
        self._java_path_cache: Dict[Tuple[str, str], List[str]] = {}
        self._native_entries_by_desc: Dict[Tuple[str, str], Dict[int, Set[str]]] = {}
        self._sibling_exports: Dict[Tuple[str, str], List[Tuple[ELFDisassembler, int]]] = {}
        self.report = CrossLayerReport()

    @classmethod
    def from_path(
        cls,
        path: str,
        abi: str = "",
        native_depth: int = 3,
        extra_libs=None,
    ) -> "CrossLayerTaintAnalyzer":
        return cls(APKJNIMapper.from_path(path, abi=abi, extra_libs=extra_libs), native_depth=native_depth)

    def close(self) -> None:
        self.mapper.close()

    def __enter__(self) -> "CrossLayerTaintAnalyzer":
        return self

    def __exit__(self, *_) -> None:
        self.close()

    def _origin(self, kind: str, method: DEXMethod, cu_offset: int, suffix: str = "") -> str:
        identifier = f"{kind}:{method.descriptor}:{cu_offset}{suffix}"
        self.origins[identifier] = Origin(identifier, kind, method.method_idx, method.descriptor, cu_offset)
        return identifier

    def _index_sibling_exports(self) -> None:
        self._sibling_exports = {}
        libraries = getattr(self.mapper, "libraries", None) or {}
        for library in libraries.values():
            for symbol_name, address in library.exports().items():
                self._sibling_exports.setdefault((library.machine, symbol_name), []).append((library, address))

    def _resolve_sibling_export(
        self,
        source_lib: ELFDisassembler,
        symbol_name: str,
    ) -> Optional[Tuple[ELFDisassembler, int]]:
        base_name = symbol_name.split("@", 1)[0]
        for other_lib, target_addr in self._sibling_exports.get((source_lib.machine, base_name), []):
            if other_lib.name != source_lib.name:
                return other_lib, target_addr
        return None

    def _initialize(self) -> None:
        self.decompilers = list(self.mapper.decompilers)
        for decompiler in self.decompilers:
            for method in decompiler.iter_methods():
                desc = method.descriptor
                self.methods[desc] = method
                self._method_decompiler[desc] = decompiler
                self.param_origins[desc] = [set() for _ in method.param_types]
                self.return_origins[desc] = set()
                if method.name in _ENTRY_SOURCES:
                    indices, kind, expected_prefix = _ENTRY_SOURCES[method.name]
                    if len(method.param_types) >= len(expected_prefix) and all(
                        method.param_types[i] == expected_prefix[i] for i in range(len(expected_prefix))
                    ):
                        for index in indices:
                            if index < len(method.param_types):
                                self.param_origins[desc][index].add(self._origin(kind, method, 0, f":param{index}"))
                if method.code_off:
                    for call in decompiler.calls(method):
                        self.adjacency.setdefault(desc, set()).add(call.target)
                        self._reverse_callers.setdefault(call.target, set()).add(desc)
        for binding in self.mapper.graph.bindings:
            self.bindings.setdefault(binding.java_method, []).append(binding)
        self._index_sibling_exports()

    def _field_desc(self, decompiler: DEXDecompiler, field_idx: int) -> str:
        key = (id(decompiler), field_idx)
        cached = self._field_cache.get(key)
        if cached is not None:
            return cached
        if 0 <= field_idx < len(decompiler.dex._field_ids):
            c_idx, t_idx, n_idx = decompiler.dex._field_ids[field_idx]
            result = f"{decompiler.dex.type_name(c_idx)}->{decompiler.dex.string_at(n_idx)}:{decompiler.dex.type_name(t_idx)}"
        else:
            result = f"field@{field_idx}"
        self._field_cache[key] = result
        return result

    @staticmethod
    def _bounded_update(target: Set[str], additions: Set[str]) -> bool:
        if not additions or len(target) >= _MAX_ORIGINS_PER_SLOT:
            return False
        before = len(target)
        for item in additions:
            if len(target) >= _MAX_ORIGINS_PER_SLOT:
                break
            target.add(item)
        return len(target) != before

    def _method_ref_parts(self, decompiler: DEXDecompiler, method_idx: int) -> Tuple[str, str]:
        if not 0 <= method_idx < len(decompiler.dex._method_ids):
            return "", ""
        class_idx, _, name_idx = decompiler.dex._method_ids[method_idx]
        return decompiler.dex.type_name(class_idx), decompiler.dex.string_at(name_idx)

    def _source_for(self, class_name: str, method_name: str) -> Optional[str]:
        methods = _SOURCE_METHODS.get(class_name)
        if methods and any(method_name == name or method_name.startswith(name) for name in methods[0]):
            return methods[1]
        if class_name in ("Landroid/content/Intent;", "Landroid/os/Bundle;") and method_name.startswith("get"):
            return "ipc"
        return None

    def _sink_for(self, class_name: str, method_name: str) -> Optional[str]:
        methods = _SINK_METHODS.get(class_name)
        if methods and any(method_name == name or method_name.startswith(name) for name in methods[0]):
            return methods[1]
        return None

    def _analyze_method(self, decompiler: DEXDecompiler, method: DEXMethod) -> DexMethodFacts:
        facts = DexMethodFacts()
        registers, ins_size, _, instructions = decompiler.instructions(method)
        params_start = registers - ins_size
        state: Dict[int, Set[str]] = {}
        desc = method.descriptor
        for index, origins in enumerate(self.param_origins[desc]):
            register = params_start + index + (0 if method.is_static else 1)
            state[register] = set(origins)
        pending: Set[str] = set()
        invoke_ops = (0x6E, 0x6F, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78)
        for insn in instructions:
            op = insn.opcode
            if op in (0x0A, 0x0B, 0x0C):
                if insn.regs:
                    state[insn.regs[0]] = set(pending)
                pending = set()
                continue
            if op not in (0x0A, 0x0B, 0x0C):
                pending = set()
            if op in range(0x01, 0x0A) and len(insn.regs) >= 2:
                state[insn.regs[0]] = set(state.get(insn.regs[1], set()))
            elif 0x12 <= op <= 0x1C and insn.regs:
                state[insn.regs[0]] = set()
            elif op == 0x0D and insn.regs:
                state[insn.regs[0]] = set()
            elif op in (0x0F, 0x10, 0x11) and insn.regs:
                facts.returns.update(state.get(insn.regs[0], set()))
            elif op in range(0x20, 0x24) and insn.regs:
                sources = [state.get(reg, set()) for reg in insn.regs[1:]]
                state[insn.regs[0]] = set().union(*sources) if sources else set()
            elif op in range(0x44, 0x4B) and len(insn.regs) >= 3:
                state[insn.regs[0]] = set(state.get(insn.regs[1], set())) | set(state.get(insn.regs[2], set()))
            elif op in range(0x52, 0x59) and len(insn.regs) >= 2:
                fdesc = self._field_desc(decompiler, insn.ref_idx)
                facts.fields_read.add(fdesc)
                merged = set(state.get(insn.regs[1], set()))
                if fdesc in self.field_origins:
                    self._bounded_update(merged, self.field_origins[fdesc])
                state[insn.regs[0]] = merged
            elif op in range(0x59, 0x60) and len(insn.regs) >= 2:
                val_origins = state.get(insn.regs[0], set())
                if val_origins:
                    fdesc = self._field_desc(decompiler, insn.ref_idx)
                    self._bounded_update(facts.field_writes.setdefault(fdesc, set()), val_origins)
            elif op in range(0x60, 0x67) and insn.regs:
                fdesc = self._field_desc(decompiler, insn.ref_idx)
                facts.fields_read.add(fdesc)
                state[insn.regs[0]] = set(self.field_origins.get(fdesc, set()))
            elif op in range(0x67, 0x6E) and insn.regs:
                val_origins = state.get(insn.regs[0], set())
                if val_origins:
                    fdesc = self._field_desc(decompiler, insn.ref_idx)
                    self._bounded_update(facts.field_writes.setdefault(fdesc, set()), val_origins)
            elif 0x7B <= op <= 0xE2 and insn.regs:
                sources = [state.get(reg, set()) for reg in insn.regs[1:]]
                if op in range(0xB0, 0xD0):
                    sources.insert(0, state.get(insn.regs[0], set()))
                state[insn.regs[0]] = set().union(*sources) if sources else set()
            elif op in invoke_ops:
                class_name, method_name = self._method_ref_parts(decompiler, insn.ref_idx)
                target_desc = decompiler.method_ref(insn.ref_idx)
                is_static = op in (0x71, 0x77)
                receiver_regs = [] if is_static else insn.regs[:1]
                argument_regs = list(insn.regs if is_static else insn.regs[1:])
                receiver_origins = set().union(*(state.get(reg, set()) for reg in receiver_regs)) if receiver_regs else set()
                argument_origins = [set(state.get(reg, set())) for reg in argument_regs]
                all_origins = set(receiver_origins).union(*argument_origins) if argument_origins else set(receiver_origins)
                facts.calls.append(DexCallTaint(
                    caller_idx=method.method_idx,
                    caller=desc,
                    target_idx=insn.ref_idx,
                    target=target_desc,
                    cu_offset=insn.cu_offset,
                    argument_origins=argument_origins,
                    receiver_origins=receiver_origins,
                    argument_regs=argument_regs,
                ))
                source_kind = self._source_for(class_name, method_name)
                pending = set(self.return_origins.get(target_desc, set()))
                if target_desc not in self.methods and all_origins:
                    if class_name in _PASSTHROUGH_CLASSES or method_name in ("toString", "valueOf", "getBytes"):
                        pending.update(all_origins)
                        if class_name in ("Ljava/lang/StringBuilder;", "Ljava/lang/StringBuffer;") and receiver_regs:
                            state[receiver_regs[0]] = set(state.get(receiver_regs[0], set())) | all_origins
                if source_kind:
                    source = self._origin(source_kind, method, insn.cu_offset)
                    pending.add(source)
                    if class_name == "Ljava/io/InputStream;" and argument_regs:
                        state[argument_regs[0]] = set(state.get(argument_regs[0], set())) | {source}
                sink_kind = self._sink_for(class_name, method_name)
                if target_desc in self.bindings:
                    sink_kind = "jni"
                argument_only = set().union(*argument_origins) if argument_origins else set()
                if sink_kind and argument_only:
                    facts.sinks.append(DexSinkTaint(
                        caller_idx=method.method_idx,
                        caller=desc,
                        target_idx=insn.ref_idx,
                        target=target_desc,
                        kind=sink_kind,
                        cu_offset=insn.cu_offset,
                        origins=argument_only,
                    ))
                if method_name == "<init>" and receiver_regs and argument_only:
                    state[receiver_regs[0]] = set(state.get(receiver_regs[0], set())) | argument_only
        return facts

    def _propagate_dex(self) -> None:
        dirty: Set[str] = {desc for desc, method in self.methods.items() if method.code_off}
        for iteration in range(self.max_iterations):
            if not dirty:
                return
            next_dirty: Set[str] = set()
            changed = False
            for desc in dirty:
                method = self.methods.get(desc)
                decompiler = self._method_decompiler.get(desc)
                if method is None or decompiler is None or not method.code_off:
                    continue
                facts = self._analyze_method(decompiler, method)
                self.facts[desc] = facts
                if iteration == 0:
                    for fdesc in facts.fields_read:
                        self._field_readers.setdefault(fdesc, set()).add(desc)
                if self._bounded_update(self.return_origins[desc], facts.returns):
                    changed = True
                    next_dirty.update(self._reverse_callers.get(desc, ()))
                for fdesc, origins in facts.field_writes.items():
                    slot = self.field_origins.setdefault(fdesc, set())
                    if self._bounded_update(slot, origins):
                        changed = True
                        next_dirty.update(self._field_readers.get(fdesc, ()))
                for call in facts.calls:
                    if call.target not in self.methods:
                        continue
                    target_params = self.param_origins[call.target]
                    for index, origins in enumerate(call.argument_origins):
                        if index < len(target_params) and self._bounded_update(target_params[index], origins):
                            changed = True
                            next_dirty.add(call.target)
            if not changed:
                return
            dirty = next_dirty
            if iteration == self.max_iterations - 1:
                self.report.warnings.append(f"DEX taint reached the {self.max_iterations}-iteration limit")

    def _java_path(self, source_desc: str, sink_desc: str, max_depth: int = 8) -> List[str]:
        cache_key = (source_desc, sink_desc)
        cached = self._java_path_cache.get(cache_key)
        if cached is not None:
            return cached
        if source_desc == sink_desc:
            res = [source_desc]
            self._java_path_cache[cache_key] = res
            return res
        queue = deque([(source_desc, [source_desc], 0)])
        seen = {source_desc}
        max_visits = 2048
        while queue and len(seen) < max_visits:
            current, path, depth = queue.popleft()
            if depth >= max_depth:
                continue
            for target in self.adjacency.get(current, set()):
                if target in seen or target not in self.methods:
                    continue
                next_path = path + [target]
                if target == sink_desc:
                    self._java_path_cache[cache_key] = next_path
                    return next_path
                seen.add(target)
                queue.append((target, next_path, depth + 1))
        res = [source_desc, "... unresolved intermediate calls ...", sink_desc]
        self._java_path_cache[cache_key] = res
        return res

    def _findings_from_dex(self) -> None:
        seen_pairs: Set[Tuple[str, str]] = set()
        for facts in self.facts.values():
            for sink in facts.sinks:
                if sink.kind == "jni":
                    continue
                sink_str = f"{sink.caller} -> {sink.target}@{sink.cu_offset:#x}"
                for identifier in sorted(sink.origins):
                    origin = self.origins[identifier]
                    src_str = f"{origin.method}@{origin.cu_offset:#x}"
                    pair = (src_str, sink_str)
                    if pair in seen_pairs:
                        continue
                    seen_pairs.add(pair)
                    self.report.findings.append(CrossLayerFinding(
                        source_kind=origin.kind,
                        source=src_str,
                        sink_kind=sink.kind,
                        sink=sink_str,
                        java_path=self._java_path(origin.method, sink.caller),
                        native_path=[],
                    ))

    def _native_entry_flows(self) -> Dict[Tuple[str, Any], Dict[int, Set[str]]]:
        entries: Dict[Tuple[str, Any], Dict[int, Set[str]]] = {}
        self._native_entries_by_desc = {}
        single_dex = len(self.decompilers) <= 1
        for facts in self.facts.values():
            for call in facts.calls:
                for binding in self.bindings.get(call.target, []):
                    tainted = {index: origins for index, origins in enumerate(call.argument_origins) if origins}
                    if not tainted:
                        continue
                    desc_key = (binding.library, binding.java_method)
                    self._native_entries_by_desc.setdefault(desc_key, {})
                    compat_key: Tuple[str, Any] = (binding.library, binding.method_idx) if single_dex else desc_key
                    entries.setdefault(compat_key, {})
                    for index, origins in tainted.items():
                        self._native_entries_by_desc[desc_key].setdefault(index, set()).update(origins)
                        entries[compat_key].setdefault(index, set()).update(origins)
                        for identifier in sorted(origins):
                            origin = self.origins[identifier]
                            self.report.native_entry_flows.append({
                                "source_kind": origin.kind,
                                "source": f"{origin.method}@{origin.cu_offset:#x}",
                                "caller": call.caller,
                                "native_method": binding.java_method,
                                "library": binding.library,
                                "native_address": binding.native_address,
                                "java_argument": index,
                                "java_path": self._java_path(origin.method, call.caller),
                            })
        return entries

    def _native_sink_kind(self, name: str) -> Optional[str]:
        base = name.split("@", 1)[0]
        if base in _NATIVE_SINKS:
            return _NATIVE_SINKS[base]
        upper = base.upper()
        if upper.startswith(("EVP_", "AES_", "DES_", "MD5", "SHA", "RSA_")):
            return "crypto"
        return None

    def _trace_native(
        self,
        library: ELFDisassembler,
        address: int,
        thumb: bool,
        initial: Dict[str, Set[str]],
        java_path: List[str],
        depth: int = 0,
        native_chain: Optional[List[str]] = None,
        env_regs: Optional[Set[str]] = None,
        visited: Optional[Set[Tuple[str, int]]] = None,
    ) -> List[CrossLayerFinding]:
        if library.machine not in ("EM_ARM", "EM_AARCH64"):
            return []
        if visited is None:
            visited = set()
        node_key = (library.name, address)
        if node_key in visited or len(visited) >= 64:
            return []
        visited.add(node_key)

        sym_name = library.symbol_name(address)
        frame = f"{library.name}!{sym_name}"
        chain = list(native_chain or []) + [frame]
        findings: List[CrossLayerFinding] = []
        instructions = library.disassemble_function(address, max_size=0x4000, thumb=thumb)
        direct = {call.site: call for call in library.direct_calls(instructions)}
        registers: Dict[str, Set[str]] = {reg: set(origins) for reg, origins in initial.items()}
        stack: Dict[Tuple[str, int], Set[str]] = {}
        tracked_env: Set[str] = set(env_regs or ())
        arg_regs = _arg_registers(library.machine)
        ret_reg = "x0" if library.machine == "EM_AARCH64" else "r0"

        for wrapped in instructions:
            raw = next(library._engine_for(wrapped.thumb).disasm(wrapped.data, wrapped.address), None)
            if raw is None:
                continue

            call = direct.get(wrapped.address)
            if call:
                call_origins = set().union(*(registers.get(reg, set()) for reg in arg_regs))
                sink_kind = self._native_sink_kind(call.target_name)
                if sink_kind and call_origins:
                    for identifier in sorted(call_origins):
                        origin = self.origins[identifier]
                        findings.append(CrossLayerFinding(
                            source_kind=origin.kind,
                            source=f"{origin.method}@{origin.cu_offset:#x}",
                            sink_kind=sink_kind,
                            sink=f"{library.name}!{call.target_name}@0x{call.site:x}",
                            java_path=java_path,
                            native_path=chain + [f"{library.name}!{call.target_name}@0x{call.site:x}"],
                        ))
                elif depth < self.native_depth and not sink_kind and call_origins:
                    nested_initial = {reg: set(registers[reg]) for reg in arg_regs if registers.get(reg)}
                    if library.is_plt_address(call.target):
                        sibling = self._resolve_sibling_export(library, call.target_name)
                        if sibling is not None:
                            sib_lib, sib_addr = sibling
                            sib_thumb = sib_lib.is_thumb(sib_addr)
                            findings.extend(self._trace_native(
                                sib_lib,
                                sib_addr,
                                sib_thumb,
                                nested_initial,
                                java_path,
                                depth=depth + 1,
                                native_chain=chain,
                                env_regs=set(),
                                visited=visited,
                            ))
                    else:
                        target_thumb = library.is_thumb(call.target) if library.machine == "EM_ARM" else False
                        findings.extend(self._trace_native(
                            library,
                            call.target,
                            target_thumb,
                            nested_initial,
                            java_path,
                            depth=depth + 1,
                            native_chain=chain,
                            env_regs=set(tracked_env & set(arg_regs)),
                            visited=visited,
                        ))
                base_target = call.target_name.split("@", 1)[0]
                if base_target in _NATIVE_PASSTHROUGH_HELPERS and call_origins:
                    registers[ret_reg] = set(call_origins)
                    tracked_env.discard(ret_reg)
                continue

            # Indirect call (e.g. ARM64 `blr x8` / ARM32 `blx r3`), notably JNIEnv vtable methods.
            if capstone.CS_GRP_CALL in raw.groups:
                if ret_reg in tracked_env:
                    jni_arg_origins = set().union(*(registers.get(reg, set()) for reg in arg_regs[1:]))
                    if jni_arg_origins:
                        registers[ret_reg] = set(jni_arg_origins)
                        tracked_env.discard(ret_reg)
                continue

            operands = raw.operands
            mnem = raw.mnemonic

            if library.machine == "EM_AARCH64":
                if mnem in ("str", "stur", "strb", "strh") and len(operands) >= 2:
                    if operands[0].type == capstone.arm64.ARM64_OP_REG and operands[1].type == capstone.arm64.ARM64_OP_MEM:
                        tag = _stack_base_tag(library.machine, raw.reg_name(operands[1].mem.base))
                        src_reg = _canon_reg(library.machine, raw.reg_name(operands[0].reg))
                        if tag is not None:
                            stack[(tag, operands[1].mem.disp)] = set(registers.get(src_reg, set())) if src_reg else set()
                        continue
                if mnem == "stp" and len(operands) >= 3:
                    if (
                        operands[0].type == capstone.arm64.ARM64_OP_REG
                        and operands[1].type == capstone.arm64.ARM64_OP_REG
                        and operands[2].type == capstone.arm64.ARM64_OP_MEM
                    ):
                        tag = _stack_base_tag(library.machine, raw.reg_name(operands[2].mem.base))
                        if tag is not None:
                            r1 = _canon_reg(library.machine, raw.reg_name(operands[0].reg))
                            r2 = _canon_reg(library.machine, raw.reg_name(operands[1].reg))
                            disp = operands[2].mem.disp
                            stack[(tag, disp)] = set(registers.get(r1, set())) if r1 else set()
                            stack[(tag, disp + 8)] = set(registers.get(r2, set())) if r2 else set()
                        continue
                if mnem in ("ldr", "ldur", "ldrb", "ldrh", "ldrsw") and len(operands) >= 2:
                    if operands[0].type == capstone.arm64.ARM64_OP_REG and operands[1].type == capstone.arm64.ARM64_OP_MEM:
                        tag = _stack_base_tag(library.machine, raw.reg_name(operands[1].mem.base))
                        dst_reg = _canon_reg(library.machine, raw.reg_name(operands[0].reg))
                        if tag is not None and dst_reg is not None:
                            if (tag, operands[1].mem.disp) in stack:
                                registers[dst_reg] = set(stack[(tag, operands[1].mem.disp)])
                                tracked_env.discard(dst_reg)
                            else:
                                registers[dst_reg] = set()
                                tracked_env.discard(dst_reg)
                            continue
                if mnem == "ldp" and len(operands) >= 3:
                    if (
                        operands[0].type == capstone.arm64.ARM64_OP_REG
                        and operands[1].type == capstone.arm64.ARM64_OP_REG
                        and operands[2].type == capstone.arm64.ARM64_OP_MEM
                    ):
                        tag = _stack_base_tag(library.machine, raw.reg_name(operands[2].mem.base))
                        if tag is not None:
                            r1 = _canon_reg(library.machine, raw.reg_name(operands[0].reg))
                            r2 = _canon_reg(library.machine, raw.reg_name(operands[1].reg))
                            disp = operands[2].mem.disp
                            if r1:
                                registers[r1] = set(stack.get((tag, disp), set()))
                                tracked_env.discard(r1)
                            if r2:
                                registers[r2] = set(stack.get((tag, disp + 8), set()))
                                tracked_env.discard(r2)
                            continue
                # Track direct register-to-register JNIEnv moves (`mov x19, x0`).
                if mnem == "mov" and len(operands) == 2:
                    if operands[0].type == capstone.arm64.ARM64_OP_REG and operands[1].type == capstone.arm64.ARM64_OP_REG:
                        dst = _canon_reg(library.machine, raw.reg_name(operands[0].reg))
                        src = _canon_reg(library.machine, raw.reg_name(operands[1].reg))
                        if dst is not None:
                            registers[dst] = set(registers.get(src, set())) if src else set()
                            if src in tracked_env:
                                tracked_env.add(dst)
                            else:
                                tracked_env.discard(dst)
                        continue
            elif library.machine == "EM_ARM":
                if mnem.startswith("str") and len(operands) >= 2:
                    if operands[0].type == capstone.arm.ARM_OP_REG and operands[1].type == capstone.arm.ARM_OP_MEM:
                        tag = _stack_base_tag(library.machine, raw.reg_name(operands[1].mem.base))
                        src_reg = _canon_reg(library.machine, raw.reg_name(operands[0].reg))
                        if tag is not None:
                            stack[(tag, operands[1].mem.disp)] = set(registers.get(src_reg, set())) if src_reg else set()
                        continue
                if mnem.startswith("ldr") and len(operands) >= 2:
                    if operands[0].type == capstone.arm.ARM_OP_REG and operands[1].type == capstone.arm.ARM_OP_MEM:
                        tag = _stack_base_tag(library.machine, raw.reg_name(operands[1].mem.base))
                        dst_reg = _canon_reg(library.machine, raw.reg_name(operands[0].reg))
                        if tag is not None and dst_reg is not None:
                            registers[dst_reg] = set(stack.get((tag, operands[1].mem.disp), set()))
                            tracked_env.discard(dst_reg)
                            continue
                if mnem.startswith("mov") and len(operands) == 2:
                    if operands[0].type == capstone.arm.ARM_OP_REG and operands[1].type == capstone.arm.ARM_OP_REG:
                        dst = _canon_reg(library.machine, raw.reg_name(operands[0].reg))
                        src = _canon_reg(library.machine, raw.reg_name(operands[1].reg))
                        if dst is not None:
                            registers[dst] = set(registers.get(src, set())) if src else set()
                            if src in tracked_env:
                                tracked_env.add(dst)
                            else:
                                tracked_env.discard(dst)
                        continue

            try:
                read, written = raw.regs_access()
            except capstone.CsError:
                continue
            read_canon = [_canon_reg(library.machine, raw.reg_name(reg)) for reg in read]
            read_origins = set().union(*(registers.get(reg, set()) for reg in read_canon if reg)) if read_canon else set()
            for reg in written:
                dst = _canon_reg(library.machine, raw.reg_name(reg))
                if dst is not None:
                    registers[dst] = set(read_origins)
                    tracked_env.discard(dst)
        return findings

    def _discover_native_sink_surface(self, binding: JNIBinding, library: ELFDisassembler) -> None:
        queue: deque[Tuple[ELFDisassembler, int, bool, int, List[str]]] = deque([
            (library, binding.native_address, binding.thumb, 0, [f"{library.name}!{binding.native_name}"])
        ])
        visited: Set[Tuple[str, int]] = {(library.name, binding.native_address)}
        recorded: Set[Tuple[str, str, int]] = set()
        max_nodes = 128

        while queue and len(visited) <= max_nodes:
            cur_lib, cur_addr, cur_thumb, depth, path = queue.popleft()
            try:
                insns = cur_lib.disassemble_function(cur_addr, max_size=0x4000, thumb=cur_thumb)
            except ValueError:
                continue
            for call in cur_lib.direct_calls(insns):
                kind = self._native_sink_kind(call.target_name)
                if kind:
                    sig = (cur_lib.name, call.target_name, call.site)
                    if sig not in recorded:
                        recorded.add(sig)
                        self.report.native_sink_surface.append({
                            "library": binding.library,
                            "target_library": cur_lib.name,
                            "java_method": binding.java_method,
                            "native_address": binding.native_address,
                            "sink_kind": kind,
                            "sink": call.target_name,
                            "site": call.site,
                            "hops": depth + 1,
                            "native_path": path + [f"{cur_lib.name}!{call.target_name}@0x{call.site:x}"],
                        })
                    continue
                if depth >= self.native_depth:
                    continue
                if cur_lib.is_plt_address(call.target):
                    sibling = self._resolve_sibling_export(cur_lib, call.target_name)
                    if sibling is not None:
                        sib_lib, sib_addr = sibling
                        node = (sib_lib.name, sib_addr)
                        if node not in visited:
                            visited.add(node)
                            queue.append((
                                sib_lib,
                                sib_addr,
                                sib_lib.is_thumb(sib_addr),
                                depth + 1,
                                path + [f"{sib_lib.name}!{call.target_name}"],
                            ))
                else:
                    node = (cur_lib.name, call.target)
                    if node not in visited:
                        visited.add(node)
                        next_thumb = cur_lib.is_thumb(call.target) if cur_lib.machine == "EM_ARM" else False
                        queue.append((
                            cur_lib,
                            call.target,
                            next_thumb,
                            depth + 1,
                            path + [f"{cur_lib.name}!{call.target_name}"],
                        ))

    def _analyze_native(self, entries: Dict[Tuple[str, Any], Dict[int, Set[str]]]) -> None:
        libraries = getattr(self.mapper, "libraries", None) or {}
        for binding in self.mapper.graph.bindings:
            library = libraries.get(binding.library)
            if library is None:
                continue
            self._discover_native_sink_surface(binding, library)

            arguments = self._native_entries_by_desc.get((binding.library, binding.java_method))
            if not arguments:
                arguments = entries.get((binding.library, binding.method_idx), {})
            if not arguments or library.machine not in ("EM_ARM", "EM_AARCH64"):
                continue

            initial: Dict[str, Set[str]] = {}
            method = self.methods.get(binding.java_method)
            if method is None:
                continue
            java_path: List[str] = []

            if library.machine == "EM_AARCH64":
                gpr = 2
                for index, param_type in enumerate(method.param_types):
                    origins = arguments.get(index, set())
                    if param_type in ("F", "D"):
                        if origins:
                            self.report.warnings.append(
                                f"Floating-point JNI argument {index} not modeled for {binding.java_method}"
                            )
                        continue
                    if origins and gpr <= 7:
                        initial[f"x{gpr}"] = set(origins)
                        if not java_path:
                            origin = self.origins[sorted(origins)[0]]
                            java_path = self._java_path(origin.method, binding.java_method)
                    elif origins and gpr > 7:
                        self.report.warnings.append(
                            f"Stack-passed JNI argument {index} not modeled for {binding.java_method}"
                        )
                    gpr += 1
                env_regs = {"x0"}
            else:
                register = 2
                for index, param_type in enumerate(method.param_types):
                    origins = arguments.get(index, set())
                    if param_type in ("J", "D") and register % 2 == 1:
                        register += 1
                    if origins and register <= 3:
                        initial[f"r{register}"] = set(origins)
                        if not java_path:
                            origin = self.origins[sorted(origins)[0]]
                            java_path = self._java_path(origin.method, binding.java_method)
                    elif origins and register > 3:
                        self.report.warnings.append(
                            f"Stack-passed JNI argument {index} not modeled for {binding.java_method}"
                        )
                    register += 2 if param_type in ("J", "D") else 1
                env_regs = {"r0"}

            if initial:
                self.report.findings.extend(self._trace_native(
                    library,
                    binding.native_address,
                    binding.thumb,
                    initial,
                    java_path or [binding.java_method],
                    depth=0,
                    native_chain=[],
                    env_regs=env_regs,
                    visited=set(),
                ))

    def analyze(self) -> CrossLayerReport:
        if not self.mapper.graph.bindings:
            self.mapper.analyze()
        self._initialize()
        self._propagate_dex()
        self._findings_from_dex()
        entries = self._native_entry_flows()
        self._analyze_native(entries)
        unique = {(finding.source, finding.sink): finding for finding in self.report.findings}
        self.report.findings = list(unique.values())
        return self.report
