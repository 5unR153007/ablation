"""Custom Reverse-Engineering Module Builder, AST Security Validator & Integrity Store.

Allows reverse engineers to scaffold, validate, register, list, and load custom
static analysis modules (`scanner`, `parser`, `taint`, `analyzer`) directly while
inspecting a binary, with strict AST security checks, fail-closed SHA-256
manifest verification, advisory `fcntl.flock` locking, and atomic writes.
"""

from __future__ import annotations

import ast
from datetime import datetime, timezone
import fcntl
import hashlib
import importlib.util
import json
import keyword
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any, Dict, List, Mapping, Optional, Tuple

MODULE_BUILDER_CONTRACT: str = "ablation-module-builder/v1"
VALID_TEMPLATES: Tuple[str, ...] = ("scanner", "parser", "taint", "analyzer")

_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,63}$")

_FORBIDDEN_MODULES: frozenset[str] = frozenset({
    "subprocess",
    "socket",
    "urllib",
    "http",
    "requests",
    "httpx",
    "ctypes",
    "importlib",
    "pty",
})

_FORBIDDEN_BUILTINS: frozenset[str] = frozenset({
    "eval",
    "exec",
    "compile",
    "__import__",
    "getattr",
    "setattr",
    "delattr",
    "globals",
    "locals",
    "vars",
})

_FORBIDDEN_DUNDER_ATTRS: frozenset[str] = frozenset({
    "__builtins__",
    "__globals__",
    "__subclasses__",
    "__import__",
    "__loader__",
    "__spec__",
    "__dict__",
    "__getattribute__",
    "__class__",
    "__mro__",
    "__bases__",
    "__code__",
    "__closure__",
})

_FORBIDDEN_OS_PREFIXES: Tuple[str, ...] = (
    "system",
    "popen",
    "exec",
    "spawn",
)


def validate_module_name(name: str) -> str:
    """Validate a custom module identifier strictly against `^[a-z][a-z0-9_]{1,63}$`."""
    if not isinstance(name, str):
        raise ValueError("Module name must be a string")
    if ".." in name or "/" in name or "\\" in name or name != name.strip():
        raise ValueError(f"Unsafe module name {name!r}: path separators and whitespace are forbidden")
    if not _NAME_RE.match(name):
        raise ValueError(
            f"Invalid module name {name!r}: must match ^[a-z][a-z0-9_]{{1,63}}$"
        )
    if keyword.iskeyword(name):
        raise ValueError(f"Invalid module name {name!r}: Python keywords are not allowed")
    return name


def resolve_modules_dir(modules_dir: str | Path | None = None) -> Path:
    """Resolve the local modules store (`$ABLATION_MODULES_DIR` or `~/.ablation/local_modules`)."""
    if modules_dir is not None:
        return Path(modules_dir).expanduser().resolve()
    env_dir = os.environ.get("ABLATION_MODULES_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    return (Path.home() / ".ablation" / "local_modules").resolve()


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _atomic_write_text(target: Path, text: str) -> None:
    _atomic_write_bytes(target, text.encode("utf-8"))


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _inspect_binary_readonly(
    binary_path: str | Path | None,
    *,
    va: str | int | None = None,
) -> Optional[Dict[str, Any]]:
    if not binary_path:
        return None
    target = Path(binary_path).expanduser().resolve()
    if not target.is_file():
        raise FileNotFoundError(f"Binary not found: {target}")

    parsed_va: Optional[str] = None
    if va is not None and str(va).strip():
        va_int = int(va, 0) if isinstance(va, str) else int(va)
        parsed_va = hex(va_int)

    arch = "unknown"
    fmt = "raw"
    imports: List[str] = []
    strings: List[str] = []
    entry_va: Optional[str] = None

    try:
        from ablation.analyzers.binary_context import BinaryContext

        ctx = BinaryContext.load_or_build(str(target))
        arch = str(getattr(ctx, "arch", "unknown"))
        raw_fmt = str(getattr(ctx, "fmt", getattr(ctx, "format", "elf")))
        fmt = {"elf": "ELF", "pe": "PE", "mach-o": "Mach-O", "macho": "Mach-O"}.get(raw_fmt.lower(), raw_fmt)
        raw_imports = getattr(ctx, "imports", ()) or ()
        if isinstance(raw_imports, Mapping):
            imports = [str(k) for k in list(raw_imports.keys())[:24]]
        else:
            imports = [str(x) for x in list(raw_imports)[:24]]
        raw_strings = getattr(ctx, "strings", ()) or ()
        if isinstance(raw_strings, Mapping):
            strings = [str(v) for v in list(raw_strings.values())[:24]]
        else:
            strings = [str(x) for x in list(raw_strings)[:24]]
        ev = getattr(ctx, "entry_va", None)
        if isinstance(ev, int):
            entry_va = hex(ev)
        elif ev:
            entry_va = str(ev)
    except Exception:
        raw = target.read_bytes()[:65536]
        if raw.startswith(b"\x7fELF"):
            fmt = "ELF"
            if len(raw) >= 20:
                ei_class = raw[4]
                e_machine = int.from_bytes(raw[18:20], "little" if raw[5] == 1 else "big")
                if e_machine == 62:
                    arch = "x86_64"
                elif e_machine == 183:
                    arch = "arm64"
                elif e_machine == 40:
                    arch = "arm32"
                elif e_machine == 8:
                    arch = "mips64" if ei_class == 2 else "mips32"
                elif e_machine == 243:
                    arch = "riscv64" if ei_class == 2 else "riscv32"
        elif raw.startswith(b"MZ"):
            fmt = "PE"
        elif raw[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
            fmt = "Mach-O"

    return {
        "binary_name": target.name,
        "binary_path": str(target),
        "arch": arch,
        "format": fmt,
        "entry_va": entry_va,
        "selected_va": parsed_va,
        "imports": imports,
        "strings": strings,
    }


def _to_class_name(name: str) -> str:
    return "".join(part.capitalize() for part in name.split("_") if part) + "Module"


def _render_module_source(
    name: str,
    template: str,
    *,
    description: str,
    sink: Optional[str],
    binary_info: Optional[Dict[str, Any]],
) -> str:
    cls_name = _to_class_name(name)
    arch = (binary_info or {}).get("arch", "any")
    fmt = (binary_info or {}).get("format", "any")
    entry_va = (binary_info or {}).get("entry_va") or "0x0"
    selected_va = (binary_info or {}).get("selected_va") or entry_va
    imports_hint = (binary_info or {}).get("imports") or []
    strings_hint = (binary_info or {}).get("strings") or []

    default_patterns: List[str] = []
    if sink:
        default_patterns.append(str(sink))
    for imp in imports_hint[:6]:
        if imp not in default_patterns:
            default_patterns.append(imp)
    if not default_patterns:
        default_patterns = {
            "scanner": ["strcpy", "memcpy", "system", "sprintf"],
            "parser": ["header", "magic", "tlv", "length"],
            "taint": ["recv", "read", "strcpy", "execve"],
            "analyzer": ["auth", "verify", "decrypt", "dispatch"],
        }[template]

    meta_dict = {
        "name": name,
        "template": template,
        "description": description or f"Custom Ablation {template} module ({name})",
        "target_arch": arch,
        "target_format": fmt,
        "entry_va": entry_va,
        "selected_va": selected_va,
        "sample_imports": imports_hint[:8],
        "sample_strings": strings_hint[:8],
        "patterns": default_patterns,
        "advisory_only": True,
        "external_actions": 0,
    }
    meta_literal = json.dumps(meta_dict, indent=4, ensure_ascii=True)
    # Convert JSON booleans to valid Python literals
    meta_literal = meta_literal.replace(": true", ": True").replace(": false", ": False").replace(": null", ": None")

    return f'''"""Custom Ablation {template} module: {name}.

Generated safely by `ablation.module_builder` ({MODULE_BUILDER_CONTRACT}).
Read-only static analysis module: zero network calls, zero shell execution.
"""

from __future__ import annotations

from typing import Any, Dict, List, Sequence

MODULE_METADATA: Dict[str, Any] = {meta_literal}


class {cls_name}:
    """Custom {template} module operating on read-only BinaryContext."""

    def __init__(self, ctx: Any = None, *, patterns: Sequence[str] | None = None) -> None:
        self.ctx = ctx
        self.patterns = tuple(patterns or MODULE_METADATA["patterns"])

    @classmethod
    def from_context(cls, ctx: Any) -> "{cls_name}":
        return cls(ctx=ctx)

    def scan(self) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        raw_imports = (self.ctx.imports if hasattr(self.ctx, "imports") else ()) or ()
        if isinstance(raw_imports, dict):
            imports = [str(k) for k in raw_imports.keys()]
        else:
            imports = [str(x) for x in raw_imports]

        raw_strings = (self.ctx.strings if hasattr(self.ctx, "strings") else ()) or ()
        if isinstance(raw_strings, dict):
            strings = [str(v) for v in raw_strings.values()]
        else:
            strings = [str(x) for x in raw_strings]

        haystack_imports = " ".join(imports).lower()
        haystack_strings = " ".join(strings).lower()
        arch = str((self.ctx.arch if hasattr(self.ctx, "arch") else None) or MODULE_METADATA["target_arch"])

        for pat in self.patterns:
            low = pat.lower()
            matched_in = []
            if low in haystack_imports:
                matched_in.append("imports")
            if low in haystack_strings:
                matched_in.append("strings")
            if matched_in:
                findings.append(
                    {{
                        "module": "{name}",
                        "template": "{template}",
                        "arch": arch,
                        "pattern": pat,
                        "matched_in": matched_in,
                        "severity": "MEDIUM",
                        "advisory_only": True,
                    }}
                )
        return findings

    def report(self, findings: Sequence[Dict[str, Any]]) -> str:
        if not findings:
            return f"[{name}] No matching {template} indicators found."
        lines = [f"[{name}] {{len(findings)}} {template} indicator(s):"]
        for item in findings:
            locs = ",".join(item.get("matched_in", []))
            lines.append(f"  - [{{item.get('severity', 'INFO')}}] {{item.get('pattern')}} ({{locs}})")
        return "\\n".join(lines)


def from_context(ctx: Any) -> {cls_name}:
    return {cls_name}.from_context(ctx)


def scan(ctx: Any = None) -> List[Dict[str, Any]]:
    return {cls_name}.from_context(ctx).scan()


def report(findings: Sequence[Dict[str, Any]]) -> str:
    return {cls_name}().report(findings)


def analyze(ctx: Any) -> Dict[str, Any]:
    instance = from_context(ctx)
    findings = instance.scan()
    return {{
        "module": "{name}",
        "template": "{template}",
        "findings": findings,
        "report": instance.report(findings),
    }}
'''


def _is_forbidden_attr_chain(
    node: ast.Attribute,
    alias_map: Mapping[str, str] | None = None,
) -> Optional[str]:
    parts: List[str] = [node.attr]
    cur = node.value
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    chain = ".".join(reversed(parts))
    raw_root = parts[-1] if parts else ""
    resolved_root = (alias_map or {}).get(raw_root, raw_root)
    top_root = resolved_root.split(".", 1)[0]
    attr = node.attr

    if attr in _FORBIDDEN_DUNDER_ATTRS:
        return f"Forbidden introspection attribute access: {chain}"
    if top_root in _FORBIDDEN_MODULES or resolved_root in _FORBIDDEN_MODULES:
        return f"Forbidden module attribute access: {chain}"
    if top_root in {"os", "posix", "nt"} and any(attr == p or attr.startswith(p) for p in _FORBIDDEN_OS_PREFIXES):
        return f"Forbidden OS process execution attribute: {chain}"
    if top_root == "builtins" and attr in _FORBIDDEN_BUILTINS:
        return f"Forbidden builtin reference: {chain}"
    return None


def validate_module_file(
    path: str | Path,
    *,
    binary_path: str | Path | None = None,
) -> Dict[str, Any]:
    """Perform strict AST static security validation and entrypoint checks (fail-closed)."""
    target = Path(path).expanduser().resolve()
    if not target.is_file():
        raise FileNotFoundError(f"Module file not found: {target}")
    if target.suffix != ".py":
        raise ValueError(f"Custom module must be a .py file: {target}")

    raw_bytes = target.read_bytes()
    sha256 = _sha256_bytes(raw_bytes)
    source = raw_bytes.decode("utf-8")

    try:
        tree = ast.parse(source, filename=str(target))
    except SyntaxError as exc:
        raise ValueError(f"Module syntax error in {target.name}: {exc}") from exc

    violations: List[str] = []
    defined_funcs: set[str] = set()
    alias_map: Dict[str, str] = {}

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            defined_funcs.add(node.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                bound_name = alias.asname or top
                alias_map[bound_name] = alias.name
                if top in _FORBIDDEN_MODULES or alias.name in _FORBIDDEN_MODULES:
                    violations.append(f"Forbidden import: {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            mod_name = node.module or ""
            top = mod_name.split(".", 1)[0] if mod_name else ""
            if top in _FORBIDDEN_MODULES or mod_name in _FORBIDDEN_MODULES:
                violations.append(f"Forbidden import-from: {mod_name}")
            if top in {"os", "posix", "nt"}:
                for alias in node.names:
                    if alias.name == "*":
                        violations.append(f"Forbidden wildcard import from {top}")
                    elif any(alias.name == p or alias.name.startswith(p) for p in _FORBIDDEN_OS_PREFIXES):
                        violations.append(f"Forbidden import from {top}: {alias.name}")
            if top == "builtins":
                for alias in node.names:
                    if alias.name == "*":
                        violations.append("Forbidden wildcard import from builtins")
                    elif alias.name in _FORBIDDEN_BUILTINS:
                        violations.append(f"Forbidden import from builtins: {alias.name}")

    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            reason = _is_forbidden_attr_chain(node, alias_map=alias_map)
            if reason:
                violations.append(reason)
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in _FORBIDDEN_BUILTINS:
                violations.append(f"Forbidden call: {node.func.id}()")
            elif isinstance(node.func, ast.Attribute):
                reason = _is_forbidden_attr_chain(node.func, alias_map=alias_map)
                if reason:
                    violations.append(reason)

    if violations:
        raise ValueError("AST security validation failed: " + "; ".join(sorted(set(violations))))

    has_entry = "from_context" in defined_funcs or "analyze" in defined_funcs
    missing: List[str] = []
    if not has_entry:
        missing.append("from_context|analyze")
    if "scan" not in defined_funcs:
        missing.append("scan")
    if "report" not in defined_funcs:
        missing.append("report")
    if missing:
        raise ValueError(f"Module missing required entrypoint(s): {', '.join(missing)}")

    binary_info = _inspect_binary_readonly(binary_path) if binary_path else None
    return {
        "contract": MODULE_BUILDER_CONTRACT,
        "valid": True,
        "name": target.stem,
        "path": str(target),
        "sha256": sha256,
        "entrypoints": sorted(f for f in ("from_context", "analyze", "scan", "report") if f in defined_funcs),
        "binary_context": binary_info,
    }


def _read_registry_unlocked(registry_path: Path) -> Dict[str, Any]:
    if not registry_path.is_file():
        return {"contract": MODULE_BUILDER_CONTRACT, "modules": {}}
    raw = json.loads(registry_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("modules"), dict):
        return {"contract": MODULE_BUILDER_CONTRACT, "modules": {}}
    return raw


def _with_registry_lock(mod_dir: Path, fn):
    mod_dir.mkdir(parents=True, exist_ok=True)
    lock_path = mod_dir / "registry.json.lock"
    with lock_path.open("a+", encoding="utf-8") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        try:
            return fn(mod_dir / "registry.json")
        finally:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)


def scaffold_module(
    name: str,
    *,
    template: str = "scanner",
    binary_path: str | Path | None = None,
    va: str | int | None = None,
    sink: str | None = None,
    description: str | None = None,
    output_dir: str | Path | None = None,
    register: bool = False,
    force: bool = False,
) -> Dict[str, Any]:
    """Scaffold a safe custom reverse-engineering module directly during RE."""
    clean_name = validate_module_name(name)
    if template not in VALID_TEMPLATES:
        raise ValueError(f"Unsupported template {template!r}; expected one of {VALID_TEMPLATES}")

    base_dir = Path(output_dir).expanduser().resolve() if output_dir else resolve_modules_dir()
    base_dir.mkdir(parents=True, exist_ok=True)
    target = (base_dir / f"{clean_name}.py").resolve()
    if target.parent != base_dir:
        raise ValueError("Target path escaped base directory")
    if target.exists() and not force:
        raise FileExistsError(f"Module file already exists: {target} (pass force=True / --force to overwrite)")

    binary_info = _inspect_binary_readonly(binary_path, va=va)
    source = _render_module_source(
        clean_name,
        template,
        description=description or "",
        sink=sink,
        binary_info=binary_info,
    )
    _atomic_write_text(target, source)
    validation = validate_module_file(target)

    reg_info = None
    if register:
        reg_dir = resolve_modules_dir()
        reg_info = register_module(target, modules_dir=reg_dir, force=force, _allow_same_file=True)

    return {
        "contract": MODULE_BUILDER_CONTRACT,
        "name": clean_name,
        "template": template,
        "path": str(target),
        "sha256": validation["sha256"],
        "registered": bool(register),
        "registration": reg_info,
        "binary_context": binary_info,
    }


def register_module(
    path: str | Path,
    *,
    modules_dir: str | Path | None = None,
    force: bool = False,
    _allow_same_file: bool = False,
) -> Dict[str, Any]:
    """AST-validate, atomically copy into local store, and record SHA-256 in registry.json."""
    source_path = Path(path).expanduser().resolve()
    clean_name = validate_module_name(source_path.stem)
    validation = validate_module_file(source_path)
    raw_bytes = source_path.read_bytes()
    sha256 = validation["sha256"]

    mod_dir = resolve_modules_dir(modules_dir)
    dest = (mod_dir / f"{clean_name}.py").resolve()
    if dest.parent != mod_dir:
        raise ValueError("Destination escaped modules directory")

    template_val = "analyzer"
    src_text = raw_bytes.decode("utf-8", errors="replace")
    m = re.search(r'"template"\s*:\s*"([a-z]+)"', src_text)
    if m and m.group(1) in VALID_TEMPLATES:
        template_val = m.group(1)

    def _do_register(registry_path: Path) -> Dict[str, Any]:
        reg = _read_registry_unlocked(registry_path)
        existing_entry = reg["modules"].get(clean_name)
        same_path = dest == source_path
        if not force:
            if existing_entry is not None:
                raise FileExistsError(f"Module {clean_name!r} is already registered (pass force=True / --force to overwrite)")
            if dest.exists() and not (same_path and _allow_same_file):
                raise FileExistsError(f"Module file already exists in store: {dest} (pass force=True / --force to overwrite)")

        if not same_path:
            _atomic_write_bytes(dest, raw_bytes)

        entry = {
            "name": clean_name,
            "filename": dest.name,
            "sha256": sha256,
            "template": template_val,
            "registered_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        }
        reg["contract"] = MODULE_BUILDER_CONTRACT
        reg["modules"][clean_name] = entry
        _atomic_write_text(registry_path, json.dumps(reg, indent=2, sort_keys=True) + "\n")
        return {
            "contract": MODULE_BUILDER_CONTRACT,
            "registered": True,
            "path": str(dest),
            "registry_path": str(registry_path),
            **entry,
        }

    return _with_registry_lock(mod_dir, _do_register)


def list_registered_modules(modules_dir: str | Path | None = None) -> List[Dict[str, Any]]:
    """List modules recorded in `registry.json` along with live SHA-256 verification status."""
    mod_dir = resolve_modules_dir(modules_dir)
    registry_path = mod_dir / "registry.json"
    if not registry_path.is_file():
        return []
    reg = _read_registry_unlocked(registry_path)
    items: List[Dict[str, Any]] = []
    for name in sorted(reg["modules"]):
        entry = dict(reg["modules"][name])
        mod_file = mod_dir / entry.get("filename", f"{name}.py")
        exists = mod_file.is_file()
        live_sha = _sha256_bytes(mod_file.read_bytes()) if exists else None
        entry["exists"] = exists
        entry["sha256_verified"] = bool(exists and live_sha == entry.get("sha256"))
        entry["path"] = str(mod_file)
        items.append(entry)
    return items


def load_registered_modules(modules_dir: str | Path | None = None) -> List[str]:
    """Verify SHA-256 and AST security of every module BEFORE importing (fail-closed)."""
    mod_dir = resolve_modules_dir(modules_dir)
    if not mod_dir.exists():
        return []
    registry_path = mod_dir / "registry.json"
    if not registry_path.is_file():
        py_files = [p for p in mod_dir.glob("*.py") if not p.name.startswith("_")]
        if py_files:
            raise ValueError(f"Unregistered module(s) present without registry.json in {mod_dir}")
        return []

    reg = _read_registry_unlocked(registry_path)
    modules_map: Dict[str, Any] = reg.get("modules", {})

    for py_file in sorted(mod_dir.glob("*.py")):
        if py_file.name.startswith("_"):
            continue
        if py_file.stem not in modules_map:
            raise ValueError(f"Fail-closed: unregistered module {py_file.name!r} in {mod_dir}")

    loaded: List[str] = []
    for name in sorted(modules_map):
        clean_name = validate_module_name(name)
        entry = modules_map[name]
        filename = entry.get("filename", f"{clean_name}.py")
        mod_file = (mod_dir / filename).resolve()
        if mod_file.parent != mod_dir or not mod_file.is_file():
            raise FileNotFoundError(f"Registered module file missing: {mod_file}")

        live_sha = _sha256_bytes(mod_file.read_bytes())
        expected_sha = str(entry.get("sha256", ""))
        if not expected_sha or live_sha != expected_sha:
            raise ValueError(
                f"Fail-closed SHA-256 mismatch for {clean_name}: expected {expected_sha}, got {live_sha}"
            )

        validate_module_file(mod_file)

        module_name = f"ablation_local.{clean_name}"
        spec = importlib.util.spec_from_file_location(module_name, mod_file)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"Could not create module spec for {mod_file}")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = mod
        spec.loader.exec_module(mod)
        loaded.append(clean_name)

    return loaded


__all__ = [
    "MODULE_BUILDER_CONTRACT",
    "VALID_TEMPLATES",
    "list_registered_modules",
    "load_registered_modules",
    "register_module",
    "resolve_modules_dir",
    "scaffold_module",
    "validate_module_file",
    "validate_module_name",
]
