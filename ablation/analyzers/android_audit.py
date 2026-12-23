"""Android APK manifest security posture, ARM64 ELF hardening, and ADB device profiling."""

from __future__ import annotations

import shutil
import struct
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from ablation.analyzers.cross_layer_taint import _NATIVE_SINKS
from ablation.analyzers.elf_disassembler import ELFDisassembler
from ablation.core.android_package import AndroidPackage
from ablation.core.apk_parser import APKParser

_AARCH64_PAC_WORDS = frozenset({0xD503233F, 0xD50323BF})
_AARCH64_BTI_WORDS = frozenset({0xD503245F, 0xD503249F, 0xD50324DF})
_UNSAFE_C_IMPORTS = frozenset({
    "strcpy",
    "strcat",
    "sprintf",
    "vsprintf",
    "gets",
    "sscanf",
    "system",
    "popen",
    "realloc",
    "dlopen",
})


def audit_elf_hardening(data: bytes, name: str = "library.so") -> Dict[str, Any]:
    """Audit ELF hardening, Android API/NDK metadata, PAC/BTI coverage, and unsafe C imports."""
    elf = ELFDisassembler.from_bytes(data, name=name)
    plt = elf.plt_symbols()
    exports = elf.exports()
    funcs = elf.function_symbols()

    has_gnu_relro = any(seg["p_type"] == "PT_GNU_RELRO" for seg in elf.elf.iter_segments())
    nx = any(seg["p_type"] == "PT_GNU_STACK" and not (seg["p_flags"] & 1) for seg in elf.elf.iter_segments())
    pie = elf.elf.header["e_type"] == "ET_DYN"
    load_aligns = [seg["p_align"] for seg in elf.elf.iter_segments() if seg["p_type"] == "PT_LOAD"]
    min_load_align = min(load_aligns) if load_aligns else 0

    bind_now = False
    dyn = elf.elf.get_section_by_name(".dynamic")
    if dyn is not None:
        for tag in dyn.iter_tags():
            if tag.entry.d_tag == "DT_BIND_NOW":
                bind_now = True
            elif tag.entry.d_tag == "DT_FLAGS" and (tag.entry.d_val & 0x8):
                bind_now = True
            elif tag.entry.d_tag == "DT_FLAGS_1" and (tag.entry.d_val & 0x1):
                bind_now = True
    relro = ("full" if bind_now else "partial") if has_gnu_relro else "none"

    all_symbols = elf.symbols()
    canary = "__stack_chk_fail" in plt.values() or any(sym.name == "__stack_chk_fail" for sym in all_symbols)
    debugdata_symbols = sum(1 for sym in all_symbols if sym.from_debugdata)

    android_api: Optional[int] = None
    ndk_version = ""
    pad_16kb = False
    pac_insns = 0
    bti_insns = 0
    relocation_formats: set = set()

    for sec in elf.elf.iter_sections():
        sh_type = sec["sh_type"]
        if sh_type == "SHT_RELA":
            relocation_formats.add("rela")
        elif sh_type == "SHT_REL":
            relocation_formats.add("rel")
        elif sh_type in (0x60000001, 0x60000002):
            relocation_formats.add("aps2")
        elif sh_type in (19, 0x6FFFFF00, "SHT_RELR") or (sec.name == ".relr.dyn" and sec["sh_size"] > 0):
            relocation_formats.add("relr")
        if sec.name == ".note.android.pad_segment":
            pad_16kb = True
        elif sec.name == ".note.android.ident" and hasattr(sec, "iter_notes"):
            for note in sec.iter_notes():
                desc = note["n_desc"]
                if isinstance(desc, bytes) and len(desc) >= 4:
                    android_api = struct.unpack_from("<I", desc, 0)[0]
                    if len(desc) >= 68:
                        ndk_version = desc[4:68].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
        elif sec.name == ".text" and elf.machine == "EM_AARCH64":
            text_bytes = sec.data()
            aligned = len(text_bytes) - (len(text_bytes) % 4)
            for (word,) in struct.iter_unpack("<I", text_bytes[:aligned]):
                if word in _AARCH64_PAC_WORDS:
                    pac_insns += 1
                elif word in _AARCH64_BTI_WORDS:
                    bti_insns += 1

    page_16kb_ready = bool((min_load_align >= 0x4000) or pad_16kb)
    base_plt = {sym.split("@", 1)[0] for sym in plt.values()}
    sink_imports = sorted(sym for sym in base_plt if sym in _NATIVE_SINKS)
    unsafe_c_imports = sorted(sym for sym in base_plt if sym in _UNSAFE_C_IMPORTS)

    return {
        "name": name,
        "size_bytes": len(data),
        "arch": elf.architecture,
        "bits": elf.bits,
        "plt_count": len(plt),
        "exports_count": len(exports),
        "func_symbols": len(funcs),
        "debugdata_symbols": debugdata_symbols,
        "pie": pie,
        "nx": nx,
        "relro": relro,
        "stack_canary": canary,
        "pac_insns": pac_insns,
        "bti_insns": bti_insns,
        "android_api": android_api,
        "ndk_version": ndk_version,
        "min_load_align": min_load_align,
        "pad_16kb": pad_16kb,
        "page_16kb_ready": page_16kb_ready,
        "relocation_formats": sorted(relocation_formats),
        "sink_imports": sink_imports,
        "unsafe_c_imports": unsafe_c_imports,
    }


_NSC_UTF16 = "network-security-config".encode("utf-16-le")


def _audit_network_security_configs(
    apk: APKParser,
    manifest_nsc_ref: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Decode network-security-config binary XMLs, resolving resources.arsc & R8-shrunk res/*.xml."""
    import xml.etree.ElementTree as ET
    from ablation.core.apk_parser import axml_to_xml

    all_entries = apk.namelist()
    entry_set = set(all_entries)
    candidate_entries: List[str] = []
    seen: set = set()

    # 1. Exact resource-ID resolution via resources.arsc (handles R8-shrunk paths like res/eY.xml)
    if manifest_nsc_ref:
        for resolved_path in apk.resolve_resource(manifest_nsc_ref):
            if resolved_path in entry_set and resolved_path not in seen:
                candidate_entries.append(resolved_path)
                seen.add(resolved_path)

    # 2. Conventional res/xml/*.xml paths
    for entry in all_entries:
        if entry.startswith("res/xml/") and entry.endswith(".xml") and entry not in seen:
            candidate_entries.append(entry)
            seen.add(entry)

    # 3. Fast raw-buffer fallback over R8-shrunk res/*.xml when manifest declares a config
    #    or no res/xml/ config was matched yet
    if manifest_nsc_ref and not any(e not in seen for e in candidate_entries):
        for entry in all_entries:
            if (
                entry.startswith("res/")
                and entry.endswith(".xml")
                and entry not in seen
                and not entry.startswith("res/xml/")
            ):
                try:
                    raw = apk.read_file(entry, max_size=256 * 1024)
                except Exception:
                    continue
                if b"network-security-config" in raw or _NSC_UTF16 in raw:
                    candidate_entries.append(entry)
                    seen.add(entry)

    configs: List[Dict[str, Any]] = []
    for entry in candidate_entries:
        try:
            raw = apk.read_file(entry, max_size=1024 * 1024)
            xml_text = axml_to_xml(raw) if raw[:2] == b"\x03\x00" else raw.decode("utf-8", errors="ignore")
            if "network-security-config" not in xml_text:
                continue
            root = ET.fromstring(xml_text)
        except Exception:
            continue
        if root.tag != "network-security-config":
            continue
        base_cleartext: Optional[bool] = None
        cleartext_domains: List[str] = []
        trusts_user_certs = False
        trusts_debug_overrides = False
        pin_sets = 0
        for child in root:
            if child.tag == "base-config":
                val = child.attrib.get("cleartextTrafficPermitted")
                if val is not None:
                    base_cleartext = val.lower() == "true"
                for cert in child.iter("certificates"):
                    if cert.attrib.get("src") == "user":
                        trusts_user_certs = True
                pin_sets += len(list(child.iter("pin-set")))
            elif child.tag == "domain-config":
                ct = (child.attrib.get("cleartextTrafficPermitted") or "").lower() == "true"
                domains = [d.text.strip() for d in child.findall("domain") if d.text and d.text.strip()]
                if ct:
                    cleartext_domains.extend(domains)
                for cert in child.iter("certificates"):
                    if cert.attrib.get("src") == "user":
                        trusts_user_certs = True
                pin_sets += len(list(child.iter("pin-set")))
            elif child.tag == "debug-overrides":
                trusts_debug_overrides = True
        configs.append({
            "entry": entry,
            "base_cleartext_permitted": base_cleartext,
            "cleartext_domains": sorted(set(cleartext_domains)),
            "trusts_user_certs": trusts_user_certs,
            "trusts_debug_overrides": trusts_debug_overrides,
            "pin_sets": pin_sets,
        })
    return configs


def audit_apk_manifest(package: AndroidPackage) -> Dict[str, Any]:
    """Extract manifest security posture, signing block, deep links, network config, and unguarded exports."""
    apks: List[Dict[str, Any]] = []
    art_meta = getattr(package, "_art_metadata", None)
    for apk in package.iter_apks():
        try:
            if "AndroidManifest.xml" not in apk.namelist():
                rec: Dict[str, Any] = {
                    "apk_name": apk._path.name,
                    "package": Path(apk._path.name).stem,
                    "dex_only_jar": not bool(art_meta),
                    "dex_files": [n for n in apk.namelist() if n.startswith("classes") and n.endswith(".dex")],
                }
                if art_meta:
                    rec["art_container"] = dict(art_meta)
                apks.append(rec)
                continue
            mf = apk.parse_manifest()
            exported = mf.exported_components()
            unguarded = mf.unguarded_exported_components()
            guarded_providers = [
                {
                    "name": comp.name,
                    "permission": comp.permission,
                    "read_permission": comp.read_permission,
                    "write_permission": comp.write_permission,
                }
                for comp in exported
                if comp.tag == "provider" and comp.is_permission_guarded(mf.application_permission)
            ]
            deep_links = [
                {
                    "tag": comp.tag,
                    "name": comp.name,
                    "guarded": comp.is_permission_guarded(mf.application_permission),
                    "data_uris": list(comp.data_uris),
                }
                for comp in exported
                if comp.data_uris
            ]
            nsc_resolved = apk.resolve_resource(mf.network_security_config) if mf.network_security_config else []
            nsc = _audit_network_security_configs(apk, manifest_nsc_ref=mf.network_security_config)
            signing = apk.parse_signing_block()
            apks.append({
                "apk_name": apk._path.name,
                "package": mf.package,
                "version_name": mf.version_name,
                "version_code": mf.version_code,
                "min_sdk": mf.min_sdk,
                "target_sdk": mf.target_sdk,
                "debuggable": mf.debuggable,
                "allow_backup": mf.allow_backup,
                "uses_cleartext_traffic": mf.uses_cleartext_traffic,
                "application_permission": mf.application_permission,
                "network_security_config": mf.network_security_config,
                "network_security_config_resolved": nsc_resolved,
                "network_security_configs": nsc,
                "signing": signing,
                "permission_count": len(mf.permissions),
                "dangerous_permissions": mf.dangerous_permissions(),
                "exported_total": len(exported),
                "unguarded_exported_count": len(unguarded),
                "unguarded_exported": [
                    {
                        "tag": comp.tag,
                        "name": comp.name,
                        "intent_filters": list(comp.intent_filters),
                        "data_uris": list(comp.data_uris),
                    }
                    for comp in unguarded
                ],
                "deep_links": deep_links,
                "guarded_providers": guarded_providers,
            })
        finally:
            apk.close()
    if art_meta:
        fmt = str(art_meta.get("kind", "art"))
    elif getattr(package, "_is_dex_jar", False):
        fmt = "jar"
    else:
        fmt = "xapk" if package.is_xapk else "apk"
    return {
        "path": str(package.path),
        "format": fmt,
        "apks": apks,
    }


def audit_hardening_target(path: str | Path, *, abi: str = "") -> Dict[str, Any]:
    """Audit ELF hardening on a standalone .so/ELF binary or all native libraries in an APK/XAPK."""
    target = Path(path)
    if not target.is_file():
        raise FileNotFoundError(f"Target not found: {target}")
    head = target.read_bytes()[:4]
    if head == b"\x7fELF":
        return {
            "path": str(target),
            "target_kind": "elf",
            "libraries": [audit_elf_hardening(target.read_bytes(), name=target.name)],
        }
    libraries: List[Dict[str, Any]] = []
    with AndroidPackage.from_path(target) as package:
        for native in package.iter_native_libraries(abi=abi):
            entry = audit_elf_hardening(native.data, name=native.name)
            entry["abi"] = native.abi
            entry["entry_path"] = f"{native.apk_name}!/{native.entry_path}"
            libraries.append(entry)
    return {
        "path": str(target),
        "target_kind": "xapk" if target.suffix.lower() == ".xapk" else "apk",
        "abi_filter": abi or "all",
        "library_count": len(libraries),
        "libraries": libraries,
    }


def _adb_cmd(serial: str, *args: str, timeout: int = 20) -> subprocess.CompletedProcess:
    adb = shutil.which("adb")
    if not adb:
        raise RuntimeError("adb binary not found on PATH")
    cmd = [adb]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(args)
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)


def audit_adb_device(
    serial: str = "",
    *,
    packages: Optional[Sequence[str]] = None,
    pull_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Profile a connected Android device over read-only ADB and optionally pull+audit packages."""
    devices_proc = _adb_cmd("", "devices", "-l")
    if devices_proc.returncode != 0:
        raise RuntimeError(devices_proc.stderr.strip() or "adb devices failed")
    attached: List[Dict[str, str]] = []
    for line in devices_proc.stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "device":
            meta = {"serial": parts[0], "state": parts[1]}
            for token in parts[2:]:
                if ":" in token:
                    k, v = token.split(":", 1)
                    meta[k] = v
            attached.append(meta)
    if not attached:
        raise RuntimeError("No authorized ADB device attached")
    selected_serial = serial or attached[0]["serial"]

    prop_keys = (
        "ro.product.model",
        "ro.product.device",
        "ro.board.platform",
        "ro.build.fingerprint",
        "ro.build.version.release",
        "ro.build.version.sdk",
        "ro.build.version.security_patch",
        "ro.boot.verifiedbootstate",
        "ro.boot.flash.locked",
        "ro.arm64.memtag.bootctl_supported",
    )
    shell_script = "; ".join(f'echo "{k}=$(getprop {k})"' for k in prop_keys)
    shell_script += '; echo "cpu_features=$(grep -m 1 \'^Features\' /proc/cpuinfo | cut -d: -f2-)"'
    shell_script += '; echo "kernel=$(uname -r)"'
    proc = _adb_cmd(selected_serial, "shell", shell_script)
    props: Dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            props[k.strip()] = v.strip()

    feature_tokens = set(props.get("cpu_features", "").split())
    hw_mitigations = {
        "pac": bool({"paca", "pacg"} & feature_tokens),
        "bti": "bti" in feature_tokens,
        "mte": bool({"mte", "mte3"} & feature_tokens) or props.get("ro.arm64.memtag.bootctl_supported") == "1",
    }

    pulled_audits: List[Dict[str, Any]] = []
    if packages:
        import json as _json
        import zipfile as _zipfile

        target_dir = Path(pull_dir) if pull_dir else Path.cwd() / ".ablation_adb_pull"
        target_dir.mkdir(parents=True, exist_ok=True)
        for pkg_name in packages:
            path_proc = _adb_cmd(selected_serial, "shell", "pm", "path", pkg_name)
            apk_remotes: List[str] = []
            for line in path_proc.stdout.splitlines():
                line = line.strip()
                if line.startswith("package:") and line.endswith(".apk"):
                    apk_remotes.append(line[len("package:"):])
            if not apk_remotes:
                pulled_audits.append({"package": pkg_name, "error": "package not found on device"})
                continue

            if len(apk_remotes) == 1:
                local_target = target_dir / f"{pkg_name}.apk"
                pull_proc = _adb_cmd(selected_serial, "pull", apk_remotes[0], str(local_target), timeout=120)
                if pull_proc.returncode != 0 or not local_target.is_file():
                    pulled_audits.append({"package": pkg_name, "error": pull_proc.stderr.strip() or "adb pull failed"})
                    continue
                split_count = 1
            else:
                split_dir = target_dir / f"{pkg_name}_splits"
                split_dir.mkdir(parents=True, exist_ok=True)
                pulled_files: List[Path] = []
                pull_error = ""
                for remote in apk_remotes:
                    fname = Path(remote).name
                    dest = split_dir / fname
                    pull_proc = _adb_cmd(selected_serial, "pull", remote, str(dest), timeout=120)
                    if pull_proc.returncode != 0 or not dest.is_file():
                        pull_error = pull_proc.stderr.strip() or f"adb pull failed for {remote}"
                        break
                    pulled_files.append(dest)
                if pull_error:
                    pulled_audits.append({"package": pkg_name, "error": pull_error})
                    continue
                local_target = target_dir / f"{pkg_name}.xapk"
                manifest_meta = {
                    "package_name": pkg_name,
                    "split_apks": [
                        {
                            "file": f.name,
                            "id": "base" if f.name == "base.apk" else f.stem,
                        }
                        for f in pulled_files
                    ],
                }
                with _zipfile.ZipFile(local_target, "w", compression=_zipfile.ZIP_STORED) as xzf:
                    xzf.writestr("manifest.json", _json.dumps(manifest_meta, indent=2))
                    for f in pulled_files:
                        xzf.write(f, arcname=f.name)
                split_count = len(pulled_files)

            with AndroidPackage.from_path(local_target) as android_pkg:
                manifest_report = audit_apk_manifest(android_pkg)
            hardening_report = audit_hardening_target(local_target)
            base_manifest = next(
                (a for a in manifest_report["apks"] if a.get("apk_name") == "base.apk"),
                manifest_report["apks"][0] if manifest_report["apks"] else {},
            )
            pulled_audits.append({
                "package": pkg_name,
                "remote_paths": apk_remotes,
                "split_count": split_count,
                "local_path": str(local_target),
                "manifest": base_manifest,
                "native_library_count": hardening_report["library_count"],
                "native_libraries": hardening_report["libraries"],
            })

    return {
        "serial": selected_serial,
        "attached_devices": attached,
        "properties": props,
        "hw_mitigations": hw_mitigations,
        "packages_audited": pulled_audits,
    }
