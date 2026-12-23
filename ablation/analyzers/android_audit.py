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
_AARCH64_SCS_WORDS = frozenset({0xF800865E, 0xF85F8E5E})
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
    cfi = "__cfi_check" in exports or any(sym.name == "__cfi_check" for sym in all_symbols)
    debugdata_symbols = sum(1 for sym in all_symbols if sym.from_debugdata)

    android_api: Optional[int] = None
    ndk_version = ""
    pad_16kb = False
    pac_insns = 0
    bti_insns = 0
    scs_insns = 0
    memtag_flags = 0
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
        elif sec.name == ".note.android.memtag" and hasattr(sec, "iter_notes"):
            for note in sec.iter_notes():
                desc = note["n_desc"]
                if isinstance(desc, bytes) and len(desc) >= 4:
                    memtag_flags = struct.unpack_from("<I", desc, 0)[0]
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
                elif word in _AARCH64_SCS_WORDS:
                    scs_insns += 1

    memtag_level = {0: "none", 1: "async", 2: "sync"}.get(memtag_flags & 0x3, f"level_{memtag_flags & 0x3}")
    memtag = {
        "enabled": bool(memtag_flags),
        "mode": memtag_level,
        "heap": bool(memtag_flags & 0x4),
        "stack": bool(memtag_flags & 0x8),
        "raw_flags": memtag_flags,
    }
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
        "cfi": cfi,
        "scs_insns": scs_insns,
        "pac_insns": pac_insns,
        "bti_insns": bti_insns,
        "memtag": memtag,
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
            normal_declared_perms = [
                d["name"]
                for d in mf.declared_permission_details
                if d.get("protection_level") == "normal"
            ]
            isolated_services = [
                {"name": comp.name, "process": comp.process, "exported": comp.is_exported_or_implicit()}
                for comp in mf.components
                if comp.isolated_process
            ]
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
                "declared_permission_details": list(mf.declared_permission_details),
                "normal_declared_permissions": normal_declared_perms,
                "uses_libraries": list(mf.uses_libraries),
                "uses_native_libraries": list(mf.uses_native_libraries),
                "isolated_services": isolated_services,
                "exported_total": len(exported),
                "unguarded_exported_count": len(unguarded),
                "unguarded_exported": [
                    {
                        "tag": comp.tag,
                        "name": comp.name,
                        "intent_filters": list(comp.intent_filters),
                        "data_uris": list(comp.data_uris),
                        "system_user_only": comp.system_user_only,
                        "direct_boot_aware": comp.direct_boot_aware,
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


_ZIP_MAGIC_PREFIXES = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")


def audit_hardening_target(path: str | Path, *, abi: str = "") -> Dict[str, Any]:
    """Audit ELF hardening on a standalone .so/ELF binary or all native libraries in an APK/XAPK."""
    target = Path(path)
    if not target.is_file():
        raise FileNotFoundError(f"Target not found: {target}")
    with target.open("rb") as fh:
        head = fh.read(4)
    if head == b"\x7fELF":
        return {
            "path": str(target),
            "target_kind": "elf",
            "libraries": [audit_elf_hardening(target.read_bytes(), name=target.name)],
        }
    if head not in _ZIP_MAGIC_PREFIXES:
        return {
            "path": str(target),
            "target_kind": "non_binary",
            "library_count": 0,
            "libraries": [],
            "note": "Target is neither an ELF binary nor a ZIP-based APK/XAPK package",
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


def audit_apex_package(path: str | Path, *, audit_payload_elfs: bool = True) -> Dict[str, Any]:
    """Audit an Android .apex or .capex module across all 5 zero-mount layers (AVB, ELFs, Aconfig, init.rc, APKs)."""
    import io
    from ablation.core.apk_parser import parse_aconfig_flags_pb, parse_apex

    target = Path(path)
    if not target.is_file():
        raise FileNotFoundError(f"APEX package not found: {target}")
    rep = parse_apex(target.read_bytes(), name=target.name, include_payload_bytes=audit_payload_elfs)
    payload_bytes = rep.pop("_payload_bytes", None)
    payload = rep.get("payload") or {}
    if audit_payload_elfs and payload_bytes is not None and payload.get("filesystem") in ("ext4", "erofs"):
        try:
            if payload.get("filesystem") == "ext4":
                from ablation.parsers.wic_ext4 import Ext4Reader
                reader: Any = Ext4Reader(io.BytesIO(payload_bytes), 0, len(payload_bytes))
            else:
                from ablation.core.apk_parser import ErofsReader
                reader = ErofsReader(payload_bytes)
                reader.walk(max_entries=5000)
            elf_audits: List[Dict[str, Any]] = []
            jar_files: List[str] = []
            embedded_apks: List[Dict[str, Any]] = []
            aconfig_summary: Dict[str, Any] = {}
            init_services: List[Dict[str, Any]] = []
            has_lib64 = any(f["path"].startswith("/lib64/") for f in payload.get("files", []))
            for entry in payload.get("files", []):
                fpath = entry["path"]
                if fpath.endswith(".jar"):
                    jar_files.append(fpath)
                    continue
                if fpath == "/etc/aconfig_flags.pb" and 0 < entry["size"] <= 16 * 1024 * 1024:
                    raw_pb = reader.read_file(fpath, max_bytes=16 * 1024 * 1024)
                    if raw_pb:
                        flags = parse_aconfig_flags_pb(raw_pb)
                        aconfig_summary = {
                            "total_flags": len(flags),
                            "enabled": sum(1 for fl in flags if fl["state"] == "ENABLED"),
                            "disabled": sum(1 for fl in flags if fl["state"] == "DISABLED"),
                            "read_write": sum(1 for fl in flags if fl["permission"] == "READ_WRITE"),
                            "read_only": sum(1 for fl in flags if fl["permission"] == "READ_ONLY"),
                        }
                    continue
                if fpath.startswith("/etc/") and fpath.endswith(".rc") and 0 < entry["size"] <= 1024 * 1024:
                    raw_rc = reader.read_file(fpath, max_bytes=1024 * 1024)
                    if raw_rc:
                        parsed_rc = _parse_init_rc_text(raw_rc.decode("utf-8", errors="replace"), Path(fpath).name)
                        init_services.extend(parsed_rc)
                    continue
                if fpath.endswith(".apk") and 0 < entry["size"] <= 64 * 1024 * 1024:
                    raw_apk = reader.read_file(fpath, max_bytes=64 * 1024 * 1024)
                    if raw_apk:
                        try:
                            with APKParser.from_bytes(raw_apk, name=Path(fpath).name) as nested_apk:
                                mf = nested_apk.parse_manifest()
                                sig = nested_apk.parse_signing_block()
                                embedded_apks.append({
                                    "payload_path": fpath,
                                    "package": mf.package,
                                    "target_sdk": mf.target_sdk,
                                    "unguarded_exported_count": len(mf.unguarded_exported_components()),
                                    "signing_schemes": sig.get("schemes", []),
                                })
                        except Exception:
                            pass
                    continue
                is_target_elf = (
                    fpath.startswith("/bin/")
                    or (fpath.startswith("/lib64/") and fpath.endswith(".so"))
                    or (not has_lib64 and fpath.startswith("/lib/") and fpath.endswith(".so"))
                )
                if not is_target_elf or entry["size"] < 64 or entry["size"] > 64 * 1024 * 1024:
                    continue
                raw = reader.read_file(fpath, max_bytes=64 * 1024 * 1024)
                if raw and raw.startswith(b"\x7fELF"):
                    try:
                        h = audit_elf_hardening(raw, name=Path(fpath).name)
                        h["payload_path"] = fpath
                        elf_audits.append(h)
                    except Exception:
                        continue
            payload["jar_files"] = jar_files
            payload["elf_hardening_count"] = len(elf_audits)
            payload["elf_hardening"] = elf_audits
            if aconfig_summary:
                payload["aconfig"] = aconfig_summary
            if init_services:
                payload["init_services"] = init_services
            if embedded_apks:
                payload["embedded_apks"] = embedded_apks
        except Exception:
            pass
    return rep


def audit_vintf_manifests(path: str | Path) -> Dict[str, Any]:
    """Audit Android VINTF HAL manifest XML file(s) for AIDL vs legacy HIDL/passthrough HALs."""
    import xml.etree.ElementTree as ET

    target = Path(path)
    xml_files = [target] if target.is_file() else sorted(target.rglob("*.xml"))
    hals: List[Dict[str, Any]] = []
    errors: List[Dict[str, str]] = []

    for xf in xml_files:
        try:
            root = ET.fromstring(xf.read_text(encoding="utf-8", errors="replace"))
        except Exception as exc:
            errors.append({"file": str(xf), "error": str(exc)})
            continue
        if root.tag != "manifest":
            continue
        manifest_type = root.attrib.get("type", "")
        for hal in root.findall("hal"):
            fmt = hal.attrib.get("format", "hidl").lower()
            name_el = hal.find("name")
            name = name_el.text.strip() if name_el is not None and name_el.text else ""
            tr_el = hal.find("transport")
            transport = tr_el.text.strip() if tr_el is not None and tr_el.text else ("binder" if fmt == "aidl" else "")
            versions = [v.text.strip() for v in hal.findall("version") if v.text and v.text.strip()]
            fqnames = [f.text.strip() for f in hal.findall("fqname") if f.text and f.text.strip()]
            interfaces = [
                (i.find("name").text.strip() if i.find("name") is not None and i.find("name").text else "")
                for i in hal.findall("interface")
            ]
            hals.append({
                "source": xf.name,
                "manifest_type": manifest_type,
                "format": fmt,
                "name": name,
                "transport": transport,
                "versions": versions,
                "fqnames": fqnames,
                "interfaces": [x for x in interfaces if x],
            })

    aidl_count = sum(1 for h in hals if h["format"] == "aidl")
    hidl_count = sum(1 for h in hals if h["format"] == "hidl")
    passthrough_hals = [h for h in hals if h["transport"].lower() == "passthrough"]
    legacy_hidl_hals = [h for h in hals if h["format"] == "hidl"]

    return {
        "path": str(target),
        "files_scanned": len(xml_files),
        "total_hals": len(hals),
        "aidl_count": aidl_count,
        "hidl_count": hidl_count,
        "passthrough_count": len(passthrough_hals),
        "passthrough_hals": passthrough_hals,
        "legacy_hidl_hals": legacy_hidl_hals,
        "hals": hals,
        "errors": errors,
    }


def _parse_init_rc_text(text: str, source_name: str) -> List[Dict[str, Any]]:
    services: List[Dict[str, Any]] = []
    current: Optional[Dict[str, Any]] = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        tokens = line.split()
        if not tokens:
            continue
        head = tokens[0]
        if head == "service" and len(tokens) >= 3:
            if current is not None:
                services.append(current)
            current = {
                "source": source_name,
                "name": tokens[1],
                "binary": tokens[2],
                "user": "root",
                "groups": [],
                "seclabel": "",
                "capabilities": [],
                "sockets": [],
                "classes": [],
                "disabled": False,
                "oneshot": False,
            }
        elif head in ("on", "import"):
            if current is not None:
                services.append(current)
                current = None
        elif current is not None:
            if head == "user" and len(tokens) >= 2:
                current["user"] = tokens[1]
            elif head == "group" and len(tokens) >= 2:
                current["groups"].extend(tokens[1:])
            elif head == "seclabel" and len(tokens) >= 2:
                current["seclabel"] = tokens[1]
            elif head == "capabilities" and len(tokens) >= 2:
                current["capabilities"].extend(tokens[1:])
            elif head == "class" and len(tokens) >= 2:
                current["classes"].extend(tokens[1:])
            elif head == "disabled":
                current["disabled"] = True
            elif head == "oneshot":
                current["oneshot"] = True
            elif head == "socket" and len(tokens) >= 4:
                current["sockets"].append({
                    "name": tokens[1],
                    "type": tokens[2],
                    "perm": tokens[3],
                    "user": tokens[4] if len(tokens) > 4 else "",
                    "group": tokens[5] if len(tokens) > 5 else "",
                    "seclabel": tokens[6] if len(tokens) > 6 else "",
                })
    if current is not None:
        services.append(current)
    return services


def audit_init_rc(path: str | Path) -> Dict[str, Any]:
    """Audit Android init.rc service definitions for privilege, SELinux label, and socket posture."""
    target = Path(path)
    rc_files = [target] if target.is_file() else sorted(target.rglob("*.rc"))
    services: List[Dict[str, Any]] = []

    for rcf in rc_files:
        try:
            text = rcf.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        services.extend(_parse_init_rc_text(text, rcf.name))

    root_services = [s for s in services if s["user"] == "root"]
    root_without_seclabel = [s for s in root_services if not s["seclabel"]]
    world_writable_sockets: List[Dict[str, Any]] = []
    for svc in services:
        for sock in svc["sockets"]:
            perm = sock["perm"]
            if perm and perm[-1] in ("2", "3", "6", "7"):
                world_writable_sockets.append({
                    "service": svc["name"],
                    "source": svc["source"],
                    "socket": sock["name"],
                    "perm": perm,
                    "seclabel": sock["seclabel"] or svc["seclabel"],
                })
    privileged_caps = [s for s in services if s["capabilities"]]

    return {
        "path": str(target),
        "files_scanned": len(rc_files),
        "total_services": len(services),
        "root_service_count": len(root_services),
        "root_without_seclabel_count": len(root_without_seclabel),
        "world_writable_socket_count": len(world_writable_sockets),
        "capabilities_service_count": len(privileged_caps),
        "root_without_seclabel": root_without_seclabel,
        "world_writable_sockets": world_writable_sockets,
        "services": services,
    }


def audit_selinux_policy(path: str | Path) -> Dict[str, Any]:
    """Audit Android SELinux binary policy, *_service_contexts, and *_seapp_contexts files."""
    target = Path(path)
    files = [target] if target.is_file() else sorted(p for p in target.rglob("*") if p.is_file())
    binary_policies: List[Dict[str, Any]] = []
    service_contexts: List[Dict[str, str]] = []
    seapp_rules: List[Dict[str, str]] = []

    for f in files:
        try:
            head = f.read_bytes()[:16]
        except Exception:
            continue
        if len(head) >= 8 and struct.unpack_from("<I", head, 0)[0] == 0xF97CFF8C:
            data = f.read_bytes()
            str_len = struct.unpack_from("<I", data, 4)[0]
            if 8 + str_len + 16 <= len(data):
                pol_str = data[8:8 + str_len].decode("ascii", errors="replace")
                pol_ver, cfg, sym_num, ocon_num = struct.unpack_from("<IIII", data, 8 + str_len)
                unk_bits = (cfg >> 1) & 0x3
                handle_unknown = {0: "deny", 1: "reject", 2: "allow"}.get(unk_bits, f"mode_{unk_bits}")
                binary_policies.append({
                    "file": f.name,
                    "size_bytes": len(data),
                    "magic_str": pol_str,
                    "policy_version": pol_ver,
                    "mls_enabled": bool(cfg & 1),
                    "handle_unknown": handle_unknown,
                    "symtab_count": sym_num,
                    "ocon_count": ocon_num,
                })
        elif "service_contexts" in f.name:
            for raw_line in f.read_text(encoding="utf-8", errors="replace").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split()
                if len(parts) >= 2:
                    service_contexts.append({"service": parts[0], "context": parts[1], "source": f.name})
        elif "seapp_contexts" in f.name:
            for raw_line in f.read_text(encoding="utf-8", errors="replace").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                kv: Dict[str, str] = {"source": f.name}
                for tok in line.split():
                    if "=" in tok:
                        k, v = tok.split("=", 1)
                        kv[k] = v
                if len(kv) > 1:
                    seapp_rules.append(kv)

    unique_service_types = sorted({
        entry["context"].split(":")[2]
        for entry in service_contexts
        if entry["context"].count(":") >= 2
    })
    wildcard_services = [e for e in service_contexts if e["service"] == "*" or "default_android_service" in e["context"]]
    app_domains = sorted({r["domain"] for r in seapp_rules if "domain" in r})
    priv_untrusted = [r for r in seapp_rules if r.get("isPrivApp") == "true" and "untrusted" in r.get("domain", "")]

    return {
        "path": str(target),
        "binary_policies": binary_policies,
        "service_context_count": len(service_contexts),
        "unique_service_type_count": len(unique_service_types),
        "wildcard_service_entries": wildcard_services,
        "seapp_rule_count": len(seapp_rules),
        "seapp_domains": app_domains,
        "priv_untrusted_rules": priv_untrusted,
    }


def audit_aconfig_flags(path: str | Path) -> Dict[str, Any]:
    """Audit Android 14-17 aconfig_flags.pb protobuf file(s) for feature-flag posture."""
    from ablation.core.apk_parser import parse_aconfig_flags_pb

    target = Path(path)
    pb_files = [target] if target.is_file() else sorted(target.rglob("*.pb"))
    all_flags: List[Dict[str, Any]] = []
    by_container: Dict[str, int] = {}
    by_namespace: Dict[str, int] = {}

    for pbf in pb_files:
        try:
            raw = pbf.read_bytes()
        except Exception:
            continue
        if not raw:
            continue
        flags = parse_aconfig_flags_pb(raw)
        for fl in flags:
            fl["source"] = pbf.name
            all_flags.append(fl)
            c = fl.get("container") or "unknown"
            by_container[c] = by_container.get(c, 0) + 1
            ns = fl.get("namespace") or "unknown"
            by_namespace[ns] = by_namespace.get(ns, 0) + 1

    enabled = sum(1 for f in all_flags if f["state"] == "ENABLED")
    disabled = sum(1 for f in all_flags if f["state"] == "DISABLED")
    read_write = sum(1 for f in all_flags if f["permission"] == "READ_WRITE")
    read_only = sum(1 for f in all_flags if f["permission"] == "READ_ONLY")
    security_flags = [
        {
            "package": f["package"],
            "name": f["name"],
            "namespace": f["namespace"],
            "state": f["state"],
            "permission": f["permission"],
            "container": f["container"],
        }
        for f in all_flags
        if any(tok in (f["package"] + "." + f["name"] + "." + f["namespace"]).lower()
               for tok in ("security", "crypto", "keystore", "selinux", "biometric", "auth", "mte", "priv", "sandbox"))
    ]
    top_namespaces = sorted(by_namespace.items(), key=lambda kv: -kv[1])[:15]
    return {
        "path": str(target),
        "files_scanned": len(pb_files),
        "total_flags": len(all_flags),
        "enabled": enabled,
        "disabled": disabled,
        "read_write": read_write,
        "read_only": read_only,
        "by_container": by_container,
        "top_namespaces": [{"namespace": k, "count": v} for k, v in top_namespaces],
        "security_related_count": len(security_flags),
        "security_related_sample": security_flags[:25],
    }


_KCONFIG_HARDENING_CHECKS: Sequence[tuple] = (
    ("CONFIG_CFI_CLANG", "y", "Kernel Clang CFI"),
    ("CONFIG_CFI_PERMISSIVE", "unset", "CFI enforcing (non-permissive)"),
    ("CONFIG_SHADOW_CALL_STACK", "y", "ARM64 Kernel Shadow Call Stack"),
    ("CONFIG_ARM64_PTR_AUTH", "y", "ARM64 Pointer Authentication"),
    ("CONFIG_ARM64_BTI_KERNEL", "y", "ARM64 Kernel Branch Target Identification"),
    ("CONFIG_ARM64_MTE", "y", "ARM64 Memory Tagging Extension"),
    ("CONFIG_RANDOMIZE_BASE", "y", "Kernel ASLR (KASLR)"),
    ("CONFIG_STRICT_KERNEL_RWX", "y", "Strict kernel W^X"),
    ("CONFIG_STRICT_MODULE_RWX", "y", "Strict module W^X"),
    ("CONFIG_STACKPROTECTOR_STRONG", "y", "Strong kernel stack protector"),
    ("CONFIG_HARDENED_USERCOPY", "y", "Hardened usercopy bounds"),
    ("CONFIG_INIT_ON_ALLOC_DEFAULT_ON", "y", "Zero-init heap allocations"),
    ("CONFIG_INIT_ON_FREE_DEFAULT_ON", "y", "Zero-wipe freed heap memory"),
    ("CONFIG_SLAB_FREELIST_HARDENED", "y", "Hardened SLAB freelist"),
    ("CONFIG_SLAB_FREELIST_RANDOM", "y", "Randomized SLAB freelist"),
    ("CONFIG_KFENCE", "y", "KFENCE sampling memory safety"),
    ("CONFIG_FORTIFY_SOURCE", "y", "Kernel FORTIFY_SOURCE"),
    ("CONFIG_DM_VERITY", "y", "dm-verity verified boot partitions"),
    ("CONFIG_FS_VERITY", "y", "fs-verity file integrity"),
    ("CONFIG_SECURITY_SELINUX", "y", "SELinux LSM enabled"),
    ("CONFIG_SECURITY_SELINUX_DEVELOP", "unset", "SELinux enforcing-only (no permissive mode)"),
    ("CONFIG_DEVMEM", "unset", "/dev/mem disabled"),
    ("CONFIG_MODULE_SIG_FORCE", "y", "Mandatory kernel module signatures"),
    ("CONFIG_BPF_UNPRIV_DEFAULT_OFF", "y", "Unprivileged eBPF disabled by default"),
    ("CONFIG_KVM", "y", "Android Virtualization Framework KVM"),
)


def audit_kernel_config(path: str | Path) -> Dict[str, Any]:
    """Audit a Linux/Android GKI /proc/config.gz or plain Kconfig against KSPP hardening checks."""
    import gzip

    target = Path(path)
    if not target.is_file():
        raise FileNotFoundError(f"Kernel config not found: {target}")
    raw = target.read_bytes()
    text = gzip.decompress(raw).decode("utf-8", errors="replace") if raw[:2] == b"\x1f\x8b" else raw.decode("utf-8", errors="replace")
    values: Dict[str, str] = {}
    kernel_release = ""
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("# Linux/") and "Kernel Configuration" in s:
            kernel_release = s.lstrip("# ").strip()
        elif s.startswith("CONFIG_") and "=" in s:
            k, v = s.split("=", 1)
            values[k] = v.strip()
        elif s.startswith("# CONFIG_") and s.endswith(" is not set"):
            k = s[2:-len(" is not set")].strip()
            values[k] = "unset"

    checks: List[Dict[str, Any]] = []
    passed = 0
    for key, expected, desc in _KCONFIG_HARDENING_CHECKS:
        actual = values.get(key, "unset")
        ok = (actual == "unset") if expected == "unset" else (actual == expected)
        if ok:
            passed += 1
        checks.append({
            "option": key,
            "expected": expected,
            "actual": actual,
            "passed": ok,
            "description": desc,
        })
    return {
        "path": str(target),
        "kernel_release": kernel_release,
        "total_options": len(values),
        "checks_passed": passed,
        "checks_total": len(checks),
        "failed_checks": [c for c in checks if not c["passed"]],
        "checks": checks,
    }
