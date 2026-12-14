"""Verified OS/2 32-bit/16-bit system DLL ordinal maps and cross-module resolver.

Every static ordinal mapping in OS2_SYSTEM_ORDINALS carries an explicit
provenance tag ("os2386_edm2" for EDM2 OS2386.LIB verified entries, or
"warpbdsk_dll" for entries extracted directly from IBM OS/2 Warp system DLLs).
Unverified ordinals remain explicitly None rather than guessed.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .lx import LxImage
from .ne import NeImage

MAX_FORWARD_HOPS = 4


@dataclass(frozen=True)
class OrdinalResolution:
    module: str
    ordinal: int
    name: Optional[str]
    source: Optional[str]
    forwarded_to: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "module": self.module,
            "ordinal": self.ordinal,
            "name": self.name,
            "source": self.source,
            "forwarded_to": self.forwarded_to,
        }


# Verified OS/2 32-bit system DLL ordinal table: {MODULE_UPPER: {ordinal: (api_name, provenance)}}
OS2_SYSTEM_ORDINALS: dict[str, dict[int, tuple[str, str]]] = {
    "DOSCALLS": {
        29: ("DosTimerAsync", "warpbdsk_dll"),
        30: ("DosTimerStart", "warpbdsk_dll"),
        31: ("DosTimerStop", "warpbdsk_dll"),
        137: ("DosRead16", "warpbdsk_dll"),
        214: ("DosStartSession", "os2386_edm2"),
        224: ("DosQueryHType", "os2386_edm2"),
        234: ("DosExit", "os2386_edm2"),
        237: ("DosExecPgm", "os2386_edm2"),
        256: ("DosSetFilePtr", "os2386_edm2"),
        273: ("DosOpen", "os2386_edm2"),
        281: ("DosRead", "os2386_edm2"),
        282: ("DosWrite", "os2386_edm2"),
        299: ("DosAllocMem", "os2386_edm2"),
        304: ("DosFreeMem", "os2386_edm2"),
        312: ("DosGetInfoBlocks", "os2386_edm2"),
        320: ("DosQueryModuleName", "os2386_edm2"),
        331: ("DosCreateMutexSem", "os2386_edm2"),
        348: ("DosQuerySysInfo", "os2386_edm2"),
        352: ("DosGetResource", "os2386_edm2"),
        353: ("DosFreeResource", "os2386_edm2"),
        356: ("DosRaiseException", "os2386_edm2"),
        357: ("DosUnwindException", "os2386_edm2"),
        378: ("DosSetSignalExceptionFocus", "os2386_edm2"),
        383: ("DosPutMessage", "warpbdsk_dll"),
        384: ("DosTrueGetMessage", "warpbdsk_dll"),
        385: ("DosInsMessage", "warpbdsk_dll"),
        388: ("DosGetMessage", "os2386_edm2"),
        389: ("DosIQueryMessageCP", "warpbdsk_dll"),
        391: ("DosCaseMap", "warpbdsk_dll"),
        392: ("DosGetCollate", "warpbdsk_dll"),
        393: ("DosGetCtryInfo", "warpbdsk_dll"),
        394: ("DosGetDBCSEv", "warpbdsk_dll"),
        396: ("DosMapCase", "os2386_edm2"),
        399: ("DosMakeNmPipe", "warpbdsk_dll"),
        400: ("DosQNmPipeInfo", "warpbdsk_dll"),
        401: ("DosConnectNmPipe", "warpbdsk_dll"),
        402: ("DosDisconnectNmPipe", "warpbdsk_dll"),
        425: ("DosFlatToSel", "os2386_edm2"),
        426: ("DosSelToFlat", "os2386_edm2"),
        649: ("DosCloseMessageFile", "warpbdsk_dll"),
        674: ("DosReadQueue", "warpbdsk_dll"),
        675: ("DosPurgeQueue", "warpbdsk_dll"),
        676: ("DosCloseQueue", "warpbdsk_dll"),
        677: ("DosQueryQueue", "warpbdsk_dll"),
        686: ("DosSMsgDoPopup", "warpbdsk_dll"),
        687: ("DosSMSwitch", "warpbdsk_dll"),
        688: ("DosSMServeAppReq", "warpbdsk_dll"),
        689: ("DosGetTimes", "warpbdsk_dll"),
        719: ("MouGetPtrShape", "warpbdsk_dll"),
        720: ("MouSetPtrShape", "warpbdsk_dll"),
        721: ("MouGetNumMickeys", "warpbdsk_dll"),
        745: ("KbdSetCustXt", "warpbdsk_dll"),
        747: ("KbdGetCp", "warpbdsk_dll"),
        748: ("KbdCharIn", "warpbdsk_dll"),
        749: ("KbdSetCp", "warpbdsk_dll"),
        770: ("VioEndPopup", "warpbdsk_dll"),
        771: ("VioGetPhysBuf", "warpbdsk_dll"),
        772: ("VioGetAnsi", "warpbdsk_dll"),
        774: ("VioSetAnsi", "warpbdsk_dll"),
    },
    "PMWIN": {
        700: ("WinAddAtom", "os2386_edm2"),
        701: ("WinAlarm", "os2386_edm2"),
        702: ("WinBeginEnumWindows", "os2386_edm2"),
        703: ("WinBeginPaint", "os2386_edm2"),
        704: ("WinCalcFrameRect", "os2386_edm2"),
        719: ("WinDdePostMsg", "os2386_edm2"),
        721: ("WinDeleteAtom", "os2386_edm2"),
        728: ("WinDestroyWindow", "os2386_edm2"),
        735: ("WinEnableWindow", "os2386_edm2"),
        736: ("WinEnableWindowUpdate", "os2386_edm2"),
        737: ("WinEndEnumWindows", "os2386_edm2"),
        738: ("WinEndPaint", "os2386_edm2"),
        743: ("WinFindAtom", "os2386_edm2"),
        756: ("WinGetPhysKeyState", "os2386_edm2"),
        757: ("WinGetScreenPS", "os2386_edm2"),
        759: ("WinGetSysBitmap", "os2386_edm2"),
        768: ("WinIsChild", "os2386_edm2"),
        773: ("WinIsWindowEnabled", "os2386_edm2"),
        775: ("WinIsWindowVisible", "os2386_edm2"),
        778: ("WinLoadMenu", "os2386_edm2"),
        788: ("WinMapWindowPoints", "os2386_edm2"),
        793: ("WinOpenClipbrd", "os2386_edm2"),
        799: ("WinQueryActiveWindow", "os2386_edm2"),
        800: ("WinQueryAnchorBlock", "os2386_edm2"),
        801: ("WinQueryAtomLength", "os2386_edm2"),
        802: ("WinQueryAtomName", "os2386_edm2"),
        804: ("WinQueryCapture", "os2386_edm2"),
        806: ("WinQueryClipbrdData", "os2386_edm2"),
        807: ("WinQueryClipbrdFmtInfo", "os2386_edm2"),
        817: ("WinQueryFocus", "os2386_edm2"),
        826: ("WinQuerySysColor", "os2386_edm2"),
        829: ("WinQuerySysValue", "os2386_edm2"),
        830: ("WinQuerySystemAtomTable", "os2386_edm2"),
        834: ("WinQueryWindow", "os2386_edm2"),
        837: ("WinQueryWindowPos", "os2386_edm2"),
        840: ("WinQueryWindowRect", "os2386_edm2"),
        841: ("WinQueryWindowText", "os2386_edm2"),
        842: ("WinQueryWindowTextLength", "os2386_edm2"),
        843: ("WinQueryWindowULong", "os2386_edm2"),
        844: ("WinQueryWindowUShort", "os2386_edm2"),
        848: ("WinReleasePS", "os2386_edm2"),
        851: ("WinSetActiveWindow", "os2386_edm2"),
        852: ("WinSetCapture", "os2386_edm2"),
        854: ("WinSetClipbrdData", "os2386_edm2"),
        858: ("WinSetDlgItemShort", "os2386_edm2"),
        875: ("WinSetWindowPos", "os2386_edm2"),
        876: ("WinSetWindowPtr", "os2386_edm2"),
        878: ("WinSetWindowULong", "os2386_edm2"),
        880: ("WinShowCursor", "os2386_edm2"),
        883: ("WinShowWindow", "os2386_edm2"),
        884: ("WinStartTimer", "os2386_edm2"),
        885: ("WinStopTimer", "os2386_edm2"),
        892: ("WinUpdateWindow", "os2386_edm2"),
        899: ("WinWindowFromID", "os2386_edm2"),
        903: ("WinSendDlgItemMsg", "os2386_edm2"),
        908: ("WinCreateStdWindow", "os2386_edm2"),
        910: ("WinDefDlgProc", "os2386_edm2"),
        911: ("WinDefWindowProc", "os2386_edm2"),
        919: ("WinPostMsg", "os2386_edm2"),
        920: ("WinSendMsg", "os2386_edm2"),
        926: ("WinRegisterClass", "os2386_edm2"),
        938: ("WinSetPresParam", "os2386_edm2"),
    },
    "PMGPI": {
        355: ("GpiBitBlt", "os2386_edm2"),
        356: ("GpiBox", "os2386_edm2"),
        369: ("GpiCreatePS", "os2386_edm2"),
        371: ("GpiDeleteBitmap", "os2386_edm2"),
        379: ("GpiDestroyPS", "os2386_edm2"),
        504: ("GpiSetBackColor", "os2386_edm2"),
        505: ("GpiSetBackMix", "os2386_edm2"),
        506: ("GpiSetBitmap", "os2386_edm2"),
        517: ("GpiSetColor", "os2386_edm2"),
        573: ("GpiQueryBitmapParameters", "os2386_edm2"),
        578: ("GpiSelectPalette", "os2386_edm2"),
        588: ("GpiSetAttrs", "os2386_edm2"),
        598: ("GpiCreateBitmap", "os2386_edm2"),
        599: ("GpiQueryBitmapBits", "os2386_edm2"),
        602: ("GpiSetBitmapBits", "os2386_edm2"),
        604: ("DevCloseDC", "os2386_edm2"),
        610: ("DevOpenDC", "os2386_edm2"),
    },
    "PMDRAG": {
        32: ("DrgAccessDraginfo", "os2386_edm2"),
        39: ("DrgFreeDraginfo", "os2386_edm2"),
        45: ("DrgQueryDragitemCount", "os2386_edm2"),
        46: ("DrgQueryDragitemPtr", "os2386_edm2"),
        49: ("DrgQueryStrName", "os2386_edm2"),
        59: ("DrgVerifyRMF", "os2386_edm2"),
    },
    "NLS": {
        1: ("DOSCASEMAP", "warpbdsk_dll"),
        2: ("DOSGETCOLLATE", "warpbdsk_dll"),
        3: ("DOSGETCTRYINFO", "warpbdsk_dll"),
        4: ("DOSGETDBCSEV", "warpbdsk_dll"),
        6: ("DosMapCase", "os2386_edm2"),
    },
    "MSG": {
        1: ("DOSPUTMESSAGE", "warpbdsk_dll"),
        2: ("DOSTRUEGETMESSAGE", "warpbdsk_dll"),
        3: ("DOSINSMESSAGE", "warpbdsk_dll"),
        6: ("DosGetMessage", "os2386_edm2"),
        7: ("DOSIQUERYMESSAGECP", "warpbdsk_dll"),
        9: ("DOSCLOSEMESSAGEFILE", "warpbdsk_dll"),
    },
}


class Os2ExportIndex:
    """Resolve OS/2 NE/LX ordinal imports across parsed disk DLLs and standard tables."""

    def __init__(self, include_system_tables: bool = True) -> None:
        self.include_system_tables = include_system_tables
        self._exports: dict[str, dict[int, tuple[str, str]]] = {}
        self._forwarders: dict[str, dict[int, tuple[str, Optional[int], Optional[str]]]] = {}

    def add_lx(self, image: LxImage) -> None:
        mod = (image.module_name or "").strip().upper()
        if not mod:
            return
        exp_map = self._exports.setdefault(mod, {})
        fwd_map = self._forwarders.setdefault(mod, {})
        for entry in image.entries:
            if entry.name:
                exp_map[entry.ordinal] = (entry.name, f"lx:{image.source}")
            if entry.forward_module and entry.forward_target:
                fmod = entry.forward_module.strip().upper()
                if entry.forward_target.startswith("@"):
                    try:
                        ford = int(entry.forward_target[1:])
                    except ValueError:
                        ford = None
                    fwd_map[entry.ordinal] = (fmod, ford, None)
                else:
                    fwd_map[entry.ordinal] = (fmod, None, entry.forward_target)

    def add_ne(self, image: NeImage) -> None:
        mod = (image.module_name or "").strip().upper()
        if not mod:
            return
        exp_map = self._exports.setdefault(mod, {})
        for export in image.exports:
            if export.name:
                exp_map[export.ordinal] = (export.name, f"ne:{image.source}")

    def resolve(self, module: str, ordinal: int) -> OrdinalResolution:
        mod = module.strip().upper()
        # 1. Direct export name from loaded disk DLL
        disk_hit = self._exports.get(mod, {}).get(ordinal)
        if disk_hit is not None:
            fwd = self._forwarders.get(mod, {}).get(ordinal)
            fwd_str = None
            if fwd is not None:
                fmod, ford, fname = fwd
                fwd_str = f"{fmod}.@{ford}" if ford is not None else f"{fmod}.{fname}"
            return OrdinalResolution(mod, ordinal, disk_hit[0], disk_hit[1], fwd_str)

        # 2. Follow cycle-guarded forwarder chain (e.g. NLS.@6 -> DOSCALLS.@396)
        cur_mod, cur_ord = mod, ordinal
        visited = {(cur_mod, cur_ord)}
        chain_target: Optional[str] = None
        for _ in range(MAX_FORWARD_HOPS):
            fwd = self._forwarders.get(cur_mod, {}).get(cur_ord)
            if fwd is None:
                break
            fmod, ford, fname = fwd
            if fname is not None:
                return OrdinalResolution(mod, ordinal, fname, f"forwarder:{cur_mod}", f"{fmod}.{fname}")
            if ford is None or (fmod, ford) in visited:
                break
            visited.add((fmod, ford))
            chain_target = f"{fmod}.@{ford}"
            hit = self._exports.get(fmod, {}).get(ford)
            if hit is not None:
                return OrdinalResolution(mod, ordinal, hit[0], f"forwarder->{hit[1]}", chain_target)
            if self.include_system_tables:
                sys_hit = OS2_SYSTEM_ORDINALS.get(fmod, {}).get(ford)
                if sys_hit is not None:
                    return OrdinalResolution(mod, ordinal, sys_hit[0], f"forwarder->{sys_hit[1]}", chain_target)
            cur_mod, cur_ord = fmod, ford

        # 3. Built-in verified OS/2 system ordinal table
        if self.include_system_tables:
            sys_hit = OS2_SYSTEM_ORDINALS.get(mod, {}).get(ordinal)
            if sys_hit is not None:
                return OrdinalResolution(mod, ordinal, sys_hit[0], sys_hit[1], chain_target)

        return OrdinalResolution(mod, ordinal, None, None, chain_target)


def resolve_lx_imports(
    image: LxImage,
    index: Optional[Os2ExportIndex] = None,
) -> dict:
    """Resolve LX ordinal imports using an Os2ExportIndex (defaults to verified OS/2 tables)."""
    resolver = index if index is not None else Os2ExportIndex(include_system_tables=True)
    rows = []
    resolved_unique = 0
    resolved_sites = 0
    total_ordinal_unique = 0
    total_ordinal_sites = 0
    for item in image.import_summary():
        row = dict(item)
        if item["kind"] == "ordinal" and item["ordinal"] is not None:
            total_ordinal_unique += 1
            total_ordinal_sites += item["site_count"]
            res = resolver.resolve(item["module"], item["ordinal"])
            row["resolved_name"] = res.name
            row["resolution_source"] = res.source
            row["forwarded_to"] = res.forwarded_to
            if res.name is not None:
                resolved_unique += 1
                resolved_sites += item["site_count"]
        else:
            row["resolved_name"] = item["name"]
            row["resolution_source"] = "import_by_name"
            row["forwarded_to"] = None
        rows.append(row)
    return {
        "source": image.source,
        "module_name": image.module_name,
        "total_ordinal_unique": total_ordinal_unique,
        "resolved_ordinal_unique": resolved_unique,
        "unresolved_ordinal_unique": total_ordinal_unique - resolved_unique,
        "total_ordinal_sites": total_ordinal_sites,
        "resolved_ordinal_sites": resolved_sites,
        "imports": rows,
    }
