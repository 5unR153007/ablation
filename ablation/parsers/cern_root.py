"""Pure-stdlib static parser for CERN ROOT TFile (.root) binary data containers.

Decodes ROOT v5/v6 TFile headers (32-bit & 64-bit offsets), UUIDs, packed ROOT
timestamps, TKey record chains (including nested TDirectory objects), and verifies
ZL (zlib) / XZ / LZ4 compressed object payload headers with zero external dependencies
and zero code execution.
"""
from __future__ import annotations

import hashlib
import struct
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

ROOT_MAGIC = b"root"


class CernRootError(ValueError):
    """Raised on malformed CERN ROOT TFile structures."""


@dataclass(frozen=True)
class RootKey:
    offset: int
    nbytes: int
    version: int
    objlen: int
    datime_raw: int
    datime_iso: str
    keylen: int
    cycle: int
    seek_key: int
    seek_pdir: int
    class_name: str
    name: str
    title: str
    compressed: bool
    comp_algo: str = ""
    zlib_verified: Optional[bool] = None

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {
            "offset": self.offset,
            "nbytes": self.nbytes,
            "version": self.version,
            "objlen": self.objlen,
            "datime": self.datime_iso,
            "keylen": self.keylen,
            "cycle": self.cycle,
            "class_name": self.class_name,
            "name": self.name,
            "title": self.title,
            "compressed": self.compressed,
        }
        if self.comp_algo:
            d["comp_algo"] = self.comp_algo
        if self.zlib_verified is not None:
            d["zlib_verified"] = self.zlib_verified
        return d


def decode_root_datime(raw: int) -> str:
    year = ((raw >> 26) & 0x3F) + 1995
    month = (raw >> 22) & 0x0F
    day = (raw >> 17) & 0x1F
    hour = (raw >> 12) & 0x1F
    minute = (raw >> 6) & 0x3F
    sec = raw & 0x3F
    return f"{year:04d}-{month:02d}-{day:02d}T{hour:02d}:{minute:02d}:{sec:02d}"


def _read_tstring(buf: bytes, off: int, end: int) -> Tuple[str, int]:
    if off >= end:
        return "", off
    slen = buf[off]
    off += 1
    if slen == 255:
        if off + 4 > end:
            return "", end
        slen = struct.unpack_from(">I", buf, off)[0]
        off += 4
    if off + slen > end:
        slen = max(0, end - off)
    txt = buf[off : off + slen].decode("latin-1", "replace")
    return txt, off + slen


def _verify_root_compression(payload: bytes, expected_objlen: int) -> Tuple[str, Optional[bool]]:
    if len(payload) < 9:
        return "", None
    hdr = payload[:2]
    if hdr == b"ZL":
        try:
            # ROOT compression block: 2B algo + 1B method + 3B csize + 3B usize + stream
            pos = 0
            out_len = 0
            while pos + 9 <= len(payload) and payload[pos : pos + 2] == b"ZL":
                csize = payload[pos + 3] | (payload[pos + 4] << 8) | (payload[pos + 5] << 16)
                usize = payload[pos + 6] | (payload[pos + 7] << 8) | (payload[pos + 8] << 16)
                stream = payload[pos + 9 : pos + 9 + csize]
                decomp = zlib.decompress(stream)
                if len(decomp) != usize:
                    return "ZL", False
                out_len += len(decomp)
                pos += 9 + csize
            return "ZL", (out_len == expected_objlen)
        except Exception:
            return "ZL", False
    if hdr in (b"XZ", b"L4", b"ZS"):
        return hdr.decode("ascii"), None
    return "", None


def parse_root_bytes(data: bytes, source: str = "<memory>", max_keys: int = 10_000) -> Dict[str, Any]:
    if len(data) < 64 or data[:4] != ROOT_MAGIC:
        raise CernRootError(f"Not a CERN ROOT TFile (magic={data[:4]!r})")
    version, fbegin = struct.unpack_from(">II", data, 4)
    is_64 = version >= 1_000_000
    pos = 12
    if is_64:
        fend, fseek_free = struct.unpack_from(">QQ", data, pos)
        pos += 16
    else:
        fend, fseek_free = struct.unpack_from(">II", data, pos)
        pos += 8
    fnbytes_free, nfree, fnbytes_name = struct.unpack_from(">III", data, pos)
    pos += 12
    funits, fcompress = struct.unpack_from(">BI", data, pos)
    pos += 5
    if is_64:
        fseek_info = struct.unpack_from(">Q", data, pos)[0]
        pos += 8
    else:
        fseek_info = struct.unpack_from(">I", data, pos)[0]
        pos += 4
    fnbytes_info = struct.unpack_from(">I", data, pos)[0]
    pos += 4
    uuid_hex = data[pos : pos + 18].hex() if pos + 18 <= len(data) else ""

    # Walk sequential TKey records from fBEGIN to min(fEND, len(data))
    limit = min(fend, len(data))
    cur = fbegin
    keys: List[RootKey] = []
    class_counts: Dict[str, int] = {}
    deleted_gaps = 0
    zlib_ok = 0
    zlib_fail = 0

    while cur + 18 <= limit and len(keys) < max_keys:
        nbytes = struct.unpack_from(">i", data, cur)[0]
        if nbytes == 0:
            break
        if nbytes < 0:
            deleted_gaps += 1
            cur += abs(nbytes)
            continue
        if cur + nbytes > len(data):
            break
        kver, objlen, datime, keylen, cycle = struct.unpack_from(">hIIHH", data, cur + 4)
        kpos = cur + 18
        if kver > 1000:
            seek_key, seek_pdir = struct.unpack_from(">QQ", data, kpos)
            kpos += 16
        else:
            seek_key, seek_pdir = struct.unpack_from(">II", data, kpos)
            kpos += 8
        kend = min(cur + keylen, cur + nbytes)
        cls_name, kpos = _read_tstring(data, kpos, kend)
        name, kpos = _read_tstring(data, kpos, kend)
        title, kpos = _read_tstring(data, kpos, kend)

        payload = data[cur + keylen : cur + nbytes]
        compressed = objlen > len(payload)
        algo = ""
        zver: Optional[bool] = None
        if compressed and len(payload) >= 9:
            algo, zver = _verify_root_compression(payload, objlen)
            if zver is True:
                zlib_ok += 1
            elif zver is False:
                zlib_fail += 1

        rk = RootKey(
            offset=cur,
            nbytes=nbytes,
            version=kver,
            objlen=objlen,
            datime_raw=datime,
            datime_iso=decode_root_datime(datime),
            keylen=keylen,
            cycle=cycle,
            seek_key=seek_key,
            seek_pdir=seek_pdir,
            class_name=cls_name,
            name=name,
            title=title,
            compressed=compressed,
            comp_algo=algo,
            zlib_verified=zver,
        )
        keys.append(rk)
        class_counts[cls_name] = class_counts.get(cls_name, 0) + 1
        cur += nbytes

    major = (version % 1_000_000) // 10000
    minor = ((version % 1_000_000) % 10000) // 100
    patch = version % 100
    return {
        "source": source,
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "version_raw": version,
        "version_str": f"{major}.{minor:02d}/{patch:02d}",
        "is_64bit": is_64,
        "fBEGIN": fbegin,
        "fEND": fend,
        "fSeekFree": fseek_free,
        "fSeekInfo": fseek_info,
        "fNbytesInfo": fnbytes_info,
        "fCompress": fcompress,
        "fUnits": funits,
        "uuid_hex": uuid_hex,
        "key_count": len(keys),
        "deleted_gaps": deleted_gaps,
        "zlib_verified_ok": zlib_ok,
        "zlib_verified_fail": zlib_fail,
        "class_counts": dict(sorted(class_counts.items())),
        "keys": [k.to_dict() for k in keys],
    }


def parse_root_file(path: Union[str, Path]) -> Dict[str, Any]:
    p = Path(path)
    return parse_root_bytes(p.read_bytes(), source=str(p))


def main_root(argv: Optional[Sequence[str]] = None) -> int:
    import argparse
    import json

    ap = argparse.ArgumentParser(prog="ablation root", description="Pure-stdlib CERN ROOT TFile (.root) parser")
    ap.add_argument("path", help="Path to .root file")
    ap.add_argument("--summary-only", action="store_true", help="Omit individual TKey list")
    args = ap.parse_args(list(argv) if argv is not None else None)
    res = parse_root_file(args.path)
    if args.summary_only:
        res.pop("keys", None)
    print(json.dumps(res, indent=2))
    return 0
