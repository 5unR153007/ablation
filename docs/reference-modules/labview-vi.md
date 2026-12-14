# National Instruments LabVIEW RSRC and PE Analyzer

`LabViewAnalyzer` and `parse_rsrc_container` inspect National Instruments LabVIEW `.vi`, `.ctl`, `.llb`, `.lvproj`, `.ini`, `.aliases`, and standalone Windows PE LabVIEW executables using only the Python standard library.

---

## Why analyze LabVIEW VIs and runtime executables?

Laboratory, accelerator, and industrial control benches frequently run supervisory user interfaces built in National Instruments LabVIEW. Instead of text source files, a LabVIEW program stores its front-panel controls, graphical G block diagram, default wire buffers, subVI linker table, and compiled machine code inside a big-endian `RSRC` resource fork container.

When packaged with LabVIEW Application Builder into a standalone Windows `.exe`, the runtime stub embeds an `LVAR` library container inside the PE `.rsrc` section or appended overlay, typically stripping the graphical block-diagram heaps while retaining compiled `VICD` machine code and `DFDS` default protocol arrays.

`LabViewAnalyzer` decodes both source VIs and compiled PE executables in memory so control telegrams, PLC target addresses, and subVI graphs can be verified directly against PLC project archives.

---

## Format overview

### Big-endian `RSRC` directory

A LabVIEW resource file begins with a 32-byte big-endian header:

- Magic bytes `RSRC\r\n\x00\x03` (`52 53 52 43 0D 0A 00 03`).
- Four-character file type such as `LVIN` for VIs and controls or `LVAR` for library archives, followed by creator `LBVW`.
- Resource map offset, resource map byte size, data section offset, and data section byte size.

Inside the resource map, `type_list_offset` at `+0x2C` and `name_list_offset` at `+0x30` index 12-byte type headers and 20-byte resource reference entries. Key resource tags include:

- `vers` and `LVSR` for the LabVIEW release version.
- `BDHb`, `BDHP`, and `BDHc` for block-diagram heaps.
- `FPHb`, `FPHP`, and `FPHc` for front-panel heaps.
- `DFDS` and `DTHP` for default data space and data type heaps, where constant protocol byte arrays reside.
- `VICD` for compiled native machine code.
- `LIvi` and `DLLP` for subVI and shared-library dependencies.
- `BDPW` for the 48-byte block-diagram password digest record, where leading bytes equal to `MD5("")` (`d41d8cd98f00b204e9800998ecf8427e`) indicate an unlocked VI with no password set.
- `UCRF` inside `LVAR` archives for named embedded VIs and `.lvlib` manifests.

### Bounded zlib decompression and protocol recovery

Heap blocks such as `BDHb`, `FPHb`, `DFDS`, and `VICD` store a four-byte uncompressed byte count followed by a `zlib` stream. `parse_rsrc_container` expands these blocks with an explicit 64 MiB output ceiling and scans recovered data heaps for RFC 1006 TPKT headers on TCP port 102, COTP Connection Request TSAP parameters, Siemens `S5` `FETCH` and `WRITE` data-block telegrams, and `S7comm` PDUs.

---

## Usage

### Python API

```python
from ablation.parsers.labview_vi import LabViewAnalyzer

report = LabViewAnalyzer.from_zip('/path/to/control_archive.zip')
print(report.summary())

data = report.to_dict()
for frame in data['protocol_frames']:
    print(frame['vi'], frame['protocol'], frame.get('target'))
```

### CLI

```bash
ablation labview /path/to/Open_RFC1006.vi
ablation labview /path/to/ISCOOL.exe --json
ablation labview /path/to/control_archive.zip --json labview_report.json
```

---

## Privacy and safety boundaries

- Engineer attributions in `STRG` VI documentation blocks are structurally redacted by default (`redact_names=True`).
- `BDPW` inspection checks only whether the stored 16-byte hash differs from the empty-string MD5 digest. The analyzer does not attempt password recovery or modify `BDPW` records.
- Decompression uses `zlib.decompressobj` with hard byte limits and never executes embedded `VICD` machine code or PE sections.
