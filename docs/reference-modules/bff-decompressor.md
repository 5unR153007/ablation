# BFFDecompressor

## Why this exists

`modules/bff_decompressor.py` provides a single pure-stdlib entry point for detecting and unpacking IBM AIX Backup File Format (`.bff`) packages without external OS utilities (`restore(8)` or `uncompress(1)`):

1. **Structural AIX `dumprestor.h` BFF archives (`60011` unpacked and `60012` Huffman):** Delegates directly to `ablation.aix.bff` (`FS_VOLUME`, `FS_NAME`, `FS_NAME_X` with 8-byte-aligned ACL/PCL security trailers, `FS_END` type `7`, and Unix `pack(1)` right-leaf canonical Huffman decoding). Verified across `113 / 113` VIOS `.bff` packages (`3,414` members including `1,576` Huffman-packed `60012` files).
2. **Unix `compress(1)` LZW-wrapped (`0x1f 0x9d`) BFF streams:** Delegates directly to pure-stdlib `ablation.dynix.lzw.decompress_z` with bounded output limits instead of shelling out to `uncompress`.
3. **Legacy plain type-`0x09` BFF streams:** Delegates to `ablation.core.bff_extractor.iter_entries`.

## Format notes

| Format | Identifier | Handled by |
|---|---|---|
| Structural AIX BFF (unpacked) | `dumprestor.h` signature `60011` (`0xEA6B`) | `ablation.aix.bff` (pure Python stdlib) |
| Structural AIX BFF (Huffman) | `dumprestor.h` `PACKED_MAGIC 60012` (`0xEA6C`) | `ablation.aix.bff` right-leaf canonical Huffman |
| Unix `compress(1)` LZW stream | `0x1f 0x9d` | `ablation.dynix.lzw.decompress_z` (pure Python stdlib) |
| Legacy plain BFF | `0x09 0x00` | `ablation.core.bff_extractor.iter_entries` |

## Usage

```python
from modules.bff_decompressor import BFFDecompressor, BFFCompressedError, detect

with open("package.bff", "rb") as f:
    data = f.read()
print(detect(data))  # 'plain', 'huffman', 'lzw', 'gzip-variant', 'not-bff', 'unknown'

entries = BFFDecompressor.open("package.bff")
for entry in entries:
    print(entry.rel_path, len(entry.data))
```

## Key API

| Symbol | Description |
|---|---|
| `detect(data)` | Returns format string (`'plain'`, `'huffman'`, `'lzw'`, `'gzip-variant'`, `'not-bff'`, `'unknown'`) |
| `BFFDecompressor(path)` | Constructor |
| `BFFDecompressor.open(path)` | Class method; returns `list[BffEntry]` via pure-stdlib decoders |
| `BFFDecompressor.from_context(ctx)` | Construct from `BinaryContext` |
| `BFFDecompressor.entries()` | Instance method; delegates to `open()` |
| `BFFCompressedError` | Raised when an archive uses an unsupported compression variant or fails validation |

## Limits

| Constant | Value | Applied to |
|---|---|---|
| `_MAX_BFF_BYTES` | 256 MB | File size and cumulative decompressed output cap in `BFFDecompressor.open()` |

## See also

- [Tandem, ROM, AIX BFF, XAR, and z/OS Linker Reference](tandem-rom-aix-xar-linker.md)
- [AIX Plain BFF Extraction](aix-plain-bff-extraction.md)
- [BinaryContext](binary-context.md)
