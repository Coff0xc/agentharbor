#!/usr/bin/env python3
"""Extract an ELF vmlinux from a bzImage (gzip/xz/zstd/lzma)."""
import sys

def main():
    if len(sys.argv) != 3:
        print("usage: extract-vmlinux.py bzImage vmlinux", file=sys.stderr)
        return 2
    data = open(sys.argv[1], "rb").read()
    if data[:4] == b"\x7fELF":
        open(sys.argv[2], "wb").write(data)
        return 0
    decompressors = []
    try:
        import zlib
        decompressors.append(("gzip", b"\x1f\x8b", lambda b: zlib.decompress(b, 31)))
    except ImportError:
        pass
    try:
        import lzma
        decompressors.append(("xz", b"\xfd7zXZ\x00", lzma.decompress))
        decompressors.append(("lzma", b"\x5d\x00\x00", lzma.decompress))
    except ImportError:
        pass
    try:
        import zstandard
        decompressors.append(("zstd", b"\x28\xb5\x2f\xfd", zstandard.ZstdDecompressor().decompress))
    except ImportError:
        pass
    for name, magic, fn in decompressors:
        start = 0
        while True:
            i = data.find(magic, start)
            if i < 0:
                break
            try:
                out = fn(data[i:])
            except Exception:
                start = i + 1
                continue
            if out[:4] == b"\x7fELF":
                open(sys.argv[2], "wb").write(out)
                print("extracted", name, "at", i, "bytes", len(out))
                return 0
            start = i + 1
    print("cannot extract vmlinux", file=sys.stderr)
    return 1

if __name__ == "__main__":
    raise SystemExit(main())
