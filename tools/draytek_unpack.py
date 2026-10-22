#!/usr/bin/env python3
"""Unpack a DrayTek DrayOS (RTOS) firmware image, such as a Vigor 2862 .all/.rst.

Container layout, all big-endian:

    0x000              BIN header: u32be size of the BIN section, u8 version,
                       model string at +0x1A, version string at +0x20
    0x100              bootloader, u32be words, terminated by 0xA55AA55A
    after the marker   u32be compressed size, then the DrayTek-LZ4 RTOS kernel
    <BIN size>         WEB header: u32be section size, u32be data length,
                       then the DrayTek-LZ4 PFS archive holding the web UI

The image is compressed, not encrypted. Both .all and .rst end with a
"DrayTekImageMD5" tag covering every byte before it, which is checked on load.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import struct
import sys
import time

import dray_lz4

BOOT_MARKER = 0xA55AA55A
HEADER_SIZE = 0x100
MD5_TAG = b"DrayTekImageMD5\x00"
PFS_MAGICS = (b"PFS/1.0", b"DLM/1.0")


def u32be(data: bytes, offset: int) -> int:
    return struct.unpack_from(">I", data, offset)[0]


def verify_md5(data: bytes) -> bool | None:
    """Check the trailing MD5 tag. Returns None when the image has no tag."""
    tag = data.rfind(MD5_TAG)
    if tag < 0:
        print("[*] no DrayTekImageMD5 trailer, skipping check")
        return None

    start = tag + len(MD5_TAG)
    claimed = data[start:start + 32].decode("ascii", "replace")
    actual = hashlib.md5(data[:tag]).hexdigest()
    if claimed == actual:
        print("[+] image MD5 %s verified" % claimed)
        return True

    print("[!] image MD5 mismatch: image says %s, computed %s" % (claimed, actual))
    return False


def _progress(label):
    def report(blocks, consumed, total, produced):
        print("    %s: block %d, in 0x%X/0x%X, out %d bytes"
              % (label, blocks, consumed, total, produced), flush=True)
    return report


def unpack(path: str, outdir: str, quiet: bool = False) -> None:
    with open(path, "rb") as fh:
        data = fh.read()
    os.makedirs(outdir, exist_ok=True)
    print("[*] %s (%d bytes)" % (os.path.basename(path), len(data)))

    bin_size = u32be(data, 0)
    model = data[0x1A:0x20].split(b"\0")[0].decode("latin-1")
    version = data[0x20:0x40].split(b"\0")[0].decode("latin-1")
    print("[*] BIN header: size=0x%08X  ver=0x%02X  model=%r  version=%r"
          % (bin_size, data[4], model, version))
    verify_md5(data)

    _write(os.path.join(outdir, "header.bin"), data[:HEADER_SIZE])

    # Bootloader: 4-byte-aligned words from 0x100 up to the end marker.
    offset = HEADER_SIZE
    while offset + 4 <= len(data) and u32be(data, offset) != BOOT_MARKER:
        offset += 4
    if offset + 4 > len(data):
        sys.exit("[!] bootloader end marker A55AA55A not found -- not a DrayOS image?")
    print("[*] bootloader: 0x%X-0x%X (%d bytes), marker @ 0x%X"
          % (HEADER_SIZE, offset, offset - HEADER_SIZE, offset))
    _write(os.path.join(outdir, "bootloader.bin"), data[HEADER_SIZE:offset])

    # RTOS kernel: a u32be compressed size follows the marker word, then data.
    rtos_size = u32be(data, offset + 4)
    rtos_offset = offset + 8
    print("[*] RTOS: 0x%X compressed bytes @ 0x%X" % (rtos_size, rtos_offset))
    start = time.time()
    kernel, blocks = dray_lz4.decompress(
        data[rtos_offset:rtos_offset + rtos_size],
        None if quiet else _progress("RTOS"),
    )
    print("[+] RTOS decompressed: %d bytes from %d blocks (%.2fx, %.1fs)"
          % (len(kernel), blocks, len(kernel) / rtos_size, time.time() - start))
    _write(os.path.join(outdir, "rtos.bin"), kernel)

    # Web section.
    if bin_size + 8 >= len(data):
        print("[*] no WEB section")
        return

    web_size, web_len = u32be(data, bin_size), u32be(data, bin_size + 4)
    print("[*] WEB @ 0x%X: size=0x%X data=0x%X" % (bin_size, web_size, web_len))
    start = time.time()
    web, blocks = dray_lz4.decompress(
        data[bin_size + 8:bin_size + 8 + web_len],
        None if quiet else _progress("WEB"),
    )
    print("[+] WEB decompressed: %d bytes from %d blocks (%.1fs)"
          % (len(web), blocks, time.time() - start))
    _write(os.path.join(outdir, "web_pfs.bin"), web)
    extract_pfs(web, os.path.join(outdir, "www"))


def extract_pfs(archive: bytes, outdir: str) -> int:
    """Extract a PFS/1.0 archive.

    Layout: a 16-byte header with the file count at +14, then fixed-size nodes
    of a NUL-padded name plus u32le inode, offset and size, then every file
    body concatenated in node order. Names use a backslash separator.
    """
    if archive[:7] not in PFS_MAGICS:
        print("[!] unexpected fs magic %r, raw image kept" % archive[:7])
        return 0

    count = struct.unpack_from("<H", archive, 14)[0]

    # The name field is a fixed width the header does not record: measure it
    # from the first entry's NUL padding.
    name_len = archive.find(b"\0", 16) - 16
    while archive[16 + name_len] == 0:
        name_len += 1
    node_size = name_len + 12
    print("[*] PFS: %d files, name field %d bytes, node %d bytes"
          % (count, name_len, node_size))

    os.makedirs(outdir, exist_ok=True)
    root = os.path.abspath(outdir)
    position = 16 + node_size * count
    written = total = 0

    for index in range(count):
        node = archive[16 + index * node_size: 16 + (index + 1) * node_size]
        name = node[:name_len].split(b"\0")[0].replace(b"\\", b"/").decode("latin-1")
        _inode, _offset, size = struct.unpack("<III", node[name_len:])
        body = archive[position:position + size]
        position += size
        if not name:
            continue

        destination = os.path.abspath(os.path.join(root, name.lstrip("/")))
        if os.path.commonpath((root, destination)) != root:
            print("[!] skipping path traversal entry %r" % name)
            continue

        if body[:4] == dray_lz4.MAGIC:      # a nested compressed member
            try:
                body = dray_lz4.decompress(body)[0]
            except dray_lz4.Lz4Error as exc:
                print("[!] %s: nested decompress failed (%s)" % (name, exc))

        os.makedirs(os.path.dirname(destination), exist_ok=True)
        _write(destination, body)
        written += 1
        total += len(body)

    print("[+] extracted %d files (%d bytes) to %s" % (written, total, outdir))
    return written


def _write(path: str, data: bytes) -> None:
    with open(path, "wb") as fh:
        fh.write(data)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("firmware", help="path to a .all or .rst image")
    parser.add_argument("outdir", help="directory to write the unpacked image to")
    parser.add_argument("-q", "--quiet", action="store_true",
                        help="suppress per-block progress")
    args = parser.parse_args()
    unpack(args.firmware, args.outdir, args.quiet)


if __name__ == "__main__":
    main()
