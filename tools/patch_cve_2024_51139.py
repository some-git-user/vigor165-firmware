#!/usr/bin/env python3
"""Patch CVE-2024-51139 in a DrayTek Vigor165 DrayOS (RTOS) image.

CVE-2024-51139 is a heap overflow in the web management HTTP handler. The
handler reads an attacker-supplied ``Content-Length`` and bounds-checks it
with a *signed* compare before allocating a receive buffer:

    slt  $v0, $v0, $v1     ; signed: Content-Length < limit
    slti $v0, $v0, limit   ; signed: Content-Length < limit

A negative ``Content-Length`` (e.g. -1 = 0xFFFFFFFF) passes the signed
``< limit`` test, but the tiny/negative value yields a small allocation while
the subsequent ``recv`` loop writes the full declared body -> heap overflow.

The fix is to make every guard compare *unsigned*, so a negative value is a
huge unsigned number and is rejected:

    slt  -> sltu   (SPECIAL funct 0x2a -> 0x2b)
    slti -> sltiu  (opcode 0x0a -> 0x0b)

There are six such guards on the Content-Length value in the Vigor165
4.2.7_STD handler. Each is a single instruction; the patch flips the signed
compare to unsigned. Offsets are into the decompressed RTOS (rtos.bin), which
is what draytek_unpack.py produces.

This script is idempotent and refuses to run on bytes that do not match the
expected stock words, so it cannot silently corrupt an already-patched or
different-version image.
"""
from __future__ import annotations

import argparse
import struct
import sys

# (rtos_offset, stock_word, patched_word, description)
# Offsets are into the decompressed RTOS (rtos.bin). vaddr = 0x60024000 + 0x53e8 + off.
PATCHES = [
    (0x0A5D74, 0x284233E8, 0x2C4233E8, "Content-Length < 0x33e8   slti -> sltiu"),
    (0x0A6A10, 0x0043102A, 0x0043102B, "Content-Length < 0xf30001 slt  -> sltu  (fw-upgrade malloc)"),
    (0x0A6B00, 0x284223E8, 0x2C4223E8, "Content-Length < 0x23e8   slti -> sltiu"),
    (0x0AEDC8, 0x0271102A, 0x0271102B, "Content-Length < 0xfefc   slt  -> sltu"),
    (0x0B9494, 0x2A2209C4, 0x2E2209C4, "Content-Length < 0x9c4    slti -> sltiu"),
    (0x0DF438, 0x2A2205B4, 0x2E2205B4, "Content-Length < 0x5b4    slti -> sltiu"),
]


def patch(rtos: bytes) -> bytes:
    out = bytearray(rtos)
    for off, stock, fixed, desc in PATCHES:
        cur = struct.unpack_from(">I", out, off)[0]
        if cur == fixed:
            print("  [skip] 0x%06X already patched  (%s)" % (off, desc))
            continue
        if cur != stock:
            sys.exit(
                "[!] 0x%06X expected stock 0x%08X or patched 0x%08X, found 0x%08X.\n"
                "    This is not the expected Vigor165 4.2.7_STD RTOS -- refusing to patch.\n"
                "    (%s)" % (off, stock, fixed, cur, desc)
            )
        struct.pack_into(">I", out, off, fixed)
        print("  [patch] 0x%06X 0x%08X -> 0x%08X  (%s)" % (off, stock, fixed, desc))
    return bytes(out)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("rtos", help="decompressed rtos.bin from draytek_unpack.py")
    ap.add_argument("out", help="path to write the patched rtos.bin")
    args = ap.parse_args()

    with open(args.rtos, "rb") as fh:
        data = fh.read()
    print("[*] patching %s (%d bytes)" % (args.rtos, len(data)))
    patched = patch(data)
    with open(args.out, "wb") as fh:
        fh.write(patched)
    print("[+] wrote %s" % args.out)
    print("    next: draytek_repack.py header.bin bootloader.bin %s web_pfs.bin out.all" % args.out)


if __name__ == "__main__":
    main()
