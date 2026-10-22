#!/usr/bin/env python3
"""Repack a DrayTek DrayOS (RTOS) firmware image (.all/.rst).

Rebuilds the container produced by draytek_unpack.py:

    0x000  BIN header (256B): u32be BIN-section size, u8 ver, model @0x1A, ver @0x20
    0x100  bootloader raw words, terminated by u32be 0xA55AA55A
    +4     u32be RTOS compressed size, then DrayTek-LZ4 RTOS stream
    <BIN>  WEB header: u32be section size, u32be data length, DrayTek-LZ4 PFS
    tail   "DrayTekImageMD5\0" + 32 hex chars = md5(all bytes before the tag)

The device only verifies the trailing MD5 (recomputed here) and then
decompresses each block independently, so we emit standalone LZ4 blocks
(64 KiB decompressed chunks). Byte-identity with the vendor image is not
expected (different compressor), but the decompressed payload is identical.
"""
from __future__ import annotations
import hashlib
import struct
import sys
import zlib

import dray_lz4

try:
    import lz4.block as lz4b
except ImportError:
    sys.exit("python-lz4 required: pip install lz4")

BOOT_MARKER = 0xA55AA55A
HEADER_SIZE = 0x100
MD5_TAG = b"DrayTekImageMD5\x00"
MAX_BLOCK = 0x10000


def u32be(v: int) -> bytes:
    return struct.pack(">I", v)


def u32le(v: int) -> bytes:
    return struct.pack("<I", v)


def compress_section(raw: bytes, block: int = MAX_BLOCK) -> bytes:
    """Wrap raw bytes in a DrayTek-LZ4 container of independent LZ4 blocks."""
    out = bytearray(dray_lz4.MAGIC)
    for i in range(0, len(raw), block):
        chunk = raw[i:i + block]
        # high_compression level 9 reproduces the vendor's compression ratio
        # (vendor sits between hc8 and hc9); total lands ~2 KB UNDER stock, so
        # there is no size-gate risk. store_size=False -> raw LZ4 block.
        c = lz4b.compress(chunk, mode="high_compression", compression=9,
                          store_size=False)
        out += u32le(len(c))
        out += c
    return bytes(out)  # vendor emits no terminating zero block


def ones_complement(data: bytes) -> int:
    """~(sum of big-endian 32-bit words), the DrayOS section checksum.

    Matches FUN_60147824: sum ceil(len/4) BE words then bitwise-NOT. The stored
    word is placed so that summing the whole section INCLUDING the checksum word
    yields 0xFFFFFFFF (equivalently ~sum_of_data == stored).
    """
    s = 0
    for i in range(0, len(data) - 3, 4):
        s = (s + struct.unpack_from(">I", data, i)[0]) & 0xFFFFFFFF
    return (~s) & 0xFFFFFFFF


def repack(header: bytes, bootloader: bytes, rtos: bytes, web_pfs: bytes,
           out_path: str) -> None:
    # bootloader already excludes the marker; append marker word.
    rtos_stream = compress_section(rtos)
    web_stream = compress_section(web_pfs)

    # BIN section = header + bootloader + marker + u32be rtos_size + rtos_stream.
    # The RTOS checksum covers [0 .. bin_size) and is stored at bin_size-4, so
    # bin_size itself (offset 0) is part of the checksummed range.
    bin_body = bytearray()
    bin_body += bootloader
    bin_body += u32be(BOOT_MARKER)
    bin_body += u32be(len(rtos_stream))
    bin_body += rtos_stream
    # provisional body up to (but not including) the rtos checksum word.
    pre = bytearray(header[:4]) + bytearray(header[4:HEADER_SIZE]) + bin_body
    # Zero-pad so the checksum word lands on a 4-byte boundary and bin_size is
    # 4-aligned (the device reads size/4 words; padding words are 0 so the
    # checksum is unaffected). Matches the vendor's 000000 gap before a6d46cf3.
    while (len(pre) + 4) % 4:
        pre += b"\x00"
    bin_size = len(pre) + 4          # +4 for the checksum word at bin_size-4
    pre[:4] = u32be(bin_size)
    rtos_ck = u32be(ones_complement(bytes(pre)))

    # WEB header: u32be section_size, u32be data_len, then stream + pad + web_ck.
    # web_size = 8 (hdr) + web_len + pad + 4 (trailing checksum); data_len = web_len.
    web_body = bytearray(web_stream)
    while (8 + len(web_body) + 4) % 4:
        web_body += b"\x00"
    web_hdr = u32be(8 + len(web_body) + 4) + u32be(len(web_stream))
    web_pre = bytearray(web_hdr) + web_body
    web_ck = u32be(ones_complement(bytes(web_pre)))

    body = bytearray()
    body += pre
    body += rtos_ck
    body += web_pre
    body += web_ck

    md5 = hashlib.md5(bytes(body)).hexdigest().encode("ascii")
    body += MD5_TAG + md5

    with open(out_path, "wb") as fh:
        fh.write(body)
    print("[+] wrote %s (%d bytes)" % (out_path, len(body)))
    print("    bin_size=0x%X rtos_stream=0x%X web_stream=0x%X md5=%s"
          % (bin_size, len(rtos_stream), len(web_stream), md5.decode()))


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("header")
    ap.add_argument("bootloader")
    ap.add_argument("rtos")
    ap.add_argument("web_pfs")
    ap.add_argument("out")
    a = ap.parse_args()
    rd = lambda p: open(p, "rb").read()
    repack(rd(a.header), rd(a.bootloader), rd(a.rtos), rd(a.web_pfs), a.out)
