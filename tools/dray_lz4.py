"""DrayTek's chunked LZ4 container, and a dependency-free LZ4 block decoder.

DrayOS firmware sections are stored as

    aa 1d 7f 50                  magic, little-endian 0x507F1DAA
    repeated to the end of the section:
        u32le block_length       bit 0x90000000 marks a stored block
        LZ4 block                raw block format, <= 64 KiB decompressed

The blocks are stock LZ4; only the chunking wrapper is proprietary. Nothing
here is encrypted, and no key is involved.

The decoder is pure Python on purpose: the ``lz4`` package is a compiled
extension whose wheels lag new CPython releases, and firmware work should not
stall on a toolchain.
"""

from __future__ import annotations

import struct

MAGIC = b"\xaa\x1d\x7f\x50"
MAX_BLOCK = 0x10000
STORED_FLAG = 0x90000000
MIN_MATCH = 4
_EXTEND = 0xFF


class Lz4Error(Exception):
    """Raised when a block or container is malformed."""


def _read_extended_length(src: bytes, ip: int, length: int) -> tuple[int, int]:
    """Consume a 255-chained length extension, returning (length, new ip)."""
    n = len(src)
    while True:
        if ip >= n:
            raise Lz4Error("truncated length extension at offset %d" % ip)
        b = src[ip]
        ip += 1
        length += b
        if b != _EXTEND:
            return length, ip


def lz4_block(src: bytes, expected_size: int | None = None) -> bytes:
    """Decompress a raw LZ4 block: no frame header, no stored size.

    ``expected_size`` is optional; when supplied it is enforced, which catches
    silent corruption that would otherwise surface much later.
    """
    n = len(src)
    if n == 0:
        return b""

    out = bytearray()
    ip = 0

    while ip < n:
        token = src[ip]
        ip += 1

        literal_length = token >> 4
        if literal_length == 15:
            literal_length, ip = _read_extended_length(src, ip, literal_length)
        if literal_length:
            if ip + literal_length > n:
                raise Lz4Error("literal run of %d overruns input at offset %d"
                               % (literal_length, ip))
            out += src[ip:ip + literal_length]
            ip += literal_length

        # The final sequence carries literals only and stops here.
        if ip == n:
            break
        if ip + 2 > n:
            raise Lz4Error("truncated match offset at offset %d" % ip)

        offset = src[ip] | (src[ip + 1] << 8)
        ip += 2
        if offset == 0:
            raise Lz4Error("zero match offset at offset %d" % (ip - 2))
        if offset > len(out):
            raise Lz4Error("match offset %d reaches before the start of %d decoded bytes"
                           % (offset, len(out)))

        match_length = token & 0x0F
        if match_length == 15:
            match_length, ip = _read_extended_length(src, ip, match_length)
        match_length += MIN_MATCH

        start = len(out) - offset
        if offset >= match_length:
            out += out[start:start + match_length]
        else:
            # Overlapping copies are LZ4's run-length encoding: the bytes must
            # be produced one at a time, as they become available.
            for i in range(start, start + match_length):
                out.append(out[i])

    if expected_size is not None and len(out) != expected_size:
        raise Lz4Error("decompressed %d bytes, expected %d" % (len(out), expected_size))

    return bytes(out)


def decompress(data: bytes, progress=None) -> tuple[bytes, int]:
    """Decompress a whole DrayTek-LZ4 section.

    Returns ``(decompressed, block_count)``. ``progress``, if given, is called
    as ``progress(blocks, consumed, total, produced)`` every 50 blocks.
    """
    if data[:4] != MAGIC:
        raise Lz4Error("bad container magic %s, expected %s"
                       % (data[:4].hex(), MAGIC.hex()))

    offset, chunks, blocks = 4, [], 0
    while offset + 4 <= len(data):
        size = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        if size == 0:
            break

        if size & STORED_FLAG:
            size &= ~STORED_FLAG
            chunks.append(data[offset:offset + size])
        else:
            if size > 2 * MAX_BLOCK:
                raise Lz4Error("implausible block size 0x%X at offset 0x%X"
                               % (size, offset - 4))
            chunks.append(lz4_block(data[offset:offset + size]))

        offset += size
        blocks += 1
        if progress and blocks % 50 == 0:
            progress(blocks, offset, len(data), sum(len(c) for c in chunks))

    return b"".join(chunks), blocks
