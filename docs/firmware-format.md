# DrayTek DrayOS (RTOS) firmware container format

Applies to DrayTek Vigor `.all` / `.rst` images that carry the DrayOS RTOS
kernel (e.g. Vigor165 `4.2.7_STD`). All multi-byte integers are **big-endian**
unless noted.

## Top-level layout

```
0x0000  BIN header            256 bytes (0x100)
0x0100  bootloader            raw u32be words, terminated by 0xA55AA55A
        +0x00000004           u32be  RTOS compressed size
        +0x00000004+N         DrayTek-LZ4 RTOS stream
  ...
BIN size  WEB header          u32be section size, u32be data length
        +8                    DrayTek-LZ4 PFS archive (web UI)
  ...
tail      "DrayTekImageMD5\0" + 32 ASCII hex = md5(all bytes before the tag)
```

## BIN header (0x000 – 0x0FF)

| Offset | Size | Meaning |
|--------|------|---------|
| 0x00 | u32be | **BIN section size** — byte offset where the WEB section starts. Also part of the RTOS checksum range. |
| 0x04 | u8 | image version byte |
| 0x1A | 6 | model string, e.g. `"v165"` (NUL-padded) |
| 0x20 | 0x20 | firmware version string, e.g. `"4.2.7_STD"` |
| 0x40 | 0x20 | secondary version string |
| 0x60 | — | SoC / platform string (Vigor165: Lantiq/Intel GRX, `"20967_80V421_165166_423FW"`) |
| 0x90 | — | modem version codes |

## Bootloader (0x100 …)

Raw MIPS words. The end is marked by the sentinel word **`0xA55AA55A`**. The
RTOS compressed-size u32be follows immediately after the marker; the DrayTek-LZ4
RTOS stream follows that.

## Section checksum (one's complement)

Each section (RTOS and WEB) carries a trailing checksum word computed by the
device routine `FUN_60147824`:

```
cksum = ~(sum of big-endian u32 words over the COMPRESSED section bytes)
```

The checksum word is stored at the **end** of the section, and the sum is taken
over the range **including** the checksum word's own position, so:

```
sum(words over [start .. end_incl_cksum]) == 0xFFFFFFFF
```

Equivalently: `stored == ~sum(data_words)`. The RTOS checksum covers
`[0 .. bin_size)` with the word at `bin_size-4`; the WEB checksum covers the
WEB section similarly. Zero-padding words are inserted before the checksum so
the section length stays 4-byte aligned (padding contributes 0 to the sum).

## DrayTek-LZ4 container

Each compressed section is:

```
aa 1d 7f 50          magic (LE u32 0x507F1DAA)
repeat to end of section:
    u32le block_len  bit 0x90000000 set => block is STORED (not compressed)
    LZ4 block        stock raw LZ4 block format, <= 64 KiB decompressed
```

Only the chunking wrapper is proprietary; the blocks are standard LZ4. Nothing
is encrypted and no key is involved. `dray_lz4.py` decodes this with no
third-party dependency.

## WEB section / PFS archive

The WEB section decompresses to a **PFS/1.0** (or `DLM/1.0`) archive holding the
web UI:

```
0x00  16-byte header; file count at +14 (u16le)
      fixed-size directory nodes: NUL-padded name + u32le inode + u32le offset + u32le size
      file bodies concatenated in node order
```

The name-field width is not recorded in the header; it is measured from the
first entry's NUL padding. Names use a backslash separator. Some members are
themselves DrayTek-LZ4 compressed and are decompressed recursively on extract.
The web UI lives under `www/V2000/` (HTML/JS/SHT pages plus zero-byte `.cgi`
stubs — the real CGI logic is compiled into the RTOS, not shipped as files).

## Image MD5 trailer

The whole image ends with `DrayTekImageMD5\0` followed by 32 ASCII hex chars:
`md5(all bytes before the tag)`. This is the integrity check the device runs on
load; `draytek_repack.py` recomputes it.
