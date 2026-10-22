# Vigor165 Firmware Tools

Unpack, patch, and repack DrayTek **DrayOS** (RTOS) firmware images (`.all` /
`.rst`), plus a surgical patch for **CVE-2024-51139** on the DrayTek Vigor165.

DrayOS firmware is **compressed, not encrypted**. These tools round-trip the
container: decompress, modify the RTOS, recompress, and recompute the
checksums the device verifies on load.

> ⚠️ **Risk.** Flashing a hand-repacked image can brick your router. Keep the
> stock `.all` for rollback, never power-cycle mid-update, and only flash images
> you have verified. You are responsible for what you flash.

## Layout

```
tools/
  dray_lz4.py              DrayTek-LZ4 container + pure-Python LZ4 block decoder
  draytek_unpack.py        .all/.rst -> header.bin, bootloader.bin, rtos.bin, web_pfs.bin, www/
  draytek_repack.py        header.bin + bootloader.bin + rtos.bin + web_pfs.bin -> .all
  patch_cve_2024_51139.py  flip 6 signed Content-Length guards to unsigned in rtos.bin
docs/
  firmware-format.md       byte-level container layout
  cve-2024-51139.md        the vulnerability, the fix, and how it was verified
```

## Requirements

```
pip install lz4
```

`dray_lz4.py` decodes with **no** third-party dependency (pure Python). The
`lz4` package is only needed to *compress* on repack.

## Workflow

```bash
# 1. Unpack the stock image
python3 tools/draytek_unpack.py Vigor165_v4.2.7_STD.all out/
#    -> out/header.bin out/bootloader.bin out/rtos.bin out/web_pfs.bin out/www/

# 2. Patch the CVE in the decompressed RTOS
python3 tools/patch_cve_2024_51139.py out/rtos.bin out/rtos_patched.bin

# 3. Repack into a flashable image
python3 tools/draytek_repack.py out/header.bin out/bootloader.bin \
        out/rtos_patched.bin out/web_pfs.bin v165_427_STD_patched.all
```

The web UI's firmware-upgrade page enforces a **filename gate**: the file must
start with `v165` and end in `.all`/`.rst` (case-insensitive), and must not
contain `bt`. Name the output accordingly (e.g. `v165_427_STD_patched.all`).

## Byte-identity note

Repacking is **functionally** faithful but **not byte-identical** to the vendor
image: LZ4 output is not reproducible across compressor versions. The device
verifies only the trailing `DrayTekImageMD5` and the per-section one's-complement
checksums (both recomputed here), then decompresses each block independently —
so a rebuilt image with an unmodified payload loads and runs identically. The
recompressed RTOS lands slightly *under* stock size, so there is no size-gate
risk.

## Verification performed (Vigor165 4.2.7_STD)

- All 6 CVE guard offsets confirmed against the real `rtos.bin` bytes.
- Patched image flashed and confirmed live: a bumped version string appears on
  the System Status page, proving the device runs the repacked RTOS.
- The signed→unsigned guard change was additionally confirmed by executing the
  real firmware bytes under MIPS emulation (see `docs/cve-2024-51139.md`).
