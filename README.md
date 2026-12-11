# qnx-ifs-lens

Inspect and validate **QNX 8.0** system images (IFS) and `mkifs` buildfiles —
on a Linux host, with no QNX SDK and no target hardware required.

`qnx-ifs-lens` parses the image filesystem format `mkifs` produces — the
startup header, the `imagefs` header, and the directory entry chain — and
checks the image for the mistakes that most often break a boot: a missing
kernel or boot script, a broken symlink, a bad trailer checksum, an
oversized image, and more. It is the `dumpifs` you wish you had *before*
flashing the board.

Built for the **QNX Global Hackathon 2026** (Developer Tooling & Host Tools
category). See [qnx.devpost.com](https://qnx.devpost.com/).

## Why

Building a QNX image is easy; knowing whether it will boot is not. `mkifs`
happily produces an image that is missing `procnto`, points its boot script
at a driver that is not in the image, or carries a corrupt trailer — and the
first sign of trouble is a silent board. `qnx-ifs-lens` catches those
failures on the host, in milliseconds, with stable finding codes you can
gate a CI pipeline on.

## Install

Requires Python 3.9+ and nothing else — the tool is pure standard library.

```sh
git clone https://github.com/Poetra93/qnx-ifs-lens.git
cd qnx-ifs-lens
pip install .
# or run it without installing:
python -m ifs_lens.cli --help
```

## Usage

```sh
# List the contents, dumpifs style
ifs-lens list ifs-rpi4.bin

# Header summary: addresses, sizes, compression, checksums
ifs-lens info ifs-rpi4.bin

# Run the boot checks (exit code 1 when errors are found)
ifs-lens validate ifs-rpi4.bin
ifs-lens validate ifs-rpi4.bin --format json

# Full boot report: findings plus contents (text, markdown, or JSON)
ifs-lens report ifs-rpi4.bin --format markdown

# Extract one file out of the image
ifs-lens extract ifs-rpi4.bin proc/boot/.script --out script.txt

# Validate a buildfile before running mkifs
ifs-lens check-buildfile rpi4.build
```

### Example

```sh
$ ifs-lens validate examples/sample.ifs
INFO [V-INFO-LAYOUT]: bootable image, little-endian, mountpoint '/', 11 entries, image size 10836 bytes (10.6 KiB)
INFO [V-INFO-STARTUP]: startup header at 0x0: machine 0 (none), image_paddr 0x00080000, ram_paddr 0x00080000, compression none, stored 11100 bytes, uncompressed filesystem 10836 bytes
INFO [V-INFO-CHECKSUM]: image trailer checksum OK (0x7a837eb8)

0 error(s), 0 warning(s), 3 info
```

An image with a broken link fails loudly instead of silently on the
board:

```sh
$ ifs-lens validate broken.ifs
INFO [V-INFO-LAYOUT]: bootable image, little-endian, mountpoint '/', 4 entries, image size 7060 bytes (6.9 KiB)
INFO [V-INFO-STARTUP]: startup header at 0x0: machine 0 (none), image_paddr 0x00080000, ram_paddr 0x00080000, compression none, stored 7324 bytes, uncompressed filesystem 7060 bytes
INFO [V-INFO-CHECKSUM]: image trailer checksum OK (0x56d38306)
WARNING [V-MISSING-LIBC]: no libc.so found, but the image has executable files; dynamically linked programs need the C library (best-effort)
ERROR [V-BROKEN-SYMLINK] usr/lib/ldqnx-64.so.2: symlink target '/proc/boot/ldqnx-64.so.2' does not exist in the image

1 error(s), 1 warning(s), 3 info
```

## What it checks

| Code | Severity | Check |
| --- | --- | --- |
| `V-PARSE-ERROR` | error | not a QNX image at all (bad signature / truncated) |
| `V-CHECKSUM-IMAGE` / `V-CHECKSUM-STARTUP` | error | trailer checksum mismatch |
| `V-ENDIAN-MISMATCH` | error | startup header and imagefs header disagree on byte order |
| `V-MISSING-PROCNTO` | error | no `procnto` kernel under `proc/boot/` |
| `V-MISSING-SCRIPT` | error | no startup script (`script_ino` is 0 and no `.script`) |
| `V-SCRIPT-INO-DANGLING` / `V-BOOT-INO-DANGLING` | error | header inode points at nothing |
| `V-BROKEN-SYMLINK` | error | symlink target is not in the image |
| `V-DUPLICATE-PATH` | error | the same path appears twice |
| `V-OVERLAP` / `V-OVERLAP-DIR` | error | file data overlaps another file or the directory area |
| `V-COMPRESS-IN-PLACE` | error | compressed image with `image_paddr == ram_paddr` |
| `V-SIZE-TRUNCATED` | error | `stored_size` runs past the end of the file |
| `V-EMPTY-IMAGE` | error | no directory entries at all |
| `V-MISSING-LINKER` / `V-MISSING-LIBC` | warning | executables but no `ldqnx` / `libc.so` (best-effort) |
| `V-ZERO-INODE` | warning | zero-inode dirents the kernel skips |
| `V-MOUNTPOINT` | warning | empty or non-absolute mountpoint |
| `V-PERMS-WORLD-WRITABLE` | warning | boot file is world-writable |
| `V-SIZE-RAM` | warning | uncompressed filesystem larger than reserved RAM |
| `V-SCRIPT-REF` | warning | boot script references a file not in the image (best-effort) |
| `V-UNSUPPORTED-COMPRESSION` | warning | UCL region: structure reported, payload not decoded |

Checks marked *best-effort* reason about bootability from the contents;
the only authority on whether an image boots is the target itself.

The buildfile checker (`check-buildfile`) validates mkifs buildfile
syntax: single-bracket attribute groups, known attribute names, inline
file braces, bootstrap sections with a `[virtual=...]` attribute, script
files, `type=link` targets, and duplicate target paths.

## Supported formats

- Bootable images (boot prefix + startup header + startup program +
  filesystem) and bare `imagefs` filesystems.
- Little- and big-endian images.
- Uncompressed, zlib/gzip- and LZO1X-compressed filesystem regions
  (LZO1X via a bundled pure-Python decoder, no dependencies).
- UCL NRV2B regions are **detected** and reported, but their payloads
  are not decompressed in this build; the startup header and the
  structure around them are still reported.
- The startup header `machine` field is decoded to a CPU name (ELF
  `e_machine` values, per the QNX docs), e.g. `machine 183 (aarch64)`.

## QNX 8.0 connection

This is a host tool for QNX 8.0 (QNX Everywhere / SDP 8.0). It implements
the real IFS format `mkifs` writes: the `startup_header` (signature
`0x00FF7EEB`), the `imagefs` header and dirent chain (`struct
image_attr` / `image_file` / `image_symlink` / `image_device`), and the
negate-the-sum trailer checksums. The format reference is
[`docs/format.md`](docs/format.md); the design is in
[`docs/design.md`](docs/design.md).

Target used for testing: **QEMU** (QNX 8.0 QSTI image) — no hardware
required. Once the SDP is installed, validate a real image with:

```sh
mkifs rpi4.build ifs-rpi4.bin
ifs-lens validate ifs-rpi4.bin
```

## Development

```sh
python -m unittest discover -s tests -v
```

Tests build synthetic IFS images from the documented format (see
`tests/fixtures.py`) — no SDK and no real images needed. The test suite
covers both byte orders, bare and bootable images, all dirent kinds,
zlib compression, checksum verification, and every validation rule.

## Limitations

- UCL NRV2B decompression is not implemented yet (tracked in
  `docs/design.md`); such images are reported, not decoded.
- LZO1X decoding is verified against synthetic streams and fuzzed for
  crash-safety, but not yet against a real `mkifs` LZO image.
- Boot-script reference checking covers explicit `/proc/boot/...` paths
  only; commands resolved through `PATH` are not traced.

## License

MIT — see [LICENSE](LICENSE).
