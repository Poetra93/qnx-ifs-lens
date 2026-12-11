# qnx-ifs-lens — design

## Problem

`mkifs` builds a QNX OS image from a buildfile and rarely complains.
The image it produces can still fail to boot for reasons that are only
visible on the target: a missing kernel, a boot script that names a
driver that was never included, a broken symlink, a corrupt trailer, an
image that does not fit in RAM. The first sign of trouble is a silent
board. Developers debug that by flashing, booting, and staring at a
serial console — a slow loop, and a painful one on hardware that is not
on the desk.

`qnx-ifs-lens` moves that check to the host. It parses the image
`mkifs` wrote and reports, in milliseconds, whether the image is
structurally sound and bootable — with stable finding codes a CI
pipeline can gate on.

## Users

- QNX developers building images with `mkifs` (SDP 8.0), on any host.
- CI pipelines that build images and want a pre-flash gate.
- Newcomers to QNX who have never seen a `dumpifs` listing and want
  plain-English answers ("your boot script references a driver that
  is not in the image").

## Format summary

Full reference: [`format.md`](format.md). In short, a bootable QNX
image is:

```
[boot prefix] [startup header (256 B)] [startup program]
[imagefs header] [directory entries] [file data] [4-byte trailer]
```

- The **startup header** starts with the signature `0x00FF7EEB`, carries
  a version (1), the byte order, the compression type (none / zlib /
  LZO1X / UCL), load addresses, and the sizes of the startup program
  and the stored image.
- The **imagefs header** starts with the signature `imagefs`, carries
  the mountpoint, the sizes of the directory area, the inodes of the
  bootstrap programs (`boot_ino[4]`) and of the startup script
  (`script_ino`), and a chained-image address.
- **Directory entries** are a flat chain. Each starts with a 24-byte
  `image_attr` (size, extattr offset, inode, mode, gid *before* uid,
  mtime), then type-specific fields (file offset/size, symlink
  offset/size, device ids) and a NUL-terminated path. The chain ends
  with a zero-size entry. Zero-inode entries are skipped by the kernel.
- The **trailer** is the last 4 bytes of the image: the stored value is
  the wrapping negation of the sum of the 32-bit words of everything
  before it, in the image's byte order. The same rule covers the
  startup section.
- A **compressed** filesystem region is one zlib/gzip stream, or a chain
  of `[u16 BE length][block]` chunks (LZO1X / UCL NRV2B) ended by a zero
  length.

## Features

### Tonight (v0.1.0, Dec 6 2026)

- Parse bootable images and bare `imagefs` filesystems, little- and
  big-endian.
- Parse and validate the startup header (signature, version, flags,
  size relationships, compression code).
- Parse the imagefs header and walk the full dirent chain (files,
  directories, symlinks, char/block/fifo/named/socket devices).
- Verify both trailer checksums (image and startup).
- Decompress zlib/gzip filesystem regions with the Python standard
  library and LZO1X regions with a bundled pure-Python decoder;
  detect UCL regions and report them honestly instead of crashing.
- Decode the startup `machine` field to a CPU name (ELF `e_machine`
  values, per the QNX startup-header docs).
- Validation rules (see `ifs_lens/validate.py`): missing kernel, missing
  boot script, dangling `boot_ino`/`script_ino`, broken symlinks,
  duplicate paths/inodes, overlapping file extents, endianness
  mismatch, compress-in-place, oversized image, world-writable boot
  files, missing linker/libc (best-effort), boot-script references
  (best-effort), zero-inode dirents, mountpoint sanity.
- Buildfile checker: mkifs buildfile syntax and structure (attribute
  groups, known attributes, inline files, bootstrap/virtual, script,
  link targets, duplicate targets).
- CLI: `list`, `info`, `validate`, `report` (human/JSON/Markdown),
  `extract`, `check-buildfile`. Exit code 1 when errors are found.
- Synthetic fixture builder + 40+ unit tests; no SDK needed to test.

### Dec 7–8 (with the SDP installed)

- Validate against a **real** `mkifs` image (QEMU aarch64le target):
  generate `ifs-rpi4.bin` or the QSTI equivalent, run every command,
  and compare the listing byte-for-byte with `dumpifs -v`.
- Record the real `machine` values for the startup header (from
  `sys/startup.h`) and decode them to CPU names.
- Confirm the zlib stream `mkifs` writes for `+compress` images
  decompresses identically, and check the LZO/UCL chunk layout against
  a real compressed image (decoders still out of scope unless a pure
  Python path is clearly feasible).
- Fix any format detail the synthetic fixtures got wrong.

### Dec 9–13 (polish for submission)

- LZO1X decompression (pure Python or a vendored minimal decoder) if
  it can be done safely; otherwise keep the honest "detected, not
  decoded" behaviour and document it.
- `extract --all` and a `--strict` mode for CI (warnings become errors).
- Demo video (< 3 min): build a real image with `mkifs`, run the tool,
  fix a broken image live, show the before/after.
- README polish, example images, submission text.

## CLI interface

```
ifs-lens list IMAGE [--lenient]
ifs-lens info IMAGE [--lenient]
ifs-lens validate IMAGE [--format human|json] [--lenient]
ifs-lens report IMAGE [--format human|json|markdown] [--lenient]
ifs-lens extract IMAGE ENTRY [--out PATH] [--lenient]
ifs-lens check-buildfile FILE [--format human|json]
```

Exit codes: 0 = OK / no errors, 1 = errors found, 2 = usage or
unparseable input. `--lenient` relaxes only the startup-header
reserve-field checks (the `dumpifs -z` behaviour).

## Validation rules

Every rule has a stable code (`V-...`) and a severity. `error` means
the image will not boot or is corrupt; `warning` means it boots today
but is fragile; `info` is context. Rules marked *best-effort* reason
about bootability from the contents; the target is the only final
authority. The full table is in `README.md`.

## Test plan

`tests/` builds synthetic images from the documented format
(`tests/fixtures.py`) — no SDK, no real images. Coverage:

- startup header: LE/BE, boot prefix, bad signature/version/sizes,
  reserve fields, unknown compression, truncated input.
- imagefs: all dirent kinds, zero-inode omission, big-endian,
  mountpoints, header size validation, unterminated chains.
- bootable images: prefix, zlib round-trip, corrupt zlib stream,
  LZO detection, total size, non-images.
- checksums: negate-the-sum rule, stored-vs-computed, corruption.
- buildfiles: good file, split attributes, unknown attributes,
  duplicates, unclosed inline files/brackets, bootstrap without
  virtual, link without target, unknown CPU.
- validation: every rule has a passing and a failing case.
- CLI: each subcommand, exit codes, JSON output, extraction.

Run with `python -m unittest discover -s tests -v`.

## Open questions / best-effort notes

1. **Startup `machine` values.** Decoded as ELF `e_machine` values
   (QNX docs define the field from `sys/elf.h`); confirm against a
   real `mkifs` image once the SDP is installed.
2. **UCL decompression.** Detected, not decoded. LZO1X is decoded by a
   pure-Python decoder, unit-tested per match type and fuzzed for
   crash-safety; still to verify against a real `mkifs` LZO image.
3. **Boot-script reference checking** covers explicit `/proc/boot/...`
   paths only. Commands resolved through `PATH` are not traced.
4. **File-data placement.** `mkifs` page-aligns some entries (notably
   `procnto`); the validator checks overlap, not alignment. Alignment
   warnings may be added after real-image comparison.
5. **Chained images** (`chain_paddr != 0`) are reported, not followed;
   following the chain needs the flash layout, which is board-specific.
