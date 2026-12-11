# QNX IFS format reference

Sources for every claim below:

- QNX 8.0, *Building an OS image* —
  <https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.building/topic/os_images/image_build.html>
- QNX 8.0, *mkifs* (Utilities Reference) —
  <https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/m/mkifs.html>
- QNX 8.0, *Buildfile syntax* —
  <https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.building/topic/buildfiles/buildfile_syntax.html>
- QNX 8.0, *The bootstrap file* —
  <https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.building/topic/buildfiles/nto_bootstrap.html>
- QNX 8.0, *Image storage* (compressed images) —
  <https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.building/topic/ipl/ipl_image_storage.html>
- `qnx-ifs` 0.2.0 (independent pure-Rust IFS parser, MIT/Apache-2.0) —
  <https://docs.rs/crate/qnx-ifs/latest> — struct layouts cross-checked
  against boot images from a real QNX Neutrino 6.5 SP1 installation and
  against `dumpifs`.
- QNX 6.4.1, *Making Multiple Images* (chained/XIP images) —
  <http://china.qnx.com/developers/docs/6.4.1/neutrino/technotes/multiple.html>

> Note: QNX's own `sys/startup.h` and `sys/image.h` ship with the SDP
> (proprietary). The layouts below are as documented in the public
> sources above. Anything not pinned down by those sources is marked
> *best-effort* in the code.

## 1. Image layout

A bootable image, as `mkifs` writes it and `dumpifs` lists it:

```
Offset     Size  What
     0     ...   Boot prefix (e.g. raw.boot) — optional, board-specific
   ...     256   Startup header
   ...     ...   Startup program
   ...      92   Image header (mountpoint=/, boot/script inodes)
   ...     ...   Image directory (one dirent per file)
   ...     ...   File data (kernel on a page boundary)
   ...       4   Image trailer (checksum)
```

Example (`dumpifs`, QNX 8.0 docs):

```
     Offset     Size  Name
          0      100  Startup-header flags1=0x1 flags2=0 paddr_bias=0x80000000
        100     a008  startup.*
       a108       5c  Image-header mountpoint=/
       a164      264  Image-directory
       ----     ----  Root-dirent
       ----       12  usr/lib/ldqnx-64.so.2 -> /proc/boot/ldqnx-64.so.2
       ----        9  dev/console -> /dev/ser1
       a3c8       80  proc/boot/.script
       b000    4a000  proc/boot/procnto-smp-instr
      55000    59000  proc/boot/libc.so.6
       ----        9  proc/boot/libc.so -> libc.so.6
      ae000     7340  proc/boot/devc-ser8250
      b6000     4050  proc/boot/esh
      bb000     4a80  proc/boot/ls
      c0000    14fe0  proc/boot/data1
      d5000     22a0  proc/boot/data2
 Checksums: image=0x94b0d37b startup=0xa3aeaf2
```

A bare `imagefs` (no boot prefix, no startup program — e.g. an XIP
image) starts directly with the image header.

## 2. Startup header

`struct startup_header`, normally 256 bytes on disk; the first 64
bytes are fixed fields:

| Offset | Size | Field | Notes |
| --- | --- | --- | --- |
| 0 | 4 | signature | `0x00FF7EEB` — LE bytes `EB 7E FF 00`, BE bytes `00 FF 7E EB` |
| 4 | 2 | version | 1 |
| 6 | 1 | flags1 | bit `0x02` = big endian; bits `0x1c` = compression |
| 7 | 1 | flags2 | must be 0 |
| 8 | 2 | header_size | normally 256, at least 64 |
| 10 | 2 | machine | target machine type, from `sys/elf.h` (ELF `e_machine`: 3=x86, 40=arm, 62=x86_64, 183=aarch64) |
| 12 | 4 | startup_vaddr | startup program virtual address |
| 16 | 4 | paddr_bias | bias applied to physical addresses |
| 20 | 4 | image_paddr | physical address where the image is loaded |
| 24 | 4 | ram_paddr | physical address of the RAM image |
| 28 | 4 | ram_size | RAM used by the startup program |
| 32 | 4 | startup_size | header + startup program (never compressed) |
| 36 | 4 | stored_size | whole stored image including this header |
| 40 | 4 | imagefs_paddr | where the IPL places the filesystem |
| 44 | 4 | imagefs_size | uncompressed filesystem size |
| 48 | 2 | preboot_size | size of the preloaded part of startup |
| 50 | 14 | zeros | must be zero (`dumpifs -z` relaxes this) |

Compression codes in `flags1` bits `0x1c`: `0x00` none, `0x04` zlib,
`0x08` LZO1X, `0x0c` UCL NRV2B. Any other value is invalid.

Size rules: `startup_size >= header_size`, `stored_size >=
startup_size`. The filesystem region is
`[startup_size, stored_size)` within the stored image.

## 3. Image header

`struct image_header`, fixed part 88 bytes, then a NUL-terminated
mountpoint:

| Offset | Size | Field | Notes |
| --- | --- | --- | --- |
| 0 | 7 | signature | `imagefs` |
| 7 | 1 | flags | `0x01` big endian, `0x02` read-only, `0x04` inode bits valid |
| 8 | 4 | image_size | header to end of trailer (includes the trailer) |
| 12 | 4 | hdr_dir_size | header to last directory entry |
| 16 | 4 | dir_offset | header to first directory entry |
| 20 | 16 | boot_ino[4] | inodes of the bootstrap programs |
| 36 | 4 | script_ino | inode of the startup script |
| 40 | 4 | chain_paddr | physical address of a chained imagefs (0 = none) |
| 44 | 40 | spare[10] | `mkifs` writes zero |
| 84 | 4 | mountflags | default mount flags |
| 88 | ... | mountpoint | NUL-terminated string |

Size rules: `dir_offset >= 88`, `dir_offset <= hdr_dir_size`,
`image_size >= hdr_dir_size + 4`, `image_size <= available bytes`.

## 4. Directory entries

A flat chain; each entry starts with a 24-byte `image_attr`:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 2 | size (this dirent, in bytes) |
| 2 | 2 | extattr_offset (0 = none) |
| 4 | 4 | ino |
| 8 | 4 | mode (type + permission bits) |
| 12 | 4 | gid (**stored before uid**) |
| 16 | 4 | uid |
| 20 | 4 | mtime (unix epoch) |

Then type-specific fields and a NUL-terminated path (no leading
slash):

- **regular file**: `offset u32, size u32`; contents at header + offset.
- **directory**: just the path.
- **symlink**: `sym_offset u16, sym_size u16`; the target string of
  `sym_size` bytes follows the path inline, starting at
  `path_start + sym_offset`.
- **device** (char/block/fifo/named/socket): `dev u32, rdev u32`.

File-type bits (`mode & 0o170000`): `0o010000` fifo, `0o020000` char,
`0o040000` dir, `0o050000` named (QNX special file), `0o060000`
block, `0o100000` regular, `0o120000` symlink, `0o140000` socket.

The chain ends with a zero-size entry. Entries with inode 0 are
skipped by the kernel.

## 5. Trailer checksums

The last 4 bytes of the image are the image trailer; the last 4 bytes
of the startup section are the startup trailer. In both cases:

```
stored = -(sum of the 32-bit words of [start, trailer))  (wrapping, u32)
```

summed in the byte order of the structure the trailer belongs to.
The image checksum covers `[header, header + image_size - 4)`; the
startup checksum covers `[startup header, startup_size - 4)`.
Both regions must be a multiple of four bytes (`mkifs` pads).

## 6. Compressed filesystem regions

The region `[startup_size, stored_size)` holds either:

- one **zlib** stream (zlib framing, or gzip framing — the reference
  tool accepts both), or
- a chain of **[u16 BE length][block]** chunks ended by a zero length,
  for **LZO1X** or **UCL NRV2B** (64 KiB max decompressed output per
  block).

The uncompressed size is known only after parsing the filesystem
header, which is part of the compressed payload. `+compress` in the
buildfile compresses everything except the startup code and header.
Startup code cannot decompress in place: the compressed image's load
address must differ from its run address.

## 7. Buildfiles

A buildfile line is `[attributes] file_specification`. `#` starts a
comment only when preceded by a space. Attributes live in a *single*
pair of brackets; boolean attributes are `[+name]`/`[-name]`, value
attributes are `[name=value]` with no spaces around `=`. An attribute
on a line by itself applies to all following files. File specifications
are `path`, `target=host`, or `target={ inline contents }` (contents
may not share a line with a brace; `\{`, `\}`, `\\` escape braces and
backslashes; leading spaces count; special filenames are quoted).

Known `mkifs` attributes (QNX 8.0 Utilities Reference):
`autolink`, `bigendian`, `cd`, `chain`, `code`, `compress`, `data`,
`dperms`, `filter`, `followlink`, `gid`, `image`, `keeplinked`,
`linker`, `module`, `optional`, `perms`, `physical`, `prefix`, `ram`,
`raw`, `script`, `search`, `type`, `uid`, `virtual`.

The first section is the bootstrap file (`[virtual=cpu,bootfile]
.boot = { startup-... procnto-... }`); `[+script]` marks the startup
script; `[type=link]` creates a link. `mkifs` strips usage messages,
debugging information, and Photon resources from executables by
default.
