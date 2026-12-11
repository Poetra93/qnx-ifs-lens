"""Parsing of the QNX ``imagefs`` filesystem: header, directory entries,
trailer checksums, and decompression of the filesystem region.

Layout (from the public QNX documentation and the independently written
``qnx-ifs`` format reference):

**Image header** (fixed part 88 bytes, then a NUL-terminated mountpoint)::

    offset  size  field
    ------  ----  -----
    0       7     signature  b"imagefs"
    7       1     flags      0x01 big endian, 0x02 read-only,
                             0x04 inode bits valid
    8       4     image_size    (header to end of trailer)
    12      4     hdr_dir_size  (header to last directory entry)
    16      4     dir_offset    (header to first directory entry)
    20      16    boot_ino[4]   (inodes of the bootstrap programs)
    36      4     script_ino    (inode of the startup script)
    40      4     chain_paddr   (physical address of a chained imagefs)
    44      40    spare[10]     (mkifs writes zero)
    84      4     mountflags
    88      ...   mountpoint, NUL terminated

**Directory entries** — a flat chain; each entry starts with a 24-byte
``image_attr``::

    offset  size  field
    ------  ----  -----
    0       2     size            (this dirent, in bytes)
    2       2     extattr_offset  (0 = none)
    4       4     ino
    8       4     mode            (type + permission bits)
    12      4     gid             (stored *before* uid)
    16      4     uid
    20      4     mtime           (unix epoch)

followed by type-specific fields and a NUL-terminated path (no leading
slash):

- regular file: ``offset u32, size u32`` (file data at header + offset)
- directory: just the path
- symlink: ``sym_offset u16, sym_size u16``; the target string of
  ``sym_size`` bytes follows the path inline, starting at
  ``path_start + sym_offset``
- device (char/block/fifo/named/socket): ``dev u32, rdev u32``

The chain ends with a zero-size entry. Entries whose inode is zero are
skipped by the kernel; they are recorded as *omitted* rather than
silently dropped.

**Trailer checksum**: the last 4 bytes of the image (``image_size``
includes the trailer). The stored value equals the wrapping negation of
the sum of the 32-bit words of ``[header, trailer)`` in the image's byte
order. The same rule covers the startup section, over
``[startup header, startup_size - 4)``.

**Compressed filesystem regions**: the region ``[startup_size,
stored_size)`` of a bootable image holds either one zlib/gzip stream,
or a chain of ``[len: u16 BE][block]`` chunks ended by a zero length
(LZO1X or UCL NRV2B, 64 KiB max decompressed per block). zlib/gzip
decode via the standard library and LZO1X via the bundled pure-Python
decoder (:mod:`ifs_lens.lzo1x`); UCL NRV2B regions are detected and
reported but not decoded.
"""

from __future__ import annotations

import gzip
import struct
import zlib
from dataclasses import dataclass, field

from .lzo1x import decompress_lzo1x
from .errors import (
    BadDirentError,
    BadImageHeaderError,
    DecompressError,
    TruncatedError,
    UnknownDirentTypeError,
    UnterminatedDirentsError,
    UnsupportedCompressionError,
)

IMAGE_SIGNATURE = b"imagefs"
IMAGE_HEADER_SIZE = 88

# image header flags
IMAGE_FLAG_BIGENDIAN = 0x01
IMAGE_FLAG_READONLY = 0x02
IMAGE_FLAG_INO_BITS = 0x04

# file-type bits (mode & S_IFMT)
S_IFMT = 0o170000
S_IFIFO = 0o010000
S_IFCHR = 0o020000
S_IFDIR = 0o040000
S_IFNAM = 0o050000
S_IFBLK = 0o060000
S_IFREG = 0o100000
S_IFLNK = 0o120000
S_IFSOCK = 0o140000

TYPE_NAMES = {
    S_IFIFO: "fifo",
    S_IFCHR: "char",
    S_IFDIR: "dir",
    S_IFNAM: "named",
    S_IFBLK: "block",
    S_IFREG: "file",
    S_IFLNK: "symlink",
    S_IFSOCK: "socket",
}

ATTR_SIZE = 24
FILE_DIRENT_FIXED = ATTR_SIZE + 8
SYMLINK_DIRENT_FIXED = ATTR_SIZE + 4
DEVICE_DIRENT_FIXED = ATTR_SIZE + 8

MAX_OMITTED_DIRENTS = 100_000
MAX_ENTRIES = 1_000_000
MAX_DECOMPRESSED = 256 * 1024 * 1024
BLOCK_MAX_OUTPUT = 64 * 1024


def _cstring(raw: bytes):
    """Split a NUL-terminated string; return (text, raw bytes)."""
    end = raw.find(b"\x00")
    if end == -1:
        end = len(raw)
    chunk = raw[:end]
    return chunk.decode("utf-8", errors="replace"), chunk


@dataclass(frozen=True)
class ImageHeader:
    """A validated QNX imagefs header."""

    image_size: int
    hdr_dir_size: int
    dir_offset: int
    boot_ino: tuple
    script_ino: int
    chain_paddr: int
    mountflags: int
    flags: int
    mountpoint: str
    raw_mountpoint: bytes

    @property
    def big_endian(self) -> bool:
        return bool(self.flags & IMAGE_FLAG_BIGENDIAN)

    @property
    def endian(self) -> str:
        return "big" if self.big_endian else "little"

    @property
    def readonly(self) -> bool:
        return bool(self.flags & IMAGE_FLAG_READONLY)


@dataclass(frozen=True)
class Entry:
    """One directory entry of the image filesystem."""

    path: str
    raw_path: bytes
    kind: str
    ino: int
    mode: int
    uid: int
    gid: int
    mtime: int
    extattr_offset: int
    # File payload (kind == "file"): offset/size relative to the image header.
    offset: int = 0
    size: int = 0
    # Symlink payload (kind == "symlink").
    target: str = ""
    raw_target: bytes = b""
    # Device payload (char/block/fifo/named/socket).
    dev: int = 0
    rdev: int = 0

    @property
    def permissions(self) -> int:
        return self.mode & 0o7777

    @property
    def type_name(self) -> str:
        return self.kind


@dataclass(frozen=True)
class OmittedDirent:
    """A directory entry the kernel would skip (inode 0), recorded."""

    offset: int  # relative to the image header
    size: int
    mode: int
    extattr_offset: int


def parse_image_header(data: bytes, offset: int):
    """Parse and validate the imagefs header at ``offset``.

    Returns ``(ImageHeader, big_endian)``. Size relationships are
    validated before anything is read out of the directory area.
    """
    if offset < 0 or len(data) - offset < IMAGE_HEADER_SIZE:
        raise TruncatedError("not enough bytes for an imagefs header", offset=offset)
    chunk = data[offset : offset + IMAGE_HEADER_SIZE]
    if chunk[0:7] != IMAGE_SIGNATURE:
        raise BadImageHeaderError(
            'bad imagefs signature (expected b"imagefs")', offset=offset
        )
    flags = chunk[7]
    fmt = ">" if (flags & IMAGE_FLAG_BIGENDIAN) else "<"
    image_size, hdr_dir_size, dir_offset = struct.unpack_from(fmt + "3I", chunk, 8)
    boot_ino = struct.unpack_from(fmt + "4I", chunk, 20)
    script_ino, chain_paddr = struct.unpack_from(fmt + "2I", chunk, 36)
    mountflags = struct.unpack_from(fmt + "I", chunk, 84)[0]
    # Validate the size relationships before reading the mountpoint.
    available = len(data) - offset
    if dir_offset < IMAGE_HEADER_SIZE or dir_offset > hdr_dir_size:
        raise BadImageHeaderError(
            f"dir_offset {dir_offset} outside [{IMAGE_HEADER_SIZE}, "
            f"hdr_dir_size {hdr_dir_size}]",
            offset=offset,
        )
    if image_size < hdr_dir_size + 4:
        raise BadImageHeaderError(
            f"image_size {image_size} < hdr_dir_size {hdr_dir_size} + 4",
            offset=offset,
        )
    if image_size > available:
        raise BadImageHeaderError(
            f"image_size {image_size} exceeds available bytes {available}",
            offset=offset,
        )
    # The mountpoint is a NUL-terminated string bounded by the dirent area.
    mount_end = min(dir_offset, len(data) - offset)
    mountpoint, raw_mountpoint = _cstring(data[offset + IMAGE_HEADER_SIZE : offset + mount_end])
    return (
        ImageHeader(
            image_size=image_size,
            hdr_dir_size=hdr_dir_size,
            dir_offset=dir_offset,
            boot_ino=boot_ino,
            script_ino=script_ino,
            chain_paddr=chain_paddr,
            mountflags=mountflags,
            flags=flags,
            mountpoint=mountpoint,
            raw_mountpoint=raw_mountpoint,
        ),
        bool(flags & IMAGE_FLAG_BIGENDIAN),
    )


def find_image_header_matches(data: bytes):
    """Byte offsets of every ``b"imagefs"`` signature match."""
    matches = []
    start = 0
    while True:
        off = data.find(IMAGE_SIGNATURE, start)
        if off == -1:
            return matches
        matches.append(off)
        start = off + 1


def _parse_attr(dirent: bytes, fmt: str, offset: int):
    size, extattr_offset, ino, mode, gid, uid, mtime = struct.unpack_from(
        fmt + "HHIIIII", dirent, 0
    )
    return {
        "size": size,
        "extattr_offset": extattr_offset,
        "ino": ino,
        "mode": mode,
        "gid": gid,
        "uid": uid,
        "mtime": mtime,
    }


def parse_dirents(data: bytes, base: int, dir_pos: int, big_endian: bool,
                  dir_end: int, data_end: int):
    """Walk the directory entry chain.

    ``base`` is the offset of the image header within ``data``;
    ``dir_pos`` the absolute offset of the first dirent; ``dir_end``
    bounds the directory area; ``data_end`` bounds file contents.
    Returns ``(entries, omitted)``. The chain must end with a zero-size
    entry at or before ``dir_end``.
    """
    fmt = ">" if big_endian else "<"
    entries = []
    omitted = []
    pos = dir_pos
    while True:
        if pos + 2 > dir_end or pos + 2 > data_end:
            raise UnterminatedDirentsError(
                "directory entry chain runs past the directory area", offset=pos
            )
        size = struct.unpack_from(fmt + "H", data, pos)[0]
        if size == 0:
            return entries, omitted
        if size < ATTR_SIZE:
            raise BadDirentError(
                f"dirent size {size} is smaller than the 24-byte attribute",
                offset=pos,
            )
        end = pos + size
        if end > dir_end or end > data_end:
            raise BadDirentError(
                f"dirent at 0x{pos:x} (size {size}) runs past the directory area",
                offset=pos,
            )
        dirent = data[pos:end]
        attr = _parse_attr(dirent, fmt, pos)
        if attr["ino"] == 0:
            # The kernel skips zero-inode dirents; record them, do not
            # silently drop them.
            if len(omitted) < MAX_OMITTED_DIRENTS:
                omitted.append(
                    OmittedDirent(
                        offset=pos - base,
                        size=size,
                        mode=attr["mode"],
                        extattr_offset=attr["extattr_offset"],
                    )
                )
            pos = end
            continue
        kind_bits = attr["mode"] & S_IFMT
        common = {
            "ino": attr["ino"],
            "mode": attr["mode"],
            "uid": attr["uid"],
            "gid": attr["gid"],
            "mtime": attr["mtime"],
            "extattr_offset": attr["extattr_offset"],
        }
        if kind_bits == S_IFREG:
            if len(dirent) < FILE_DIRENT_FIXED:
                raise BadDirentError("file dirent too short", offset=pos)
            file_offset, file_size = struct.unpack_from(fmt + "II", dirent, ATTR_SIZE)
            path, raw_path = _cstring(dirent[FILE_DIRENT_FIXED:])
            abs_end = base + file_offset + file_size
            if abs_end > data_end or abs_end > len(data):
                raise BadDirentError(
                    f"file {path!r} contents run past the end of the image",
                    offset=pos,
                )
            entries.append(Entry(path=path, raw_path=raw_path, kind="file",
                                 offset=file_offset, size=file_size, **common))
        elif kind_bits == S_IFDIR:
            path, raw_path = _cstring(dirent[ATTR_SIZE:])
            entries.append(Entry(path=path, raw_path=raw_path, kind="dir", **common))
        elif kind_bits == S_IFLNK:
            if len(dirent) < SYMLINK_DIRENT_FIXED:
                raise BadDirentError("symlink dirent too short", offset=pos)
            sym_offset, sym_size = struct.unpack_from(fmt + "HH", dirent, ATTR_SIZE)
            path_start = SYMLINK_DIRENT_FIXED
            path_end = path_start + sym_offset
            if path_end > len(dirent):
                raise BadDirentError("symlink path runs past the dirent", offset=pos)
            path, raw_path = _cstring(dirent[path_start:path_end])
            if sym_size == 0:
                target, raw_target = "", b""
            else:
                target_end = path_end + sym_size
                if target_end > len(dirent):
                    raise BadDirentError(
                        "symlink target runs past the dirent", offset=pos
                    )
                target, raw_target = _cstring(dirent[path_end:target_end])
            entries.append(Entry(path=path, raw_path=raw_path, kind="symlink",
                                 target=target, raw_target=raw_target, **common))
        elif kind_bits in (S_IFCHR, S_IFBLK, S_IFIFO, S_IFNAM, S_IFSOCK):
            if len(dirent) < DEVICE_DIRENT_FIXED:
                raise BadDirentError("device dirent too short", offset=pos)
            dev, rdev = struct.unpack_from(fmt + "II", dirent, ATTR_SIZE)
            path, raw_path = _cstring(dirent[DEVICE_DIRENT_FIXED:])
            entries.append(Entry(path=path, raw_path=raw_path,
                                 kind=TYPE_NAMES[kind_bits], dev=dev, rdev=rdev,
                                 **common))
        else:
            raise UnknownDirentTypeError(
                f"unknown file-type bits 0o{kind_bits:06o} in mode "
                f"0o{attr['mode']:06o}",
                offset=pos,
            )
        if len(entries) >= MAX_ENTRIES:
            raise BadDirentError("too many directory entries", offset=pos)
        pos = end


def checksum_region(data: bytes, big_endian: bool) -> int:
    """Trailer checksum rule: negate the wrapping sum of 32-bit words.

    ``data`` must be an exact multiple of four bytes. The byte order is
    the order of the structure the trailer belongs to.
    """
    fmt = ">" if big_endian else "<"
    total = 0
    for off in range(0, len(data), 4):
        (word,) = struct.unpack_from(fmt + "I", data, off)
        total = (total + word) & 0xFFFFFFFF
    return (-total) & 0xFFFFFFFF


def read_trailer_checksum(data: bytes, region_start: int, region_size: int,
                          big_endian: bool):
    """Return ``(stored, computed)`` for a trailer, or ``None``.

    The trailer is the last 4 bytes of a region of ``region_size`` bytes
    starting at ``region_start``. ``None`` when the region is too small
    or not padded to a multiple of four bytes (mkifs always pads).
    """
    if region_size < 8 or region_size % 4 != 0:
        return None
    fmt = ">" if big_endian else "<"
    trailer_off = region_start + region_size - 4
    (stored,) = struct.unpack_from(fmt + "I", data, trailer_off)
    computed = checksum_region(
        data[region_start : region_start + region_size - 4], big_endian
    )
    return stored, computed


def decompress_region(region: bytes, compression: str, limits_max=None):
    """Decompress a filesystem region.

    ``compression`` is one of ``"none"`` (returned as-is), ``"zlib"``
    (one zlib or gzip stream, via the standard library), ``"lzo1x"``
    (a chain of ``[len: u16 BE][block]`` chunks ended by a zero
    length, each block decompressing to at most 64 KiB), or
    ``"ucl-nrv2b"`` (detected; not decoded, so an
    :class:`UnsupportedCompressionError` is raised with the region
    still available for structural reporting).
    """
    max_out = limits_max or MAX_DECOMPRESSED
    if compression == "none":
        return bytes(region)
    if compression == "zlib":
        try:
            if len(region) >= 2 and region[0] == 0x1F and region[1] == 0x8B:
                out = gzip.decompress(region)
            else:
                out = zlib.decompress(region)
        except (zlib.error, gzip.BadGzipFile, EOFError, OSError) as exc:
            raise DecompressError(f"zlib/gzip stream is invalid: {exc}") from exc
        if len(out) > max_out:
            raise DecompressError(
                f"decompressed size {len(out)} exceeds limit {max_out}"
            )
        return out
    if compression == "lzo1x":
        out = bytearray()
        pos = 0
        while True:
            if pos + 2 > len(region):
                raise DecompressError(
                    "LZO1X chunk chain ends without a zero-length "
                    "terminator")
            (chunk_len,) = struct.unpack_from(">H", region, pos)
            pos += 2
            if chunk_len == 0:
                break
            if pos + chunk_len > len(region):
                raise DecompressError(
                    f"LZO1X chunk of {chunk_len} bytes overruns the "
                    f"filesystem region ({len(region) - pos} left)")
            block = decompress_lzo1x(
                region[pos:pos + chunk_len], BLOCK_MAX_OUTPUT)
            pos += chunk_len
            out.extend(block)
            if len(out) > max_out:
                raise DecompressError(
                    f"decompressed size exceeds limit {max_out}")
        if pos != len(region):
            raise DecompressError(
                f"{len(region) - pos} trailing bytes after the LZO1X "
                "chunk-chain terminator")
        return bytes(out)
    if compression == "ucl-nrv2b":
        raise UnsupportedCompressionError(
            "filesystem region is ucl-nrv2b-compressed; this build "
            "decodes zlib/gzip and LZO1X only"
        )
    raise DecompressError(f"unknown compression {compression!r}")
