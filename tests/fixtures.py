"""Synthetic QNX IFS fixtures, built from the documented format.

These builders construct byte-exact images (bare ``imagefs`` and
bootable images with a startup header) so the parser and the validator
can be tested without the QNX SDP. Every structure follows the layout
in ``docs/format.md``: the 64-byte startup-header prefix, the 88-byte
image header, the 24-byte dirent attributes, and the negate-the-sum
trailer checksums.

Use :func:`build_imagefs` for a bare filesystem and
:func:`build_bootable` for a full bootable image. Defects are injected
by building a good image and then patching it (see the ``break_*``
helpers), which keeps the "good" path honest.
"""

from __future__ import annotations

import struct
import zlib

from ifs_lens.imagefs import IMAGE_HEADER_SIZE, checksum_region

S_IFREG = 0o100000
S_IFDIR = 0o040000
S_IFLNK = 0o120000
S_IFCHR = 0o020000
S_IFBLK = 0o060000
S_IFIFO = 0o010000
S_IFNAM = 0o050000
S_IFSOCK = 0o140000


def _pad4(data: bytes) -> bytes:
    return data + b"\x00" * ((-len(data)) % 4)


def _align4(n: int) -> int:
    return (n + 3) & ~3


class EntrySpec:
    """One entry of a synthetic image."""

    def __init__(self, path, kind="file", data=b"", target="",
                 dev=0, rdev=0, ino=1, mode=None, uid=0, gid=0, mtime=0):
        self.path = path
        self.kind = kind
        self.data = data
        self.target = target
        self.dev = dev
        self.rdev = rdev
        self.ino = ino
        self.mode = mode if mode is not None else {
            "file": S_IFREG | 0o644,
            "dir": S_IFDIR | 0o755,
            "symlink": S_IFLNK | 0o777,
            "char": S_IFCHR | 0o644,
            "block": S_IFBLK | 0o644,
            "fifo": S_IFIFO | 0o644,
            "named": S_IFNAM | 0o644,
            "socket": S_IFSOCK | 0o644,
        }[kind]
        self.uid = uid
        self.gid = gid
        self.mtime = mtime


def build_imagefs(entries, mountpoint="/", big_endian=False,
                  boot_ino=(0, 0, 0, 0), script_ino=0, chain_paddr=0,
                  mountflags=0, flags=0, image_size_extra=0):
    """Build a bare ``imagefs`` image from :class:`EntrySpec` items.

    Returns the image bytes, with a correct trailer checksum. File data
    is placed after the directory area, 4-byte aligned.
    """
    fmt = ">" if big_endian else "<"
    if big_endian:
        flags |= 0x01  # IMAGE_FLAG_BIGENDIAN
    mount_raw = mountpoint.encode() + b"\x00"
    dir_offset = _align4(IMAGE_HEADER_SIZE + len(mount_raw))

    # First pass: dirent sizes (path length determines them).
    def dirent_size(spec: EntrySpec) -> int:
        path_len = len(spec.path.encode()) + 1
        if spec.kind == "file":
            return 24 + 8 + path_len
        if spec.kind == "dir":
            return 24 + path_len
        if spec.kind == "symlink":
            return 24 + 4 + path_len + len(spec.target.encode()) + 1
        return 24 + 8 + path_len  # device kinds

    sizes = [dirent_size(e) for e in entries]
    dir_area = sum(sizes) + 4  # +4: zero-size terminator (u16, reserved 4)
    data_start = _align4(dir_offset + dir_area)

    # Second pass: file offsets.
    file_offsets = {}
    cursor = data_start
    for spec in entries:
        if spec.kind == "file":
            file_offsets[spec.path] = cursor
            cursor = _align4(cursor + len(spec.data))
    image_size = _align4(cursor + image_size_extra)
    if image_size < data_start + 4:
        image_size = _align4(data_start + 4)

    buf = bytearray(image_size)
    # Header.
    struct.pack_into(fmt + "7sB", buf, 0, b"imagefs", flags)
    struct.pack_into(fmt + "III", buf, 8, image_size, dir_offset + dir_area,
                     dir_offset)
    struct.pack_into(fmt + "4I", buf, 20, *boot_ino)
    struct.pack_into(fmt + "II", buf, 36, script_ino, chain_paddr)
    struct.pack_into(fmt + "I", buf, 84, mountflags)
    buf[IMAGE_HEADER_SIZE:IMAGE_HEADER_SIZE + len(mount_raw)] = mount_raw

    # Dirents.
    pos = dir_offset
    for spec, size in zip(entries, sizes):
        struct.pack_into(fmt + "HHIIIII", buf, pos,
                         size, 0, spec.ino, spec.mode, spec.gid,
                         spec.uid, spec.mtime)
        if spec.kind == "file":
            struct.pack_into(fmt + "II", buf, pos + 24,
                             file_offsets[spec.path], len(spec.data))
            path_off = pos + 32
        elif spec.kind == "dir":
            path_off = pos + 24
        elif spec.kind == "symlink":
            target_raw = spec.target.encode() + b"\x00"
            sym_offset = len(spec.path.encode()) + 1
            struct.pack_into(fmt + "HH", buf, pos + 24,
                             sym_offset, len(target_raw))
            path_off = pos + 28
            buf[path_off + sym_offset:path_off + sym_offset + len(target_raw)] = target_raw
        else:
            struct.pack_into(fmt + "II", buf, pos + 24, spec.dev, spec.rdev)
            path_off = pos + 32
        path_raw = spec.path.encode() + b"\x00"
        buf[path_off:path_off + len(path_raw)] = path_raw
        pos += size
    # Terminator: four zero bytes.
    buf[pos:pos + 4] = b"\x00\x00\x00\x00"

    # File data.
    for spec in entries:
        if spec.kind == "file":
            off = file_offsets[spec.path]
            buf[off:off + len(spec.data)] = spec.data

    # Trailer checksum over [0, image_size - 4), stored in the last word.
    computed = checksum_region(bytes(buf[:image_size - 4]), big_endian)
    struct.pack_into(fmt + "I", buf, image_size - 4, computed)
    return bytes(buf)


def _lzo1x_literal_block(data: bytes) -> bytes:
    """Encode ``data`` (<=64 KiB) as a literal-only LZO1X stream."""
    if len(data) <= 238:
        return bytes([17 + len(data)]) + data + b"\x11\x00\x00"
    # Main-loop literal run: instruction 0, length extension, literals.
    rest = len(data) - 18
    ext = bytearray()
    while rest > 255:
        ext.append(0)
        rest -= 255
    ext.append(rest)
    return b"\x00" + bytes(ext) + data + b"\x11\x00\x00"


def _lzo1x_region(data: bytes) -> bytes:
    """Frame ``data`` as [u16 BE len][block] chunks + zero terminator."""
    out = bytearray()
    for i in range(0, len(data), 65536):
        block = _lzo1x_literal_block(data[i:i + 65536])
        out += struct.pack(">H", len(block)) + block
    out += b"\x00\x00"
    return bytes(out)


def build_bootable(entries, machine=0, image_paddr=0x80000, ram_paddr=0x80000,
                   paddr_bias=0, startup_vaddr=0x80000, ram_size=0x1000000,
                   big_endian=False, compression="none",
                   boot_prefix=b"", startup_program=b"STARTUP",
                   mountpoint="/", boot_ino=(0, 0, 0, 0), script_ino=0):
    """Build a bootable image: [boot prefix] + startup header + startup
    program + filesystem region (optionally zlib/LZO1X-compressed)."""
    fmt = ">" if big_endian else "<"
    fs = build_imagefs(entries, mountpoint=mountpoint, big_endian=big_endian,
                       boot_ino=boot_ino, script_ino=script_ino)
    if compression == "zlib":
        stored_fs = zlib.compress(fs)
        compress_code = 0x04
    elif compression == "lzo1x":
        stored_fs = _lzo1x_region(fs)
        compress_code = 0x08
    elif compression == "none":
        stored_fs = fs
        compress_code = 0x00
    else:
        raise ValueError(f"fixture builder supports only none/zlib/lzo1x, got {compression!r}")

    # Startup section: 256-byte header + program, 4-byte aligned, with
    # the trailer checksum in its last word.
    program = _pad4(startup_program)
    header_size = 256
    startup_size = _align4(header_size + len(program))
    section = bytearray(startup_size)
    magic = b"\x00\xff\x7e\xeb" if big_endian else b"\xeb\x7e\xff\x00"
    flags1 = (0x02 if big_endian else 0x00) | compress_code
    struct.pack_into("4s", section, 0, magic)
    struct.pack_into(fmt + "HBBHH", section, 4, 1, flags1, 0, header_size, machine)
    struct.pack_into(fmt + "9I", section, 12,
                     startup_vaddr, paddr_bias, image_paddr, ram_paddr,
                     ram_size, startup_size,
                     startup_size + len(stored_fs),
                     image_paddr, len(fs))
    struct.pack_into(fmt + "H", section, 48, 0)  # preboot_size
    section[header_size:header_size + len(startup_program)] = startup_program
    computed = checksum_region(bytes(section[:startup_size - 4]), big_endian)
    struct.pack_into(fmt + "I", section, startup_size - 4, computed)
    return bytes(boot_prefix) + bytes(section) + stored_fs


def break_checksum(image: bytes, big_endian=False) -> bytes:
    """Corrupt the image trailer checksum (flip a bit in the stored word)."""
    fmt = ">" if big_endian else "<"
    buf = bytearray(image)
    (stored,) = struct.unpack_from(fmt + "I", buf, len(buf) - 4)
    struct.pack_into(fmt + "I", buf, len(buf) - 4, stored ^ 0x01)
    return bytes(buf)


def break_signature(image: bytes) -> bytes:
    """Corrupt the imagefs signature."""
    buf = bytearray(image)
    buf[0:7] = b"imagefx"
    return bytes(buf)
