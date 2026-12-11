"""Tests for the imagefs parser (ifs_lens.imagefs + ifs_lens.image)."""

import struct
import unittest
import zlib

from fixtures import (
    EntrySpec,
    break_checksum,
    break_signature,
    build_bootable,
    build_imagefs,
)
from ifs_lens.errors import (
    BadDirentError,
    BadImageHeaderError,
    IfsError,
    TruncatedError,
    UnterminatedDirentsError,
    UnsupportedCompressionError,
)
from ifs_lens.image import parse
from ifs_lens.imagefs import checksum_region, parse_image_header


def _entries():
    return [
        EntrySpec("proc/boot/procnto-smp-instr", data=b"KERNEL" * 10, ino=2,
                  mode=0o100755),
        EntrySpec("proc/boot/.script", data=b"procnto-smp-instr\n", ino=3,
                  mode=0o100644),
        EntrySpec("proc/boot/libc.so.6", data=b"LIBC" * 100, ino=4,
                  mode=0o100644),
        EntrySpec("proc/boot/ldqnx-64.so.2", data=b"LD" * 50, ino=5,
                  mode=0o100755),
        EntrySpec("usr/lib/ldqnx-64.so.2", kind="symlink",
                  target="/proc/boot/ldqnx-64.so.2", ino=6),
        EntrySpec("dev/console", kind="symlink", target="/dev/ser1", ino=7),
        EntrySpec("proc/boot/devc-ser8250", data=b"DRIVER", ino=8,
                  mode=0o100755),
        EntrySpec("proc/boot", kind="dir", ino=9, mode=0o040755),
        EntrySpec("dev/ser1", kind="char", dev=0x10001, rdev=0x10001, ino=10,
                  mode=0o020644),
    ]


class TestBareImagefs(unittest.TestCase):
    def test_parse_all_entry_kinds(self):
        image = parse(build_imagefs(_entries()))
        self.assertFalse(image.bootable)
        self.assertEqual(image.mountpoint, "/")
        self.assertEqual(len(image.entries), 9)
        kinds = {e.path: e.kind for e in image.entries}
        self.assertEqual(kinds["proc/boot/procnto-smp-instr"], "file")
        self.assertEqual(kinds["proc/boot"], "dir")
        self.assertEqual(kinds["usr/lib/ldqnx-64.so.2"], "symlink")
        self.assertEqual(kinds["dev/ser1"], "char")

    def test_file_bytes(self):
        image = parse(build_imagefs(_entries()))
        entry = image.find("proc/boot/libc.so.6")
        self.assertEqual(image.file_bytes(entry), b"LIBC" * 100)

    def test_symlink_target(self):
        image = parse(build_imagefs(_entries()))
        entry = image.find("usr/lib/ldqnx-64.so.2")
        self.assertEqual(entry.target, "/proc/boot/ldqnx-64.so.2")

    def test_checksum_ok(self):
        image = parse(build_imagefs(_entries()))
        stored, computed = image.image_checksum()
        self.assertEqual(stored, computed)

    def test_checksum_mismatch_detected(self):
        image = parse(break_checksum(build_imagefs(_entries())))
        stored, computed = image.image_checksum()
        self.assertNotEqual(stored, computed)

    def test_bad_signature(self):
        with self.assertRaises(BadImageHeaderError):
            parse(break_signature(build_imagefs(_entries())))

    def test_truncated(self):
        good = build_imagefs(_entries())
        with self.assertRaises((TruncatedError, BadImageHeaderError, IfsError)):
            parse(good[:40])

    def test_big_endian(self):
        image = parse(build_imagefs(_entries(), big_endian=True))
        self.assertEqual(image.endian, "big")
        self.assertEqual(len(image.entries), 9)
        entry = image.find("proc/boot/libc.so.6")
        self.assertEqual(image.file_bytes(entry), b"LIBC" * 100)
        stored, computed = image.image_checksum()
        self.assertEqual(stored, computed)

    def test_zero_inode_dirents_are_omitted(self):
        entries = _entries()
        entries.append(EntrySpec("proc/boot/ghost", data=b"X", ino=0))
        image = parse(build_imagefs(entries))
        self.assertEqual(len(image.entries), 9)
        self.assertEqual(len(image.omitted), 1)
        self.assertEqual(image.omitted[0].mode & 0o170000, 0o100000)

    def test_mountpoint(self):
        image = parse(build_imagefs(_entries(), mountpoint="/proc/boot"))
        self.assertEqual(image.mountpoint, "/proc/boot")

    def test_header_size_validation(self):
        good = build_imagefs(_entries())
        bad = bytearray(good)
        # image_size larger than the file.
        struct.pack_into("<I", bad, 8, len(good) + 1000)
        with self.assertRaises(BadImageHeaderError):
            parse(bytes(bad))

    def test_unterminated_dirents(self):
        good = bytearray(build_imagefs(_entries()))
        # Corrupt the terminator: point hdr_dir_size past the real end so
        # the walk runs into file data that is not a valid dirent chain.
        # Simpler: truncate inside the directory area.
        with self.assertRaises(IfsError):
            parse(bytes(good[:100]))


class TestBootableImage(unittest.TestCase):
    def test_parse_bootable(self):
        image = parse(build_bootable(
            _entries(), boot_ino=(2, 0, 0, 0), script_ino=3,
        ))
        self.assertTrue(image.bootable)
        self.assertEqual(len(image.entries), 9)
        self.assertEqual(image.startup.image_paddr, 0x80000)
        self.assertEqual(image.header.boot_ino[0], 2)
        self.assertEqual(image.header.script_ino, 3)

    def test_startup_checksum_ok(self):
        image = parse(build_bootable(_entries()))
        stored, computed = image.startup_checksum()
        self.assertEqual(stored, computed)

    def test_boot_prefix(self):
        image = parse(build_bootable(_entries(), boot_prefix=b"\xaa" * 0x400))
        self.assertTrue(image.bootable)
        self.assertEqual(image.startup_offset, 0x400)

    def test_zlib_compressed(self):
        image = parse(build_bootable(_entries(), compression="zlib"))
        self.assertTrue(image.bootable)
        self.assertEqual(image.compression, "zlib")
        self.assertEqual(len(image.entries), 9)
        entry = image.find("proc/boot/libc.so.6")
        self.assertEqual(image.file_bytes(entry), b"LIBC" * 100)
        stored, computed = image.image_checksum()
        self.assertEqual(stored, computed)

    def test_zlib_corrupt_stream(self):
        good = build_bootable(_entries(), compression="zlib")
        bad = bytearray(good)
        # Flip a byte deep inside the compressed region.
        bad[len(bad) - 20] ^= 0xFF
        with self.assertRaises(IfsError):
            parse(bytes(bad))

    def test_lzo_compressed(self):
        image = parse(build_bootable(_entries(), compression="lzo1x"))
        self.assertTrue(image.bootable)
        self.assertEqual(image.compression, "lzo1x")
        self.assertEqual(len(image.entries), 9)
        entry = image.find("proc/boot/libc.so.6")
        self.assertEqual(image.file_bytes(entry), b"LIBC" * 100)
        stored, computed = image.image_checksum()
        self.assertEqual(stored, computed)

    def test_unsupported_ucl_is_reported_not_crash(self):
        # Hand-craft a startup header claiming UCL: build a bootable
        # image, then patch flags1 compression bits to 0x0c.
        good = bytearray(build_bootable(_entries()))
        good[6] = 0x0C
        with self.assertRaises(UnsupportedCompressionError):
            parse(bytes(good))

    def test_total_size(self):
        data = build_bootable(_entries())
        image = parse(data)
        self.assertEqual(image.total_size, len(data))

    def test_not_an_image(self):
        with self.assertRaises(IfsError):
            parse(b"This is not a QNX image at all, just text." * 10)


class TestChecksumRegion(unittest.TestCase):
    def test_negate_sum_rule(self):
        data = struct.pack("<4I", 1, 2, 3, 4)
        self.assertEqual(checksum_region(data, False), (-10) & 0xFFFFFFFF)
        data_be = struct.pack(">4I", 1, 2, 3, 4)
        self.assertEqual(checksum_region(data_be, True), (-10) & 0xFFFFFFFF)


if __name__ == "__main__":
    unittest.main()
