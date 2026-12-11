"""Tests for the startup header parser (ifs_lens.startup)."""

import struct
import unittest

from fixtures import build_bootable, EntrySpec
from ifs_lens.errors import BadStartupHeaderError, UnknownCompressionError
from ifs_lens.startup import (
    find_startup_header,
    machine_name,
    parse_startup_header,
)


def _good_entries():
    return [EntrySpec("proc/boot/procnto-smp-instr", data=b"KERNEL", ino=2,
                      mode=0o100755)]


class TestParseStartupHeader(unittest.TestCase):
    def test_round_trip_little_endian(self):
        image = build_bootable(_good_entries())
        offset, header = find_startup_header(image)
        self.assertEqual(offset, 0)
        self.assertEqual(header.endian, "little")
        self.assertEqual(header.compression, "none")
        self.assertEqual(header.header_size, 256)
        self.assertEqual(header.image_paddr, 0x80000)
        self.assertGreater(header.stored_size, header.startup_size)
        self.assertGreater(header.startup_size, header.header_size)

    def test_round_trip_big_endian(self):
        image = build_bootable(_good_entries(), big_endian=True)
        offset, header = find_startup_header(image)
        self.assertEqual(offset, 0)
        self.assertEqual(header.endian, "big")
        self.assertEqual(header.image_paddr, 0x80000)

    def test_found_after_boot_prefix(self):
        prefix = b"\x00" * 0x100
        image = build_bootable(_good_entries(), boot_prefix=prefix)
        offset, header = find_startup_header(image)
        self.assertEqual(offset, 0x100)
        self.assertEqual(header.image_paddr, 0x80000)

    def test_bad_signature(self):
        image = bytearray(build_bootable(_good_entries()))
        image[0:4] = b"NOPE"
        with self.assertRaises(BadStartupHeaderError):
            parse_startup_header(bytes(image), 0)

    def test_bad_version(self):
        image = bytearray(build_bootable(_good_entries()))
        struct.pack_into("<H", image, 4, 99)
        with self.assertRaises(BadStartupHeaderError):
            parse_startup_header(bytes(image), 0)

    def test_reserve_fields_must_be_zero(self):
        image = bytearray(build_bootable(_good_entries()))
        image[50] = 0xFF
        with self.assertRaises(BadStartupHeaderError):
            parse_startup_header(bytes(image), 0)
        # Lenient mode (dumpifs -z) tolerates it.
        header = parse_startup_header(bytes(image), 0, lenient=True)
        self.assertEqual(header.endian, "little")

    def test_flags2_must_be_zero(self):
        image = bytearray(build_bootable(_good_entries()))
        image[7] = 0x01
        with self.assertRaises(BadStartupHeaderError):
            parse_startup_header(bytes(image), 0)

    def test_stored_smaller_than_startup_is_invalid(self):
        image = bytearray(build_bootable(_good_entries()))
        struct.pack_into("<I", image, 36, 10)  # stored_size
        with self.assertRaises(BadStartupHeaderError):
            parse_startup_header(bytes(image), 0)

    def test_unknown_compression_code(self):
        image = bytearray(build_bootable(_good_entries()))
        image[6] = 0x1C  # flags1 compression bits = 0x1c (undefined)
        with self.assertRaises(UnknownCompressionError):
            parse_startup_header(bytes(image), 0)

    def test_find_returns_none_for_random_bytes(self):
        self.assertIsNone(find_startup_header(b"hello world" * 100))

    def test_find_returns_none_for_truncated_input(self):
        self.assertIsNone(find_startup_header(b"\xeb\x7e\xff\x00" + b"\x00" * 10))


if __name__ == "__main__":
    unittest.main()


class TestMachineName(unittest.TestCase):
    def test_known_machines(self):
        # ELF e_machine values, per the QNX startup-header docs
        # ("Machine type, from sys/elf.h").
        self.assertEqual(machine_name(0), "none")
        self.assertEqual(machine_name(3), "x86")
        self.assertEqual(machine_name(40), "arm")
        self.assertEqual(machine_name(62), "x86_64")
        self.assertEqual(machine_name(183), "aarch64")

    def test_unknown_machine(self):
        self.assertEqual(machine_name(9999), "unknown")
        self.assertEqual(machine_name(-1), "unknown")

    def test_header_machine_name_property(self):
        image = build_bootable(_good_entries(), machine=183)
        _, header = find_startup_header(image)
        self.assertEqual(header.machine, 183)
        self.assertEqual(header.machine_name, "aarch64")
