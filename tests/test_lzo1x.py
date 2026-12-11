"""Tests for the pure-Python LZO1X decoder (ifs_lens.lzo1x)."""

import unittest

from ifs_lens.errors import DecompressError
from ifs_lens.imagefs import decompress_region
from ifs_lens.lzo1x import decompress_lzo1x

EOF = bytes([17, 0, 0])


def literal_stream(data: bytes) -> bytes:
    """Literal-only stream (initial-run form, <=238 bytes)."""
    assert len(data) <= 238
    return bytes([17 + len(data)]) + data + EOF


class TestLzo1x(unittest.TestCase):
    def test_literal_only(self):
        self.assertEqual(
            decompress_lzo1x(literal_stream(b"hello"), 100), b"hello")

    def test_empty_output(self):
        self.assertEqual(decompress_lzo1x(EOF, 100), b"")

    def test_short_initial_literals_then_eof(self):
        self.assertEqual(
            decompress_lzo1x(literal_stream(b"ab"), 100), b"ab")

    def test_m2_match(self):
        # "abcd" + M2 length 4 offset 4 (0x6c, 0x00).
        stream = bytes([21]) + b"abcd" + bytes([0x6C, 0x00]) + EOF
        self.assertEqual(decompress_lzo1x(stream, 100), b"abcdabcd")

    def test_m2_match_with_trailing_literals(self):
        # "abcd" + M2 length 3 offset 4 with 1 trailing literal "X",
        # then M1 length 2 offset 2.
        stream = (bytes([21]) + b"abcd" + bytes([0x4D, 0x00]) + b"X"
                  + bytes([0x00, 0x00]) + EOF)
        self.assertEqual(decompress_lzo1x(stream, 100), b"abcdabcXXX")

    def test_m3_match(self):
        # "abcd" + M3 length 10 offset 4 (t=40, le16=(4-1)<<2).
        stream = bytes([21]) + b"abcd" + bytes([40, 12, 0]) + EOF
        self.assertEqual(
            decompress_lzo1x(stream, 100), b"abcd" + b"abcdabcdab")

    def test_m4_match(self):
        # 0x4004 literals, then M4 length 5 offset 0x4004:
        # t=16|3, le16=(0x4004-0x4000)<<2=16. Long literal run uses
        # the main-loop form: 0, extension for 0x4004-18.
        data = bytes(i % 251 for i in range(0x4004))
        rest = len(data) - 18
        ext = bytearray()
        while rest > 255:
            ext.append(0)
            rest -= 255
        ext.append(rest)
        stream = b"\x00" + bytes(ext) + data + bytes([19, 16, 0]) + EOF
        self.assertEqual(
            decompress_lzo1x(stream, 100000), data + data[:5])

    def test_long_literal_run(self):
        data = bytes(range(256)) + bytes(range(44))  # 300 bytes
        stream = bytes([0, 0, 27]) + data + EOF
        self.assertEqual(decompress_lzo1x(stream, 1000), data)

    def test_overlapping_match(self):
        # "a" repeated: literals "aaaa" + M2 length 8 offset 1.
        stream = bytes([21]) + b"aaaa" + bytes([0xE0, 0x00]) + EOF
        self.assertEqual(decompress_lzo1x(stream, 100), b"a" * 12)

    def test_truncated(self):
        with self.assertRaises(DecompressError):
            decompress_lzo1x(bytes([22]) + b"hi", 100)
        with self.assertRaises(DecompressError):
            decompress_lzo1x(b"", 100)
        with self.assertRaises(DecompressError):
            decompress_lzo1x(bytes([21]) + b"abcd", 100)  # no EOF

    def test_bad_offset(self):
        # M2 offset 100 with only 4 bytes of output.
        stream = bytes([21]) + b"abcd" + bytes([0x6C, 12]) + EOF
        with self.assertRaises(DecompressError):
            decompress_lzo1x(stream, 100)

    def test_output_limit(self):
        with self.assertRaises(DecompressError):
            decompress_lzo1x(literal_stream(b"hello"), 4)

    def test_trailing_bytes_rejected(self):
        with self.assertRaises(DecompressError):
            decompress_lzo1x(literal_stream(b"hi") + b"junk", 100)


class TestLzoRegionFraming(unittest.TestCase):
    def test_chunk_chain(self):
        block = literal_stream(b"hello")
        region = len(block).to_bytes(2, "big") + block + b"\x00\x00"
        self.assertEqual(decompress_region(region, "lzo1x"), b"hello")

    def test_missing_terminator(self):
        block = literal_stream(b"hello")
        region = len(block).to_bytes(2, "big") + block
        with self.assertRaises(DecompressError):
            decompress_region(region, "lzo1x")

    def test_chunk_overrun(self):
        region = (999).to_bytes(2, "big") + b"short"
        with self.assertRaises(DecompressError):
            decompress_region(region, "lzo1x")

    def test_trailing_after_terminator(self):
        with self.assertRaises(DecompressError):
            decompress_region(b"\x00\x00junk", "lzo1x")


if __name__ == "__main__":
    unittest.main()
