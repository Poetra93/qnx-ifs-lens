#!/usr/bin/env python3
"""Regenerate examples/sample.ifs: a small, valid bootable QNX 8.0 image
built from the documented format (no SDK needed).

Usage: python scripts/make_sample.py [--compressed]
"""

import argparse
import os
import sys

_ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.abspath(_ROOT))
sys.path.insert(0, os.path.join(os.path.abspath(_ROOT), "tests"))

from fixtures import EntrySpec, build_bootable  # noqa: E402


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compressed", action="store_true",
                        help="compress the filesystem region with zlib")
    parser.add_argument("--out", default=None,
                        help="output path (default: examples/sample.ifs)")
    args = parser.parse_args()
    entries = [
        EntrySpec("proc/boot/startup-bcm2711", data=b"STARTUP" * 100, ino=1,
                  mode=0o100755),
        EntrySpec("proc/boot/procnto-smp-instr", data=b"KERNEL" * 1000, ino=2,
                  mode=0o100755),
        EntrySpec("proc/boot/.script",
                  data=b"display_msg \"QNX 8.0 minimal image\"\n"
                       b"devc-ser8250\n"
                       b"sh\n", ino=3, mode=0o100644),
        EntrySpec("proc/boot/libc.so.6", data=b"LIBC" * 500, ino=4,
                  mode=0o100644),
        EntrySpec("proc/boot/ldqnx-64.so.2", data=b"LD" * 200, ino=5,
                  mode=0o100755),
        EntrySpec("usr/lib/ldqnx-64.so.2", kind="symlink",
                  target="/proc/boot/ldqnx-64.so.2", ino=6),
        EntrySpec("dev/console", kind="symlink", target="/dev/ser1", ino=7),
        EntrySpec("proc/boot/devc-ser8250", data=b"DRIVER" * 50, ino=8,
                  mode=0o100755),
        EntrySpec("proc/boot/esh", data=b"SHELL" * 100, ino=9,
                  mode=0o100755),
        EntrySpec("proc/boot/ls", data=b"LS" * 100, ino=10,
                  mode=0o100755),
        EntrySpec("dev/ser1", kind="char", dev=0x10001, rdev=0x10001, ino=11,
                  mode=0o020644),
    ]
    image = build_bootable(
        entries, boot_ino=(1, 2, 0, 0), script_ino=3,
        compression="zlib" if args.compressed else "none",
        # A compressed image cannot decompress in place: its load
        # address must differ from its run address.
        ram_paddr=0x100000 if args.compressed else 0x80000,
    )
    out = args.out or os.path.join(os.path.dirname(__file__), "..",
                                   "examples", "sample.ifs")
    with open(out, "wb") as handle:
        handle.write(image)
    print(f"wrote {out} ({len(image)} bytes, "
          f"{'zlib' if args.compressed else 'uncompressed'})")


if __name__ == "__main__":
    main()
