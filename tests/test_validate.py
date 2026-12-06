"""Tests for the validation rules (ifs_lens.validate)."""

import unittest

from fixtures import EntrySpec, break_checksum, build_bootable, build_imagefs
from ifs_lens.image import parse
from ifs_lens.validate import summarize, validate_bytes, validate_image


def _good_entries():
    return [
        EntrySpec("proc/boot/startup-bcm2711", data=b"STARTUP", ino=1,
                  mode=0o100755),
        EntrySpec("proc/boot/procnto-smp-instr", data=b"KERNEL" * 10, ino=2,
                  mode=0o100755),
        EntrySpec("proc/boot/.script",
                  data=b"procnto-smp-instr\ndevc-ser8250\n", ino=3,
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
        EntrySpec("dev/ser1", kind="char", dev=0x10001, rdev=0x10001, ino=9,
                  mode=0o020644),
    ]


def _good_image():
    return parse(build_bootable(_good_entries(), boot_ino=(1, 2, 0, 0),
                                script_ino=3))


def _codes(findings, severity=None):
    return {f.code for f in findings
            if severity is None or f.severity == severity}


class TestValidateGoodImage(unittest.TestCase):
    def test_good_image_has_no_errors(self):
        findings = validate_image(_good_image())
        self.assertEqual(_codes(findings, "error"), set())

    def test_good_image_checksum_info(self):
        findings = validate_image(_good_image())
        self.assertIn("V-INFO-CHECKSUM", _codes(findings, "info"))


class TestValidateDefects(unittest.TestCase):
    def test_missing_procnto(self):
        entries = [e for e in _good_entries()
                   if "procnto" not in e.path]
        image = parse(build_bootable(entries))
        self.assertIn("V-MISSING-PROCNTO",
                      _codes(validate_image(image), "error"))

    def test_missing_script(self):
        entries = [e for e in _good_entries()
                   if e.path != "proc/boot/.script"]
        image = parse(build_bootable(entries))
        self.assertIn("V-MISSING-SCRIPT",
                      _codes(validate_image(image), "error"))

    def test_broken_symlink(self):
        entries = _good_entries()
        entries[5] = EntrySpec("usr/lib/ldqnx-64.so.2", kind="symlink",
                               target="/proc/boot/no-such-file", ino=6)
        image = parse(build_bootable(entries))
        self.assertIn("V-BROKEN-SYMLINK",
                      _codes(validate_image(image), "error"))

    def test_dev_symlink_is_not_broken(self):
        # dev/console -> /dev/ser1 must not be flagged: device nodes are
        # created by drivers, not stored in the image.
        findings = validate_image(_good_image())
        broken = [f for f in findings if f.code == "V-BROKEN-SYMLINK"]
        self.assertEqual(broken, [])

    def test_duplicate_path(self):
        entries = _good_entries()
        entries.append(EntrySpec("proc/boot/devc-ser8250", data=b"OTHER",
                                 ino=42))
        image = parse(build_bootable(entries))
        self.assertIn("V-DUPLICATE-PATH",
                      _codes(validate_image(image), "error"))

    def test_bad_image_checksum(self):
        data = break_checksum(build_bootable(_good_entries()))
        findings = validate_bytes(data)
        self.assertIn("V-CHECKSUM-IMAGE", _codes(findings, "error"))

    def test_missing_linker_warns(self):
        entries = [e for e in _good_entries()
                   if "ldqnx" not in e.path]
        image = parse(build_bootable(entries))
        self.assertIn("V-MISSING-LINKER",
                      _codes(validate_image(image), "warning"))

    def test_missing_libc_warns(self):
        entries = [e for e in _good_entries()
                   if "libc" not in e.path]
        image = parse(build_bootable(entries))
        self.assertIn("V-MISSING-LIBC",
                      _codes(validate_image(image), "warning"))

    def test_world_writable_boot_file_warns(self):
        entries = _good_entries()
        entries[7] = EntrySpec("proc/boot/devc-ser8250", data=b"DRIVER",
                               ino=8, mode=0o100666)
        image = parse(build_bootable(entries))
        self.assertIn("V-PERMS-WORLD-WRITABLE",
                      _codes(validate_image(image), "warning"))

    def test_dangling_script_ino(self):
        image = parse(build_bootable(_good_entries(), script_ino=999))
        self.assertIn("V-SCRIPT-INO-DANGLING",
                      _codes(validate_image(image), "error"))

    def test_zero_inode_warns(self):
        entries = _good_entries()
        entries.append(EntrySpec("proc/boot/ghost", data=b"X", ino=0))
        image = parse(build_bootable(entries))
        self.assertIn("V-ZERO-INODE",
                      _codes(validate_image(image), "warning"))

    def test_script_reference_to_missing_file_warns(self):
        entries = _good_entries()
        entries[2] = EntrySpec(
            "proc/boot/.script",
            data=b"procnto-smp-instr\n/proc/boot/no-such-driver\n", ino=3)
        image = parse(build_bootable(entries))
        self.assertIn("V-SCRIPT-REF",
                      _codes(validate_image(image), "warning"))

    def test_not_an_image_is_one_error(self):
        findings = validate_bytes(b"nonsense" * 100)
        self.assertEqual(_codes(findings, "error"), {"V-PARSE-ERROR"})

    def test_summarize(self):
        findings = validate_image(_good_image())
        counts = summarize(findings)
        self.assertEqual(counts["error"], 0)
        self.assertGreater(counts["info"], 0)


if __name__ == "__main__":
    unittest.main()
