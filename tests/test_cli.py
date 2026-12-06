"""Tests for the CLI (ifs_lens.cli), run in-process."""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr

from fixtures import EntrySpec, build_bootable
from test_validate import _good_entries
from ifs_lens.cli import main


def _run(argv):
    """Run main(argv), capturing stdout; return (exit_code, stdout)."""
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = main(argv)
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue()


class TestCli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.image_path = os.path.join(self.tmp.name, "sample.ifs")
        with open(self.image_path, "wb") as handle:
            handle.write(build_bootable(_good_entries(), boot_ino=(1, 2, 0, 0),
                                        script_ino=3))

    def tearDown(self):
        self.tmp.cleanup()

    def test_list(self):
        code, out = _run(["list", self.image_path])
        self.assertEqual(code, 0)
        self.assertIn("proc/boot/procnto-smp-instr", out)
        self.assertIn("usr/lib/ldqnx-64.so.2 -> /proc/boot/ldqnx-64.so.2", out)

    def test_info(self):
        code, out = _run(["info", self.image_path])
        self.assertEqual(code, 0)
        self.assertIn("bootable image", out)
        self.assertIn("little", out)

    def test_validate_good_image_exits_zero(self):
        code, out = _run(["validate", self.image_path])
        self.assertEqual(code, 0)
        self.assertIn("0 error(s)", out)

    def test_validate_json(self):
        code, out = _run(["validate", self.image_path, "--format", "json"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["summary"]["error"], 0)

    def test_report_markdown(self):
        code, out = _run(["report", self.image_path, "--format", "markdown"])
        self.assertEqual(code, 0)
        self.assertIn("# Boot report", out)
        self.assertIn("proc/boot/procnto-smp-instr", out)

    def test_extract(self):
        out_path = os.path.join(self.tmp.name, "libc.so.6")
        code, out = _run(["extract", self.image_path,
                          "proc/boot/libc.so.6", "--out", out_path])
        self.assertEqual(code, 0)
        with open(out_path, "rb") as handle:
            self.assertEqual(handle.read(), b"LIBC" * 100)

    def test_extract_missing_entry(self):
        code, out = _run(["extract", self.image_path, "no/such/file"])
        self.assertEqual(code, 2)

    def test_validate_bad_image_exits_one(self):
        bad_path = os.path.join(self.tmp.name, "bad.ifs")
        with open(bad_path, "wb") as handle:
            handle.write(b"nonsense" * 100)
        code, out = _run(["validate", bad_path])
        self.assertEqual(code, 1)
        self.assertIn("V-PARSE-ERROR", out)

    def test_check_buildfile_good(self):
        build_path = os.path.join(self.tmp.name, "test.build")
        with open(build_path, "w") as handle:
            handle.write(
                "[image=0x80000]\n"
                "[virtual=aarch64le,elf] .boot = {\n"
                "    startup-x\n"
                "    procnto-smp-instr\n"
                "}\n"
                "[+script] .script = {\n"
                "    procnto-smp-instr\n"
                "}\n"
                "proc/boot/libc.so.6\n"
            )
        code, out = _run(["check-buildfile", build_path])
        self.assertEqual(code, 0)
        self.assertIn("0 error(s)", out)

    def test_check_buildfile_bad(self):
        build_path = os.path.join(self.tmp.name, "bad.build")
        with open(build_path, "w") as handle:
            handle.write("[uid=0] [gid=0] file1\nfile1\n")
        code, out = _run(["check-buildfile", build_path])
        self.assertEqual(code, 1)
        self.assertIn("BF-ATTR-SPLIT", out)


if __name__ == "__main__":
    unittest.main()
