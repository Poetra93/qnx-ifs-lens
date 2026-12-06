"""Tests for the buildfile parser (ifs_lens.buildfile)."""

import unittest

from ifs_lens.buildfile import parse_buildfile

GOOD_BUILDFILE = """\
[image=0x80000]
[virtual=aarch64le,elf +compress] .boot = {
    startup-bcm2711 -v
    PATH=/proc/boot:/bin procnto-smp-instr -v
}
[+script] .script = {
    display_msg "Starting QNX"
    procnto-smp-instr
}
[type=link] dev/console=/dev/ser1
[uid=0 gid=0 perms=0755] proc/boot/devc-ser8250
proc/boot/libc.so.6
"""


class TestParseBuildfile(unittest.TestCase):
    def test_good_buildfile_has_no_errors(self):
        buildfile = parse_buildfile(GOOD_BUILDFILE)
        self.assertEqual(buildfile.errors, [])
        self.assertEqual(len(buildfile.entries()), 5)

    def test_inline_files(self):
        buildfile = parse_buildfile(GOOD_BUILDFILE)
        boot = next(e for e in buildfile.entries() if e.target == ".boot")
        self.assertIn("startup-bcm2711", boot.inline)
        script = next(e for e in buildfile.entries() if e.target == ".script")
        self.assertIn("procnto-smp-instr", script.inline)

    def test_target_host_split(self):
        buildfile = parse_buildfile(GOOD_BUILDFILE)
        link = next(e for e in buildfile.entries()
                    if e.target == "dev/console")
        self.assertEqual(link.host, "/dev/ser1")

    def test_attribute_values(self):
        buildfile = parse_buildfile(GOOD_BUILDFILE)
        devc = next(e for e in buildfile.entries()
                    if e.target == "proc/boot/devc-ser8250")
        attrs = {a.name: a.value for a in devc.attributes}
        self.assertEqual(attrs["uid"], "0")
        self.assertEqual(attrs["gid"], "0")
        self.assertEqual(attrs["perms"], "0755")

    def test_split_attribute_groups_are_an_error(self):
        buildfile = parse_buildfile("[uid=0] [gid=0] file1\n")
        codes = [i.code for i in buildfile.errors]
        self.assertIn("BF-ATTR-SPLIT", codes)

    def test_unknown_attribute_is_a_warning(self):
        buildfile = parse_buildfile("[+frobnicate] file1\n")
        codes = [i.code for i in buildfile.warnings]
        self.assertIn("BF-ATTR-UNKNOWN", codes)

    def test_duplicate_target_is_an_error(self):
        buildfile = parse_buildfile("file1\nfile1\n")
        codes = [i.code for i in buildfile.errors]
        self.assertIn("BF-DUPLICATE-TARGET", codes)

    def test_bootstrap_without_virtual_is_an_error(self):
        buildfile = parse_buildfile(".boot = {\n    startup-x\n}\n")
        codes = [i.code for i in buildfile.errors]
        self.assertIn("BF-BOOTSTRAP-NOVIRTUAL", codes)

    def test_unclosed_inline_is_an_error(self):
        buildfile = parse_buildfile(".script = {\n    line one\n")
        codes = [i.code for i in buildfile.errors]
        self.assertIn("BF-INLINE-UNCLOSED", codes)

    def test_unclosed_attribute_bracket(self):
        buildfile = parse_buildfile("[uid=0 file1\n")
        codes = [i.code for i in buildfile.errors]
        self.assertIn("BF-ATTR-UNCLOSED", codes)

    def test_comment_needs_a_space(self):
        buildfile = parse_buildfile("file1#not a comment\n")
        codes = [i.code for i in buildfile.warnings]
        self.assertIn("BF-COMMENT-NOSPACE", codes)

    def test_full_line_comment_is_ignored(self):
        buildfile = parse_buildfile(
            "# a full-line comment\n"
            "   # indented comment\n"
            "[image=0x80000]\n"
            "[+script] .script = {\n"
            "    procnto-smp-instr\n"
            "}\n"
            "file1  # trailing comment\n"
        )
        self.assertEqual(buildfile.errors, [])
        self.assertEqual(buildfile.warnings, [])
        self.assertEqual([e.target for e in buildfile.entries()],
                         [".script", "file1"])

    def test_no_script_warns(self):
        buildfile = parse_buildfile(
            "[virtual=x86_64,elf] .boot = {\n    startup-x\n}\n"
            "proc/boot/libc.so\n"
        )
        codes = [i.code for i in buildfile.warnings]
        self.assertIn("BF-NO-SCRIPT", codes)

    def test_link_without_target(self):
        buildfile = parse_buildfile("[type=link] dev/console\n")
        codes = [i.code for i in buildfile.errors]
        self.assertIn("BF-LINK-NOTARGET", codes)

    def test_unknown_virtual_cpu_warns(self):
        buildfile = parse_buildfile(
            "[virtual=notacpu,elf] .boot = {\n    startup-x\n}\n"
        )
        codes = [i.code for i in buildfile.warnings]
        self.assertIn("BF-VIRTUAL-CPU", codes)

    def test_attribute_only_line_applies_onwards(self):
        buildfile = parse_buildfile("[uid=7]\nfile1\nfile2\n")
        self.assertEqual(len(buildfile.entries()), 2)
        self.assertEqual(buildfile.errors, [])


if __name__ == "__main__":
    unittest.main()
