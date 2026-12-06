"""Parsing and validation of mkifs buildfiles (QNX 8.0).

Grammar (QNX 8.0 "OS Image Buildfiles" chapter and the mkifs Utilities
Reference)::

    [attributes] file_specification

- ``#`` starts a comment, but only when preceded by a space.
- Attributes live in a *single* pair of square brackets; combining
  attributes means putting them all inside the same brackets
  (``[uid=0 gid=0]`` is correct, ``[uid=0] [gid=0]`` is not).
- Boolean attributes: ``[+name]`` / ``[-name]``.
- Value attributes: ``[name=value]`` (no spaces around ``=``).
- An attribute on a line by itself applies to all following files.
- File specifications:
  - ``path`` -- same path on host and in the image;
  - ``target=host`` -- fetch from the host path, place at target;
  - ``target={ inline contents }`` -- inline file; contents may not be
    on the same line as a brace; ``\\{``, ``\\}`` and ``\\\\`` escape
    braces and backslashes; leading spaces count.
  - filenames with special characters must be double-quoted.
- A backslash may not be used to continue a long line.

Known mkifs attributes (Utilities Reference, QNX 8.0)::

    +|-autolink  +|-bigendian  cd=path  chain=addr  code=uip_spec
    +|-compress  data=uip_spec  dperms=perm_spec  filter=filter_spec
    +|-followlink  gid=id_spec  image=addr_space_spec  +|-keeplinked
    linker=[linker_id_spec] linker_spec  module=module_name
    +|-optional  perms=perm_spec  physical=boot_spec  prefix=prefix_spec
    ram=addr_space_spec  +|-raw  +|-script  search=filename:...
    type=file_type  uid=id_spec  virtual=boot_spec

This module parses a buildfile into lines and checks the rules above,
plus the structural rules that most often break a build: a bootstrap
section without a ``virtual`` attribute, a missing ``[image=...]``
address, a script file that is never marked ``+script``, a ``type=link``
entry without a target, and duplicate target paths.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .errors import BuildfileError

KNOWN_ATTRIBUTES = {
    "autolink", "bigendian", "cd", "chain", "code", "compress", "data",
    "dperms", "filter", "followlink", "gid", "image", "keeplinked",
    "linker", "module", "optional", "perms", "physical", "prefix",
    "ram", "raw", "script", "search", "type", "uid", "virtual",
}

# CPU names mkifs accepts in the virtual attribute (QNX 8.0 docs).
KNOWN_CPUS = {
    "x86_64", "x86", "aarch64le", "aarch64", "armle-v7", "armv7",
    "armbe", "armle", "mipsbe", "mipsle", "ppcbe", "shle",
}

# File types for [type=...].
KNOWN_TYPES = {"link", "dir", "file", "fifo", "device", "socket", "symlink"}

ATTR_TOKEN_RE = re.compile(r"^([+-]?[A-Za-z][A-Za-z0-9_]*)"
                           r"(?:=(\"[^\"]*\"|[^ \t\]]+))?$")
TARGET_HOST_RE = re.compile(r"^(?P<target>\"[^\"]+\"|\S+)=(?P<host>.+)$")


@dataclass
class BuildfileAttribute:
    name: str
    value: str | None  # None for a boolean attribute
    enabled: bool = True  # False for [-name]
    line: int = 0


@dataclass
class BuildfileLine:
    lineno: int
    raw: str
    attributes: list = field(default_factory=list)
    target: str = ""
    host: str | None = None
    inline: str | None = None  # inline contents, when target={...}
    is_attribute_only: bool = False

    @property
    def attr_names(self):
        return [a.name for a in self.attributes]


@dataclass
class BuildfileIssue:
    lineno: int
    code: str
    severity: str  # "error" | "warning"
    message: str

    def __str__(self):
        return f"{self.severity.upper()} line {self.lineno}: [{self.code}] {self.message}"


@dataclass
class Buildfile:
    lines: list = field(default_factory=list)
    issues: list = field(default_factory=list)

    @property
    def errors(self):
        return [i for i in self.issues if i.severity == "error"]

    @property
    def warnings(self):
        return [i for i in self.issues if i.severity == "warning"]

    def entries(self):
        """Lines that place a file in the image."""
        return [ln for ln in self.lines if ln.target]


def _strip_comment(line: str, lineno: int, issues: list) -> str:
    """Remove a ``#`` comment.

    A ``#`` at the start of a line (after leading whitespace) is a
    full-line comment. Mid-line, a ``#`` starts a comment only when
    preceded by a space; otherwise it is part of the filename.
    """
    if line.lstrip().startswith("#"):
        return ""
    idx = line.find("#")
    if idx == -1:
        return line
    if line[idx - 1] in " \t":
        return line[:idx]
    issues.append(BuildfileIssue(
        lineno, "BF-COMMENT-NOSPACE", "warning",
        "'#' starts a comment only when preceded by a space; this '#' "
        "is part of the filename",
    ))
    return line


def _parse_attributes(text: str, lineno: int, issues: list):
    """Parse the ``[ ... ]`` group at the start of ``text``.

    Returns ``(attributes, rest)``. ``rest`` is the remainder after the
    closing bracket (or the whole text when there is no bracket).
    """
    text = text.lstrip()
    if not text.startswith("["):
        return [], text
    end = text.find("]")
    if end == -1:
        issues.append(BuildfileIssue(
            lineno, "BF-ATTR-UNCLOSED", "error",
            "attribute bracket is never closed",
        ))
        return [], text
    inner = text[1:end]
    rest = text[end + 1 :]
    # A second bracket group on the same line is a classic mistake:
    # attributes must all live inside ONE pair of brackets.
    if rest.lstrip().startswith("["):
        issues.append(BuildfileIssue(
            lineno, "BF-ATTR-SPLIT", "error",
            "attributes split across several [ ] groups; combine them "
            "into one pair of brackets, e.g. [uid=0 gid=0]",
        ))
    attrs = []
    for token in inner.split():
        match = ATTR_TOKEN_RE.match(token)
        if not match:
            issues.append(BuildfileIssue(
                lineno, "BF-ATTR-MALFORMED", "error",
                f"cannot parse attribute token {token!r}",
            ))
            continue
        name = match.group(1)
        value = match.group(2)
        enabled = True
        if name.startswith("+"):
            name = name[1:]
        elif name.startswith("-"):
            name = name[1:]
            enabled = False
        if name not in KNOWN_ATTRIBUTES:
            issues.append(BuildfileIssue(
                lineno, "BF-ATTR-UNKNOWN", "warning",
                f"unknown attribute {name!r} (not in the mkifs 8.0 list); "
                "it will be ignored by mkifs",
            ))
        attrs.append(BuildfileAttribute(
            name=name, value=value, enabled=enabled, line=lineno
        ))
    return attrs, rest


def parse_buildfile(text: str) -> Buildfile:
    """Parse buildfile ``text`` into lines plus syntax issues.

    Inline files (``target={ ... }``) are collected across lines; their
    contents are kept verbatim, including leading spaces.
    """
    lines: list[BuildfileLine] = []
    issues: list[BuildfileIssue] = []
    raw_lines = text.splitlines()
    i = 0
    while i < len(raw_lines):
        lineno = i + 1
        raw = raw_lines[i]
        i += 1
        stripped = raw.strip()
        if not stripped:
            continue
        code = _strip_comment(raw, lineno, issues)
        if not code.strip():
            continue
        attrs, rest = _parse_attributes(code, lineno, issues)
        rest = rest.strip()
        if not rest:
            # Attribute-only line: applies to all following files.
            lines.append(BuildfileLine(
                lineno=lineno, raw=raw, attributes=attrs,
                is_attribute_only=True,
            ))
            continue
        # Inline file: target = { ... } -- contents run to the closing brace.
        inline_match = re.match(r"^(?P<target>\"[^\"]+\"|\S+)\s*=\s*\{\s*$", rest)
        if inline_match:
            target = inline_match.group("target").strip('"')
            contents: list[str] = []
            closed = False
            while i < len(raw_lines):
                inner_line = raw_lines[i]
                inner_no = i + 1
                i += 1
                if inner_line.strip() == "}":
                    closed = True
                    break
                contents.append(inner_line)
            if not closed:
                issues.append(BuildfileIssue(
                    lineno, "BF-INLINE-UNCLOSED", "error",
                    f"inline file {target!r} is never closed with '}}'",
                ))
            lines.append(BuildfileLine(
                lineno=lineno, raw=raw, attributes=attrs,
                target=target, inline="\n".join(contents),
            ))
            continue
        if rest.endswith("{") or rest.startswith("{"):
            issues.append(BuildfileIssue(
                lineno, "BF-INLINE-BRACE", "error",
                "inline file contents may not be on the same line as a "
                "brace; put '{' on its own line after 'target = {'",
            ))
        target, host = rest, None
        match = TARGET_HOST_RE.match(rest)
        if match:
            target = match.group("target").strip('"')
            host = match.group("host").strip().strip('"')
        else:
            target = rest.strip().strip('"')
        lines.append(BuildfileLine(
            lineno=lineno, raw=raw, attributes=attrs,
            target=target, host=host,
        ))
    buildfile = Buildfile(lines=lines, issues=issues)
    _validate_structure(buildfile)
    return buildfile


def _validate_structure(buildfile: Buildfile) -> None:
    """Structural checks that need the whole file, not one line."""
    issues = buildfile.issues
    seen_targets: dict[str, int] = {}
    has_image_attr = False
    has_virtual = False
    has_bootstrap = False
    has_script = False
    for line in buildfile.lines:
        names = line.attr_names
        if "image" in names:
            has_image_attr = True
        if "virtual" in names:
            has_virtual = True
            value = next(
                (a.value for a in line.attributes if a.name == "virtual"), ""
            )
            cpu = (value or "").strip('"').split(",", 1)[0].strip()
            if cpu and cpu not in KNOWN_CPUS:
                issues.append(BuildfileIssue(
                    line.lineno, "BF-VIRTUAL-CPU", "warning",
                    f"virtual CPU {cpu!r} is not in the documented set "
                    f"({', '.join(sorted(KNOWN_CPUS))}); mkifs may reject it",
                ))
        if line.target in (".bootstrap", ".boot"):
            has_bootstrap = True
            if "virtual" not in names:
                issues.append(BuildfileIssue(
                    line.lineno, "BF-BOOTSTRAP-NOVIRTUAL", "error",
                    f"{line.target} (the bootstrap section) needs a "
                    "[virtual=...] attribute naming the CPU and bootfile",
                ))
        if "script" in names:
            has_script = True
        if line.target:
            if line.target in seen_targets:
                issues.append(BuildfileIssue(
                    line.lineno, "BF-DUPLICATE-TARGET", "error",
                    f"target path {line.target!r} is already placed by "
                    f"line {seen_targets[line.target]}",
                ))
            else:
                seen_targets[line.target] = line.lineno
        for attr in line.attributes:
            if attr.name == "type" and attr.value in ("link", "symlink"):
                if line.host is None and line.inline is None:
                    issues.append(BuildfileIssue(
                        line.lineno, "BF-LINK-NOTARGET", "error",
                        "a [type=link] entry needs a target, e.g. "
                        "target=/real/path",
                    ))
    if not has_image_attr:
        issues.append(BuildfileIssue(
            0, "BF-NO-IMAGE-ADDR", "warning",
            "no [image=...] address is set; mkifs uses its default "
            "load address, which may not match the board's boot loader",
        ))
    if has_bootstrap and not has_virtual:
        issues.append(BuildfileIssue(
            0, "BF-NO-VIRTUAL", "error",
            "the buildfile has a bootstrap section but no [virtual=...] "
            "attribute anywhere",
        ))
    if not has_script and buildfile.entries():
        issues.append(BuildfileIssue(
            0, "BF-NO-SCRIPT", "warning",
            "no [+script] file is marked; a bootable image normally "
            "needs a startup script (.script)",
        ))


def load_buildfile(path: str) -> Buildfile:
    """Read and parse a buildfile from disk."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return parse_buildfile(handle.read())
    except OSError as exc:
        raise BuildfileError(f"cannot read buildfile {path}: {exc}") from exc
