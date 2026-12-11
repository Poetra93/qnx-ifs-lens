"""Validation rules: the checks that turn a parsed image into a report.

Each rule produces a :class:`Finding` with a stable code, a severity
(``error`` / ``warning`` / ``info``) and a plain-English message. Rules
are split into two groups:

* *structural* rules need only the parsed headers and directory entries
  and are certain -- a broken symlink or a bad checksum is a fact, not
  an opinion;
* *best-effort* rules reason about bootability from the contents
  (``procnto`` present, dynamic linker present, script references
  resolvable). They are marked as such in the message, because the only
  authority on whether an image boots is the target itself.

Severity guide: ``error`` means the image will not boot or is corrupt;
``warning`` means it boots today but is fragile or suspicious; ``info``
is context for the report.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from . import imagefs
from .errors import IfsError, UnsupportedCompressionError
from .image import Image, parse
from .startup import find_startup_header


@dataclass
class Finding:
    code: str
    severity: str  # "error" | "warning" | "info"
    message: str
    path: str = ""
    detail: str = ""

    def __str__(self):
        where = f" {self.path}" if self.path else ""
        return f"{self.severity.upper()} [{self.code}]{where}: {self.message}"


# Executables mkifs normally places in /proc/boot; the kernel and the
# startup program are named by the bootstrap section, the rest by the
# boot script. A missing one is a boot failure, not a style issue.
KERNEL_NAMES = ("procnto", "procnto-smp", "procnto-instr", "procnto-smp-instr")
STARTUP_NAMES = ("startup",)


def _is_exec(entry) -> bool:
    return entry.kind == "file" and bool(entry.mode & 0o111)


def validate_image(image: Image) -> list[Finding]:
    """Run every rule over a parsed image."""
    findings: list[Finding] = []
    header = image.header

    findings.append(Finding(
        "V-INFO-LAYOUT", "info",
        f"{'bootable' if image.bootable else 'bare imagefs'} image, "
        f"{image.endian}-endian, mountpoint {header.mountpoint!r}, "
        f"{len(image.entries)} entries, "
        f"image size {header.image_size} bytes "
        f"({header.image_size / 1024:.1f} KiB)",
    ))
    if image.bootable:
        startup = image.startup
        findings.append(Finding(
            "V-INFO-STARTUP", "info",
            f"startup header at 0x{startup.offset:x}: machine {startup.machine} ({startup.machine_name}), "
            f"image_paddr 0x{startup.image_paddr:08x}, "
            f"ram_paddr 0x{startup.ram_paddr:08x}, "
            f"compression {startup.compression}, "
            f"stored {startup.stored_size} bytes, "
            f"uncompressed filesystem {startup.imagefs_size} bytes",
        ))
        if startup.compression != "none":
            findings.append(Finding(
                "V-INFO-COMPRESSED", "info",
                f"filesystem region is {startup.compression}-compressed "
                f"({startup.stored_size - startup.startup_size} stored bytes "
                f"-> {startup.imagefs_size} uncompressed)",
            ))
            if startup.image_paddr == startup.ram_paddr:
                findings.append(Finding(
                    "V-COMPRESS-IN-PLACE", "error",
                    "compressed image cannot decompress in place: "
                    "image_paddr equals ram_paddr, but startup code needs "
                    "different load and run addresses to decompress",
                ))
        if startup.big_endian != header.big_endian:
            findings.append(Finding(
                "V-ENDIAN-MISMATCH", "error",
                f"startup header is {startup.endian}-endian but the imagefs "
                f"header is {header.endian}-endian; the two must agree",
            ))
        if startup.imagefs_size > startup.ram_size and startup.ram_size:
            findings.append(Finding(
                "V-SIZE-RAM", "warning",
                f"uncompressed filesystem ({startup.imagefs_size} bytes) is "
                f"larger than the RAM the startup program reserves "
                f"({startup.ram_size} bytes); the image may not fit in RAM",
            ))
        if startup.stored_size > len(image.source):
            findings.append(Finding(
                "V-SIZE-TRUNCATED", "error",
                f"stored_size {startup.stored_size} exceeds the file size "
                f"{len(image.source)}; the image is truncated",
            ))
        checks = image.startup_checksum()
        if checks is not None:
            stored, computed = checks
            if stored != computed:
                findings.append(Finding(
                    "V-CHECKSUM-STARTUP", "error",
                    f"startup trailer checksum mismatch: stored "
                    f"0x{stored:08x}, computed 0x{computed:08x}",
                ))
    else:
        findings.append(Finding(
            "V-INFO-BARE", "info",
            "bare imagefs (no startup header): a filesystem without a "
            "boot prefix or startup program; it cannot boot on its own",
        ))

    checks = image.image_checksum()
    if checks is not None:
        stored, computed = checks
        if stored != computed:
            findings.append(Finding(
                "V-CHECKSUM-IMAGE", "error",
                f"image trailer checksum mismatch: stored 0x{stored:08x}, "
                f"computed 0x{computed:08x}",
            ))
        else:
            findings.append(Finding(
                "V-INFO-CHECKSUM", "info",
                f"image trailer checksum OK (0x{stored:08x})",
            ))

    if not header.mountpoint:
        findings.append(Finding(
            "V-MOUNTPOINT", "warning",
            "image header has an empty mountpoint; mkifs normally writes "
            "'/' here",
        ))
    elif not header.mountpoint.startswith("/"):
        findings.append(Finding(
            "V-MOUNTPOINT", "warning",
            f"mountpoint {header.mountpoint!r} is not an absolute path",
        ))

    if header.chain_paddr:
        findings.append(Finding(
            "V-CHAINED", "info",
            f"image chains to another imagefs at physical address "
            f"0x{header.chain_paddr:08x}; entries in the chained image "
            "are not inspected by this run",
        ))

    if image.omitted:
        kinds = {}
        for omitted in image.omitted:
            kinds.setdefault(omitted.mode & imagefs.S_IFMT, 0)
            kinds[omitted.mode & imagefs.S_IFMT] += 1
        findings.append(Finding(
            "V-ZERO-INODE", "warning",
            f"{len(image.omitted)} directory entr{'y' if len(image.omitted) == 1 else 'ies'} "
            "with inode 0 were skipped (the kernel skips them too); "
            "they occupy space but are invisible at runtime",
        ))

    if not image.entries:
        findings.append(Finding(
            "V-EMPTY-IMAGE", "error",
            "the image contains no directory entries at all",
        ))
        return findings

    # --- duplicate paths and inodes -------------------------------------
    seen_paths: dict[str, int] = {}
    seen_inos: dict[int, str] = {}
    for entry in image.entries:
        if entry.path in seen_paths:
            findings.append(Finding(
                "V-DUPLICATE-PATH", "error",
                f"path {entry.path!r} appears more than once in the image",
                path=entry.path,
            ))
        else:
            seen_paths[entry.path] = entry.ino
        if entry.ino in seen_inos:
            findings.append(Finding(
                "V-DUPLICATE-INO", "warning",
                f"inode {entry.ino} is used by both {seen_inos[entry.ino]!r} "
                f"and {entry.path!r}",
                path=entry.path,
            ))
        else:
            seen_inos[entry.ino] = entry.path

    # --- boot essentials (best-effort) ----------------------------------
    by_path = {e.path: e for e in image.entries}
    by_name = {}
    for entry in image.entries:
        by_name.setdefault(entry.path.rsplit("/", 1)[-1], []).append(entry)

    def _has_prefix(names, prefix="proc/boot/"):
        return any(p.startswith(prefix) and p.rsplit("/", 1)[-1].startswith(n)
                   for p in by_path for n in names)

    if not any(_has_prefix((name,)) for name in KERNEL_NAMES):
        findings.append(Finding(
            "V-MISSING-PROCNTO", "error",
            "no procnto kernel found under proc/boot/ "
            "(best-effort: the image has no kernel to boot)",
        ))
    if not any(p.rsplit("/", 1)[-1].startswith("startup")
               for p in by_path if p.startswith("proc/boot/")):
        findings.append(Finding(
            "V-MISSING-STARTUP", "warning",
            "no startup-* program found under proc/boot/ "
            "(best-effort: the bootstrap section normally lists one)",
        ))

    script_ino = header.script_ino
    script_entry = None
    if script_ino:
        script_entry = next(
            (e for e in image.entries if e.ino == script_ino), None
        )
        if script_entry is None:
            findings.append(Finding(
                "V-SCRIPT-INO-DANGLING", "error",
                f"script_ino {script_ino} names an inode with no entry "
                "in the image",
            ))
    else:
        script_entry = image.find("proc/boot/.script") or image.find(".script")
        if script_entry is None:
            findings.append(Finding(
                "V-MISSING-SCRIPT", "error",
                "no startup script found (script_ino is 0 and no "
                "proc/boot/.script entry exists); nothing will run after "
                "the kernel starts",
            ))
    for ino in header.boot_ino:
        if ino and not any(e.ino == ino for e in image.entries):
            findings.append(Finding(
                "V-BOOT-INO-DANGLING", "error",
                f"boot_ino {ino} names an inode with no entry in the image",
            ))

    # --- dynamic linking (best-effort) ----------------------------------
    executables = [e for e in image.entries if _is_exec(e)]
    if executables:
        if not any(n.startswith("ldqnx") for n in by_name):
            findings.append(Finding(
                "V-MISSING-LINKER", "warning",
                f"the image has {len(executables)} executable files but no "
                "ldqnx dynamic linker; dynamically linked programs will "
                "fail to start (best-effort: static binaries do not need it)",
            ))
        if not any(n.startswith("libc.so") for n in by_name):
            findings.append(Finding(
                "V-MISSING-LIBC", "warning",
                "no libc.so found, but the image has executable files; "
                "dynamically linked programs need the C library "
                "(best-effort)",
            ))

    # --- symlinks --------------------------------------------------------
    for link in image.symlinks():
        target = link.target
        if not target:
            findings.append(Finding(
                "V-SYMLINK-EMPTY", "warning",
                "symlink has an empty target",
                path=link.path,
            ))
            continue
        if target.startswith("/dev/"):
            continue  # device nodes are created by drivers, not the image
        if target.startswith("/"):
            resolved = target.lstrip("/")
        else:
            parent = link.path.rsplit("/", 1)[0]
            resolved = f"{parent}/{target}" if parent else target
        # Normalise "." and ".." without touching the filesystem.
        parts: list[str] = []
        for piece in resolved.split("/"):
            if piece in ("", "."):
                continue
            if piece == "..":
                if parts:
                    parts.pop()
                continue
            parts.append(piece)
        resolved = "/".join(parts)
        if resolved not in by_path:
            findings.append(Finding(
                "V-BROKEN-SYMLINK", "error",
                f"symlink target {target!r} does not exist in the image",
                path=link.path,
            ))

    # --- file data extents ------------------------------------------------
    extents = []
    for entry in image.files():
        extents.append((entry.offset, entry.offset + entry.size, entry.path))
    extents.sort()
    for (start, end, path), (next_start, _, next_path) in zip(
        extents, extents[1:]
    ):
        if end > next_start:
            findings.append(Finding(
                "V-OVERLAP", "error",
                f"file data for {path!r} (ends at image offset {end}) "
                f"overlaps {next_path!r} (starts at {next_start})",
                path=path,
            ))
    for start, end, path in extents:
        if start < header.hdr_dir_size:
            findings.append(Finding(
                "V-OVERLAP-DIR", "error",
                f"file data for {path!r} starts at image offset {start}, "
                "inside the directory area",
                path=path,
            ))

    # --- permissions ------------------------------------------------------
    for entry in image.entries:
        if entry.kind == "file" and entry.path.startswith("proc/boot/"):
            if entry.mode & 0o002:
                findings.append(Finding(
                    "V-PERMS-WORLD-WRITABLE", "warning",
                    f"boot file is world-writable (mode "
                    f"0o{entry.mode & 0o7777:04o})",
                    path=entry.path,
                ))
            if entry.path.rsplit("/", 1)[-1].startswith("procnto") and not (
                entry.mode & 0o111
            ):
                findings.append(Finding(
                    "V-PERMS-NONEXEC", "error",
                    "the kernel is not marked executable",
                    path=entry.path,
                ))

    # --- boot script references (best-effort) ----------------------------
    if script_entry is not None and script_entry.kind == "file":
        try:
            script = image.file_bytes(script_entry).decode(
                "utf-8", errors="replace"
            )
        except Exception:
            script = ""
        for lineno, raw_line in enumerate(script.splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            for token in line.split():
                if token.startswith("/proc/boot/"):
                    ref = token.lstrip("/")
                    if ref not in by_path:
                        findings.append(Finding(
                            "V-SCRIPT-REF", "warning",
                            f"boot script line {lineno} references "
                            f"{token!r}, which is not in the image "
                            "(best-effort)",
                            path=script_entry.path,
                        ))
                    break

    return findings


def validate_bytes(data: bytes, lenient_startup: bool = False) -> list[Finding]:
    """Validate raw image bytes, tolerating unparseable inputs.

    A file that is not a QNX image at all yields one error finding.
    A UCL-compressed image yields the startup-header findings plus
    a warning that the filesystem itself could not be inspected.
    """
    try:
        image = parse(data, lenient_startup=lenient_startup)
    except UnsupportedCompressionError as exc:
        findings = [Finding(
            "V-UNSUPPORTED-COMPRESSION", "warning",
            f"{exc.message}; the filesystem contents could not be "
            "inspected, only the startup header",
        )]
        found = find_startup_header(data, lenient=lenient_startup)
        if found is not None:
            offset, startup = found
            findings.append(Finding(
                "V-INFO-STARTUP", "info",
                f"startup header at 0x{offset:x}: machine {startup.machine} ({startup.machine_name}), "
                f"compression {startup.compression}, stored "
                f"{startup.stored_size} bytes",
            ))
        return findings
    except IfsError as exc:
        return [Finding("V-PARSE-ERROR", "error", str(exc))]
    return validate_image(image)


def summarize(findings: list[Finding]) -> dict:
    """Count findings by severity."""
    counts = {"error": 0, "warning": 0, "info": 0}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return counts
