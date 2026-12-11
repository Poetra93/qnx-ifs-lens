"""Command line interface for qnx-ifs-lens.

Usage::

    ifs-lens list IMAGE               dumpifs-style content listing
    ifs-lens info IMAGE               startup + image header summary
    ifs-lens validate IMAGE           run the boot checks (exit 1 on errors)
    ifs-lens report IMAGE             full boot report (human or JSON)
    ifs-lens extract IMAGE ENTRY      extract one file from the image
    ifs-lens check-buildfile FILE     validate a mkifs buildfile

Exit codes: 0 = OK / no errors, 1 = errors found, 2 = usage or parse
failure.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .buildfile import load_buildfile
from .errors import IfsError
from .image import parse
from .validate import summarize, validate_bytes, validate_image

EXIT_OK = 0
EXIT_ERRORS = 1
EXIT_USAGE = 2


def _read(path: str) -> bytes:
    try:
        with open(path, "rb") as handle:
            return handle.read()
    except OSError as exc:
        print(f"ifs-lens: cannot read {path}: {exc}", file=sys.stderr)
        raise SystemExit(EXIT_USAGE) from exc


def _load_image(path: str, lenient: bool = False):
    try:
        return parse(_read(path), lenient_startup=lenient)
    except IfsError as exc:
        print(f"ifs-lens: {exc}", file=sys.stderr)
        raise SystemExit(EXIT_USAGE) from exc


def _type_letter(entry) -> str:
    return {
        "file": "-",
        "dir": "d",
        "symlink": "l",
        "char": "c",
        "block": "b",
        "fifo": "p",
        "named": "n",
        "socket": "s",
    }.get(entry.kind, "?")


def cmd_list(args) -> int:
    image = _load_image(args.image, lenient=args.lenient)
    print(f"{'Offset':>10} {'Size':>10}  Name")
    for entry in image.entries:
        if entry.kind == "file":
            offset = image.header_offset + entry.offset
            size = entry.size
            name = entry.path
        elif entry.kind == "symlink":
            offset = None
            size = len(entry.raw_target)
            name = f"{entry.path} -> {entry.target}"
        else:
            offset = None
            size = 0
            name = entry.path
        off = f"{offset:x}" if offset is not None else "----"
        print(f"{off:>10} {size:>10x}  {name}")
    checks = image.image_checksum()
    if checks is not None:
        stored, computed = checks
        mark = "OK" if stored == computed else "MISMATCH"
        print(f"Checksums: image=0x{stored:08x} ({mark})")
    return EXIT_OK


def cmd_info(args) -> int:
    image = _load_image(args.image, lenient=args.lenient)
    header = image.header
    print(f"file:        {args.image}")
    print(f"kind:        {'bootable image' if image.bootable else 'bare imagefs'}")
    print(f"byte order:  {image.endian}")
    print(f"mountpoint:  {header.mountpoint!r}")
    print(f"image size:  {header.image_size} bytes")
    print(f"entries:     {len(image.entries)} "
          f"({len(image.files())} files, {len(image.directories())} dirs, "
          f"{len(image.symlinks())} symlinks)")
    if image.omitted:
        print(f"omitted:     {len(image.omitted)} zero-inode dirents skipped")
    if image.bootable:
        startup = image.startup
        print(f"startup:     offset 0x{startup.offset:x}, "
              f"machine {startup.machine} ({startup.machine_name}), header {startup.header_size} bytes")
        print(f"addresses:   image_paddr 0x{startup.image_paddr:08x}, "
              f"ram_paddr 0x{startup.ram_paddr:08x}, "
              f"paddr_bias 0x{startup.paddr_bias:08x}")
        print(f"sizes:       startup {startup.startup_size}, "
              f"stored {startup.stored_size}, "
              f"filesystem {startup.imagefs_size} uncompressed")
        print(f"compression: {startup.compression}")
        checks = image.startup_checksum()
        if checks is not None:
            stored, computed = checks
            mark = "OK" if stored == computed else "MISMATCH"
            print(f"startup cksum: 0x{stored:08x} ({mark})")
    checks = image.image_checksum()
    if checks is not None:
        stored, computed = checks
        mark = "OK" if stored == computed else "MISMATCH"
        print(f"image cksum:   0x{stored:08x} ({mark})")
    return EXIT_OK


def _print_findings(findings, json_out: bool) -> int:
    counts = summarize(findings)
    if json_out:
        payload = {
            "summary": counts,
            "findings": [
                {
                    "code": f.code,
                    "severity": f.severity,
                    "message": f.message,
                    "path": f.path,
                    "detail": f.detail,
                }
                for f in findings
            ],
        }
        print(json.dumps(payload, indent=2))
    else:
        for finding in findings:
            print(str(finding))
        print(
            f"\n{counts['error']} error(s), {counts['warning']} warning(s), "
            f"{counts['info']} info"
        )
    return EXIT_ERRORS if counts["error"] else EXIT_OK


def cmd_validate(args) -> int:
    data = _read(args.image)
    findings = validate_bytes(data, lenient_startup=args.lenient)
    return _print_findings(findings, args.format == "json")


def cmd_report(args) -> int:
    data = _read(args.image)
    try:
        image = parse(data, lenient_startup=args.lenient)
    except IfsError as exc:
        print(f"ifs-lens: {exc}", file=sys.stderr)
        return EXIT_USAGE
    findings = validate_image(image)
    if args.format == "json":
        payload = {
            "file": args.image,
            "kind": "bootable" if image.bootable else "bare imagefs",
            "endian": image.endian,
            "mountpoint": image.mountpoint,
            "entries": [
                {
                    "path": e.path,
                    "kind": e.kind,
                    "ino": e.ino,
                    "mode": oct(e.mode),
                    "uid": e.uid,
                    "gid": e.gid,
                    "mtime": e.mtime,
                    "size": e.size if e.kind == "file" else None,
                    "target": e.target if e.kind == "symlink" else None,
                }
                for e in image.entries
            ],
            "summary": summarize(findings),
            "findings": [
                {
                    "code": f.code,
                    "severity": f.severity,
                    "message": f.message,
                    "path": f.path,
                }
                for f in findings
            ],
        }
        print(json.dumps(payload, indent=2))
        return EXIT_ERRORS if summarize(findings)["error"] else EXIT_OK
    if args.format == "markdown":
        print(f"# Boot report: {args.image}")
        print()
        print(f"- Kind: {'bootable image' if image.bootable else 'bare imagefs'}")
        print(f"- Byte order: {image.endian}")
        print(f"- Mountpoint: `{image.mountpoint}`")
        print(f"- Entries: {len(image.entries)}")
        print()
        print("## Findings")
        print()
        for finding in findings:
            print(f"- **{finding.severity.upper()} [{finding.code}]** "
                  f"{finding.message}")
        print()
        print("## Contents")
        print()
        for entry in image.entries:
            extra = ""
            if entry.kind == "file":
                extra = f" ({entry.size} bytes)"
            elif entry.kind == "symlink":
                extra = f" -> {entry.target}"
            print(f"- `{_type_letter(entry)}{entry.mode & 0o7777:04o}` "
                  f"{entry.path}{extra}")
        return EXIT_ERRORS if summarize(findings)["error"] else EXIT_OK
    # Human text report.
    print(f"Boot report: {args.image}")
    print(f"  Kind: {'bootable image' if image.bootable else 'bare imagefs'}")
    print(f"  Byte order: {image.endian}")
    print(f"  Mountpoint: {header_mountpoint(image)}")
    print(f"  Entries: {len(image.entries)}")
    print()
    print("Findings:")
    for finding in findings:
        print(f"  {finding}")
    print()
    print("Contents:")
    for entry in image.entries:
        extra = ""
        if entry.kind == "file":
            extra = f" ({entry.size} bytes)"
        elif entry.kind == "symlink":
            extra = f" -> {entry.target}"
        print(f"  {_type_letter(entry)}{entry.mode & 0o7777:04o} "
              f"{entry.path}{extra}")
    counts = summarize(findings)
    print(f"\n{counts['error']} error(s), {counts['warning']} warning(s), "
          f"{counts['info']} info")
    return EXIT_ERRORS if counts["error"] else EXIT_OK


def header_mountpoint(image) -> str:
    return repr(image.header.mountpoint)


def cmd_extract(args) -> int:
    image = _load_image(args.image, lenient=args.lenient)
    entry = image.find(args.entry)
    if entry is None:
        print(f"ifs-lens: no entry {args.entry!r} in the image", file=sys.stderr)
        return EXIT_USAGE
    if entry.kind != "file":
        print(
            f"ifs-lens: {args.entry!r} is a {entry.kind}, not a file",
            file=sys.stderr,
        )
        return EXIT_USAGE
    out = args.out or os.path.basename(entry.path)
    try:
        with open(out, "wb") as handle:
            handle.write(image.file_bytes(entry))
    except OSError as exc:
        print(f"ifs-lens: cannot write {out}: {exc}", file=sys.stderr)
        return EXIT_USAGE
    print(f"extracted {entry.path} ({entry.size} bytes) -> {out}")
    return EXIT_OK


def cmd_check_buildfile(args) -> int:
    try:
        buildfile = load_buildfile(args.buildfile)
    except IfsError as exc:
        print(f"ifs-lens: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if args.format == "json":
        print(json.dumps({
            "file": args.buildfile,
            "entries": len(buildfile.entries()),
            "errors": len(buildfile.errors),
            "warnings": len(buildfile.warnings),
            "issues": [
                {"lineno": i.lineno, "code": i.code,
                 "severity": i.severity, "message": i.message}
                for i in buildfile.issues
            ],
        }, indent=2))
    else:
        for issue in buildfile.issues:
            print(str(issue))
        print(
            f"\n{len(buildfile.entries())} entries, "
            f"{len(buildfile.errors)} error(s), "
            f"{len(buildfile.warnings)} warning(s)"
        )
    return EXIT_ERRORS if buildfile.errors else EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ifs-lens",
        description="Inspect and validate QNX 8.0 system images (IFS) "
                    "and mkifs buildfiles.",
    )
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    for name, help_text in [
        ("list", "list the contents of an image (dumpifs style)"),
        ("info", "show startup and image header details"),
        ("validate", "run the boot checks (exit 1 when errors are found)"),
        ("report", "full boot report: findings plus contents"),
    ]:
        child = sub.add_parser(name, help=help_text)
        child.add_argument("image", help="QNX IFS image file")
        child.add_argument("--format", choices=["human", "json", "markdown"],
                           default="human",
                           help="output format (validate/report)")
        child.add_argument("--lenient", action="store_true",
                           help="relax startup-header reserve-field checks "
                                "(dumpifs -z behaviour)")
        child.set_defaults(func={"list": cmd_list, "info": cmd_info,
                                 "validate": cmd_validate,
                                 "report": cmd_report}[name])

    extract = sub.add_parser("extract", help="extract one file from an image")
    extract.add_argument("image", help="QNX IFS image file")
    extract.add_argument("entry", help="path of the file inside the image")
    extract.add_argument("--out", help="output path (default: basename)")
    extract.add_argument("--lenient", action="store_true")
    extract.set_defaults(func=cmd_extract)

    check = sub.add_parser("check-buildfile",
                           help="validate a mkifs buildfile")
    check.add_argument("buildfile", help="buildfile to check")
    check.add_argument("--format", choices=["human", "json"], default="human")
    check.set_defaults(func=cmd_check_buildfile)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
