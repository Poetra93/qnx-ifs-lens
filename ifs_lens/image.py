"""Top-level image model: parse a bootable QNX image or a bare ``imagefs``.

Resolution order (deterministic, mirroring the reference behaviour):

1. A bare ``imagefs`` header at offset 0 wins -- an embedded look-alike
   string inside file contents cannot hijack the parse.
2. Otherwise the whole buffer is scanned for a valid startup header;
   the filesystem region ``[startup_size, stored_size)`` is then
   decompressed (if needed) and parsed as an ``imagefs``.

The model exposes the parsed entries, the raw file bytes of any regular
file, and both trailer checksums (stored vs. recomputed).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from . import imagefs
from .errors import BadImageHeaderError, IfsError, TruncatedError
from .startup import StartupHeader, find_startup_header


@dataclass
class Image:
    """A parsed QNX IFS image (bootable or bare filesystem)."""

    source: bytes
    header_offset: int
    header: imagefs.ImageHeader
    entries: list
    omitted: list = field(default_factory=list)
    startup: StartupHeader | None = None
    startup_offset: int = 0
    # Filesystem bytes as stored (compressed region decompressed).
    filesystem: bytes = b""
    # True when the filesystem region was compressed on disk.
    compressed: bool = False
    compression: str = "none"

    @property
    def bootable(self) -> bool:
        return self.startup is not None

    @property
    def big_endian(self) -> bool:
        return self.header.big_endian

    @property
    def endian(self) -> str:
        return "big" if self.big_endian else "little"

    @property
    def mountpoint(self) -> str:
        return self.header.mountpoint

    @property
    def total_size(self) -> int:
        """Bytes consumed by the image within ``source``."""
        if self.startup is not None:
            return self.startup_offset + self.startup.stored_size
        return self.header_offset + self.header.image_size

    def file_bytes(self, entry: imagefs.Entry) -> bytes:
        """Contents of a regular-file entry (empty for other kinds)."""
        if entry.kind != "file":
            return b""
        return self.filesystem[entry.offset : entry.offset + entry.size]

    def startup_bytes(self) -> bytes:
        """The uncompressed startup program section (bootable images)."""
        if self.startup is None:
            return b""
        start = self.startup_offset + self.startup.header_size
        end = self.startup_offset + self.startup.startup_size
        return self.source[start:end]

    def image_checksum(self):
        """``(stored, computed)`` filesystem trailer pair, or ``None``."""
        return imagefs.read_trailer_checksum(
            self.filesystem, 0, self.header.image_size, self.big_endian
        )

    def startup_checksum(self):
        """``(stored, computed)`` startup trailer pair, or ``None``."""
        if self.startup is None:
            return None
        return imagefs.read_trailer_checksum(
            self.source, self.startup_offset, self.startup.startup_size,
            self.startup.big_endian,
        )

    def find(self, path: str):
        """First entry whose path equals ``path`` (no leading slash)."""
        wanted = path.lstrip("/")
        for entry in self.entries:
            if entry.path == wanted:
                return entry
        return None

    def find_all(self, name: str):
        """Entries whose final path component equals ``name``."""
        return [e for e in self.entries if e.path.rsplit("/", 1)[-1] == name]

    def files(self):
        return [e for e in self.entries if e.kind == "file"]

    def directories(self):
        return [e for e in self.entries if e.kind == "dir"]

    def symlinks(self):
        return [e for e in self.entries if e.kind == "symlink"]


def _parse_filesystem(fs_bytes: bytes, header_offset: int) -> Image:
    header, big_endian = imagefs.parse_image_header(fs_bytes, header_offset)
    dir_pos = header_offset + header.dir_offset
    dir_end = header_offset + header.hdr_dir_size
    data_end = header_offset + header.image_size
    entries, omitted = imagefs.parse_dirents(
        fs_bytes, header_offset, dir_pos, big_endian, dir_end, data_end
    )
    return Image(
        source=b"",
        header_offset=header_offset,
        header=header,
        entries=entries,
        omitted=omitted,
        filesystem=fs_bytes,
    )


def parse(data: bytes, lenient_startup: bool = False) -> Image:
    """Parse ``data`` as a bootable QNX image or a bare ``imagefs``.

    Raises :class:`IfsError` (or a subclass) with a precise code when
    the input is not a recognisable image.
    """
    if len(data) < imagefs.IMAGE_HEADER_SIZE:
        raise TruncatedError("input is too small to hold any QNX image header")
    # 1. Bare imagefs at offset 0 takes precedence.
    if data[:7] == imagefs.IMAGE_SIGNATURE:
        try:
            image = _parse_filesystem(data, 0)
            image.source = data
            return image
        except (BadImageHeaderError, TruncatedError):
            # Fall through: maybe a bootable image whose startup program
            # happens to start with those bytes is unlikely, but a
            # truncated bare header is not a bootable image either.
            raise
    # 2. Bootable image: scan for a startup header.
    found = find_startup_header(data, lenient=lenient_startup)
    if found is None:
        raise BadImageHeaderError(
            "no startup header (signature 0x00FF7EEB) and no bare "
            '"imagefs" header found'
        )
    startup_offset, startup = found
    fs_start = startup_offset + startup.startup_size
    fs_end = startup_offset + startup.stored_size
    if fs_end > len(data):
        raise TruncatedError(
            f"stored_size {startup.stored_size} runs past the end of the file",
            offset=startup_offset,
        )
    region = data[fs_start:fs_end]
    if startup.compression == "none":
        fs_bytes = bytes(region)
        compressed = False
    else:
        fs_bytes = imagefs.decompress_region(region, startup.compression)
        compressed = True
    try:
        image = _parse_filesystem(fs_bytes, 0)
    except (BadImageHeaderError, TruncatedError) as exc:
        raise IfsError(
            f"filesystem region after the startup header does not parse: {exc}",
            code=getattr(exc, "code", "E-BAD-IMAGE-HEADER"),
            offset=startup_offset,
        ) from exc
    image.source = data
    image.startup = startup
    image.startup_offset = startup_offset
    image.compressed = compressed
    image.compression = startup.compression
    # For a bootable image the filesystem bytes are the (decompressed)
    # region; the header offset within them is 0.
    image.filesystem = fs_bytes
    return image
