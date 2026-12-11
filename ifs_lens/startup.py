"""Parsing and validation of the QNX IFS startup header.

The startup header is the first structure the boot loader looks for in a
bootable QNX image. It describes the startup program itself and the image
filesystem that follows it. Layout (from the public QNX documentation and
the independently written ``qnx-ifs`` format reference):

    offset  size  field
    ------  ----  -----
    0       4     signature  0x00FF7EEB (LE bytes EB 7E FF 00,
                              BE bytes 00 FF 7E EB)
    4       2     version    (1)
    6       1     flags1     bit 0x02 = big endian;
                              bits 0x1c = compression
                              (0x00 none, 0x04 zlib, 0x08 LZO1X, 0x0c UCL)
    7       1     flags2     (must be 0)
    8       2     header_size (normally 256, at least 64)
    10      2     machine    (target machine type, from sys/elf.h;
                              QNX docs: "Machine type, from sys/elf.h")
    12      4     startup_vaddr
    16      4     paddr_bias
    20      4     image_paddr
    24      4     ram_paddr
    28      4     ram_size
    32      4     startup_size   (header + startup program, uncompressed)
    36      4     stored_size    (whole stored image incl. this header)
    40      4     imagefs_paddr
    44      4     imagefs_size   (uncompressed filesystem size)
    48      2     preboot_size
    50      14    zeros          (must be zero; dumpifs -z relaxes this)

The on-disk ``struct startup_header`` is normally 256 bytes; only the
first 64 bytes are fixed fields, and the startup program begins after
``header_size`` bytes.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from .errors import (
    BadStartupHeaderError,
    TruncatedError,
    UnknownCompressionError,
)

STARTUP_MAGIC_LE = b"\xeb\x7e\xff\x00"
STARTUP_MAGIC_BE = b"\x00\xff\x7e\xeb"
STARTUP_HDR_VERSION = 1
# Fixed 64-byte prefix we parse; the full on-disk header is normally 256.
STARTUP_HEADER_SIZE = 64
STARTUP_HEADER_FULL_SIZE = 256

# flags1 bits
FLAG_BIGENDIAN = 0x02
FLAG_COMPRESS_MASK = 0x1C
COMPRESS_NONE = 0x00
COMPRESS_ZLIB = 0x04
COMPRESS_LZO = 0x08
COMPRESS_UCL = 0x0C

# Machine types are ELF e_machine values (the QNX startup-header docs
# define the field as "Machine type, from sys/elf.h"). Only the
# architectures QNX has targeted are named; anything else is reported
# as unknown rather than guessed.
MACHINE_NAMES = {
    0: "none",
    3: "x86",
    8: "mips",
    10: "mips-rs3-le",
    20: "powerpc",
    21: "powerpc64",
    40: "arm",
    42: "superh",
    50: "ia-64",
    62: "x86_64",
    75: "vax",
    87: "v850",
    88: "arc",
    165: "arc-a5",
    183: "aarch64",
    243: "risc-v",
}


def machine_name(machine: int) -> str:
    """Decode a startup-header machine value to a CPU name."""
    return MACHINE_NAMES.get(machine, "unknown")


COMPRESSION_NAMES = {
    COMPRESS_NONE: "none",
    COMPRESS_ZLIB: "zlib",
    COMPRESS_LZO: "lzo1x",
    COMPRESS_UCL: "ucl-nrv2b",
}


@dataclass(frozen=True)
class StartupHeader:
    """A validated QNX startup header."""

    offset: int
    header_size: int
    machine: int
    startup_vaddr: int
    paddr_bias: int
    image_paddr: int
    ram_paddr: int
    ram_size: int
    startup_size: int
    stored_size: int
    imagefs_paddr: int
    imagefs_size: int
    preboot_size: int
    big_endian: bool
    compression: str
    compression_code: int
    flags1: int
    flags2: int

    @property
    def machine_name(self) -> str:
        return machine_name(self.machine)

    @property
    def endian(self) -> str:
        return "big" if self.big_endian else "little"

    @property
    def filesystem_offset(self) -> int:
        """File offset where the (possibly compressed) filesystem starts."""
        return self.offset + self.startup_size

    @property
    def filesystem_stored_size(self) -> int:
        """Stored size of the filesystem region."""
        return self.stored_size - self.startup_size


def parse_startup_header(data: bytes, offset: int, lenient: bool = False) -> StartupHeader:
    """Parse and validate the startup header at ``offset``.

    ``lenient`` relaxes only the reserve-field and ``flags2`` checks (the
    ``dumpifs -z`` behaviour for damaged or vendor-patched images).
    Signature, version, and size relationships are always enforced.
    """
    if offset < 0 or len(data) - offset < STARTUP_HEADER_SIZE:
        raise TruncatedError(
            "not enough bytes for a startup header", offset=offset
        )
    chunk = data[offset : offset + STARTUP_HEADER_SIZE]
    magic = chunk[0:4]
    if magic not in (STARTUP_MAGIC_LE, STARTUP_MAGIC_BE):
        raise BadStartupHeaderError(
            "bad startup signature (expected 0x00FF7EEB)", offset=offset
        )
    # The magic and flag bytes are endian neutral, so the byte order is
    # known before the rest of the header is read: it comes from the
    # flags1 big-endian bit, not from the magic orientation.
    flags1 = chunk[6]
    flags2 = chunk[7]
    big_endian = bool(flags1 & FLAG_BIGENDIAN)
    fmt = ">" if big_endian else "<"
    version = struct.unpack_from(fmt + "H", chunk, 4)[0]
    if version != STARTUP_HDR_VERSION:
        raise BadStartupHeaderError(
            f"unsupported startup header version {version} "
            f"(expected {STARTUP_HDR_VERSION})",
            offset=offset,
        )
    if not lenient and flags2 != 0:
        raise BadStartupHeaderError(
            f"flags2 must be 0, got 0x{flags2:02x}", offset=offset
        )
    if not lenient and any(chunk[50:64]):
        raise BadStartupHeaderError(
            "startup header reserve fields must be zero", offset=offset
        )
    header_size = struct.unpack_from(fmt + "H", chunk, 8)[0]
    if header_size < STARTUP_HEADER_SIZE:
        raise BadStartupHeaderError(
            f"header_size {header_size} is smaller than the 64-byte prefix",
            offset=offset,
        )
    (machine, startup_vaddr, paddr_bias, image_paddr, ram_paddr,
     ram_size, startup_size, stored_size, imagefs_paddr,
     imagefs_size) = struct.unpack_from(fmt + "h9I", chunk, 10)
    preboot_size = struct.unpack_from(fmt + "H", chunk, 48)[0]
    if startup_size < header_size:
        raise BadStartupHeaderError(
            f"startup_size {startup_size} < header_size {header_size}",
            offset=offset,
        )
    if stored_size < startup_size:
        raise BadStartupHeaderError(
            f"stored_size {stored_size} < startup_size {startup_size}",
            offset=offset,
        )
    compress_code = flags1 & FLAG_COMPRESS_MASK
    if compress_code not in COMPRESSION_NAMES:
        raise UnknownCompressionError(
            f"unknown compression code 0x{compress_code:02x} in flags1",
            offset=offset,
        )
    return StartupHeader(
        offset=offset,
        header_size=header_size,
        machine=machine,
        startup_vaddr=startup_vaddr,
        paddr_bias=paddr_bias,
        image_paddr=image_paddr,
        ram_paddr=ram_paddr,
        ram_size=ram_size,
        startup_size=startup_size,
        stored_size=stored_size,
        imagefs_paddr=imagefs_paddr,
        imagefs_size=imagefs_size,
        preboot_size=preboot_size,
        big_endian=bool(flags1 & FLAG_BIGENDIAN),
        compression=COMPRESSION_NAMES[compress_code],
        compression_code=compress_code,
        flags1=flags1,
        flags2=flags2,
    )


def find_startup_header(data: bytes, lenient: bool = False):
    """Scan ``data`` for the first valid startup header.

    Returns ``(offset, StartupHeader)`` or ``None``. A boot prefix (for
    example ``raw.boot``) may precede the header, so the scan starts at
    every offset whose first byte could begin either magic. A candidate
    is accepted only when the whole header validates, so look-alike
    bytes inside file contents cannot hijack the parse.
    """
    limit = len(data) - STARTUP_HEADER_SIZE
    if limit < 0:
        return None
    first_bytes = (STARTUP_MAGIC_LE[0], STARTUP_MAGIC_BE[0])
    for off in range(limit + 1):
        if data[off] not in first_bytes:
            continue
        if data[off : off + 4] not in (STARTUP_MAGIC_LE, STARTUP_MAGIC_BE):
            continue
        try:
            return off, parse_startup_header(data, off, lenient=lenient)
        except (BadStartupHeaderError, UnknownCompressionError, TruncatedError):
            continue
    return None
