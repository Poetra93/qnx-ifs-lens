"""Error types for qnx-ifs-lens.

Every parse failure raises one of these, carrying a machine-readable
``code`` so the CLI and the validation engine can report precisely what
went wrong instead of a bare traceback.
"""


class IfsError(Exception):
    """Base class for all qnx-ifs-lens errors."""

    code = "E-GENERIC"

    def __init__(self, message, code=None, offset=None):
        super().__init__(message)
        self.message = message
        if code is not None:
            self.code = code
        self.offset = offset

    def __str__(self):
        if self.offset is not None:
            return f"[{self.code}] {self.message} (offset 0x{self.offset:x})"
        return f"[{self.code}] {self.message}"


class TruncatedError(IfsError):
    """The input ends before a structure that must be there."""

    code = "E-TRUNCATED"


class BadStartupHeaderError(IfsError):
    """The startup header fails signature, version, or size validation."""

    code = "E-BAD-STARTUP-HEADER"


class UnknownCompressionError(IfsError):
    """The startup header names a compression type we do not recognise."""

    code = "E-UNKNOWN-COMPRESSION"


class BadImageHeaderError(IfsError):
    """The imagefs header fails signature or size validation."""

    code = "E-BAD-IMAGE-HEADER"


class BadDirentError(IfsError):
    """A directory entry is malformed or points outside the image."""

    code = "E-BAD-DIRENT"


class UnterminatedDirentsError(IfsError):
    """The directory entry chain runs off the end of the directory area."""

    code = "E-UNTERMINATED-DIRENTS"


class UnknownDirentTypeError(IfsError):
    """A directory entry has file-type bits mkifs never produces."""

    code = "E-UNKNOWN-DIRENT-TYPE"


class DecompressError(IfsError):
    """A compressed filesystem region cannot be decompressed."""

    code = "E-DECOMPRESS"


class UnsupportedCompressionError(IfsError):
    """The image uses a compression codec this build cannot decode.

    qnx-ifs-lens decodes zlib/gzip regions with the Python standard
    library. LZO1X and UCL NRV2B regions are *detected* and reported, but
    their payloads need the reference decoders (or the QNX SDP); the
    parser reports the image structure around them instead of failing
    the whole run.
    """

    code = "E-UNSUPPORTED-COMPRESSION"


class BuildfileError(IfsError):
    """A buildfile fails syntax or attribute validation."""

    code = "E-BUILDFILE"
