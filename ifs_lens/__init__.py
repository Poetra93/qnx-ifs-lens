"""qnx-ifs-lens: inspect and validate QNX 8.0 system images (IFS) and buildfiles.

A Linux host tool for the QNX Global Hackathon 2026 (Developer Tooling &
Host Tools category). It parses the QNX image filesystem format produced by
``mkifs`` -- the startup header, the ``imagefs`` header, and the directory
entry chain -- and checks the image for the mistakes that most often break
a boot: a missing kernel or boot script, a broken symlink, a bad checksum,
an oversized image, and more.

Pure Python standard library. No QNX SDK is required to run it.
"""

__version__ = "0.1.0"
__all__ = ["__version__"]
