"""Pure-Python LZO1X decompressor (standard library only).

Implements the LZO1X stream format used for QNX IFS filesystem
regions: literal runs and M1/M2/M3/M4 back-references, terminated by
the M4 end-of-stream marker (``17, 0, 0``). Written from the format
description; every read and copy is bounds-checked so corrupt input
raises :class:`~ifs_lens.errors.DecompressError` instead of producing
garbage or running unbounded.
"""

from __future__ import annotations

from .errors import DecompressError

# Largest back-reference distance an M4 match can encode, and the
# extra bias applied to the short M1 form after a literal run.
_M4_MAX_OFFSET = 0xBFFF
_M1_LITERAL_BIAS = 0x800


def decompress_lzo1x(data: bytes, max_output: int) -> bytes:
    """Decompress one LZO1X stream, refusing output over ``max_output``."""
    out = bytearray()
    ip = 0
    n = len(data)

    def need(count: int) -> None:
        if ip + count > n:
            raise DecompressError("truncated LZO1X stream")

    def copy_literals(count: int) -> None:
        nonlocal ip
        need(count)
        if len(out) + count > max_output:
            raise DecompressError(
                f"LZO1X output exceeds limit {max_output}")
        out.extend(data[ip:ip + count])
        ip += count

    def copy_match(offset: int, count: int) -> None:
        if offset <= 0 or offset > len(out):
            raise DecompressError(
                f"LZO1X match offset {offset} outside output "
                f"({len(out)} bytes so far)")
        if len(out) + count > max_output:
            raise DecompressError(
                f"LZO1X output exceeds limit {max_output}")
        start = len(out) - offset
        for i in range(count):
            out.append(out[start + i])

    def extension(base: int) -> int:
        """Length extension: 255 per zero byte, then a final byte."""
        nonlocal ip
        total = base
        while True:
            need(1)
            byte = data[ip]
            ip += 1
            if byte:
                return total + byte
            total += 255
            if total > max_output:
                raise DecompressError(
                    f"LZO1X output exceeds limit {max_output}")

    if n == 0:
        raise DecompressError("empty LZO1X stream")

    # First instruction may be a short literal run encoded directly.
    state = "main"
    if data[0] > 17:
        count = data[0] - 17
        ip = 1
        if count < 4:
            state = "match_next_literals"
            pending = count
        else:
            copy_literals(count)
            state = "first_literal"
    while True:
        if state == "main":
            need(1)
            t = data[ip]
            ip += 1
            if t >= 16:
                state = "match"
                continue
            # Literal run: t+3 bytes, with extension when t == 0.
            if t == 0:
                t = extension(15)
            copy_literals(t + 3)
            state = "first_literal"
            continue
        if state == "first_literal":
            need(1)
            t = data[ip]
            ip += 1
            if t >= 16:
                state = "match"
                continue
            # Short M1 match, length 3, biased offset.
            need(1)
            offset = 1 + _M1_LITERAL_BIAS + (t >> 2) + (data[ip] << 2)
            ip += 1
            copy_match(offset, 3)
            state = "match_done"
            last = data[ip - 2]
            continue
        if state == "match":
            if t >= 64:
                # M2: length 3-8, offset up to 2048.
                need(1)
                offset = 1 + ((t >> 2) & 0x07) + (data[ip] << 3)
                ip += 1
                copy_match(offset, (t >> 5) + 1)
            elif t >= 32:
                # M3: length 2-33 (+extension), offset up to 16384.
                length = t & 0x1F
                if length == 0:
                    length = extension(31)
                need(2)
                offset = 1 + ((data[ip] | (data[ip + 1] << 8)) >> 2)
                ip += 2
                copy_match(offset, length + 2)
            elif t >= 16:
                # M4: length 2-9 (+extension), offset up to 49151;
                # offset == len(out) before the bias is end-of-stream.
                offset = (t & 0x08) << 11
                length = t & 0x07
                if length == 0:
                    length = extension(7)
                need(2)
                offset += (data[ip] | (data[ip + 1] << 8)) >> 2
                ip += 2
                if offset == 0:
                    break  # end-of-stream marker
                copy_match(offset + 0x4000, length + 2)
            else:
                # M1: length 2, offset up to 1024.
                need(1)
                offset = 1 + (t >> 2) + (data[ip] << 2)
                ip += 1
                copy_match(offset, 2)
            last = data[ip - 2]
            state = "match_done"
            continue
        if state == "match_done":
            # Low two bits of the match's penultimate byte count the
            # literal bytes that follow the match.
            pending = last & 0x03
            if pending == 0:
                state = "main"
            else:
                state = "match_next_literals"
            continue
        if state == "match_next_literals":
            copy_literals(pending)
            need(1)
            t = data[ip]
            ip += 1
            state = "match"
            continue
        raise DecompressError(f"internal LZO1X state {state!r}")

    if ip != n:
        raise DecompressError(
            f"{n - ip} trailing bytes after LZO1X end-of-stream marker")
    return bytes(out)
