"""Bounded reads of the UTF-8 console captured from a scan process."""
from pathlib import Path


def read_console_chunk(file: Path, offset: int, limit: int) -> dict:
    """Read bounded UTF-8 chunks without breaking a character between responses."""
    try:
        total = file.stat().st_size
        start = min(offset, total)
        with file.open("rb") as stream:
            stream.seek(start)
            raw = stream.read(limit + 8)
    except FileNotFoundError:
        return {"text": "", "offset": 0, "next_offset": 0, "total": 0, "truncated": False}
    # Arbitrary callers may request a byte inside a codepoint. Advance to the
    # next boundary; subsequent returned offsets always start on a boundary.
    skip = 0
    while skip < len(raw) and raw[skip] & 0xC0 == 0x80:
        skip += 1
    start += skip
    raw = raw[skip:]
    end = min(limit, len(raw))
    while end < len(raw) and raw[end] & 0xC0 == 0x80:
        end += 1
    data = raw[:end]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        if exc.reason == "unexpected end of data":
            # A concurrent append can expose a temporarily incomplete final
            # codepoint. Leave it for the next request rather than corrupt it.
            data = data[:exc.start]
        text = data.decode("utf-8", "replace")
    next_offset = start + len(data)
    return {"text": text, "offset": start, "next_offset": next_offset,
            "total": total, "truncated": next_offset < total}
