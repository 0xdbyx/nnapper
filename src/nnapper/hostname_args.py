"""Preserve explicit NSE arguments while supplying a pinned hostname context.

Only Nmap libraries honoring http.host / tls.servername use these defaults.
They do not replace Nmap's numeric scan target or change core version probes.
"""
from __future__ import annotations

import re
from collections.abc import Sequence


def _argument_keys(value: str) -> set[str]:
    """Read top-level NSE field names without mistaking quoted/nested values.

    Nmap's argument grammar uses quoted/unquoted strings, nested braces, and
    comma/newline field separators. Preserve the source values verbatim; this
    lexer only decides whether a caller has already supplied our two keys.
    """
    keys: set[str] = set()
    quote = ""
    escaped = False
    token_start = True
    depth = 0
    start = 0
    equals: int | None = None

    def finish(end: int) -> None:
        nonlocal start, equals
        if equals is not None:
            key = value[start:equals].strip()
            if len(key) >= 2 and key[0] in "\"'" and key[-1] == key[0]:
                mark = key[0]
                key = re.sub(r"\\([\\" + re.escape(mark) + r"])", r"\1", key[1:-1])
            keys.add(key)
        start, equals = end + 1, None

    for index, char in enumerate(value):
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = ""
            continue
        if token_start and char in "\"'":
            quote = char
            token_start = False
        elif char == "{":
            depth += 1
            token_start = True
        elif char == "}":
            depth -= 1
            token_start = False
            if depth < 0:
                raise ValueError("Unbalanced --script-args braces; cannot add an FQDN context.")
        elif char == "=":
            if depth == 0 and equals is None:
                equals = index
            token_start = True
        elif char in ",\n":
            if depth == 0:
                finish(index)
            token_start = True
        elif not char.isspace():
            # Quotes inside an unquoted token are ordinary characters in
            # Nmap's grammar (for example useragent=Client's scanner).
            token_start = False
    if quote or depth:
        raise ValueError("Unclosed --script-args quote or table; cannot add an FQDN context.")
    finish(len(value))
    return keys


def with_hostname_args(args: Sequence[str], hostname: str | None) -> list[str]:
    """Copy argv options, adding missing HTTP Host and TLS SNI NSE defaults.

    Existing script argument values and explicit overrides are retained.
    Numeric-only contexts are returned unchanged for backwards compatibility.
    """
    result = list(args)
    if hostname is None:
        return result
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if (not isinstance(hostname, str) or len(hostname) > 253
            or not re.fullmatch(label + r"(?:\." + label + r")+", hostname)):
        raise ValueError("FQDN script context must be a canonical ASCII hostname.")
    # Nmap's command parser replaces scriptargs for each occurrence, so only
    # the final value is effective. Never activate an earlier ignored value.
    value_index: int | None = None
    attached = False
    value = ""
    index = 0
    while index < len(result):
        argument = result[index]
        if argument == "--script-args":
            if index + 1 >= len(result):
                raise ValueError("--script-args requires a value.")
            value_index, attached, value = index + 1, False, result[index + 1]
            index += 2
            continue
        if argument.startswith("--script-args="):
            value_index, attached, value = index, True, argument.split("=", 1)[1]
        index += 1
    explicit = _argument_keys(value)
    additions = [f"{key}={hostname}" for key in ("http.host", "tls.servername") if key not in explicit]
    if not additions:
        return result
    # The effective value stays intact, including quotes and nested tables.
    combined = ",".join(([value] if value else []) + additions)
    if value_index is None:
        return [*result, "--script-args", combined]
    result[value_index] = ("--script-args=" if attached else "") + combined
    return result
