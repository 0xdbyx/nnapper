"""Protocol-aware port identities, with backwards-compatible integer TCP keys.

Existing jobs store TCP ports as integers. UDP keys use ``udp/53`` so ports with
the same number remain distinct without migrating old work/attempt JSON lists.
User-facing commands and reports always format these keys by protocol.
"""
from __future__ import annotations

import re
from typing import Iterable


PROTOCOLS = ("tcp", "udp")
PortKey = int | str


def port_parts(key: PortKey) -> tuple[str, int]:
    if type(key) is int and 0 <= key <= 65535:
        return "tcp", key
    if isinstance(key, str):
        match = re.fullmatch(r"(tcp|udp)/(0|[1-9][0-9]{0,4})", key)
        if match and int(match[2]) <= 65535:
            return match[1], int(match[2])
    raise ValueError("Port identities must be TCP integers or protocol/number keys in 0–65535.")


def port_key(protocol: str, number: int) -> PortKey:
    if protocol not in PROTOCOLS or type(number) is not int or not 0 <= number <= 65535:
        raise ValueError("Ports require TCP or UDP and an integer between 0 and 65535.")
    return number if protocol == "tcp" else f"udp/{number}"


def group_ports(keys: Iterable[PortKey]) -> dict[str, list[int]]:
    grouped: dict[str, set[int]] = {protocol: set() for protocol in PROTOCOLS}
    for key in keys:
        protocol, number = port_parts(key)
        grouped[protocol].add(number)
    return {protocol: sorted(grouped[protocol]) for protocol in PROTOCOLS if grouped[protocol]}


def ordered_ports(keys: Iterable[PortKey]) -> list[PortKey]:
    return [port_key(protocol, number) for protocol, values in group_ports(keys).items() for number in values]


def _compact(numbers: Iterable[int]) -> str:
    result: list[str] = []
    first = previous = None
    for number in sorted(set(numbers)):
        if first is None:
            first = previous = number
        elif number == previous + 1:
            previous = number
        else:
            result.append(str(first) if first == previous else f"{first}-{previous}")
            first = previous = number
    if first is not None:
        result.append(str(first) if first == previous else f"{first}-{previous}")
    return ",".join(result)


def format_scan_ports(keys: Iterable[PortKey], *, qualified: bool = False) -> str:
    grouped = group_ports(keys)
    if len(grouped) == 1 and not qualified:
        return _compact(next(iter(grouped.values())))
    return ",".join(("T:" if protocol == "tcp" else "U:") + _compact(numbers)
                    for protocol, numbers in grouped.items())


def parse_scan_ports(specification: str, protocols: Iterable[str] = ("tcp",), *,
                     allow_inactive: bool = False) -> list[PortKey]:
    """Parse numeric Nmap ranges; a T:/U: qualifier persists until changed.

Before any qualifier, numbers apply to every requested protocol. Inactive
protocol qualifiers are rejected rather than adding a scan type implicitly.
``allow_inactive`` is reserved for exclusions: Nmap accepts an explicit
protocol qualifier there to exclude host-discovery probes of that protocol.
"""
    requested = set(protocols)
    if requested - set(PROTOCOLS):
        raise ValueError("Only TCP and UDP port protocols are supported.")
    active = tuple(protocol for protocol in PROTOCOLS if protocol in requested)
    if not active or not isinstance(specification, str) or not specification:
        raise ValueError("A port specification and at least one TCP/UDP scan protocol are required.")
    current = active
    keys: set[PortKey] = set()
    for raw in specification.split(","):
        token = raw.strip()
        if len(token) >= 2 and token[1] == ":":
            protocol = {"T": "tcp", "U": "udp"}.get(token[0])
            if protocol is None:
                raise ValueError("Only T: (TCP) and U: (UDP) port qualifiers are supported.")
            if protocol not in active and not allow_inactive:
                raise ValueError(f"The {token[:2]} port qualifier requires a {protocol.upper()} scan type.")
            current = (protocol,)
            token = token[2:]
        if re.fullmatch(r"[0-9]+", token):
            first = last = int(token)
        else:
            match = re.fullmatch(r"([0-9]*)-([0-9]*)", token)
            if not match:
                raise ValueError(f"Unsupported port expression {raw!r}. Use numeric ports/ranges and optional T:/U: prefixes.")
            first = int(match[1]) if match[1] else 1
            last = int(match[2]) if match[2] else 65535
        if not 0 <= first <= last <= 65535:
            raise ValueError(f"Invalid port range {raw!r}; ports must be between 0 and 65535 in ascending order.")
        for protocol in current:
            keys.update(port_key(protocol, number) for number in range(first, last + 1))
    return ordered_ports(keys)


def scan_protocols(args: Iterable[str]) -> tuple[str, ...]:
    """Read normalized or combined scan flags, defaulting to explicit TCP connect."""
    tcp = udp = False
    for argument in args:
        if argument.startswith("-s") and not argument.startswith("--"):
            letters = argument[2:]
            tcp = tcp or "S" in letters or "T" in letters
            udp = udp or "U" in letters
    return tuple(protocol for protocol, enabled in (("tcp", tcp or not udp), ("udp", udp)) if enabled)


def scan_args_for_ports(args: Iterable[str], keys: Iterable[PortKey]) -> list[str]:
    """Select only scan types represented in this batch, preserving other flags."""
    arguments = list(args)
    active = group_ports(keys)
    if not active:
        raise ValueError("An attempt must contain at least one protocol/port pair.")
    original_protocols = scan_protocols(arguments)
    tcp_type = "-sS" if any(argument.startswith("-s") and not argument.startswith("--")
                            and "S" in argument[2:] for argument in arguments) else "-sT"
    result = ([tcp_type] if "tcp" in active else []) + (["-sU"] if "udp" in active else [])
    index = 0
    while index < len(arguments):
        argument = arguments[index]
        index += 1
        if argument.startswith("-s") and not argument.startswith("--"):
            remainder = "".join(letter for letter in argument[2:] if letter not in "STU")
            if remainder:
                result.append("-s" + remainder)
            continue
        if argument == "--exclude-ports":
            if index >= len(arguments):
                raise ValueError("--exclude-ports is missing its value.")
            specification = arguments[index]
            index += 1
            # Exclusions also apply to -PS/-PA/-PU discovery probes. Keep every
            # original protocol, even when this child's port scan uses only one.
            # Pin originally unqualified values before changing the scan types.
            excluded = parse_scan_ports(specification, original_protocols, allow_inactive=True)
            if excluded:
                result.extend([argument, format_scan_ports(excluded, qualified=True)])
            continue
        result.append(argument)
    return result
