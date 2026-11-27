"""Strict planning for Nnapper's TCP/UDP scan runner, with bounded FQDN resolution.

Nnapper parses a command; it never executes a shell or reads files named in it.
Target files are supplied as text.  Each planned process scans one numeric IP.
"""

from __future__ import annotations

from bisect import bisect_right
from datetime import datetime, timezone
import ipaddress
import math
import re
import shlex
from typing import Any, Callable, Iterable, Sequence, TypeVar

from .resolver import MAX_TOTAL_ADDRESSES, normalize_fqdn, resolve_names
from .hostname_args import with_hostname_args
from .edge_detection import describe_edge
from .port_selection import PortSelectionError, resolve_port_selection
from .exports import normalize_output_formats
from .ports import PortKey, parse_scan_ports, ordered_ports, group_ports, port_parts, port_key, format_scan_ports
from .scheduling import plan_batches


MAX_TARGETS = 100_000
MAX_INPUT_ENTRIES = 100_000
T = TypeVar("T")


class ValidationError(ValueError):
    """A command or job setting cannot be planned without guessing."""


def partition(items: Sequence[T], mode: str, value: int) -> list[list[T]]:
    """Partition without gaps, overlaps, or empty groups.

    In count mode, remainder items go to the final groups: [1, 2, 3]
    split into two groups becomes [[1], [2, 3]].
    """
    if not isinstance(mode, str) or mode not in {"size", "count"}:
        raise ValidationError("Batch mode must be 'size' or 'count'.")
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValidationError("Batch size or count must be a positive integer.")
    values = list(items)
    if not values:
        return []
    if mode == "size":
        return [values[i : i + value] for i in range(0, len(values), value)]
    count = min(value, len(values))
    base, remainder = divmod(len(values), count)
    sizes = [base] * (count - remainder) + [base + 1] * remainder
    result: list[list[T]] = []
    offset = 0
    for size in sizes:
        result.append(values[offset : offset + size])
        offset += size
    return result


def format_ports(ports: Iterable[int]) -> str:
    """Return a deterministic compact numeric Nmap port specification."""
    supplied = list(ports)
    if any(isinstance(p, bool) or not isinstance(p, int) or not 0 <= p <= 65535 for p in supplied):
        raise ValidationError("Ports must be integers between 0 and 65535.")
    values = sorted(set(supplied))
    if not values:
        return ""
    parts: list[str] = []
    start = previous = values[0]
    for port in values[1:]:
        if port == previous + 1:
            previous = port
            continue
        parts.append(str(start) if start == previous else f"{start}-{previous}")
        start = previous = port
    parts.append(str(start) if start == previous else f"{start}-{previous}")
    return ",".join(parts)


def _parse_ports(specification: str) -> list[int]:
    if not specification:
        raise ValidationError("The -p port specification cannot be empty.")
    ports: set[int] = set()
    for raw in specification.split(","):
        token = raw.strip()
        if ":" in token:
            raise ValidationError("Host-discovery probe lists require numeric values without protocol qualifiers.")
        if re.fullmatch(r"\d+", token):
            first = last = int(token)
        else:
            match = re.fullmatch(r"(\d*)-(\d*)", token)
            if not match:
                raise ValidationError(f"Unsupported port expression {raw!r}. Use numeric ports/ranges, such as -p 22,80,443 or -p-.")
            first = int(match.group(1)) if match.group(1) else 1
            last = int(match.group(2)) if match.group(2) else 65535
        if not 0 <= first <= last <= 65535:
            raise ValidationError(f"Invalid port range {raw!r}; ports must be between 0 and 65535 in ascending order.")
        ports.update(range(first, last + 1))
    return sorted(ports)


def _integer(payload: dict[str, Any], name: str, default: int, minimum: int, maximum: int | None = None) -> int:
    raw = payload.get(name, default)
    if isinstance(raw, bool) or not isinstance(raw, (int, str)) or not re.fullmatch(r"[0-9]+", str(raw)):
        raise ValidationError(f"{name} must be an integer.")
    try:
        value = int(raw)
    except ValueError:
        raise ValidationError(f"{name} is too large to parse.") from None
    if value < minimum or (maximum is not None and value > maximum):
        bounds = f"{minimum}–{maximum}" if maximum is not None else f"at least {minimum}"
        raise ValidationError(f"{name} must be {bounds}.")
    return value


def _settings(payload: dict[str, Any]) -> dict[str, Any]:
    settings: dict[str, Any] = {}
    port_mode = payload.get("port_mode", "size")
    if not isinstance(port_mode, str) or port_mode not in {"size", "count"}:
        raise ValidationError("port_mode must be 'size' or 'count'.")
    settings["port_mode"] = port_mode
    for key, default, minimum, maximum in (
        ("port_value", 1000, 1, None),
        ("concurrency", 4, 1, 64),
        ("max_retries", 1, 0, 10),
        ("min_batch_ports", 1, 1, 65536),
        ("max_split_depth", 5, 0, 32),
    ):
        settings[key] = _integer(payload, key, default, minimum, maximum)
    raw_timeout = payload.get("timeout_seconds", 120)
    if isinstance(raw_timeout, bool):
        raise ValidationError("timeout_seconds must be a number between 1 and 86400.")
    try:
        timeout = float(raw_timeout)
    except (TypeError, ValueError):
        raise ValidationError("timeout_seconds must be a number between 1 and 86400.") from None
    if not math.isfinite(timeout) or not 1 <= timeout <= 86400:
        raise ValidationError("timeout_seconds must be a number between 1 and 86400.")
    settings["timeout_seconds"] = int(timeout) if timeout.is_integer() else timeout
    profile = payload.get("scan_profile", "normal")
    if profile not in ("normal", "low_profile") or not isinstance(profile, str):
        raise ValidationError("scan_profile must be 'normal' or 'low_profile'.")
    if "scan_profile" in payload:
        settings["scan_profile"] = profile  # old jobs/CLI only
    # Older saved jobs retain their original profile defaults. New jobs use
    # independent scheduling switches rather than a preset scan mode.
    pattern = payload.get("batch_pattern")
    if pattern is None:
        pattern = "mixed" if profile == "low_profile" else "range"
    if not isinstance(pattern, str) or pattern not in ("range", "mixed"):
        raise ValidationError("batch_pattern must be 'range' or 'mixed'.")
    settings["batch_pattern"] = pattern
    independent = "pacing_enabled" in payload or "pause_enabled" in payload
    # Retain the legacy profile gate for stored jobs; modern configurations
    # opt in to pacing and ordering features independently.
    for key, default in (("allow_worker_assist", False),
                         ("randomize_batches", False if independent else profile == "low_profile"),
                         ("smart_progression", False if independent else profile == "low_profile"),
                         ("adaptive_throttling", False if independent else profile == "low_profile")):
        value = payload.get(key, default)
        if type(value) is not bool:
            raise ValidationError(f"{key} must be true or false.")
        settings[key] = value if independent or key == "allow_worker_assist" else (
            value if profile == "low_profile" else False)
    for key in ("pacing_enabled", "pause_enabled"):
        value = payload.get(key, profile == "low_profile")
        if type(value) is not bool:
            raise ValidationError(f"{key} must be true or false.")
        settings[key] = value
    if independent and settings["adaptive_throttling"] and not settings["pacing_enabled"]:
        raise ValidationError("Enable discovery rate limiting before enabling adaptive rate adjustment.")
    if profile == "low_profile" and not independent:
        settings["allow_worker_assist"] = False  # compatibility with saved legacy jobs
    workers = settings["concurrency"]
    per_ip = _integer(payload, "max_workers_per_ip", min(workers, 5), 1, 64)
    if settings["allow_worker_assist"]:
        if workers < 2:
            raise ValidationError("Multiple workers on one IP requires at least 2 concurrent workers per job.")
        if per_ip > workers:
            raise ValidationError("Maximum workers per IP cannot exceed Concurrent workers per job.")
    settings["max_workers_per_ip"] = min(per_ip, workers) if not settings["allow_worker_assist"] else per_ip
    for key, default, minimum, maximum in (("discovery_rate", 20., 0.1, 10000.),
                                            ("pause_min", 2., 0., 3600.),
                                            ("pause_max", 6., 0., 3600.)):
        value = payload.get(key, default)
        if isinstance(value, bool):
            raise ValidationError(f"{key} must be a number from {minimum} to {maximum}.")
        try:
            number = float(value)
        except (ValueError, TypeError, OverflowError):
            raise ValidationError(f"{key} must be a number from {minimum} to {maximum}.") from None
        if not math.isfinite(number) or not minimum <= number <= maximum:
            raise ValidationError(f"{key} must be a number from {minimum} to {maximum}.")
        settings[key] = number
    if settings["pause_min"] > settings["pause_max"]:
        raise ValidationError("Minimum batch pause cannot exceed maximum batch pause.")
    return settings


def _text(payload: dict[str, Any], name: str) -> str:
    value = payload.get(name, "")
    if not isinstance(value, str):
        raise ValidationError(f"{name} must be text.")
    if "\x00" in value:
        raise ValidationError(f"{name} cannot contain a NUL byte.")
    return value


def _lex(command: str) -> list[str]:
    if not command.strip():
        raise ValidationError("Enter an Nmap command.")
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|<>")
        lexer.whitespace_split = True
        lexer.commenters = ""
        tokens = list(lexer)
    except ValueError as exc:
        raise ValidationError(f"Invalid command quoting: {exc}.") from None
    for token in tokens:
        if token and all(char in ";&|<>" for char in token):
            raise ValidationError("Shell operators, pipelines, and redirects are not supported. Enter one Nmap command only.")
        if "$(" in token or "`" in token:
            raise ValidationError("Shell command substitution is not supported.")
    return tokens


_COMMON_SWITCHES = {
    "-n", "-Pn", "-r", "--reason", "--packet-trace",
    "--disable-arp-ping", "--send-ip", "--send-eth", "--system-dns",
    "-PE", "-PP", "-PM", "-PR", "--defeat-rst-ratelimit",
}
_COMMON_VALUES = {
    "-e": "text", "-g": "port", "--source-port": "port",
    "--dns-servers": "text", "--max-retries": "nonnegative",
    "--min-rate": "positive", "--max-rate": "positive",
    "--min-parallelism": "positive_integer", "--max-parallelism": "positive_integer",
    "--min-hostgroup": "positive_integer", "--max-hostgroup": "positive_integer",
    "--host-timeout": "time", "--min-rtt-timeout": "time",
    "--max-rtt-timeout": "time", "--initial-rtt-timeout": "time",
    "--scan-delay": "time", "--max-scan-delay": "time",
    "--stats-every": "time", "--nsock-engine": "engine",
}
_ENRICHMENT_SWITCHES = {"--version-light", "--version-all", "--version-trace", "--script-trace"}
_ENRICHMENT_VALUES = {
    "--script": "text", "--script-args": "text", "--script-timeout": "time",
    "--version-intensity": "intensity",
}
_UNSUPPORTED = {
    "--open": "--open can hide hosts and port-state evidence needed to verify completed coverage. Remove it; Nnapper retains complete outputs and presents open ports separately.",
    "-A": "-A also enables OS detection and traceroute. Use explicit -sS/-sT/-sU with -sC and/or -sV for this two-stage release.",
    "-O": "OS detection is not supported by the first two-stage release; an open-port-only enrichment scan can change its results.",
    "--traceroute": "Traceroute is not supported by the first two-stage release.",
    "--port-ratio": "Use explicit numeric ports with -p instead of --port-ratio.",
    "--resume": "Use Nnapper's job controls rather than Nmap --resume; attempts have their own immutable outputs.",
    "--script-args-file": "Provide --script-args inline; this web request cannot read arbitrary argument files.",
    "--script-updatedb": "Updating the installed Nmap scripts database is not a scan operation.",
    "--append-output": "Nnapper creates separate outputs for every attempt; --append-output is unsupported.",
    "--datadir": "Custom Nmap data directories are not supported by this release.",
}


def _validate_option_value(flag: str, value: str, kind: str) -> None:
    if not value or "\x00" in value or value.startswith("-"):
        raise ValidationError(f"{flag} requires a value, not another option.")
    if kind in {"nonnegative", "positive_integer", "port", "intensity"}:
        if not re.fullmatch(r"[0-9]+", value):
            raise ValidationError(f"{flag} requires an integer value.")
        number = int(value)
        if kind == "positive_integer" and number < 1:
            raise ValidationError(f"{flag} must be positive.")
        if kind == "port" and number > 65535:
            raise ValidationError(f"{flag} must be between 0 and 65535.")
        if kind == "intensity" and number > 9:
            raise ValidationError("--version-intensity must be between 0 and 9.")
    elif kind == "positive":
        try:
            number = float(value)
        except ValueError:
            raise ValidationError(f"{flag} requires a positive number.") from None
        if not math.isfinite(number) or number <= 0:
            raise ValidationError(f"{flag} requires a positive finite number.")
    elif kind == "time":
        if not re.fullmatch(r"(?:\d+(?:\.\d*)?|\.\d+)(?:ms|s|m|h)?", value):
            raise ValidationError(f"{flag} requires a duration such as 10s, 2m, or 500ms.")
    elif kind == "engine" and value not in {"iocp", "epoll", "kqueue", "poll", "select"}:
        raise ValidationError(f"Unsupported --nsock-engine value {value!r}.")


def _parse_command(command: str, targets_text: str, exclusions_text: str) -> dict[str, Any]:
    tokens = _lex(command)
    warnings: list[str] = []
    if tokens and tokens[0] == "sudo":
        tokens.pop(0)
    if not tokens or tokens.pop(0) != "nmap":
        raise ValidationError("The command must start with 'nmap' or 'sudo nmap'. Additional sudo options and executable paths are unsupported.")
    common: list[str] = []
    enrichment: list[str] = []
    inline_targets: list[str] = []
    inline_exclusions: list[str] = []
    input_list_names: list[str] = []
    exclusion_file_names: list[str] = []
    scan_type: str | None = None
    udp_scan = False
    selected_specification: str | None = None
    selected_ports: list[PortKey] | None = None
    port_selection: dict[str, Any] = {"mode": "default"}
    excluded_ports: set[PortKey] = set()
    excluded_specification: str | None = None
    exclusion_arg_index: int | None = None
    enrichment_requested = False
    ipv6_only = False
    resolve_all = False
    i = 0
    while i < len(tokens):
        token = tokens[i]
        i += 1
        if token == "--":
            inline_targets.extend(tokens[i:])
            break
        if not token.startswith("-"):
            inline_targets.append(token)
            continue
        flag = token
        attached: str | None = None
        if token.startswith("--") and "=" in token:
            flag, attached = token.split("=", 1)

        def value_for(option: str, supplied: str | None = attached) -> str:
            nonlocal i
            if supplied is not None:
                if not supplied:
                    raise ValidationError(f"{option} requires a value.")
                return supplied
            if i >= len(tokens):
                raise ValidationError(f"{option} requires a value.")
            value = tokens[i]
            i += 1
            return value

        if flag in _UNSUPPORTED:
            raise ValidationError(_UNSUPPORTED[flag])
        if token.startswith("-s") and not token.startswith("--"):
            letters = token[2:]
            if not letters or any(letter not in "STUCV" for letter in letters):
                raise ValidationError(f"Unsupported scan option {token!r}. Supported scan types are TCP -sS/-sT and UDP -sU, with enrichment -sC/-sV.")
            for letter in letters:
                if letter in "ST":
                    current = f"-s{letter}"
                    if scan_type is not None and current != scan_type:
                        raise ValidationError("Choose either -sS or -sT, not both.")
                    scan_type = current
                elif letter == "U":
                    udp_scan = True
                else:
                    current = f"-s{letter}"
                    if current not in enrichment:
                        enrichment.append(current)
                    enrichment_requested = True
            continue
        if token == "-6":
            ipv6_only = True
            continue
        if flag == "--resolve-all":
            if attached is not None:
                raise ValidationError("--resolve-all is a switch and does not take a value.")
            resolve_all = True
            continue
        if token == "-p" or (token.startswith("-p") and not token.startswith("--")):
            if port_selection["mode"] != "default":
                raise ValidationError("Choose one port selection: -p, --top-ports, -F, or the default. Combined/repeated selections are unsupported.")
            selected_specification = value_for("-p", token[2:] or None)
            port_selection = {"mode": "explicit"}
            continue
        if flag == "--top-ports" or token == "-F":
            if port_selection["mode"] != "default":
                raise ValidationError("Choose one port selection: -p, --top-ports, -F, or the default. Combined/repeated selections are unsupported.")
            if flag == "--top-ports":
                value = value_for(flag)
                if not re.fullmatch(r"[0-9]{1,5}", value) or not 1 <= int(value) <= 65535:
                    raise ValidationError("--top-ports must be an integer between 1 and 65535.")
                port_selection = {"mode": "top", "requested_count": int(value)}
            else:
                port_selection = {"mode": "fast"}
            continue
        if flag == "--exclude-ports":
            if excluded_specification is not None:
                raise ValidationError("Specify --exclude-ports once; separate multiple ranges with commas.")
            excluded_specification = value_for(flag)
            exclusion_arg_index = len(common) + 1
            common.extend([flag, excluded_specification])
            continue
        if token == "-iL" or token.startswith("-iL"):
            value = value_for("-iL", token[3:] or None)
            if value.startswith("-") and value != "-":
                raise ValidationError("-iL requires an input-list name; upload or paste its contents.")
            input_list_names.append(value)
            continue
        if flag == "--excludefile":
            name = value_for(flag)
            if name.startswith("-"):
                raise ValidationError("--excludefile requires a file name and uploaded exclusion text.")
            exclusion_file_names.append(name)
            continue
        if flag == "--exclude":
            value = value_for(flag)
            if value.startswith("-"):
                raise ValidationError("--exclude requires IP addresses, ranges, CIDRs, or bare FQDNs.")
            inline_exclusions.append(value)
            continue
        if token in {"-oA", "-oX", "-oN", "-oG", "-oS"}:
            name = value_for(token, None)
            if name.startswith("-") and name != "-":
                raise ValidationError(f"{token} requires an output path.")
            warnings.append(f"Removed {token} {name!r}. Nnapper writes unique -oA files inside each IP/attempt package.")
            continue
        if token.startswith("-o"):
            raise ValidationError("Use a space after an output option, for example '-oA scan'. Nnapper replaces output paths with per-attempt files.")
        if token.startswith("-T"):
            timing = value_for("-T", token[2:] or None)
            if timing not in {"0", "1", "2", "3", "4", "5", "paranoid", "sneaky", "polite", "normal", "aggressive", "insane"}:
                raise ValidationError("-T must be 0–5 or a named Nmap timing template.")
            common.extend(["-T", timing])
            continue
        if token in _COMMON_SWITCHES or re.fullmatch(r"-(?:v+|v[0-9]|d+|d[0-9])", token):
            common.append(token)
            continue
        probe = re.fullmatch(r"-(PS|PA|PU|PY|PO)(.*)", token)
        if probe:
            ports = probe.group(2)
            if ports:
                parsed = _parse_ports(ports)
                if probe.group(1) == "PO" and any(port > 255 for port in parsed):
                    raise ValidationError("-PO discovery protocol numbers must be between 0 and 255.")
            common.append(token)
            continue
        if flag in _COMMON_VALUES:
            value = value_for(flag)
            _validate_option_value(flag, value, _COMMON_VALUES[flag])
            common.extend([flag, value])
            continue
        if token in _ENRICHMENT_SWITCHES:
            enrichment.append(token)
            continue
        if flag in _ENRICHMENT_VALUES:
            value = value_for(flag)
            _validate_option_value(flag, value, _ENRICHMENT_VALUES[flag])
            if flag == "--script-args" and re.search(r"\bnewtargets\b", value, re.IGNORECASE):
                raise ValidationError("NSE newtargets arguments are unsupported: each process must remain limited to its planned IP.")
            enrichment.extend([flag, value])
            if flag == "--script":
                enrichment_requested = True
            continue
        raise ValidationError(f"Unsupported option {token!r}. Nnapper will not guess its arguments or silently change the scan.")

    if scan_type is None and not udp_scan:
        scan_type = "-sT"
        warnings.append("No scan type was specified. Nnapper explicitly uses TCP connect scanning (-sT); select -sS to request a privileged SYN scan.")
    protocols = (["tcp"] if scan_type is not None else []) + (["udp"] if udp_scan else [])
    try:
        if selected_specification is not None:
            selected_ports = parse_scan_ports(selected_specification, protocols)
        if excluded_specification is not None:
            excluded_ports.update(parse_scan_ports(excluded_specification, protocols, allow_inactive=True))
            # Exclusions affect host-discovery probes too. Pin their original
            # protocols so narrower child scans cannot change their meaning.
            common[exclusion_arg_index] = format_scan_ports(excluded_ports, qualified=True)
    except ValueError as error:
        raise ValidationError(str(error)) from None
    if selected_ports is not None:
        selected_ports = [port for port in selected_ports if port not in excluded_ports]
        if not selected_ports:
            raise ValidationError("No ports remain after --exclude-ports.")
    if input_list_names and not targets_text.strip():
        raise ValidationError("The command uses -iL. Upload or paste that file's contents into the target-list field; Nnapper does not read arbitrary paths from commands.")
    if exclusion_file_names and not exclusions_text.strip():
        raise ValidationError("The command uses --excludefile. Upload or paste its contents into exclusions_text; Nnapper does not read arbitrary paths from commands.")
    if input_list_names:
        warnings.append("Input-list names are informational only; the supplied target-list text is snapshotted and used instead.")
    if exclusion_file_names:
        warnings.append("Exclusion-file names are informational only; the supplied exclusion text is used instead.")
    if enrichment and not enrichment_requested:
        raise ValidationError("Version/script modifiers require -sV, -sC, or --script to request an enrichment stage.")
    if enrichment_requested:
        candidates = "complete discovered-open port list, including UDP open|filtered candidates" if udp_scan else "complete discovered-open port list"
        warnings.append(f"Discovery is batched; enrichment rescans the {candidates} once per IP. Scripts needing omitted ports or other hosts can behave differently from the original unsplit scan.")
        warnings.append("Host/pre/post NSE scripts run per invocation. Nnapper does not sandbox scripts; scripts may perform their own network actions beyond the selected port list.")
    if udp_scan:
        port_selection = {**port_selection, "protocols": protocols}
        warnings.append("UDP open|filtered means no definitive open response; it is reported separately from confirmed open ports. UDP scanning requires raw-packet privileges and may be slower due to timeouts and ICMP rate limits.")
    scan_types = ([scan_type] if scan_type is not None else []) + (["-sU"] if udp_scan else [])
    return {
        "discovery_args": [*scan_types, *common],
        "enrichment_args": [*scan_types, *common, *enrichment] if enrichment_requested else [],
        "needs_enrichment": enrichment_requested,
        "ports": selected_ports,
        "port_selection": port_selection,
        "excluded_ports": ordered_ports(excluded_ports),
        "protocols": protocols,
        "inline_targets": inline_targets,
        "inline_exclusions": inline_exclusions,
        "input_list_names": input_list_names,
        "ipv6_only": ipv6_only,
        "resolve_all": resolve_all,
        "requires_privilege": scan_type == "-sS" or udp_scan,
        "warnings": warnings,
    }


Interval = tuple[int, int, int]  # IP version, inclusive start, inclusive end.


def _entries(text: str, source: str) -> list[tuple[str, str]]:
    result: list[tuple[str, str]] = []
    for line_number, line in enumerate(text.splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if line:
            result.extend((token, f"{source} line {line_number}") for token in re.split(r"[\s,]+", line) if token)
    return result


def _interval(token: str, location: str) -> Interval:
    if "%" in token:
        raise ValidationError(f"{location}: scoped IPv6 addresses are unsupported; specify an interface with -e and use an unscoped numeric address.")
    try:
        if "/" in token:
            network = ipaddress.ip_network(token, strict=False)
            return network.version, int(network.network_address), int(network.broadcast_address)
        if "-" in token:
            left, right = token.split("-", 1)
            if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", left) and re.fullmatch(r"\d+", right):
                right = left.rsplit(".", 1)[0] + "." + right
            start, end = ipaddress.ip_address(left), ipaddress.ip_address(right)
            if start.version != end.version or int(start) > int(end):
                raise ValueError("range endpoints must be the same IP version and in ascending order")
            return start.version, int(start), int(end)
        address = ipaddress.ip_address(token)
        return address.version, int(address), int(address)
    except ValueError as exc:
        raise ValidationError(f"{location}: invalid target {token!r}: {exc}. Use numeric IPv4/IPv6 addresses, CIDRs, full address ranges, IPv4 last-octet ranges, or bare FQDNs such as app.example.com.") from None


def _expression(token: str, location: str) -> Interval | str:
    try:
        return _interval(token, location)
    except ValidationError as invalid:
        try:
            return normalize_fqdn(token)
        except ValueError:
            raise invalid from None


def _dns_record(hostname: str, family: int, result: Any, location: str) -> dict:
    """Validate even injected resolver output before it becomes executable scope."""
    prefix = f"{location}: could not resolve {hostname!r} for IPv{family}"
    if not isinstance(result, dict):
        raise ValidationError(prefix + ": the resolver returned no result.")
    if result.get("error"):
        error = " ".join(str(result["error"]).split())[:300].replace("\x1b", "")
        raise ValidationError(prefix + ": " + error)
    if result.get("hostname") != hostname or type(result.get("family")) is not int or result["family"] != family:
        raise ValidationError(prefix + ": the resolver returned a mismatched name or address family.")
    values = result.get("addresses")
    if not isinstance(values, list) or not values or len(values) > 1024:
        raise ValidationError(prefix + ": no addresses or an oversized response were returned.")
    addresses: list[str] = []
    seen = set()
    try:
        for value in values:
            if not isinstance(value, str) or "%" in value:
                raise ValueError("invalid or scoped address")
            address = ipaddress.ip_address(value)
            if address.version != family:
                raise ValueError("address family mismatch")
            text = str(address)
            if text not in seen:
                seen.add(text)
                addresses.append(text)
        timestamp = result.get("resolved_at")
        if not isinstance(timestamp, str) or len(timestamp) > 40:
            raise ValueError("missing or invalid resolution timestamp")
        resolved = datetime.fromisoformat(timestamp)
        if resolved.tzinfo is None or resolved.utcoffset() is None:
            raise ValueError("resolution timestamp has no timezone")
    except (TypeError, ValueError) as error:
        raise ValidationError(prefix + ": " + str(error)) from None
    record = {"hostname": hostname, "family": family, "addresses": addresses,
              "resolved_at": resolved.astimezone(timezone.utc).isoformat(timespec="milliseconds")}
    canonical = result.get("canonical_name")
    if canonical is not None:
        try:
            record["canonical_name"] = normalize_fqdn(canonical)
        except (TypeError, ValueError):
            raise ValidationError(prefix + ": invalid canonical DNS name.") from None
    record["edge_warnings"] = [hint for ip in addresses
                               if (hint := describe_edge(ip, record.get("canonical_name"))) is not None]
    return record


def _merge(intervals: Iterable[Interval]) -> list[Interval]:
    merged: list[Interval] = []
    for version, start, end in sorted(intervals):
        if merged and merged[-1][0] == version and start <= merged[-1][2] + 1:
            old_version, old_start, old_end = merged[-1]
            merged[-1] = old_version, old_start, max(old_end, end)
        else:
            merged.append((version, start, end))
    return merged


def _subtract(includes: list[Interval], excludes: list[Interval]) -> list[Interval]:
    remaining: list[Interval] = []
    pointer = 0
    for version, start, end in includes:
        while pointer < len(excludes) and (excludes[pointer][0] < version or (excludes[pointer][0] == version and excludes[pointer][2] < start)):
            pointer += 1
        cursor = start
        index = pointer
        while index < len(excludes):
            ex_version, ex_start, ex_end = excludes[index]
            if ex_version != version or ex_start > end:
                break
            if ex_start > cursor:
                remaining.append((version, cursor, min(end, ex_start - 1)))
            cursor = max(cursor, ex_end + 1)
            if cursor > end:
                break
            index += 1
        if cursor <= end:
            remaining.append((version, cursor, end))
    return remaining


def _count(intervals: Iterable[Interval]) -> int:
    return sum(end - start + 1 for _, start, end in intervals)


def build_plan(payload: dict[str, Any], *, resolver: Callable[[list[str], int], dict] | None = None,
               nmap_binary: str = "nmap", port_resolver: Callable[[dict, list[PortKey], str], dict] | None = None,
               dns_selection: dict[str, list[str]] | None = None,
               schedule_seed: int | None = None) -> dict[str, Any]:
    """Validate and return the complete, JSON-serializable scan plan.

    IPv6: the worker adds ``-6`` for each IPv6 target.  A user-supplied
    ``-6`` restricts the plan to IPv6; it is not a global worker argument.
    CIDRs include all addresses, including IPv4 network/broadcast addresses.
    FQDNs are resolved once with the system resolver and pinned to numeric IPs.
    Numeric-only plans never perform a resolver call.
    """
    if not isinstance(payload, dict):
        raise ValidationError("The scan configuration must be a JSON object.")
    command = _text(payload, "command")
    targets_text = _text(payload, "targets_text")
    exclusions_text = _text(payload, "exclusions_text")
    settings = _settings(payload)
    if dns_selection is not None and (not isinstance(dns_selection, dict) or
            any(not isinstance(name, str) or not isinstance(selected, list) or
                any(not isinstance(ip, str) for ip in selected) or len(selected) != len(set(selected))
                for name, selected in dns_selection.items())):
        raise ValidationError("DNS selections must map each FQDN to a list of unique resolved IPs.")
    try:
        output_formats = normalize_output_formats(payload.get("output_formats"))
    except ValueError as error:
        raise ValidationError(str(error)) from None
    parsed = _parse_command(command, targets_text, exclusions_text)
    if settings["pacing_enabled"]:
        args = parsed["discovery_args"]
        if "--min-rate" in args:
            raise ValidationError("Adaptive discovery pacing cannot be combined with --min-rate. Remove --min-rate or turn off the rate limit.")
        if "--max-rate" in args:
            index = args.index("--max-rate")
            if float(args[index+1]) > settings["discovery_rate"]:
                parsed["warnings"].append("Discovery pacing overrides the higher user --max-rate with the configured rate cap.")
        parsed["warnings"].append("Discovery rate limiting applies to each Nmap process, not to all workers combined; version detection and NSE traffic are not capped.")
        if settings["allow_worker_assist"]:
            parsed["warnings"].append("Multiple workers on the same IP each have their own Nmap rate cap; their combined traffic may exceed the entered rate.")
    if settings["randomize_batches"] and "-r" in parsed["discovery_args"]:
        parsed["warnings"].append("Nmap -r requests sequential ports inside each batch; Nnapper can still shuffle the batch execution order.")
    source_entries = _entries(targets_text, "Target list")
    for inline in parsed["inline_targets"]:
        source_entries.extend(_entries(inline, "Command target"))
    exclusion_entries = _entries(exclusions_text, "Exclusions")
    for inline in parsed["inline_exclusions"]:
        exclusion_entries.extend(_entries(inline, "Command exclusion"))
    if not source_entries:
        raise ValidationError("No targets were supplied. Enter numeric IPs or FQDNs in the command or upload/paste a target list.")
    if len(source_entries) + len(exclusion_entries) > MAX_INPUT_ENTRIES:
        raise ValidationError(f"Too many input entries; this release accepts at most {MAX_INPUT_ENTRIES:,} target/exclusion entries per job.")
    # Validate every expression before issuing any forward DNS request.
    included = [(_expression(token, source), source) for token, source in source_entries]
    excluded = [(_expression(token, source), source) for token, source in exclusion_entries]
    direct_intervals = [value for value, _ in included if not isinstance(value, str)]
    if parsed["ipv6_only"] and any(version != 6 for version, _, _ in direct_intervals):
        raise ValidationError("The command includes -6 but the target list contains IPv4 addresses. Remove -6 for a mixed list; Nnapper selects the family per IP.")
    port_selection = parsed["port_selection"]
    if parsed["ports"] is None:
        try:
            selection_result = (port_resolver or resolve_port_selection)(
                dict(port_selection), parsed["excluded_ports"], nmap_binary)
        except (PortSelectionError, OSError, ValueError) as error:
            raise ValidationError(str(error)) from None
        if not isinstance(selection_result, dict):
            raise ValidationError("Nmap port selection returned no port list.")
        ports = selection_result.get("ports")
        try:
            if not isinstance(ports, list) or len(ports) > 65536 * len(parsed["protocols"]):
                raise ValueError("Invalid port list")
            if (any(key != port_key(*port_parts(key)) or port_parts(key)[0] not in parsed["protocols"] for key in ports)
                    or len(ports) != len(set(ports)) or set(ports) & set(parsed["excluded_ports"])):
                raise ValueError("Invalid, duplicate or excluded port")
            grouped = group_ports(ports)
        except (TypeError, ValueError):
            raise ValidationError("Nmap port selection returned an invalid, inactive or excluded TCP/UDP port.") from None
        if not ports:
            raise ValidationError("No ports remain after --exclude-ports.")
        if port_selection["mode"] == "top" and any(len(values) > port_selection["requested_count"] for values in grouped.values()):
            raise ValidationError("Nmap port selection returned more ports per protocol than requested.")
        parsed["ports"] = ordered_ports(ports)
        port_selection = {**port_selection,
                          **{key: selection_result[key] for key in ("source", "nmap_version", "nmap_binary", "resolved_at")
                             if key in selection_result},
                          "selected_count": len(ports)}
        parsed["warnings"].append("Port selection was resolved by the installed Nmap without scanning any targets. The selected protocol/port pairs are pinned in this plan and reused for resumed work.")
    else:
        port_selection = {**port_selection, "source": "explicit", "selected_count": len(parsed["ports"])}
    names: dict[str, dict] = {}
    for role, entries in (("target", included), ("exclusion", excluded)):
        for value, source in entries:
            if isinstance(value, str):
                info = names.setdefault(value, {"location": source, "roles": []})
                if role not in info["roles"]:
                    info["roles"].append(role)
    dns_resolution = None
    by_name: dict[str, dict] = {}
    if names:
        if parsed["needs_enrichment"]:
            try:
                with_hostname_args(parsed["enrichment_args"], next(iter(names)))
            except ValueError as error:
                raise ValidationError(str(error)) from None
        if "--dns-servers" in parsed["discovery_args"]:
            raise ValidationError("FQDN inputs use the scanner's system resolver. --dns-servers cannot select their forward resolver in this release; remove it or configure system DNS and preview again.")
        family = 6 if parsed["ipv6_only"] else 4
        try:
            resolved = (resolver or resolve_names)(list(names), family)
        except Exception as error:
            first = next(iter(names))
            message = " ".join(str(error).split())[:300].replace("\x1b", "")
            raise ValidationError(f"{names[first]['location']}: DNS planning failed for {first!r}: {message}") from None
        if not isinstance(resolved, dict):
            raise ValidationError("DNS planning failed: the resolver returned no name-to-address mapping.")
        address_count = 0
        for hostname, info in names.items():
            record = _dns_record(hostname, family, resolved.get(hostname), info["location"])
            address_count += len(record["addresses"])
            if address_count > MAX_TOTAL_ADDRESSES:
                raise ValidationError(f"The DNS snapshot exceeds {MAX_TOTAL_ADDRESSES:,} returned address entries. Use a smaller FQDN list; no targets were truncated.")
            record["roles"] = info["roles"]
            if dns_selection is not None and hostname in dns_selection and "target" in info["roles"]:
                chosen = dns_selection[hostname]
                if any(ip not in record["addresses"] for ip in chosen):
                    raise ValidationError(f"Invalid DNS selection for {hostname!r}: address was not returned in the pinned preview.")
                record["selected_addresses"] = list(chosen)
            else:
                record["selected_addresses"] = (record["addresses"] if parsed["resolve_all"] else record["addresses"][:1]) if "target" in info["roles"] else []
            record["candidate_addresses"] = list(record["selected_addresses"])
            record["excluded_addresses"] = list(record["addresses"]) if "exclusion" in info["roles"] else []
            by_name[hostname] = record
        dns_resolution = {"format": "nnapper-dns-resolution-v1", "resolver": "system",
                          "family": family, "mode": "all" if parsed["resolve_all"] else "first",
                          "records": list(by_name.values())}
    if dns_selection is not None:
        valid = {name for name, data in names.items() if "target" in data["roles"]}
        if set(dns_selection) - valid:
            raise ValidationError("DNS selection includes an unknown or excluded-only hostname.")
    # Repeated FQDN entries affect duplicate counts but do not duplicate a large
    # resolved-address list in memory before interval merging.
    expanded = _count(direct_intervals) + sum(len(by_name[value]["selected_addresses"])
                                            for value, _ in included if isinstance(value, str))
    raw_intervals = list(direct_intervals)
    for hostname, record in by_name.items():
        raw_intervals.extend(_interval(ip, names[hostname]["location"]) for ip in record["selected_addresses"])
    unique_intervals = _merge(raw_intervals)
    if parsed["ipv6_only"] and any(version != 6 for version, _, _ in unique_intervals):
        raise ValidationError("The command includes -6 but the target list contains IPv4 addresses. Remove -6 for a mixed list; Nnapper selects the family per IP.")
    exclusion_intervals = [value for value, _ in excluded if not isinstance(value, str)]
    for hostname, record in by_name.items():
        exclusion_intervals.extend(_interval(ip, names[hostname]["location"]) for ip in record["excluded_addresses"])
    exclusions = _merge(exclusion_intervals)
    remaining = _subtract(unique_intervals, exclusions)
    total_targets = _count(remaining)
    if total_targets > MAX_TARGETS:
        raise ValidationError(f"The target list expands to {total_targets:,} unique IPs after exclusions; the limit is {MAX_TARGETS:,}. Narrow the ranges or split the job. No targets were truncated.")
    if total_targets == 0:
        raise ValidationError("No targets remain after exclusions.")
    ips: list[str] = []
    for version, start, end in remaining:
        address_type = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
        ips.extend(str(address_type(value)) for value in range(start, end + 1))
    if dns_resolution is not None:
        scheduled = set(ips)
        for record in by_name.values():
            candidates = record["candidate_addresses"]
            record["selected_addresses"] = [ip for ip in candidates if ip in scheduled]
            removed = set(record["excluded_addresses"]) | {ip for ip in candidates if ip not in scheduled}
            record["excluded_addresses"] = [ip for ip in record["addresses"] if ip in removed]

    warnings = parsed["warnings"]
    if "target_mode" in payload or "target_value" in payload:
        warnings.append("IP grouping is no longer used. Legacy target_mode and target_value settings were ignored; all targets share one queue.")
    ports = parsed["ports"]
    if settings["port_mode"] == "count" and settings["port_value"] > len(ports):
        requested = settings["port_value"]
        settings["port_value"] = len(ports)
        warnings.append(f"Requested {requested:,} port batches for {len(ports):,} items; reduced to {len(ports):,} nonempty batches.")
    port_batches, batch_stages, schedule_seed = plan_batches(ports, settings, seed=schedule_seed)
    if settings["port_mode"] == "count" and settings["port_value"] < len(port_batches):
        warnings.append("Batch count increased to keep TCP and UDP scans separate (and preserve scan stages).")
    per_ip_batching = "v1" if schedule_seed is not None and (settings["batch_pattern"] == "mixed" or settings["randomize_batches"]) else None
    if settings["batch_pattern"] == "mixed":
        warnings.append("Each IP receives its own reproducible randomized port groups; every selected protocol/port is scanned exactly once. Small port sets can coincide by chance. Click an IP's batch to inspect its assigned ports.")
    if settings["randomize_batches"]:
        warnings.append("Batch execution order is independently shuffled for each IP; retries and resume reuse the saved order.")
    if settings["smart_progression"]:
        if settings["port_mode"] == "count" and len(port_batches) > settings["port_value"]:
            warnings.append("The requested batch count was increased to preserve separate common-port and remaining-port stages.")
        warnings.append("Common-port priority uses a fixed documented TCP/UDP service preset, not a ranking from Nmap's installed services file. Every requested port remains included exactly once.")
    targets = [{"ip": ip} for ip in ips]
    if dns_resolution is not None:
        aliases: dict[str, list[str]] = {}
        for hostname, record in by_name.items():
            for ip in record["selected_addresses"]:
                aliases.setdefault(ip, []).append(hostname)
        direct = _merge(direct_intervals)
        starts = [(version, start) for version, start, _ in direct]
        for target in targets:
            address = ipaddress.ip_address(target["ip"])
            index = bisect_right(starts, (address.version, int(address))) - 1
            target["hostnames"] = aliases.get(target["ip"], [])
            target["direct_input"] = index >= 0 and direct[index][0] == address.version and int(address) <= direct[index][2]
        warnings.append("FQDNs were resolved with the scanner's system resolver and pinned to the previewed IPs. Batches and resumed work use the saved addresses rather than resolving the names again.")
        warnings.append(f"FQDN resolution uses IPv{dns_resolution['family']} {'all-address mode (--resolve-all)' if parsed['resolve_all'] else 'first-address mode; add --resolve-all to scan every returned address in that family'}. DNS lookups are limited to 5 seconds per name and 60 seconds for the plan, plus bounded process cleanup.")
    unique = _count(unique_intervals)
    duplicates = expanded - unique
    if duplicates:
        warnings.append(f"Removed {duplicates:,} duplicate target occurrences before scheduling.")
    if parsed["needs_enrichment"] and len(targets) > 1:
        warnings.append("Enrichment runs separately per IP; NSE comparisons across multiple hosts do not share scan context.")
    plan = {
        "command": command,
        "discovery_args": parsed["discovery_args"],
        "enrichment_args": parsed["enrichment_args"],
        "needs_enrichment": parsed["needs_enrichment"],
        "ports": ports,
        "protocols": list(group_ports(ports)),
        "ports_by_protocol": group_ports(ports),
        "port_selection": port_selection,
        "output_formats": output_formats,
        "port_batches": port_batches,
        "batch_stages": batch_stages,
        "schedule_seed": schedule_seed,
        "per_ip_batching": per_ip_batching,
        "targets": targets,
        "settings": settings,
        "warnings": warnings,
        "requires_privilege": parsed["requires_privilege"],
        "import_report": {
            "input_entries": len(source_entries),
            "expanded_entries": expanded,
            "unique_before_exclusions": unique,
            "duplicates_removed": duplicates,
            "exclusion_entries": len(exclusion_entries),
            "excluded_targets": unique - total_targets,
            "total_targets": total_targets,
            "unique_targets": total_targets,
            "ports_per_target": len(ports),
            "port_batches_per_target": len(port_batches),
            "initial_discovery_tasks": len(targets) * len(port_batches),
            "input_list_names": parsed["input_list_names"],
            "invalid_entries": [],
        },
    }
    if dns_resolution is not None:
        plan["dns_resolution"] = dns_resolution
    return plan
