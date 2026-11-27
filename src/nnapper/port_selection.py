"""Resolve Nmap's ranked TCP/UDP ports without supplying any scan targets.

The installed Nmap owns its service rankings and tie handling. A restricted
zero-target invocation emits its selected ports in XML before target iteration.
User scan flags, scripts, interfaces, and targets never enter this invocation.
"""
from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import xml.etree.ElementTree as ET

from .ports import PROTOCOLS, PortKey, format_scan_ports, group_ports, ordered_ports, port_key, port_parts


PROBE_TIMEOUT_SECONDS = 8
MAX_PROBE_OUTPUT = 2 * 1024 * 1024
REAP_TIMEOUT_SECONDS = 0.5


class PortSelectionError(ValueError):
    """The installed Nmap could not provide a complete port selection."""


def _protocols(values) -> tuple[str, ...]:
    if (not isinstance(values, (list, tuple)) or not values
            or any(not isinstance(value, str) or value not in PROTOCOLS for value in values)
            or len(values) != len(set(values))):
        raise PortSelectionError("Port selection requires TCP, UDP, or both without duplicate protocols.")
    return tuple(protocol for protocol in PROTOCOLS if protocol in values)


def _stop(process: subprocess.Popen) -> None:
    # Kill the private process group even if the direct child already exited;
    # an unexpected descendant must not retain the bounded capture pipes.
    try:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGKILL)
        else:
            process.kill()
    except (OSError, ProcessLookupError):
        pass
    try:
        process.wait(timeout=REAP_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        pass


def _capture(command: list[str], directory: str) -> tuple[int, bytes, bytes]:
    chunks = [bytearray(), bytearray()]
    oversized = threading.Event()
    process = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               cwd=directory, start_new_session=os.name == "posix")

    def read_stream(stream, index):
        try:
            while True:
                block = os.read(stream.fileno(), 65536)
                if not block:
                    return
                remaining = MAX_PROBE_OUTPUT - len(chunks[index])
                chunks[index].extend(block[:max(remaining, 0)])
                if len(block) > remaining:
                    oversized.set()
                    return
        except (OSError, ValueError):
            return

    readers = [threading.Thread(target=read_stream, args=(stream, index), daemon=True)
               for index, stream in enumerate((process.stdout, process.stderr))]
    for reader in readers:
        reader.start()
    deadline = time.monotonic() + PROBE_TIMEOUT_SECONDS
    error = None
    try:
        while process.poll() is None:
            if oversized.is_set():
                error = "Nmap's port-selection output exceeded the 2 MiB limit."
                break
            if time.monotonic() >= deadline:
                error = f"Nmap's port selection took longer than {PROBE_TIMEOUT_SECONDS:g} seconds."
                break
            time.sleep(.02)
        if error:
            _stop(process)
        for reader in readers:
            reader.join(timeout=REAP_TIMEOUT_SECONDS)
        if any(reader.is_alive() for reader in readers):
            _stop(process)
            for reader in readers:
                reader.join(timeout=REAP_TIMEOUT_SECONDS)
            error = error or "Nmap's port-selection output did not close."
        if oversized.is_set():
            error = "Nmap's port-selection output exceeded the 2 MiB limit."
        if error:
            raise PortSelectionError(error)
        return process.returncode, bytes(chunks[0]), bytes(chunks[1])
    finally:
        if process.poll() is None:
            _stop(process)
        for reader, stream in zip(readers, (process.stdout, process.stderr)):
            if not reader.is_alive():
                stream.close()


def _parse_xml(raw: bytes, protocols: tuple[str, ...] | list[str] = ("tcp",)) -> dict:
    protocols = _protocols(protocols)
    if len(raw) > MAX_PROBE_OUTPUT or re.search(br"<!ENTITY\b", raw, re.I):
        raise PortSelectionError("Nmap returned invalid port-selection XML.")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        raise PortSelectionError("Nmap did not return complete port-selection XML.") from None
    scan = root.findall("scaninfo")
    finished = root.find("runstats/finished")
    hosts = root.find("runstats/hosts")
    if (root.tag != "nmaprun" or root.get("scanner") != "nmap"
            or len(scan) != len(protocols) or root.find("host") is not None
            or finished is None or finished.get("exit") != "success"
            or hosts is None or hosts.get("total") != "0"):
        raise PortSelectionError("Nmap returned an unexpected zero-target port-selection result.")
    grouped: dict[str, list[int]] = {}
    expected_types = {"tcp": "connect", "udp": "udp"}
    for record in scan:
        protocol = record.get("protocol")
        if (protocol not in protocols or protocol in grouped
                or record.get("type") != expected_types[protocol]):
            raise PortSelectionError("Nmap returned duplicate or unexpected port-selection scan types.")
        ports: set[int] = set()
        previous = -1
        specification = record.get("services", "")
        for token in specification.split(",") if specification else []:
            if not re.fullmatch(r"[0-9]{1,5}(?:-[0-9]{1,5})?", token):
                raise PortSelectionError(f"Nmap returned an invalid {protocol.upper()} port range.")
            bounds = token.split("-")
            first, last = int(bounds[0]), int(bounds[-1])
            if not 0 <= first <= last <= 65535 or first <= previous:
                raise PortSelectionError(f"Nmap returned invalid, overlapping, or unordered {protocol.upper()} port ranges.")
            ports.update(range(first, last + 1))
            previous = last
        if record.get("numservices") != str(len(ports)):
            raise PortSelectionError(f"Nmap's {protocol.upper()} port count does not match its selected ports.")
        grouped[protocol] = sorted(ports)
    # Nmap emits a scaninfo record for each requested scan type, including a
    # zero-count record when that protocol has no remaining eligible ports.
    keys = [port_key(protocol, number) for protocol in protocols for number in grouped[protocol]]
    return {"ports": keys, "ports_by_protocol": {protocol: grouped[protocol] for protocol in protocols},
            "nmap_version": root.get("version", "unknown")[:80]}


def resolve_port_selection(selection: dict, excluded_ports: list[PortKey], nmap_binary: str = "nmap") -> dict:
    """Return installed-Nmap ports and provenance for default/top/fast modes.

    ``selection`` contains ``mode`` and, for ``top``, ``requested_count`` per
    protocol. An omitted ``protocols`` field retains legacy TCP-only behavior.
    Input validation also lives here so the helper cannot be used to forward
    arbitrary arguments. The empty stdin is the only target input.
    """
    mode = selection.get("mode")
    if mode not in {"default", "top", "fast"}:
        raise PortSelectionError("Unknown installed-Nmap port-selection mode.")
    count = selection.get("requested_count")
    if mode == "top" and (type(count) is not int or not 1 <= count <= 65535):
        raise PortSelectionError("--top-ports must be an integer between 1 and 65535.")
    protocols = _protocols(selection.get("protocols", ["tcp"]))
    try:
        if not isinstance(excluded_ports, list) or any(key != port_key(*port_parts(key)) for key in excluded_ports):
            raise ValueError("Invalid excluded port keys")
        excluded_ports = ordered_ports(excluded_ports)
    except (TypeError, ValueError):
        raise PortSelectionError("Excluded TCP/UDP ports are invalid.") from None
    binary = shutil.which(nmap_binary) if nmap_binary else None
    if not binary:
        raise PortSelectionError("Default/top-port planning requires Nmap. Install it or select its executable with --nmap, then preview again.")
    binary = str(Path(binary).resolve())
    scan_types = (["-sT"] if "tcp" in protocols else []) + (["-sU"] if "udp" in protocols else [])
    command = [binary, *scan_types, "-n", "-Pn", "-oX", "-", "-iL", "-"]
    if mode == "top":
        command.extend(["--top-ports", str(count)])
    elif mode == "fast":
        command.append("-F")
    if excluded_ports:
        qualified = len(protocols) > 1 or any(protocol not in protocols for protocol in group_ports(excluded_ports))
        command.extend(["--exclude-ports", format_scan_ports(excluded_ports, qualified=qualified)])
    try:
        # Like real attempts, planning uses an empty working directory. This
        # avoids accidentally loading a service database from the project cwd.
        with tempfile.TemporaryDirectory(prefix="nnapper-ports-") as directory:
            returncode, stdout, stderr = _capture(command, directory)
    except PortSelectionError:
        raise
    except OSError as error:
        raise PortSelectionError(f"Could not run Nmap for port selection: {error.strerror or type(error).__name__}.") from None
    if returncode:
        detail = " ".join(stderr.decode("utf-8", "replace").split())
        detail = "".join(character for character in detail if character.isprintable())[:300]
        raise PortSelectionError(f"Nmap could not select ports (exit {returncode}). {detail}".rstrip())
    result = _parse_xml(stdout, protocols)
    if set(result["ports"]) & set(excluded_ports):
        raise PortSelectionError("Nmap returned ports that were explicitly excluded.")
    if mode == "top" and any(len(ports) > count for ports in result["ports_by_protocol"].values()):
        raise PortSelectionError("Nmap returned more ports per protocol than --top-ports requested.")
    return {**result, "source": "installed_nmap", "nmap_binary": binary,
            "resolved_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds")}
