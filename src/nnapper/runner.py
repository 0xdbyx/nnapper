"""Run one immutable Nmap attempt and capture the actual combined terminal stream."""
from __future__ import annotations

import codecs
from datetime import datetime, timezone
import ipaddress
import os
from pathlib import Path
import queue
import re
import signal
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET

from .ports import group_ports, ordered_ports, parse_scan_ports, port_key, port_parts, scan_protocols


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class TerminalCleaner:
    """Streaming ANSI/OSC removal with line-local CR/backspace/erase handling.

    Preserves whitespace, NSE indentation and newlines. This deliberately is not
    a full-screen terminal emulator: multi-line cursor movement is discarded.
    Raw bytes are retained separately, so cleaning never destroys the evidence.
    """

    def __init__(self):
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self.line: list[str] = []
        self.cursor = 0
        self.state = "text"
        self.escape = ""

    def feed(self, data: bytes, final=False) -> tuple[str, str]:
        finished: list[str] = []
        for ch in self.decoder.decode(data, final):
            if self.state == "esc":
                if ch == "[":
                    self.state, self.escape = "csi", ""
                elif ch == "]":
                    self.state = "osc"
                elif ch in "P^_":
                    self.state = "osc"
                elif ch in "()*+":
                    self.state = "charset"
                else:
                    self.state = "text"
                continue
            if self.state == "charset":
                self.state = "text"
                continue
            if self.state == "osc":
                if ch == "\x07":
                    self.state = "text"
                elif ch == "\x1b":
                    self.state = "osc_esc"
                continue
            if self.state == "osc_esc":
                self.state = "text" if ch == "\\" else "osc"
                continue
            if self.state == "csi":
                if "@" <= ch <= "~":
                    arg = self.escape
                    if ch == "K":
                        mode = arg if arg in ("1", "2") else "0"
                        if mode == "2":
                            self.line = []
                            self.cursor = 0
                        elif mode == "0":
                            del self.line[self.cursor:]
                        else:
                            self.line[:self.cursor + 1] = [" "] * min(self.cursor + 1, len(self.line))
                    elif ch == "G" and arg.isdigit():
                        self.cursor = max(0, min(100000, int(arg) - 1))
                    elif ch in "CD" and (not arg or arg.isdigit()):
                        n = min(100000, int(arg or "1"))
                        self.cursor = max(0, min(100000, self.cursor + (n if ch == "C" else -n)))
                    self.state, self.escape = "text", ""
                elif len(self.escape) < 128:
                    self.escape += ch
                else:
                    self.state, self.escape = "text", ""
                continue
            if ch == "\x1b":
                self.state = "esc"
            elif ch == "\r":
                self.cursor = 0
            elif ch == "\b":
                self.cursor = max(0, self.cursor - 1)
            elif ch == "\n":
                finished.append("".join(self.line) + "\n")
                self.line, self.cursor = [], 0
            elif ch == "\t" or (ord(ch) >= 32 and ord(ch) != 127):
                if self.cursor > len(self.line):
                    self.line.extend([" "] * (self.cursor - len(self.line)))
                if self.cursor == len(self.line):
                    self.line.append(ch)
                else:
                    self.line[self.cursor] = ch
                self.cursor += 1
        return "".join(finished), "".join(self.line)


def _argument(argv: list[str], flag: str) -> str:
    try:
        return argv[argv.index(flag) + 1]
    except (ValueError, IndexError) as exc:
        raise ValueError(f"Runner requires {flag} with a value") from exc


def _expand_numeric_ports(spec: str) -> set[int]:
    values: set[int] = set()
    for part in spec.split(","):
        match = re.fullmatch(r"([0-9]+)(?:-([0-9]+))?", part)
        if not match:
            raise ValueError("Invalid numeric port list in attempt XML")
        first, last = int(match[1]), int(match[2] or match[1])
        if not 0 <= first <= last <= 65535:
            raise ValueError("Invalid port range in attempt XML")
        additional = set(range(first, last + 1))
        if values & additional:
            raise ValueError("Duplicate or overlapping ports in attempt XML")
        values.update(additional)
    return values


_PORT_STATES = {"open", "closed", "filtered", "unfiltered", "open|filtered", "closed|filtered"}


def _xml_count(value: str | None, label: str, maximum: int) -> int:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]+", value):
        raise ValueError(f"Missing or invalid {label} in attempt XML")
    count = int(value)
    if count > maximum:
        raise ValueError(f"Invalid {label} in attempt XML")
    return count


def _validate_xml_details(path: Path, argv: list[str]) -> dict:
    """Validate coverage and retain protocol/state identities without guessing.

    Nmap's modern extrareasons records identify protocol and exact ports. Older
    XML may provide only aggregate counts. In that case only a uniquely implied
    state is assigned; UDP ports in ambiguous aggregates remain probe candidates
    rather than becoming fabricated open or open|filtered observations.
    """
    if not path.is_file():
        raise ValueError("Nmap did not produce its XML output")
    if path.stat().st_size > 128 * 1024 * 1024:
        raise ValueError("Attempt XML exceeds the 128 MiB parser limit; originals retained")
    tree = ET.parse(path)
    root = tree.getroot()
    if root.tag != "nmaprun":
        raise ValueError("Output is not an Nmap XML document")
    finished = root.find("runstats/finished")
    if finished is None or finished.get("exit") != "success":
        raise ValueError("Nmap XML has no successful completion record")
    requested = set(parse_scan_ports(_argument(argv, "-p"), scan_protocols(argv)))
    grouped = group_ports(requested)
    scaninfos = root.findall("scaninfo")
    declared = {}
    syn = any(arg.startswith("-s") and not arg.startswith("--") and "S" in arg[2:] for arg in argv)
    for info in scaninfos:
        protocol = info.get("protocol")
        if protocol not in grouped or protocol in declared:
            raise ValueError("Unexpected or duplicate scan protocol in attempt XML")
        expected_type = "udp" if protocol == "udp" else "syn" if syn else "connect"
        if info.get("type") != expected_type:
            raise ValueError("Completed XML does not match the requested scan type")
        numbers = _expand_numeric_ports(info.get("services", ""))
        count = _xml_count(info.get("numservices"), "scaninfo port count", 65536)
        if numbers != set(grouped[protocol]) or count != len(numbers):
            raise ValueError("Completed XML does not describe the requested protocol/port set")
        declared[protocol] = numbers
    if set(declared) != set(grouped):
        raise ValueError("Completed XML does not describe every requested scan protocol")
    result = {"open_ports": [], "uncertain_ports": [], "unresolved_ports": [],
              "udp_probe_ports": [], "port_states": [], "host_up": False}
    hosts = root.findall("host")
    if not hosts:
        return result
    expected = str(ipaddress.ip_address(argv[-1]))
    if len(hosts) != 1:
        raise ValueError("Expected exactly one IP in the attempt XML")
    host = hosts[0]
    addresses = {str(ipaddress.ip_address(a.get("addr", ""))) for a in host.findall("address")
                 if a.get("addrtype") in ("ipv4", "ipv6")}
    if expected not in addresses:
        raise ValueError("Nmap XML target does not match the requested IP")
    if host.find("status") is None or host.find("status").get("state") != "up":
        return result
    if host.get("timedout") == "true":
        raise ValueError("Nmap XML reports a timed-out host; port coverage is incomplete")
    port_nodes = host.findall("ports")
    if len(port_nodes) != 1:
        raise ValueError("Host has no completed port results (it may have hit --host-timeout)")
    ports_node = port_nodes[0]
    states: dict[int | str, str] = {}
    for port in ports_node.findall("port"):
        protocol = port.get("protocol")
        if protocol not in grouped:
            raise ValueError("Unexpected protocol in attempt XML")
        number = _xml_count(port.get("portid"), "port number", 65535)
        key = port_key(protocol, number)
        if key not in requested or key in states:
            raise ValueError("Unexpected or duplicate port in attempt XML")
        state_nodes = port.findall("state")
        if len(state_nodes) != 1 or state_nodes[0].get("state") not in _PORT_STATES:
            raise ValueError("A port result is missing a valid state")
        states[key] = state_nodes[0].get("state")

    explicit_count = len(states)
    implicit_count = 0
    buckets: list[tuple[str, int, frozenset[str]]] = []
    for extra in ports_node.findall("extraports"):
        state = extra.get("state")
        if state not in _PORT_STATES:
            raise ValueError("An aggregate port result is missing a valid state")
        count = _xml_count(extra.get("count"), "aggregate port count", len(requested))
        implicit_count += count
        reasons = extra.findall("extrareasons")
        if not reasons:
            buckets.append((state, count, frozenset(grouped)))
            continue
        reason_total = 0
        for reason in reasons:
            reason_count = _xml_count(reason.get("count"), "aggregate reason count", count)
            reason_total += reason_count
            protocol = reason.get("proto")
            if protocol is not None and protocol not in grouped:
                raise ValueError("Unexpected aggregate protocol in attempt XML")
            specification = reason.get("ports")
            if specification is not None:
                if protocol is None:
                    if len(grouped) != 1:
                        raise ValueError("Aggregate port identities omit their protocol in mixed XML")
                    protocol = next(iter(grouped))
                numbers = _expand_numeric_ports(specification) if specification else set()
                if len(numbers) != reason_count:
                    raise ValueError("Aggregate port identities do not match their count")
                for number in numbers:
                    key = port_key(protocol, number)
                    if key not in requested or key in states:
                        raise ValueError("Unexpected or duplicate aggregate port in attempt XML")
                    states[key] = state
            else:
                buckets.append((state, reason_count, frozenset((protocol,)) if protocol else frozenset(grouped)))
        if reason_total != count:
            raise ValueError("Aggregate reason counts do not cover their parent count")
    if explicit_count + implicit_count != len(requested):
        raise ValueError("XML result count does not cover all requested ports")
    remaining = requested - set(states)
    if sum(count for _, count, _ in buckets) != len(remaining):
        raise ValueError("Aggregate counts do not match the remaining requested ports")
    remaining_by_protocol = group_ports(remaining)
    required = {protocol: sum(count for _, count, scope in buckets if scope == {protocol})
                for protocol in grouped}
    for protocol in grouped:
        if required[protocol] > len(remaining_by_protocol.get(protocol, [])):
            raise ValueError("Aggregate protocol counts exceed the requested ports")
    # With two supported protocols, protocol-specific buckets plus free buckets
    # completely characterize count feasibility. Infer only a unique possible
    # state for a protocol's remaining identities; do not assign mixed counts.
    for protocol, numbers in remaining_by_protocol.items():
        free_capacity = len(numbers) - required[protocol]
        possible = {state for state, count, scope in buckets
                    if count and protocol in scope and (len(scope) == 1 or free_capacity > 0)}
        if not possible:
            raise ValueError("Aggregate states cannot cover the requested protocol")
        if len(possible) == 1:
            state = next(iter(possible))
            for number in numbers:
                states[port_key(protocol, number)] = state
    opened = ordered_ports(key for key, state in states.items() if state == "open")
    uncertain = ordered_ports(key for key, state in states.items()
                              if port_parts(key)[0] == "udp" and state == "open|filtered")
    unresolved = ordered_ports(key for key in requested - set(states) if port_parts(key)[0] == "udp")
    result.update(host_up=True, open_ports=opened, uncertain_ports=uncertain,
                  unresolved_ports=unresolved,
                  udp_probe_ports=ordered_ports([key for key in opened if port_parts(key)[0] == "udp"] + uncertain + unresolved),
                  port_states=[{"protocol": port_parts(key)[0], "port": port_parts(key)[1], "state": states[key]}
                               for key in ordered_ports(states)])
    return result


def _validate_xml(path: Path, argv: list[str]) -> tuple[list[int | str], bool]:
    """Compatibility wrapper for callers interested only in confirmed opens."""
    result = _validate_xml_details(path, argv)
    return result["open_ports"], result["host_up"]


def _terminate(process: subprocess.Popen, hard=False):
    """Terminate the attempt's complete process group, not only its leader.

    Nnapper launches each attempt in its own POSIX session. Nmap or a probe
    helper can exit while its descendants still hold the capture PTY open.
    The group may therefore remain alive even after Popen.poll() is non-None.
    """
    if os.name == "posix":
        try:
            os.killpg(process.pid, signal.SIGKILL if hard else signal.SIGTERM)
        except ProcessLookupError:
            pass
        return
    if os.name == "nt" and hard:
        # Windows has no POSIX process groups. taskkill /T stops the process
        # tree rather than leaving any ordinary subprocess children running.
        subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=3, check=False)
    elif process.poll() is None:
        try:
            process.kill() if hard else process.terminate()
        except ProcessLookupError:
            pass


def run(argv: list[str], output_dir: Path, cancel_event: threading.Event,
        timeout: float, demo: bool = False) -> dict:
    """Execute argv without a shell. A completed process is not enough: validate XML."""
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    raw_path, console_path = output_dir / "console.raw", output_dir / "console.txt"
    result = {"status": "failed", "returncode": None, "error": None,
              "error_kind": None, "open_ports": [], "uncertain_ports": [],
              "unresolved_ports": [], "udp_probe_ports": [], "port_states": [], "host_up": False,
              "started_at": now(), "ended_at": None,
              "console_file": str(console_path), "raw_file": str(raw_path)}
    command = [sys.executable, "-u", str(Path(__file__).with_name("demo.py")), *argv[1:]] if demo else argv
    process = None
    reader = None
    reader_stop = threading.Event()
    master = None
    slave = None
    try:
        if cancel_event.is_set():
            result.update(status="cancelled", error="Cancelled before process start")
            return result
        # A PTY preserves Nmap's interactive stdout behavior on POSIX. Windows
        # uses a merged pipe; neither mode reconstructs output from .nmap files.
        popen_args = dict(stdin=subprocess.DEVNULL, cwd=str(output_dir), env=os.environ.copy())
        if os.name == "posix":
            import pty
            import termios
            import fcntl
            import struct
            master, slave = pty.openpty()
            attrs = termios.tcgetattr(slave)
            attrs[1] &= ~termios.OPOST
            termios.tcsetattr(slave, termios.TCSANOW, attrs)
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 160, 0, 0))
            popen_args.update(stdout=slave, stderr=slave, start_new_session=True)
        else:
            popen_args.update(stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            if os.name == "nt":
                popen_args["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        process = subprocess.Popen(command, **popen_args)
        if slave is not None:
            os.close(slave)
            slave = None
        chunks: queue.Queue[bytes | None] = queue.Queue(maxsize=32)

        def put_chunk(block):
            while not reader_stop.is_set():
                try:
                    chunks.put(block, timeout=.1)
                    return
                except queue.Full:
                    continue

        def read_stream():
            try:
                while not reader_stop.is_set():
                    try:
                        block = os.read(master, 65536) if master is not None else process.stdout.read1(65536)
                    except OSError:
                        break
                    if not block:
                        break
                    put_chunk(block)
            finally:
                put_chunk(None)

        reader = threading.Thread(target=read_stream, name="nnapper-output", daemon=True)
        reader.start()
        cleaner, committed = TerminalCleaner(), 0
        start = time.monotonic()
        stopped_at = None
        stop_status = None
        eof = False
        parent_exited_at = None
        capture_abandoned = False
        with raw_path.open("wb") as raw, console_path.open("w+b") as clean:
            while not eof:
                current = time.monotonic()
                elapsed = current - start
                if stopped_at is None and (cancel_event.is_set() or elapsed >= timeout):
                    stop_status = "cancelled" if cancel_event.is_set() else "timeout"
                    stopped_at = current
                    _terminate(process)
                if stopped_at is not None and current - stopped_at >= 0.75:
                    _terminate(process, hard=True)
                if process.poll() is not None:
                    if parent_exited_at is None:
                        parent_exited_at = current
                    # A process can exit but leave a descendant holding the
                    # PTY open. Do not wait for an hours-long attempt deadline
                    # before cleaning up that descendant.
                    if current - parent_exited_at >= .25:
                        _terminate(process, hard=True)
                    if current - parent_exited_at >= 2.0:
                        capture_abandoned = True
                        reader_stop.set()
                        break
                try:
                    block = chunks.get(timeout=0.05)
                except queue.Empty:
                    continue
                if block is None:
                    eof = True
                    completed, pending = cleaner.feed(b"", final=True)
                else:
                    raw.write(block)
                    raw.flush()
                    completed, pending = cleaner.feed(block)
                clean.seek(committed)
                clean.write(completed.encode("utf-8"))
                committed = clean.tell()
                clean.write(pending.encode("utf-8"))
                clean.truncate()
                clean.flush()
            try:
                code = process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                _terminate(process, hard=True)
                code = process.wait(timeout=3)
        result["returncode"] = code
        if stop_status:
            result.update(status=stop_status, error=f"Attempt {stop_status} after {time.monotonic() - start:.2f}s",
                          error_kind="timeout" if stop_status == "timeout" else "cancelled")
        elif capture_abandoned:
            result.update(error="Process exited but a descendant kept its console stream open; terminated remaining process group.",
                          error_kind="capture")
        elif code != 0:
            with console_path.open("rb") as stream:
                stream.seek(max(0, console_path.stat().st_size - 8192))
                tail = stream.read(8192).decode("utf-8", "replace")
            low = tail.lower()
            kind = "privilege" if any(x in low for x in ("requires root", "requires privileged", "permission denied", "dnet: failed", "must be root")) else "config" if any(x in low for x in ("unrecognized option", "invalid option", "failed to resolve", "failed to open", "nse: failed to initialize", "did not match a category", "illegal argument")) else "runtime"
            result.update(error=f"Nmap exited with status {code}", error_kind=kind)
        else:
            try:
                evidence = _validate_xml_details(Path(_argument(argv, "-oA") + ".xml"), argv)
                if not evidence["host_up"]:
                    result.update(error="Host was not reported up; no port coverage claimed", error_kind="host_down")
                else:
                    result.update(status="complete", **evidence)
            except (ET.ParseError, ValueError, OSError) as exc:
                result.update(error=str(exc), error_kind="parse")
    except FileNotFoundError:
        result.update(error="Nmap executable was not found. Install Nmap or set its path with --nmap.", error_kind="config")
    except (OSError, ValueError) as exc:
        result.update(error=str(exc), error_kind="runtime")
    finally:
        reader_stop.set()
        if process is not None:
            _terminate(process, hard=True)
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass
        if master is not None:
            try:
                os.close(master)
            except OSError:
                pass
        if slave is not None:
            os.close(slave)
        if reader is not None:
            reader.join(timeout=1)
        if process is not None and process.stdout is not None:
            process.stdout.close()
        raw_path.touch(exist_ok=True)
        console_path.touch(exist_ok=True)
        result["ended_at"] = now()
    return result

