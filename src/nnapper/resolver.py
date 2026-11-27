"""Bounded forward resolution of explicit FQDN targets using the system resolver.

Resolver calls run in disposable Python processes. A stalled getaddrinfo call
cannot outlive its per-name deadline or block every remaining target forever.
This module is also the isolated child entry point, so it has no package imports.
"""
from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any


MAX_WORKERS = 8
NAME_TIMEOUT_SECONDS = 5
PLAN_TIMEOUT_SECONDS = 60
REAP_TIMEOUT_SECONDS = 0.5
MAX_WORKER_OUTPUT = 64 * 1024
MAX_ADDRESSES_PER_NAME = 1024
MAX_INPUT_NAMES = 100_000
MAX_TOTAL_ADDRESSES = 100_000


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _error_text(value: object) -> str:
    return " ".join(str(value).split())[:300].replace("\x1b", "")


def normalize_fqdn(value: str) -> str:
    """Return a lower-case ASCII FQDN without its optional final root dot."""
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError("Use a bare fully qualified hostname, such as app.example.com.")
    try:
        # IDNA also normalizes the Unicode label separators accepted by DNS.
        name = value.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        raise ValueError("The hostname is not valid IDNA text.") from None
    if name.endswith("."):
        name = name[:-1]
    labels = name.split(".")
    if (len(name) > 253 or len(labels) < 2 or labels[-1].isdigit()
            or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                   for label in labels)):
        raise ValueError("Use a bare FQDN with valid hostname labels; URLs, wildcards, paths, ports and unqualified names are unsupported.")
    return name


def _addresses(values: Any, family: int) -> list[str]:
    if not isinstance(values, list) or len(values) > MAX_ADDRESSES_PER_NAME:
        raise ValueError("The DNS response has an invalid or oversized address list.")
    result: list[str] = []
    seen = set()
    for value in values:
        if not isinstance(value, str) or "%" in value:
            raise ValueError("The DNS response contains an invalid or scoped address.")
        address = ipaddress.ip_address(value)
        if address.version != family:
            raise ValueError("The DNS response contains an address of the wrong family.")
        normalized = str(address)
        if normalized not in seen:
            seen.add(normalized)
            result.append(normalized)
    if not result:
        raise ValueError(f"No IPv{family} addresses were returned.")
    return result


def _failure(hostname: str, family: int, error: object) -> dict:
    return {"hostname": hostname, "family": family, "addresses": [],
            "resolved_at": _now(), "error": _error_text(error)}


def _request_name(hostname: str, family: int) -> dict:
    """Child-only resolver call. The parent supplies the wall-clock deadline."""
    try:
        af = socket.AF_INET if family == 4 else socket.AF_INET6
        # A final root dot prevents a system search suffix expanding the target.
        answers = socket.getaddrinfo(hostname + ".", None, af, socket.SOCK_STREAM, 0, socket.AI_CANONNAME)
        addresses = _addresses([row[4][0] for row in answers if row[0] == af], family)
        # AI_CANONNAME uses the same bounded lookup; it does not add another DNS query.
        canonical = next((row[3] for row in answers if isinstance(row[3], str) and row[3]), "")
        if canonical:
            try:
                canonical = normalize_fqdn(canonical)
            except ValueError:
                # Canonical-name metadata is advisory, not a reason to reject
                # an otherwise valid A/AAAA result from the system resolver.
                canonical = ""
        result = {"hostname": hostname, "family": family, "addresses": addresses,
                  "resolved_at": _now(), "error": None}
        if canonical and canonical != hostname:
            result["canonical_name"] = canonical
        return result
    except Exception as error:
        return _failure(hostname, family, error)


def _worker_result(raw: bytes, hostname: str, family: int) -> dict:
    if len(raw) > MAX_WORKER_OUTPUT:
        raise ValueError("The DNS worker response exceeded its size limit.")
    value = json.loads(raw)
    if (not isinstance(value, dict) or value.get("hostname") != hostname
            or type(value.get("family")) is not int or value["family"] != family):
        raise ValueError("The DNS worker returned a mismatched result.")
    timestamp = value.get("resolved_at")
    if not isinstance(timestamp, str) or len(timestamp) > 40:
        raise ValueError("The DNS worker returned an invalid timestamp.")
    resolved = datetime.fromisoformat(timestamp)
    if resolved.tzinfo is None or resolved.utcoffset() is None:
        raise ValueError("The DNS worker timestamp has no timezone.")
    timestamp = resolved.astimezone(timezone.utc).isoformat(timespec="milliseconds")
    if value.get("error"):
        if value.get("addresses") != []:
            raise ValueError("The DNS worker returned addresses with an error.")
        return {**_failure(hostname, family, value["error"]), "resolved_at": timestamp}
    result = {"hostname": hostname, "family": family,
              "addresses": _addresses(value.get("addresses"), family),
              "resolved_at": timestamp, "error": None}
    if "canonical_name" in value:
        if not isinstance(value["canonical_name"], str):
            raise ValueError("The DNS worker returned an invalid canonical name.")
        result["canonical_name"] = normalize_fqdn(value["canonical_name"])
    return result


def _stop(workers: list[dict]) -> None:
    """Terminate all supplied children with one shared bounded reap window."""
    for worker in workers:
        process = worker["process"]
        try:
            if process.poll() is None:
                process.kill()
        except OSError:
            pass
    deadline = time.monotonic() + REAP_TIMEOUT_SECONDS
    for worker in workers:
        try:
            worker["process"].wait(timeout=max(0, deadline - time.monotonic()))
        except (subprocess.TimeoutExpired, OSError):
            pass
        worker["output"].close()


def resolve_names(hostnames: list[str], family: int) -> dict[str, dict]:
    """Resolve unique names, using at most eight live children and bounded time.

    Failure records have no addresses. Callers must reject any failed record;
    returned successes are not permission to silently scan a partial input list.
    """
    if type(family) is not int or family not in (4, 6):
        raise ValueError("DNS address family must be 4 or 6.")
    if not isinstance(hostnames, (list, tuple)) or len(hostnames) > MAX_INPUT_NAMES:
        raise ValueError(f"DNS inputs must be a list of at most {MAX_INPUT_NAMES:,} FQDNs.")
    names = list(dict.fromkeys(normalize_fqdn(name) for name in hostnames))
    results: dict[str, dict] = {}
    active: list[dict] = []
    cursor = 0
    address_count = 0
    plan_deadline = time.monotonic() + PLAN_TIMEOUT_SECONDS
    try:
        while cursor < len(names) or active:
            current = time.monotonic()
            if current >= plan_deadline:
                message = (f"DNS planning exceeded its {PLAN_TIMEOUT_SECONDS:g}-second deadline. "
                           "Check DNS connectivity or use a smaller target list.")
                for name in names:
                    if name not in results:
                        results[name] = _failure(name, family, message)
                break
            while cursor < len(names) and len(active) < MAX_WORKERS and time.monotonic() < plan_deadline:
                name = names[cursor]
                cursor += 1
                output = None
                started = time.monotonic()
                try:
                    output = tempfile.TemporaryFile()
                    command = [sys.executable, "-I", str(Path(__file__).resolve()), "--worker", str(family), name]
                    process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=output,
                                               stderr=subprocess.DEVNULL)
                    active.append({"hostname": name, "process": process, "output": output,
                                   "deadline": min(plan_deadline, started + NAME_TIMEOUT_SECONDS)})
                except Exception as error:
                    if output is not None:
                        output.close()
                    results[name] = _failure(name, family, error)
            completed = []
            expired = []
            capacity_error = None
            for worker in active:
                name, process, output = worker["hostname"], worker["process"], worker["output"]
                code = process.poll()
                if code is not None:
                    try:
                        if code != 0:
                            raise ValueError("The DNS lookup process failed.")
                        output.seek(0)
                        record = _worker_result(output.read(MAX_WORKER_OUTPUT + 1), name, family)
                        if address_count + len(record["addresses"]) > MAX_TOTAL_ADDRESSES:
                            capacity_error = (f"The DNS snapshot exceeds {MAX_TOTAL_ADDRESSES:,} returned address entries. "
                                              "Use a smaller FQDN list; no targets were truncated.")
                            record = _failure(name, family, capacity_error)
                        results[name] = record
                        address_count += len(record["addresses"])
                    except Exception as error:
                        results[name] = _failure(name, family, error)
                    output.close()
                    completed.append(worker)
                    if capacity_error:
                        break
                elif time.monotonic() >= worker["deadline"]:
                    message = (f"DNS planning exceeded its {PLAN_TIMEOUT_SECONDS:g}-second deadline. Check DNS connectivity or use a smaller target list."
                               if worker["deadline"] == plan_deadline else f"DNS lookup timed out after {NAME_TIMEOUT_SECONDS:g} seconds.")
                    results[name] = _failure(name, family, message)
                    expired.append(worker)
            if expired:
                _stop(expired)
            active = [worker for worker in active if worker not in completed and worker not in expired]
            if capacity_error:
                for name in names:
                    if name not in results:
                        results[name] = _failure(name, family, capacity_error)
                break
            if active:
                time.sleep(min(0.01, max(0, plan_deadline - time.monotonic())))
    finally:
        _stop(active)
    # Input order is preserved even when child processes finish out of order.
    return {name: results[name] for name in names}


def _main() -> int:
    if len(sys.argv) != 4 or sys.argv[1] != "--worker" or sys.argv[2] not in ("4", "6"):
        return 2
    try:
        hostname = normalize_fqdn(sys.argv[3])
    except ValueError:
        return 2
    print(json.dumps(_request_name(hostname, int(sys.argv[2])), ensure_ascii=True, separators=(",", ":")), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
