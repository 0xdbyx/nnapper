"""Bounded observations of the runner's public HTTPS egress address.

Each lookup runs in a disposable process so DNS resolution cannot indefinitely
block the scheduler's history worker. These observations describe the route to
the provider, not necessarily the source address seen by every scan target.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener


PROVIDERS = {4: "https://api.ipify.org", 6: "https://api6.ipify.org"}
REQUEST_TIMEOUT_SECONDS = 3
PROCESS_TIMEOUT_SECONDS = 5
REAP_TIMEOUT_SECONDS = 0.5
MAX_RESPONSE_BYTES = 256
MAX_WORKER_OUTPUT = 2048
MAX_ERROR_LENGTH = 200


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _safe_error(value: object) -> str:
    # Exception text is metadata, never terminal control input or an unbounded body.
    return " ".join(str(value).split())[:MAX_ERROR_LENGTH].replace("\x1b", "")


def _record(family: int, *, ip: str | None = None, error: object | None = None,
            checked_at: str | None = None) -> dict:
    return {"family": family, "status": "ok" if ip is not None else "failed",
            "ip": ip, "checked_at": checked_at or _now(), "provider": PROVIDERS[family],
            "error": None if ip is not None else _safe_error(error or "Lookup failed.")}


def _public_ip(value: str, family: int) -> str:
    if not isinstance(value, str) or "%" in value:
        raise ValueError("The provider did not return a public IP address.")
    address = ipaddress.ip_address(value.strip())
    if address.version != family:
        raise ValueError("The provider returned the wrong IP address family.")
    if (not address.is_global or address.is_multicast or address.is_reserved
            or address.is_unspecified or address.is_loopback or address.is_link_local
            or getattr(address, "ipv4_mapped", None) is not None):
        raise ValueError("The provider did not return a public unicast IP address.")
    return str(address)


class _RejectRedirects(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, newurl):
        raise HTTPError(request.full_url, code, "Public-IP lookup redirects are not allowed.", headers, fp)


def _request_ip(family: int) -> dict:
    """Worker-only HTTP path; its parent provides the overall wall-clock bound."""
    try:
        opener = build_opener(ProxyHandler({}), _RejectRedirects(),
                              HTTPSHandler(context=ssl.create_default_context()))
        request = Request(PROVIDERS[family], headers={"Accept": "text/plain",
                          "Cache-Control": "no-cache", "User-Agent": "Nnapper/source-ip"})
        with opener.open(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
            body = response.read(MAX_RESPONSE_BYTES)
        # A full buffer is rejected, including a valid address followed by huge whitespace.
        if len(body) >= MAX_RESPONSE_BYTES:
            raise ValueError("The public-IP response exceeded its size limit.")
        value = body.decode("ascii").strip()
        return _record(family, ip=_public_ip(value, family))
    except Exception as error:
        return _record(family, error=error)


def _lookup_family(family: int) -> dict:
    command = [sys.executable, "-I", str(Path(__file__).resolve()), "--worker", str(family)]
    try:
        # A file avoids pipe-buffer deadlocks; reading it is independently capped.
        # The trusted worker emits only one small JSON record and discards stderr.
        with tempfile.TemporaryFile() as output:
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=output,
                                       stderr=subprocess.DEVNULL)
            try:
                code = process.wait(timeout=PROCESS_TIMEOUT_SECONDS)
            except subprocess.TimeoutExpired:
                process.kill()
                try:
                    process.wait(timeout=REAP_TIMEOUT_SECONDS)
                except subprocess.TimeoutExpired:
                    # Do not turn cleanup into an unbounded wait after a timed-out DNS call.
                    pass
                return _record(family, error=f"Lookup timed out after {PROCESS_TIMEOUT_SECONDS:g} seconds.")
            if code != 0:
                return _record(family, error="The public-IP lookup process failed.")
            output.seek(0)
            raw = output.read(MAX_WORKER_OUTPUT + 1)
            if len(raw) > MAX_WORKER_OUTPUT:
                return _record(family, error="The public-IP lookup process returned too much data.")
        value = json.loads(raw)
        if not isinstance(value, dict) or type(value.get("family")) is not int or value["family"] != family:
            raise ValueError("Invalid public-IP lookup result.")
        timestamp = value.get("checked_at")
        if not isinstance(timestamp, str) or len(timestamp) > 40:
            raise ValueError("Invalid public-IP lookup timestamp.")
        checked = datetime.fromisoformat(timestamp)
        if checked.tzinfo is None or checked.utcoffset() is None:
            raise ValueError("Public-IP lookup timestamp has no timezone.")
        timestamp = checked.astimezone(timezone.utc).isoformat(timespec="milliseconds")
        if value.get("status") == "ok":
            return _record(family, ip=_public_ip(value.get("ip"), family), checked_at=timestamp)
        if value.get("status") == "failed" and value.get("ip") is None:
            return _record(family, error=value.get("error") or "Lookup failed.", checked_at=timestamp)
        raise ValueError("Invalid public-IP lookup result.")
    except Exception as error:
        return _record(family, error=error)


def check_source_ips(families: list[int]) -> list[dict]:
    """Observe requested families once, in parallel, with no scan details transmitted."""
    if not isinstance(families, (list, tuple)) or any(type(family) is not int or family not in PROVIDERS for family in families):
        raise ValueError("Source-IP lookup families must be 4 or 6.")
    requested = sorted(set(families))
    if not requested:
        return []
    with ThreadPoolExecutor(max_workers=len(requested), thread_name_prefix="nnapper-source-ip") as pool:
        return list(pool.map(_lookup_family, requested))


def _main() -> int:
    if len(sys.argv) != 3 or sys.argv[1] != "--worker" or sys.argv[2] not in ("4", "6"):
        return 2
    print(json.dumps(_request_ip(int(sys.argv[2])), ensure_ascii=True, separators=(",", ":")), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
