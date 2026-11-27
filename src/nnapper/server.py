"""Loopback-only HTTP transport for the Nnapper GUI; no third-party packages."""
from __future__ import annotations

import hmac
import hashlib
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import threading
import time
import unicodedata
from urllib.parse import parse_qs, quote, urlsplit

from . import __version__
from .engine import Engine
from .planner import build_plan, ValidationError
from .ports import format_scan_ports, group_ports, scan_args_for_ports
from .runner import run
from .source_ip import check_source_ips
from .hostname_args import with_hostname_args
from .console import read_console_chunk
from .scheduling import apply_rate_limit, paced_deadline
from .export_tasks import ExportTasks
from .job_groups import flat_configuration, validate_name
from .planner import _parse_command, _entries, _expression


MAX_BODY = 8 * 1024 * 1024
PREVIEW_TTL = 15 * 60
MAX_PREVIEWS = 8
STATIC = Path(__file__).with_name("static")


class APIError(Exception):
    def __init__(self, status, message):
        self.status, self.message = status, message


def job_export_filename(job: dict) -> str:
    """Name whole-job ZIPs from the saved name (or ID) and creation time.

    Only the filesystem name is sanitized; dates use the machine's local time.
    """
    name = str(job.get("name") or "").strip() or str(job.get("id") or "Nnapper")
    name = "".join("_" if ch in '<>:"/\\|?*' or unicodedata.category(ch) in ("Cc", "Cf", "Cs") else ch
                   for ch in name)
    name = " ".join(name.split()).strip(" ._") or str(job.get("id") or "Nnapper")
    if len(name.encode("utf-8")) > 170:
        fingerprint = hashlib.sha256(name.encode("utf-8")).hexdigest()[:8]
        while len(name.encode("utf-8")) > 155:
            name = name[:-1]
        name = name.rstrip(" ._") + "-" + fingerprint
    created = datetime.fromisoformat(job["created_at"]).astimezone().strftime("%Y-%m-%d %H-%M")
    return f"{name} - {created}.zip"


def download_disposition(filename: str) -> str:
    """Safe ASCII fallback plus UTF-8 name for non-ASCII job titles."""
    fallback = "".join(ch if ch.isascii() and (ch.isalnum() or ch in " ._-()") else "_"
                       for ch in filename)
    disposition = f'attachment; filename="{fallback}"'
    if fallback != filename:
        disposition += "; filename*=UTF-8''" + quote(filename, safe="")
    return disposition


def enriched_plan(configuration: dict, *, resolver=None, nmap_binary="nmap", port_resolver=None,
                  dns_selection=None, schedule_seed=None) -> dict:
    plan = build_plan(configuration, resolver=resolver, nmap_binary=nmap_binary, port_resolver=port_resolver,
                      dns_selection=dns_selection, schedule_seed=schedule_seed)
    paced = plan["settings"].get("pacing_enabled", plan["settings"].get("scan_profile") == "low_profile")
    if paced:
        rate = float(plan["settings"]["discovery_rate"])
        biggest = max(map(len, plan["port_batches"]))
        plan["estimated_first_pass_seconds"] = round(len(plan["ports"]) / max(rate, .1), 1)
        plan["suggested_attempt_deadline"] = round(paced_deadline(plan["settings"]["timeout_seconds"], biggest, rate, "discovery"), 1)
        if (60. + (3. * biggest / max(rate, .1))) > 86400:
            plan["warnings"].append("Even a 24-hour attempt limit may be insufficient at this rate for the largest batch. Reduce the port-batch size or increase the discovery rate.")
    plan["summary"] = {
        "targets": len(plan["targets"]), "ports": len(plan["ports"]),
        "batches": len(plan["port_batches"]) * len(plan["targets"]),
        "batches_per_target": len(plan["port_batches"]),
        "needs_enrichment": plan["needs_enrichment"],
    }
    import shlex
    # Preview the user's sudo notation while the runner records and executes
    # its real Nmap argv under the privileges obtained at application startup.
    prefix = ["sudo", "nmap"] if shlex.split(plan["command"])[0] == "sudo" else ["nmap"]
    ip = plan["targets"][0]["ip"]
    ipv6 = ["-6"] if ":" in ip else []
    from .scheduling import batches_for_target
    plan["examples"] = []
    sample_batches, _ = batches_for_target(plan, ip)
    for ports in sample_batches[:3]:
        args = scan_args_for_ports(plan["discovery_args"], ports)
        if paced:
            args = apply_rate_limit(args, plan["settings"]["discovery_rate"])
        plan["examples"].append(shlex.join([*prefix, *args, *ipv6, "-p", format_scan_ports(ports),
                                          "-oA", "<per-IP-attempt>/scan", ip]))
    if plan["needs_enrichment"]:
        target = plan["targets"][0]
        hostname = next(iter(target.get("hostnames", [])), None) if not target.get("direct_input") else None
        args = with_hostname_args(plan["enrichment_args"], hostname)
        protocols = list(group_ports(plan["ports"]))
        args = scan_args_for_ports(args, plan["ports"])
        candidates = ("<open-and-uncertain-UDP-ports-for-this-IP>" if protocols == ["udp"] else
                      "T:<all-open-TCP-ports>,U:<open-and-uncertain-UDP-ports>" if "udp" in protocols else
                      "<all-open-ports-for-this-IP>")
        plan["enrichment_example"] = shlex.join([*prefix, *args, *ipv6,
                                                 "-p", candidates,
                                                 "-oA", "<per-IP-service-attempt>/scan", ip])
    return plan


def job_summary(job: dict) -> dict:
    """Keep immutable DNS evidence out of frequent status/list responses."""
    dns = job.get("dns_resolution")
    if not isinstance(dns, dict):
        return job
    summary = {key: value for key, value in dns.items() if key != "records"}
    summary["record_count"] = len(dns.get("records", []))
    return {**job, "dns_resolution": summary}


class NnapperServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, port: int, data_dir: Path, nmap_binary="nmap", engine=None, *, resolver=None, port_resolver=None):
        self.token = secrets.token_urlsafe(32)
        self.download_tickets = {}
        self.ticket_lock = threading.Lock()
        self.previews = {}
        self.preview_lock = threading.Lock()
        self.planning_lock = threading.Lock()
        self.resolver = resolver
        self.port_resolver = port_resolver
        located_nmap = shutil.which(nmap_binary)
        self.nmap_path = str(Path(located_nmap).resolve()) if located_nmap else None
        self.nmap_binary = self.nmap_path or nmap_binary
        self.engine = engine or Engine(data_dir, run, self.nmap_path or nmap_binary,
                                       source_checker=check_source_ips)
        self._owns_engine = engine is None
        self.export_tasks = ExportTasks(self.engine)
        try:
            super().__init__(("127.0.0.1", port), Handler)
        except BaseException:
            self.export_tasks.close()
            if self._owns_engine:
                self.engine.close()
            raise

    def server_close(self):
        super().server_close()
        self.export_tasks.close()
        if self._owns_engine:
            self.engine.close()

    @staticmethod
    def configuration_fingerprint(configuration: dict) -> str:
        encoded = json.dumps(configuration, sort_keys=True, ensure_ascii=True, allow_nan=False,
                             separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def group_plans(self, combined: dict, configuration: dict, *, indexed=False) -> list:
        """Split a saved DNS/port preview into named, independent target plans.

        All plans use the original pinned DNS answers, port list and batch seed;
        no new DNS requests or port-list probing occurs during creation.
        """
        flat, groups, explicit = flat_configuration(configuration)
        if not explicit:
            return [combined]
        parsed = _parse_command(flat["command"], flat["targets_text"], flat.get("exclusions_text", ""))
        if parsed["inline_targets"]:
            raise ValidationError("When using [Job: Name], put all targets in the Targets list, not the Nmap command.")
        dns = combined.get("dns_resolution") or {}
        saved_answers = {item["hostname"]: {"addresses": list(item["addresses"]),
                                             "resolved_at": item.get("resolved_at"),
                                             **({"canonical_name": item["canonical_name"]} if item.get("canonical_name") else {})}
                         for item in dns.get("records", [])}
        selected = {item["hostname"]: list(item.get("selected_addresses", [])) for item in dns.get("records", [])}
        def cached_resolver(hostnames, family):
            if family != dns.get("family") or any(name not in saved_answers for name in hostnames):
                raise ValidationError("The saved DNS preview cannot satisfy this job's targets. Preview again.")
            return {name: {**saved_answers[name], "hostname": name, "family": family} for name in hostnames}
        def cached_ports(selection, excluded, binary):
            return {"ports": list(combined["ports"]), **{
                field: combined.get("port_selection", {}).get(field)
                for field in ("source", "nmap_version", "nmap_binary", "resolved_at")
                if field in combined.get("port_selection", {})}}
        plans = []
        for index, group in enumerate(groups):
            config = {**flat, "targets_text": "\n".join(group["targets"])}
            fqdn_names = {value for token, source in _entries(config["targets_text"], "Group targets")
                          if isinstance((value := _expression(token, source)), str)}
            selections = {host: choices for host, choices in selected.items() if host in fqdn_names}
            try:
                plan = enriched_plan(config, resolver=cached_resolver if saved_answers else None,
                                     nmap_binary=self.nmap_binary, port_resolver=cached_ports,
                                     dns_selection=selections if saved_answers else None,
                                     schedule_seed=combined["schedule_seed"])
            except ValidationError as error:
                if str(error) == "No targets remain after exclusions.":
                    continue
                label = group["name"] or f"Unnamed job {index + 1}"
                raise ValidationError(f"{label}: {error}") from None
            if plan["ports"] != combined["ports"] or plan["port_batches"] != combined["port_batches"]:
                raise APIError(409, "Grouped job changed the saved ports or batches. Preview again.")
            plan["job_name"] = group["name"]
            plans.append((index, plan))
        if not plans:
            raise ValidationError("No jobs have eligible IPs. Select at least one address before reviewing the plan.")
        return plans if indexed else [plan for _, plan in plans]

    def describe_groups(self, combined: dict, configuration: dict) -> dict:
        flat, groups, explicit = flat_configuration(configuration)
        if not explicit:
            return combined
        plans = dict(self.group_plans(combined, configuration, indexed=True))
        metadata = []
        owners: dict[str, list[str]] = {}
        for i, group in enumerate(groups):
            plan = plans.get(i)
            label = group["name"] or f"Unnamed job {i + 1}"
            fqdn_names = [value for token, source in _entries("\n".join(group["targets"]), "Group targets")
                          if isinstance((value := _expression(token, source)), str)]
            metadata.append({"name": group["name"], "label": label,
                             "targets": len(plan["targets"]) if plan else 0,
                             "skipped": plan is None, "entries": len(group["targets"]),
                             "direct_ips": [target["ip"] for target in plan["targets"]
                                            if not plan.get("dns_resolution") or target.get("direct_input")] if plan else [],
                             "fqdn_names": list(dict.fromkeys(fqdn_names))})
            for hostname in fqdn_names:
                owners.setdefault(hostname, []).append(label)
        combined["job_groups"] = metadata
        for record in (combined.get("dns_resolution") or {}).get("records", []):
            record["job_labels"] = owners.get(record["hostname"], [])
        return combined

    def plan_configuration(self, configuration: dict) -> dict:
        if not self.planning_lock.acquire(blocking=False):
            raise APIError(429, "Another plan is being prepared. Wait for it to finish, then preview again.")
        try:
            flat, _, _ = flat_configuration(configuration)
            plan = enriched_plan(flat, resolver=self.resolver, nmap_binary=self.nmap_binary,
                                 port_resolver=self.port_resolver)
            return self.describe_groups(plan, configuration)
        finally:
            self.planning_lock.release()

    def remember_preview(self, configuration: dict, plan: dict) -> str:
        fingerprint = self.configuration_fingerprint(configuration)
        current = time.monotonic()
        preview_id = secrets.token_urlsafe(24)
        with self.preview_lock:
            self.previews = {key: value for key, value in self.previews.items() if value["expires"] > current}
            while len(self.previews) >= MAX_PREVIEWS:
                self.previews.pop(next(iter(self.previews)))
            self.previews[preview_id] = {"fingerprint": fingerprint, "plan": plan,
                                         "expires": current + PREVIEW_TTL}
        return preview_id

    def selected_preview(self, original: dict, configuration: dict, selections: dict) -> dict:
        """Replan against the exact cached DNS answers, never contacting DNS again."""
        if not isinstance(selections, dict):
            raise APIError(422, "dns_selection must be a hostname-to-addresses mapping.")
        dns = original.get("dns_resolution") or {}
        answers = {record["hostname"]: {"addresses": list(record["addresses"]),
                                         "resolved_at": record.get("resolved_at"),
                                         **({"canonical_name": record["canonical_name"]}
                                            if record.get("canonical_name") else {})}
                   for record in dns.get("records", [])}
        if selections and not answers:
            raise APIError(422, "This plan has no FQDN addresses to select.")
        def cached_resolver(hostnames, family):
            if family != dns.get("family") or any(name not in answers for name in hostnames):
                raise ValueError("The stored DNS preview cannot satisfy this selection.")
            return {name: {**answers[name], "hostname": name, "family": family} for name in hostnames}
        def pinned_ports(selection, excluded, binary):
            return {"ports": list(original["ports"]), **{
                key: original.get("port_selection", {}).get(key)
                for key in ("source", "nmap_version", "nmap_binary", "resolved_at")
                if key in original.get("port_selection", {})}}
        flat, _, _ = flat_configuration(configuration)
        plan = enriched_plan(flat, resolver=cached_resolver, nmap_binary=self.nmap_binary,
                             port_resolver=pinned_ports, dns_selection=selections,
                             schedule_seed=original.get("schedule_seed"))
        if plan["ports"] != original["ports"] or plan["port_batches"] != original["port_batches"]:
            raise APIError(409, "The stored preview changed. Build a new preview before starting.")
        return self.describe_groups(plan, configuration)

    def get_preview(self, preview_id: str, configuration: dict, *, consume: bool = False) -> dict:
        if not isinstance(preview_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{32}", preview_id):
            raise APIError(409, "The preview is invalid. Resolve the targets again.")
        fingerprint = self.configuration_fingerprint(configuration)
        with self.preview_lock:
            preview = self.previews.get(preview_id)
            if preview is None or preview["expires"] <= time.monotonic():
                self.previews.pop(preview_id, None)
                raise APIError(409, "The plan preview expired or was already used. Preview again to resolve targets.")
            if not hmac.compare_digest(preview["fingerprint"], fingerprint):
                raise APIError(409, "The settings changed after target resolution. Resolve the targets again.")
            if consume:
                self.previews.pop(preview_id)
            return preview["plan"]

    def review_preview(self, preview_id: str, configuration: dict, selections: dict) -> dict:
        original = self.get_preview(preview_id, configuration)
        return self.selected_preview(original, configuration, selections)

    def consume_preview(self, preview_id: str, configuration: dict) -> dict:
        return self.get_preview(preview_id, configuration, consume=True)


class Handler(BaseHTTPRequestHandler):
    server_version = "Nnapper/" + __version__

    def log_message(self, format, *args):
        # Avoid commands, credentials, or script arguments in access logs.
        pass

    def _headers(self, code: int, mime="application/json; charset=utf-8", length=None):
        self.send_response(code)
        self.send_header("Content-Type", mime)
        if length is not None:
            self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")

    def _json(self, code: int, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self._headers(code, length=len(body))
        self.end_headers()
        self.wfile.write(body)

    def _check_origin(self):
        port = self.server.server_address[1]
        allowed = {f"127.0.0.1:{port}", f"localhost:{port}"}
        if port == 80:
            allowed.update({"127.0.0.1", "localhost"})
        if self.headers.get("Host", "").lower() not in allowed:
            raise APIError(403, "Use the local Nnapper URL printed in the terminal.")
        origin = self.headers.get("Origin")
        if origin and origin not in {"http://" + x for x in allowed}:
            raise APIError(403, "Cross-origin requests are not accepted.")
        if self.headers.get("Sec-Fetch-Site", "") == "cross-site":
            raise APIError(403, "Cross-site requests are not accepted.")

    def _authenticate(self):
        token = self.headers.get("X-Nnapper-Token", "")
        if not hmac.compare_digest(token, self.server.token):
            raise APIError(403, "Missing or expired local session token. Reload Nnapper.")

    def _body(self):
        if self.headers.get("Content-Type", "").split(";", 1)[0] != "application/json":
            raise APIError(415, "Send JSON with Content-Type: application/json.")
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise APIError(400, "Invalid request size.") from None
        if length < 0 or length > MAX_BODY:
            raise APIError(413, "Request is too large; maximum 8 MiB.")
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, UnicodeError):
            raise APIError(400, "Invalid JSON request.") from None
        if not isinstance(body, dict):
            raise APIError(400, "Request must be a JSON object.")
        return body

    @staticmethod
    def _number(query, name, default, maximum=None):
        raw = query.get(name, [str(default)])[0]
        if not re.fullmatch(r"[0-9]+", raw):
            raise APIError(422, f"{name} must be a nonnegative integer.")
        n = int(raw)
        if n > 1_000_000_000:
            raise APIError(422, f"{name} is outside the supported range.")
        return min(n, maximum) if maximum else n

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def do_DELETE(self):
        self._dispatch("DELETE")

    def do_OPTIONS(self):
        self._json(403, {"error": "Cross-origin requests are not accepted."})

    def _dispatch(self, method):
        try:
            self._check_origin()
            parsed = urlsplit(self.path)
            path = parsed.path
            query = parse_qs(parsed.query)
            if method == "GET" and path in ("/", "/index.html", "/app.js", "/app.css", "/games.js", "/games.css",
                                            "/static/app.js", "/static/app.css", "/static/games.js", "/static/games.css"):
                name = "index.html" if path == "/" else path.rsplit("/", 1)[-1]
                file = STATIC / name
                if not file.is_file():
                    raise APIError(503, "Frontend files are unavailable.")
                body = file.read_bytes()
                mime = "text/javascript" if name.endswith(".js") else mimetypes.guess_type(name)[0] or "application/octet-stream"
                self._headers(200, mime + "; charset=utf-8", len(body))
                self.end_headers()
                self.wfile.write(body)
                return
            if method == "GET" and path == "/api/session":
                self._json(200, {"token": self.server.token, "version": __version__,
                                 "nmap_available": bool(self.server.nmap_path), "nmap_path": self.server.nmap_path,
                                 "platform": platform.system(),
                                 "privileged": getattr(os, "geteuid", lambda: -1)() == 0})
                return
            if not path.startswith("/api/"):
                raise APIError(404, "Not found.")
            export_route = re.fullmatch(r"/api/jobs/[a-f0-9]{32}/(?:targets/[0-9]+/)?export", path)
            prepared_route = re.fullmatch(r"/api/export-tasks/([a-f0-9]{32})/download", path)
            if method == "GET" and (export_route or prepared_route) and query.get("ticket"):
                with self.server.ticket_lock:
                    ticket = self.server.download_tickets.pop(query["ticket"][0], None)
                if ticket is None or ticket[0] != path or ticket[1] < time.monotonic():
                    raise APIError(403, "This download link expired or was already used. Download the package again.")
            else:
                self._authenticate()
            engine = self.server.engine
            body = self._body() if method == "POST" else {}
            if path == "/api/download-ticket" and method == "POST":
                requested = body.get("path", "")
                valid = re.fullmatch(r"/api/jobs/([a-f0-9]{32})/(?:targets/([0-9]+)/)?export", requested) if isinstance(requested, str) else None
                ready = re.fullmatch(r"/api/export-tasks/([a-f0-9]{32})/download", requested) if isinstance(requested, str) else None
                if not valid and not ready:
                    raise APIError(422, "Choose a job or target output package.")
                if ready:
                    if self.server.export_tasks.status(ready.group(1))["status"] != "ready":
                        raise APIError(409, "The ZIP is still being prepared.")
                elif valid.group(2) is None:
                    engine.get_job(valid.group(1))
                else:
                    if int(valid.group(2)) > 100_000:
                        raise APIError(404, "Unknown target.")
                    engine.target_detail(valid.group(1), int(valid.group(2)))
                value, current = secrets.token_urlsafe(32), time.monotonic()
                with self.server.ticket_lock:
                    self.server.download_tickets = {k: v for k, v in self.server.download_tickets.items() if v[1] > current}
                    if len(self.server.download_tickets) >= 1000:
                        raise APIError(429, "Too many pending downloads; wait a minute and retry.")
                    self.server.download_tickets[value] = (requested, current + 60)
                self._json(200, {"url": requested + "?ticket=" + value, "expires_in": 60})
                return
            if path == "/api/export-tasks" and method == "POST":
                requested = body.get("path", "")
                valid = re.fullmatch(r"/api/jobs/([a-f0-9]{32})/(?:targets/([0-9]+)/)?export", requested) if isinstance(requested, str) else None
                if valid is None:
                    raise APIError(422, "Choose a valid job or target download.")
                job_id, target_id = valid.group(1), valid.group(2)
                if target_id is None:
                    filename = job_export_filename(engine.get_job(job_id))
                else:
                    if int(target_id) > 100_000:
                        raise APIError(404, "Unknown target.")
                    target = engine.target_detail(job_id, int(target_id))
                    filename = target["export_name"] + ".zip"
                task = self.server.export_tasks.prepare(job_id, int(target_id) if target_id is not None else None, filename)
                self._json(202, task)
                return
            if method == "GET" and re.fullmatch(r"/api/export-tasks/[a-f0-9]{32}", path):
                self._json(200, self.server.export_tasks.status(path.rsplit("/", 1)[-1]))
                return
            if method == "GET" and prepared_route:
                task_id = prepared_route.group(1)
                file, filename = self.server.export_tasks.acquire(task_id)
                try:
                    self._download(file, filename, remove=False)
                finally:
                    self.server.export_tasks.release(task_id)
                return
            if path == "/api/scheduler":
                if method == "GET":
                    self._json(200, engine.runner_settings())
                elif method == "POST":
                    self._json(200, engine.set_global_workers(body.get("global_workers")))
                else:
                    raise APIError(405, "Unsupported scheduler action")
                return
            if path == "/api/plan" and method == "POST":
                plan = self.server.plan_configuration(body)
                preview_id = self.server.remember_preview(body, plan)
                self._json(200, {"plan": plan, "preview_id": preview_id, "expires_in": PREVIEW_TTL})
                return
            if path == "/api/plan/review" and method == "POST":
                config = body.get("configuration")
                if not isinstance(config, dict):
                    raise APIError(422, "The scan configuration must be an object.")
                plan = self.server.review_preview(body.get("preview_id"), config, body.get("dns_selection"))
                self._json(200, {"plan": plan})
                return
            if path == "/api/jobs":
                if method == "GET":
                    self._json(200, {"jobs": [job_summary(job) for job in engine.list_jobs()]})
                else:
                    config = body.get("configuration")
                    if not isinstance(config, dict):
                        raise APIError(422, "configuration must contain the scan settings.")
                    demo = body.get("demo", False)
                    if not isinstance(demo, bool):
                        raise APIError(422, "demo must be true or false.")
                    if demo:
                        raise APIError(422, "Demo scans are no longer available. Create a scan with your target IPs.")
                    plan = (self.server.consume_preview(body["preview_id"], config) if "preview_id" in body
                            else self.server.plan_configuration(config))
                    if "dns_selection" in body:
                        plan = self.server.selected_preview(plan, config, body["dns_selection"])
                    _, _, grouped = flat_configuration(config)
                    if grouped:
                        jobs = engine.create_jobs(self.server.group_plans(plan, config))
                        self._json(201, {"job": job_summary(jobs[0]), "jobs": [job_summary(item) for item in jobs]})
                    else:
                        self._json(201, {"job": job_summary(engine.create_job(plan))})
                return
            match = re.fullmatch(r"/api/jobs/([a-f0-9]{32})(?:/(.*))?", path)
            if not match:
                raise APIError(404, "Unknown API route.")
            job_id, rest = match.group(1), match.group(2) or ""
            if not rest and method == "GET":
                self._json(200, {"job": job_summary(engine.get_job(job_id))})
                return
            if not rest and method == "DELETE":
                engine.delete_job(job_id)
                self._headers(204, length=0)
                self.end_headers()
                return
            if rest == "name" and method == "POST":
                name = body.get("name")
                self._json(200, {"job": job_summary(engine.rename_job(job_id, validate_name(name)))})
                return
            if rest == "rerun" and method == "POST":
                scope = body.get("scope", "job")
                if scope not in ("job", "target"):
                    raise APIError(422, "Rerun scope must be job or target")
                if scope == "target" and (type(body.get("target_id")) is not int or body["target_id"] < 0 or body["target_id"] > 100000):
                    raise APIError(422, "Select an IP to rerun")
                self._json(201, {"job": job_summary(engine.rerun_job(job_id,body["target_id"] if scope == "target" else None))})
                return
            if rest in ("start", "pause", "resume", "cancel") and method == "POST":
                job = engine.get_job(job_id)
                if rest in ("start", "resume") and not job["demo"] and not self.server.nmap_path:
                    raise APIError(409, "Nmap is not installed or was not found when Nnapper started. Install Nmap and restart Nnapper.")
                self._json(200, {"job": job_summary(getattr(engine, rest)(job_id))})
                return
            if rest == "stop-protocol" and method == "POST":
                self._json(200, {"job": job_summary(engine.stop_protocol(job_id, body.get("protocol", "udp")))})
                return
            if rest == "dns-resolution" and method == "GET":
                dns = engine.get_job(job_id).get("dns_resolution") or {}
                records = dns.get("records", [])
                offset = self._number(query, "offset", 0)
                limit = max(1, self._number(query, "limit", 1000, 1000))
                self._json(200, {**{key: value for key, value in dns.items() if key != "records"},
                                 "job_id": job_id, "items": records[offset:offset + limit],
                                 "total": len(records), "offset": offset, "limit": limit})
                return
            if rest == "export" and method == "GET":
                with engine.export_guard(job_id):
                    filename = job_export_filename(engine.get_job(job_id))
                    self._download(engine.export_job(job_id), filename)
                return
            if rest == "source-ip-history" and method == "GET":
                self._json(200, engine.source_history(job_id, self._number(query, "offset", 0),
                           max(1, self._number(query, "limit", 100, 500)), tail=True))
                return
            if rest == "targets" and method == "GET":
                self._json(200, engine.list_targets(job_id, self._number(query, "offset", 0),
                           max(1, self._number(query, "limit", 1000, 5000)),
                           query.get("status", [""])[0]))
                return
            target_match = re.fullmatch(r"targets/([0-9]+)(?:/(.*))?", rest)
            if not target_match:
                raise APIError(404, "Unknown API route.")
            tid, tail = int(target_match.group(1)), target_match.group(2) or ""
            if tid > 100_000:
                raise APIError(404, "Unknown target.")
            if method == "POST":
                if tail == "control":
                    action = body.get("action", "")
                    if type(body.get("discard", False)) is not bool:
                        raise APIError(422, "discard must be true or false")
                    self._json(200, {"target": engine.control_target(job_id,tid,action,discard=body.get("discard",False))})
                elif tail == "stop-protocol":
                    self._json(200, {"job":job_summary(engine.stop_protocol(job_id,body.get("protocol","udp"),tid))})
                elif re.fullmatch(r"batches/[a-zA-Z0-9.]+/terminate",tail):
                    work_id = tail.split("/")[1]
                    self._json(200, {"target":engine.terminate_batch(job_id,tid,work_id)})
                elif re.fullmatch(r"batches/[a-zA-Z0-9.]+/retry",tail):
                    work_id = tail.split("/")[1]
                    self._json(200, {"target":engine.retry_batch(job_id,tid,work_id)})
                elif re.fullmatch(r"batches/[a-zA-Z0-9.]+/rerun",tail):
                    work_id = tail.split("/")[1]
                    self._json(200, {"target":engine.rerun_batch(job_id,tid,work_id)})
                else:
                    raise APIError(404, "Unknown action route")
                return
            if method != "GET":
                raise APIError(405, "Unsupported request method")
            if not tail:
                self._json(200, {"target": engine.target_detail(job_id, tid)})
            elif tail == "batches":
                self._json(200, engine.list_batches(job_id, tid, self._number(query, "offset", 0),
                           max(1, self._number(query, "limit", 200, 1000))))
            elif tail == "attempts":
                records = engine.list_attempts(job_id, tid, self._number(query, "offset", 0),
                                               max(1, self._number(query, "limit", 8, 50)), tail=True,
                                               phase=query.get("phase", [""])[0])
                records["has_more"] = records["offset"] + len(records["items"]) < records["total"]
                self._json(200, records)
            elif tail == "export":
                target = engine.target_detail(job_id, tid)
                with engine.export_guard(job_id):
                    self._download(engine.export_target(job_id, tid), target["export_name"] + ".zip")
            elif re.fullmatch(r"attempts/[a-f0-9]{32}/console", tail):
                attempt = engine.attempt_detail(job_id, tid, tail.split("/")[1])
                offset = self._number(query, "offset", 0)
                limit = max(1, self._number(query, "limit", 131072, 1048576))
                chunk = read_console_chunk(Path(attempt["console_file"]), offset, limit)
                chunk["complete"] = attempt["status"] != "running"
                self._json(200, chunk)
            else:
                raise APIError(404, "Unknown API route.")
        except APIError as exc:
            self._json(exc.status, {"error": exc.message})
        except ValidationError as exc:
            self._json(422, {"error": str(exc)})
        except KeyError as exc:
            self._json(404, {"error": str(exc).strip("'")})
        except ValueError as exc:
            self._json(409 if method == "POST" else 422, {"error": str(exc)})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:
            self._json(500, {"error": "Nnapper request failed: " + str(exc)})

    def _download(self, file: Path, name: str, *, remove: bool = True):
        try:
            self._headers(200, "application/zip", file.stat().st_size)
            self.send_header("Content-Disposition", download_disposition(name))
            self.end_headers()
            with file.open("rb") as source:
                shutil.copyfileobj(source, self.wfile, 64 * 1024)
        finally:
            # Prepared ZIPs can be retried after an interrupted browser download.
            if remove:
                file.unlink(missing_ok=True)

