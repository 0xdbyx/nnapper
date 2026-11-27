"""Selected output formats and streaming, dependency-free spreadsheet reports.

Reports preserve individual Nmap observations, including phase and attempt
provenance. They never infer a numbered port from an extraports summary.
"""
from __future__ import annotations

import csv
from datetime import datetime, timezone
import io
import ipaddress
import json
from pathlib import Path
import re
import sqlite3
import tempfile
from typing import Iterable
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape
import zipfile

OUTPUT_FORMATS = ("console", "nmap", "gnmap", "xml", "csv", "xlsx", "html")
# Main results stay visible; supporting evidence has a predictable home.
# All paths are relative to the job root or the individual IP package.
ARCHIVE_PATHS = {
    "html": "01-report.html",
    "xlsx": "02-results.xlsx",
    "ports": "03-ports.csv",
    "open_ports": "04-open-ports.txt",
    "console": "scan-output/console.txt",
    "service_console": "scan-output/service-nse.txt",
    "nmap": "scan-output/consolidated.nmap",
    "gnmap": "scan-output/consolidated.gnmap",
    "manifest": "details/manifest.json",
    "sources_json": "details/source-ip-history.json",
    "job": "details/job.json",
}
# Stable user-facing names. Numbering is never compressed when a format is omitted.
# ARCHIVE_PATHS above are internal logical paths; NamedArchive maps these to the
# named root files in both individual-target and full-job ZIPs.
PRIMARY_EXPORT_NAMES = {
    "01-report.html": "01-report.html",
    "02-results.xlsx": "02-results.xlsx",
    "03-ports.csv": "03-ports.csv",
    "04-open-ports.txt": "04-open-ports.txt",
    "console.txt": "05-console.txt",
    "consolidated.nmap": "06-consolidated.nmap",
    "consolidated.gnmap": "07-consolidated.gnmap",
    "service-nse.txt": "08-service-nse.txt",
    "source-ip-history.json": "09-source-ip-history.json",
}

EXCEL_MAX_ROWS = 1_048_576
EXCEL_MAX_TEXT = 32_767


def normalize_output_formats(value=None) -> list[str]:
    """Preserve explicit selections; configurations without a list use all formats."""
    if value is None:
        return list(OUTPUT_FORMATS)
    if not isinstance(value, list) or not value:
        raise ValueError("Choose at least one output format.")
    if any(not isinstance(item, str) or item not in OUTPUT_FORMATS for item in value):
        raise ValueError("Output formats must be console, nmap, gnmap, xml, csv, xlsx or html.")
    return [item for item in OUTPUT_FORMATS if item in value]


# Each tuple is (key, column heading, width, type). Dates are UTC Excel values;
# CSV keeps the original ISO 8601 timestamps with their explicit UTC offsets.
COMMON = [
    ("target_ip", "Target IP", 24, "text"),
    ("target_hostnames", "Target hostnames", 32, "text"),
    ("hostname", "Scan hostname", 30, "text"),
]
PROVENANCE = [
    ("phase", "Phase", 15, "text"), ("attempt_status", "Attempt status", 19, "text"),
    ("xml_status", "XML status", 21, "text"),
    ("started_at", "Started at (UTC)", 24, "date"),
    ("ended_at", "Ended at (UTC)", 24, "date"),
    ("source_ip", "Observed public source IP", 27, "text"),
    ("source_checked_at", "Source checked at (UTC)", 25, "date"),
    ("source_status", "Source observation status", 25, "text"),
    ("source_observation_id", "Source observation ID", 34, "text"),
    ("attempt_id", "Attempt ID", 34, "text"),
    ("original_xml", "Original XML", 50, "text"),
]
SCHEMAS = {
    "ports": ("Ports", "consolidated.csv", COMMON + [
        ("protocol", "Protocol", 12, "text"), ("port", "Port", 10, "number"),
        ("state", "State", 19, "text"), ("reason", "State reason", 22, "text"),
        ("service", "Service", 22, "text"), ("product", "Product", 34, "text"),
        ("version", "Version", 24, "text"), ("extra_info", "Extra information", 38, "text"),
        ("tunnel", "Tunnel", 12, "text"), ("cpe", "CPE", 45, "text"),
    ] + PROVENANCE),
    "port_summary": ("Port summary", "port-summary.csv", COMMON + [
        ("state", "State", 19, "text"), ("count", "Port count", 14, "number"),
        ("reason", "Reasons", 46, "text"),
    ] + PROVENANCE),
    "scripts": ("Scripts", "scripts.csv", COMMON + [
        ("protocol", "Protocol", 12, "text"), ("port", "Port", 10, "number"),
        ("script_id", "Script", 28, "text"), ("script_scope", "Script scope", 16, "text"),
        ("script_output", "Output", 70, "text"),
        ("script_data", "Structured data (JSON)", 60, "text"),
    ] + PROVENANCE),
    "attempts": ("Attempts", "attempts.csv", COMMON + PROVENANCE + [
        ("number", "Attempt number", 16, "number"), ("returncode", "Exit code", 12, "number"),
        ("error_kind", "Error kind", 20, "text"), ("error", "Attempt error", 60, "text"),
        ("xml_error", "XML report note", 60, "text"), ("command", "Command", 80, "text"),
    ]),
    "targets": ("Targets", "targets.csv", [
        ("target_ip", "Target IP", 24, "text"), ("target_hostnames", "Target hostnames", 34, "text"),
        ("target_status", "Status", 20, "text"), ("service_status", "Service status", 24, "text"),
        ("ports_complete", "Ports covered", 17, "number"), ("ports_total", "Ports planned", 17, "number"),
        ("open_ports", "Open ports", 50, "text"),
        ("open_tcp_ports", "Open TCP ports", 40, "text"), ("open_udp_ports", "Open UDP ports", 40, "text"),
        ("udp_open_filtered", "UDP open|filtered (uncertain)", 45, "text"),
        ("udp_unclassified", "UDP unclassified aggregate ports", 45, "text"),
        ("tcp_coverage", "TCP coverage", 22, "text"), ("udp_coverage", "UDP coverage", 22, "text"),
        ("error", "Error", 65, "text"),
        ("snapshot_at", "Snapshot at (UTC)", 24, "date"),
    ]),
    "sources": ("Source IP history", "source-ip-history.csv", [
        ("source_observation_id", "Observation ID", 34, "text"), ("event", "Event", 15, "text"),
        ("family", "IP version", 14, "number"), ("source_ip", "Observed public IP", 27, "text"),
        ("source_status", "Lookup status", 18, "text"), ("observation_status", "Observation status", 23, "text"),
        ("source_checked_at", "Checked at (UTC)", 24, "date"),
        ("requested_at", "Requested at (UTC)", 24, "date"),
        ("completed_at", "Completed at (UTC)", 24, "date"),
        ("provider", "Provider", 45, "text"), ("error", "Error", 60, "text"),
    ]),
}


def _clean_text(value) -> str:
    text = str(value)
    return "".join(ch if ch in "\t\n\r" or 0x20 <= ord(ch) <= 0xD7FF or
                   0xE000 <= ord(ch) <= 0xFFFD or 0x10000 <= ord(ch) <= 0x10FFFF else "\ufffd" for ch in text)


def _csv_value(value):
    if value is None:
        return ""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value
    text = _clean_text(value)
    # A quote makes spreadsheet applications import untrusted labels/banners as
    # literal text. Numeric columns remain numeric, and source files are untouched.
    if text and (text[0] in "\t\r\n" or text.lstrip().startswith(("=", "+", "-", "@"))):
        return "'" + text
    return text


def open_zip_entry(archive: zipfile.ZipFile, name: str):
    """Stream a generated entry with its creation time instead of ZIP's 1980 default."""
    info = zipfile.ZipInfo(name, datetime.now().timetuple()[:6])
    info.compress_type = archive.compression
    info.external_attr = 0o100644 << 16
    return archive.open(info, "w", force_zip64=True)


def _structured(element) -> list[dict]:
    return [{"type": child.tag, **child.attrib,
             **({"text": child.text} if child.text else {}),
             **({"children": _structured(child)} if len(child) else {})} for child in element]


class _SnapshotReader:
    """Read the captured byte boundary and reject custom entity declarations."""
    def __init__(self, path: Path, size: int):
        self.stream, self.remaining, self.tail = path.open("rb"), size, b""

    def read(self, size=-1):
        data = self.stream.read(min(self.remaining, 65536 if size < 0 else size))
        self.remaining -= len(data)
        probe = self.tail + data
        if b"<!ENTITY" in probe.upper():
            raise ValueError("XML entity declarations are not supported in reports.")
        self.tail = probe[-16:]
        return data

    def close(self):
        self.stream.close()


class ReportStore:
    """Spool structured observations to disk so a large job need not fit in RAM."""
    def __init__(self, job: dict):
        self.job = job
        self.snapshot_at = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        self.temp = tempfile.TemporaryDirectory(prefix="nnapper-reports-")
        self.folder = Path(self.temp.name)
        self.db = sqlite3.connect(self.folder / "reports.sqlite3")
        self.db.executescript("""
            CREATE TABLE targets (id INTEGER PRIMARY KEY, family INTEGER, data TEXT);
            CREATE TABLE target_context (id INTEGER PRIMARY KEY, family INTEGER, data TEXT);
            CREATE TABLE attempts (seq INTEGER PRIMARY KEY, id TEXT UNIQUE, target_id INTEGER,
                                   started_at TEXT, source_id TEXT, data TEXT);
            CREATE INDEX attempt_target ON attempts(target_id,started_at,seq);
            CREATE TABLE records (seq INTEGER PRIMARY KEY, kind TEXT, target_id INTEGER,
                                  attempt_id TEXT, data TEXT);
            CREATE INDEX record_lookup ON records(kind,target_id,attempt_id,seq);
            CREATE INDEX record_target ON records(target_id,kind);
            CREATE TABLE sources (id TEXT, family INTEGER, data TEXT, PRIMARY KEY(id,family));
        """)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.db.close()
        self.temp.cleanup()

    @staticmethod
    def _json(value):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))

    def add_sources(self, history: dict):
        for observation in history.get("items", []):
            for sample in observation.get("results", []) or [{}]:
                row = {
                    "source_observation_id": observation["id"], "event": observation.get("event", ""),
                    "family": sample.get("family", 0),
                    "source_ip": sample.get("ip") if sample.get("status") == "ok" else "",
                    "source_status": sample.get("status", observation.get("status", "unknown")),
                    "observation_status": observation.get("status", "unknown"),
                    "source_checked_at": sample.get("checked_at", ""),
                    "requested_at": observation.get("requested_at", ""),
                    "completed_at": observation.get("completed_at", ""),
                    "provider": sample.get("provider", ""), "error": sample.get("error", ""),
                }
                # Replace a pending no-family record when its finished samples arrive.
                if row["family"]:
                    self.db.execute("DELETE FROM sources WHERE id=? AND family=0", (observation["id"],))
                self.db.execute("INSERT OR REPLACE INTO sources VALUES(?,?,?)",
                                (observation["id"], row["family"], self._json(row)))
        self.db.commit()

    def add_target(self, target: dict, attempts: list[dict], originals: dict, base: str):
        target_id = target["id"]
        opened = target.get("open_ports_by_protocol", {"tcp": target.get("open_ports", [])})
        coverage = target.get("coverage_by_protocol", {"tcp": {"complete": target.get("ports_complete", 0), "total": target.get("ports_total", 0)}})
        def coverage_text(protocol):
            counts = coverage.get(protocol)
            return f"{counts['complete']} / {counts['total']}" if counts else "Not scanned"
        combined = ", ".join(f"{port}/{protocol}" for protocol in ("tcp", "udp") for port in opened.get(protocol, []))
        row = {**target, "target_ip": target["ip"], "target_hostnames": ", ".join(target.get("hostnames", [])),
               "target_status": target["status"], "open_ports": combined,
               "open_tcp_ports": ", ".join(map(str, opened.get("tcp", []))),
               "open_udp_ports": ", ".join(map(str, opened.get("udp", []))),
               "udp_open_filtered": ", ".join(map(str, target.get("uncertain_ports_by_protocol", {}).get("udp", []))),
               "udp_unclassified": ", ".join(map(str, target.get("unclassified_ports_by_protocol", {}).get("udp", []))),
               "tcp_coverage": coverage_text("tcp"), "udp_coverage": coverage_text("udp"),
               "snapshot_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds")}
        self.db.execute("INSERT INTO targets VALUES(?,?,?)",
                        (target_id, ipaddress.ip_address(target["ip"]).version, self._json(row)))
        # The complete target summary may contain thousands of ports. Joining
        # it into every individual port row duplicates megabytes of JSON and
        # turns large exports into near-quadratic work. Detail rows only need
        # these identifying fields; keep the full record for the Targets sheet.
        self.db.execute("INSERT INTO target_context VALUES(?,?,?)", (
            target_id, ipaddress.ip_address(target["ip"]).version, self._json({"target_ip": target["ip"],
                                   "target_hostnames": ", ".join(target.get("hostnames", []))})))
        for attempt in attempts:
            xml = originals.get(attempt["id"], {}).get("scan.xml")
            data = {**{key: value for key, value in attempt.items() if key not in ("argv", "output_dir", "console_file", "raw_file")},
                    "attempt_id": attempt["id"], "attempt_status": attempt["status"],
                    "original_xml": base + xml[1] if xml and "xml" in self.job.get("output_formats", OUTPUT_FORMATS) else "",
                    "xml_status": "missing", "xml_error": ""}
            self.db.execute("INSERT INTO attempts(id,target_id,started_at,source_id,data) VALUES(?,?,?,?,?)",
                            (attempt["id"], target_id, attempt["started_at"], attempt.get("source_observation_id"), self._json(data)))
            if attempt.get("superseded"):
                # Preserve historical attempt metadata and original XML in the
                # archive, but do not report superseded ports/scripts as current.
                data["xml_status"] = "superseded"
                data["xml_error"] = "Historical attempt; newer successful scan replaced this evidence."
            elif xml:
                data["xml_status"], data["xml_error"] = self._parse_xml(xml[0], xml[2], target, attempt)
            else:
                data["xml_error"] = "No original XML was available at export time."
            # Parsing a failed/partial XML may insert rows before the closing
            # runstats can be validated. Retain its metadata and original file,
            # never its port/script rows in the current-results tables.
            if data["xml_status"] != "complete":
                self.db.execute("DELETE FROM records WHERE attempt_id=?", (attempt["id"],))
            self.db.execute("UPDATE attempts SET data=? WHERE id=?", (self._json(data), attempt["id"]))
        self.db.commit()

    def _record(self, kind: str, target: dict, attempt: dict, data: dict):
        self.db.execute("INSERT INTO records(kind,target_id,attempt_id,data) VALUES(?,?,?,?)",
                        (kind, target["id"], attempt["id"], self._json(data)))

    def _parse_xml(self, path: Path, size: int, target: dict, attempt: dict) -> tuple[str, str]:
        source = None
        root_seen = False
        host_matches = False
        matching_hosts = 0
        finished = False
        stack = []
        try:
            source = _SnapshotReader(path, size)
            for event, element in ET.iterparse(source, events=("start", "end")):
                if event == "start":
                    stack.append(element)
                    if not root_seen:
                        root_seen = True
                        if element.tag != "nmaprun":
                            raise ValueError("The XML root is not nmaprun.")
                    if element.tag == "host":
                        host_matches = False
                    continue
                parent = stack[-2] if len(stack) > 1 else None
                if element.tag == "address" and parent is not None and parent.tag == "host":
                    try:
                        host_matches |= ipaddress.ip_address(element.get("addr", "")) == ipaddress.ip_address(target["ip"])
                    except ValueError:
                        pass
                elif element.tag == "port" and parent is not None and parent.tag == "ports":
                    if host_matches:
                        port_id = element.get("portid", "")
                        if not port_id.isdigit() or not 0 <= int(port_id) <= 65535:
                            raise ValueError("XML contains an invalid port number.")
                        state = element.find("state")
                        service = element.find("service")
                        attributes = service.attrib if service is not None else {}
                        port = {"protocol": element.get("protocol", ""), "port": int(port_id),
                                "state": state.get("state", "unknown") if state is not None else "unknown",
                                "reason": state.get("reason", "") if state is not None else "",
                                "service": attributes.get("name", ""), "product": attributes.get("product", ""),
                                "version": attributes.get("version", ""), "extra_info": attributes.get("extrainfo", ""),
                                "tunnel": attributes.get("tunnel", ""),
                                "cpe": ", ".join(cpe.text or "" for cpe in element.findall("service/cpe"))}
                        self._record("ports", target, attempt, port)
                        for script in element.findall("script"):
                            self._add_script(script, target, attempt, port["protocol"], port["port"], scope="port")
                    parent.remove(element)
                    element.clear()
                elif element.tag == "extraports" and parent is not None and parent.tag == "ports":
                    if host_matches:
                        count = element.get("count", "")
                        if not count.isdigit():
                            raise ValueError("XML contains an invalid summarized port count.")
                        reasons = "; ".join(", ".join(f"{key}={value}" for key, value in reason.attrib.items())
                                            for reason in element.findall("extrareasons"))
                        self._record("port_summary", target, attempt,
                                     {"state": element.get("state", "unknown"), "count": int(count), "reason": reasons})
                    parent.remove(element)
                    element.clear()
                elif element.tag == "hostscript":
                    if host_matches:
                        for script in element.findall("script"):
                            self._add_script(script, target, attempt)
                    if parent is not None:
                        parent.remove(element)
                    element.clear()
                elif element.tag in ("prescript", "postscript") and parent is not None and parent.tag == "nmaprun":
                    scope = "pre" if element.tag == "prescript" else "post"
                    for script in element.findall("script"):
                        self._add_script(script, target, attempt, scope=scope)
                    parent.remove(element)
                    element.clear()
                elif element.tag == "host":
                    matching_hosts += int(host_matches)
                    if parent is not None:
                        parent.remove(element)
                    element.clear()
                elif element.tag == "finished" and parent is not None and parent.tag == "runstats":
                    finished = element.get("exit") == "success"
                stack.pop()
            if not matching_hosts:
                return "no_matching_host", "XML contains no host record matching this target; no port results inferred."
            if not finished or attempt["status"] != "complete":
                return "partial", "Observations came from an incomplete or unsuccessful attempt."
            return "complete", ""
        except (ET.ParseError, ValueError, OSError) as exc:
            return "malformed", f"Invalid XML; original kept. {exc}"
        finally:
            if source is not None:
                source.close()

    def _add_script(self, script, target, attempt, protocol="", port=None, *, scope="host"):
        self._record("scripts", target, attempt, {"protocol": protocol, "port": port, "script_scope": scope,
                     "script_id": script.get("id", ""), "script_output": script.get("output", ""),
                     "script_data": self._json(_structured(script)) if len(script) else ""})

    def rows(self, kind: str, target_id: int | None = None) -> Iterable[dict]:
        if kind == "targets":
            query, params = "SELECT data FROM targets", ()
            if target_id is not None:
                query, params = query + " WHERE id=?", (target_id,)
            for row in self.db.execute(query + " ORDER BY id", params):
                yield json.loads(row[0])
            return
        if kind == "sources":
            # Include the job history in each IP package, matching its JSON history.
            for row in self.db.execute("SELECT data FROM sources ORDER BY rowid"):
                yield json.loads(row[0])
            return
        select = "a.data,t.data,s.data" if kind == "attempts" else "a.data,t.data,s.data,r.data"
        query = f"SELECT {select} FROM attempts a JOIN target_context t ON t.id=a.target_id "
        params: tuple = ()
        if kind != "attempts":
            query += "JOIN records r ON r.attempt_id=a.id AND r.kind=? "
            params = (kind,)
        query += "LEFT JOIN sources s ON s.id=a.source_id AND s.family=t.family "
        if target_id is not None:
            query += "WHERE a.target_id=? "
            params += (target_id,)
            if kind != "attempts":
                # Constrain the record index directly; filtering only the joined
                # attempt scans earlier targets again for every per-IP report.
                query += "AND r.target_id=? "
                params += (target_id,)
        query += "ORDER BY a.started_at,a.seq" + (",r.seq" if kind != "attempts" else "")
        for record in self.db.execute(query, params):
            attempt, target = json.loads(record[0]), json.loads(record[1])
            source = json.loads(record[2]) if record[2] else {"source_ip": "", "source_status": "unknown", "source_checked_at": ""}
            # Do not let source error/status or target error override attempt evidence.
            value = {**target, **attempt, **{key: source.get(key, "") for key in
                     ("source_ip", "source_status", "source_checked_at")}}
            if kind != "attempts":
                value.update(json.loads(record[3]))
            yield value

    def counts(self, target_id: int | None = None):
        where, args = (" WHERE target_id=?", (target_id,)) if target_id is not None else ("", ())
        values = {kind: 0 for kind in SCHEMAS}
        for kind, count in self.db.execute("SELECT kind,COUNT(*) FROM records" + where + " GROUP BY kind", args):
            values[kind] = count
        values["attempts"] = self.db.execute("SELECT COUNT(*) FROM attempts" + where, args).fetchone()[0]
        values["targets"] = self.db.execute("SELECT COUNT(*) FROM targets" + (" WHERE id=?" if target_id is not None else ""), args).fetchone()[0]
        values["sources"] = self.db.execute("SELECT COUNT(*) FROM sources").fetchone()[0]
        return values

    def write(self, archive: zipfile.ZipFile, prefix: str, formats: list[str], target_id=None) -> dict:
        counts = self.counts(target_id)
        result = {"format": "nnapper-reports-v1", "snapshot_at": self.snapshot_at,
                  "rows": counts, "files": [], "row_policy": "Each observed port or script is a separate row per attempt, in command-start order.",
                  "port_summary_policy": "Nmap extraports groups are separate; individual port states are not inferred.",
                  "source_ip_note": "HTTP egress observations; target-specific routing may differ.",
                  "csv_note": "UTF-8 BOM; text that could be interpreted as a formula is prefixed with an apostrophe.",
                  "xlsx_note": "UTC dates; literal strings, no formulas or links. Long cells are marked as shortened; CSV and scan originals retain full text.",
                  "html_note": "Offline, filterable tables; copy rows to Excel.",
                  "xlsx_shortened_cells": 0, "original_xml_included": "xml" in formats}
        if "csv" in formats:
            for kind, (_, name, schema) in SCHEMAS.items():
                relative = ARCHIVE_PATHS["ports"] if kind == "ports" else "details/" + name
                with open_zip_entry(archive, prefix + relative) as binary:
                    text = io.TextIOWrapper(binary, encoding="utf-8-sig", newline="", write_through=True)
                    writer = csv.writer(text)
                    writer.writerow(column[1] for column in schema)
                    for row in self.rows(kind, target_id):
                        writer.writerow(_csv_value(row.get(column[0])) for column in schema)
                    text.flush()
                    text.detach()
                result["files"].append(relative)
        if "xlsx" in formats:
            summary = [
                {"field": "Job ID", "value": self.job["id"]},
                {"field": "Job status at export start", "value": self.job.get("status", "unknown")},
                {"field": "Snapshot at (UTC)", "value": self.snapshot_at},
                {"field": "Scope", "value": "All targets" if target_id is None else next(self.rows("targets", target_id))["target_ip"]},
                {"field": "Formats", "value": ", ".join(formats)},
                *({"field": SCHEMAS[kind][0] + " rows", "value": count} for kind, count in counts.items()),
                {"field": "Port rows", "value": result["row_policy"]},
                {"field": "Summarized ports", "value": result["port_summary_policy"]},
                {"field": "Incomplete scans", "value": "Filter Attempt status and XML status. Targets shows coverage even when no port records exist."},
                {"field": "Source IP", "value": result["source_ip_note"]},
                {"field": "Text limits", "value": result["xlsx_note"]},
            ]
            path = self.folder / "report.xlsx"
            sheets = [("Summary", [("field", "Field", 33, "text"), ("value", "Value", 100, "auto")], iter(summary))]
            sheets.extend((title, schema, self.rows(kind, target_id)) for kind, (title, _, schema) in SCHEMAS.items())
            result["xlsx_shortened_cells"] = write_xlsx(path, sheets)
            archive.write(path, prefix + ARCHIVE_PATHS["xlsx"])
            result["files"].append(ARCHIVE_PATHS["xlsx"])
        if "html" in formats:
            from .html_report import write_html_report
            path = self.folder / "report.html"
            target = next(self.rows("targets", target_id)) if target_id is not None else None
            title = target.get("display_name", target["target_ip"]) if target else "Nnapper scan report"
            result["html"] = write_html_report(path, self, target_id=target_id, title=title, metadata={
                "scope": target.get("export_name", target["target_ip"]) if target else "All targets",
                "row_policy": result["row_policy"],
                "source_ip_note": result["source_ip_note"],
            })
            archive.write(path, prefix + ARCHIVE_PATHS["html"])
            result["files"].append(ARCHIVE_PATHS["html"])
        return result


def _column(index: int) -> str:
    value = ""
    while index:
        index, digit = divmod(index - 1, 26)
        value = chr(65 + digit) + value
    return value


def _excel_text(value) -> tuple[str, bool]:
    text = _clean_text(value)
    encoded = text.encode("utf-16-le")
    shortened = len(encoded) // 2 > EXCEL_MAX_TEXT
    if shortened:
        marker = " [shortened; see CSV or original XML]"
        text = encoded[:(EXCEL_MAX_TEXT - len(marker)) * 2].decode("utf-16-le", "ignore") + marker
    # Excel treats _xHHHH_ as an escape even inside inline strings.
    text = re.sub(r"_x([0-9a-fA-F]{4})_", r"_x005F_x\1_", text)
    return escape(text), shortened


def _cell(value, reference, kind="text", header=False) -> tuple[str, int]:
    if value is None:
        return f'<c r="{reference}"/>', 0
    if kind == "date" and value:
        try:
            instant = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            if instant.tzinfo is None:
                instant = instant.replace(tzinfo=timezone.utc)
            number = (instant.astimezone(timezone.utc) - datetime(1899, 12, 30, tzinfo=timezone.utc)).total_seconds() / 86400
            return f'<c r="{reference}" s="2"><v>{number:.12f}</v></c>', 0
        except (ValueError, TypeError, OverflowError):
            pass
    if not header and isinstance(value, (int, float)) and not isinstance(value, bool):
        return f'<c r="{reference}" s="0"><v>{value}</v></c>', 0
    text, shortened = _excel_text(value)
    return f'<c r="{reference}" s="{1 if header else 0}" t="inlineStr"><is><t xml:space="preserve">{text}</t></is></c>', int(shortened)


def write_xlsx(path: Path, sheets: Iterable[tuple]) -> int:
    """Write streamed OOXML tables, splitting overflows into additional sheets."""
    names, shortened = [], 0
    main_ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as archive:
        for title, schema, rows in sheets:
            iterator, part = iter(rows), 1
            pending = None
            exhausted = False
            while not exhausted:
                name = title if part == 1 else f"{title[:26]} {part}"
                names.append(name)
                sheet_number = len(names)
                with archive.open(f"xl/worksheets/sheet{sheet_number}.xml", "w", force_zip64=True) as stream:
                    def write(value):
                        stream.write(value.encode("utf-8"))
                    write('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' + f'<worksheet xmlns="{main_ns}">')
                    write('<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><sheetFormatPr defaultRowHeight="18"/><cols>')
                    for index, (_, _, width, _) in enumerate(schema, 1):
                        write(f'<col min="{index}" max="{index}" width="{width}" customWidth="1"/>')
                    write('</cols><sheetData><row r="1" ht="32" customHeight="1">')
                    for index, (_, heading, _, _) in enumerate(schema, 1):
                        cell, _ = _cell(heading, _column(index) + "1", header=True)
                        write(cell)
                    write('</row>')
                    row_number = 1
                    while row_number < EXCEL_MAX_ROWS:
                        if pending is None:
                            try:
                                row = next(iterator)
                            except StopIteration:
                                exhausted = True
                                break
                        else:
                            row, pending = pending, None
                        row_number += 1
                        write(f'<row r="{row_number}">')
                        for index, (key, _, _, kind) in enumerate(schema, 1):
                            cell, amount = _cell(row.get(key), _column(index) + str(row_number), kind)
                            shortened += amount
                            write(cell)
                        write('</row>')
                    if not exhausted:
                        try:
                            pending = next(iterator)
                        except StopIteration:
                            exhausted = True
                    write(f'</sheetData><autoFilter ref="A1:{_column(len(schema))}{row_number}"/>'
                          '<pageMargins left="0.25" right="0.25" top="0.5" bottom="0.5" header="0.2" footer="0.2"/></worksheet>')
                part += 1
        overrides = ''.join(f'<Override PartName="/xl/worksheets/sheet{i}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' for i in range(1, len(names) + 1))
        archive.writestr('[Content_Types].xml', '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>' + overrides + '</Types>')
        archive.writestr('_rels/.rels', '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>')
        workbook_sheets = ''.join(f'<sheet name="{escape(name)}" sheetId="{i}" r:id="rId{i}"/>' for i, name in enumerate(names, 1))
        archive.writestr('xl/workbook.xml', '<?xml version="1.0" encoding="UTF-8"?>' + f'<workbook xmlns="{main_ns}" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><bookViews><workbookView/></bookViews><sheets>{workbook_sheets}</sheets></workbook>')
        relationships = ''.join(f'<Relationship Id="rId{i}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{i}.xml"/>' for i in range(1, len(names) + 1))
        archive.writestr('xl/_rels/workbook.xml.rels', '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' + relationships + f'<Relationship Id="rId{len(names) + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>')
        archive.writestr('xl/styles.xml', '<?xml version="1.0" encoding="UTF-8"?>' + f'<styleSheet xmlns="{main_ns}"><numFmts count="1"><numFmt numFmtId="164" formatCode="yyyy-mm-dd hh:mm:ss"/></numFmts><fonts count="2"><font><sz val="11"/><color rgb="FF252822"/><name val="Calibri"/></font><font><b/><sz val="11"/><color rgb="FFF6F7EF"/><name val="Calibri"/></font></fonts><fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF282B25"/><bgColor indexed="64"/></patternFill></fill></fills><borders count="2"><border/><border><bottom style="thin"><color rgb="FFD3E641"/></bottom></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="3"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"><alignment vertical="top"/></xf><xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf><xf numFmtId="164" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>')
    return shortened
