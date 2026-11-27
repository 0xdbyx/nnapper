"""Persistent, bounded Nmap orchestration for Nnapper.

Initial discovery work is represented by a shared plan plus a cursor per target.
Only dispatched work, split children, and completed attempts become database rows.
This keeps a large scan from creating one in-memory future per port batch.
"""
from __future__ import annotations

import ipaddress
import hashlib
import json
import math
import os
import random
import shutil
import shlex
import sqlite3
import tempfile
import threading
import time
import uuid
import zipfile
from collections import OrderedDict, Counter, deque
from contextlib import nullcontext, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .ports import format_scan_ports, group_ports, ordered_ports, port_key, port_parts, scan_args_for_ports
from .hostname_args import with_hostname_args
from .exports import ARCHIVE_PATHS, OUTPUT_FORMATS, PRIMARY_EXPORT_NAMES, ReportStore, normalize_output_formats, open_zip_entry
from .console import read_console_chunk
from .job_groups import validate_name
from .scheduling import apply_rate_limit, batches_for_target, paced_deadline, target_batch_seed


TERMINAL_TARGETS = {"complete", "failed", "down", "cancelled", "aborted"}
TERMINAL_WORK = {"complete", "failed", "split", "cancelled", "skipped"}


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


class NamedArchive:
    """Keep selected review files at ZIP root with a target-specific filename.

    The names of originals/ and details/ stay stable for reproducibility.
    ReportStore and Nmap attempt code can continue using their legacy logical
    paths while the archive stores the named, user-facing paths.
    """

    def __init__(self, archive: zipfile.ZipFile, display: str):
        self.archive, self.display = archive, display
        self.compression = archive.compression

    def path(self, name: str) -> str:
        if name.startswith("scan-output/") or name == "details/source-ip-history.json":
            name = name.rsplit("/", 1)[-1]
        if name in PRIMARY_EXPORT_NAMES:
            return f"{self.display} - {PRIMARY_EXPORT_NAMES[name]}"
        return name

    def open(self, name, mode="r", **kwargs):
        if isinstance(name, zipfile.ZipInfo):
            name.filename = self.path(name.filename)
        else:
            name = self.path(str(name))
        return self.archive.open(name, mode, **kwargs)

    def writestr(self, name, data, **kwargs):
        if isinstance(name, zipfile.ZipInfo):
            name.filename = self.path(name.filename)
        else:
            name = self.path(str(name))
        return self.archive.writestr(name, data, **kwargs)

    def write(self, filename, arcname=None, **kwargs):
        return self.archive.write(filename, self.path(str(arcname or filename)), **kwargs)


class Engine:
    """One local scheduler sharing a bounded global worker pool between jobs."""

    def __init__(self, data_dir: str | Path, runner: Callable[..., dict],
                 nmap_binary: str = "nmap", *, source_checker: Callable[[list[int]], list[dict]] | None = None,
                 source_interval: float = 300) -> None:
        if not math.isfinite(float(source_interval)) or float(source_interval) <= 0:
            raise ValueError("The source-IP observation interval must be positive and finite")
        self.data_dir = Path(data_dir).expanduser().resolve()
        self.data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.runner = runner
        self.nmap_binary = str(nmap_binary)
        self._lock = threading.RLock()
        self._wake = threading.Event()
        self._source_wake = threading.Event()
        self._source_changed = threading.Condition(self._lock)
        self._source_checker = source_checker
        self._source_interval = float(source_interval)
        self._source_queue: deque[tuple[str, str, list[int]]] = deque()
        self._source_gate: dict[str, str] = {}
        self._source_due: dict[str, float] = {}
        self._closing = False
        self._closed = False
        self._active: dict[str, tuple[threading.Thread, threading.Event, str, int]] = {}
        self._last_dispatched_job: str | None = None
        self._plans: OrderedDict[str, dict] = OrderedDict()
        self._batch_cache: OrderedDict[tuple[str, int], tuple[list, list, int]] = OrderedDict()
        self._batch_cache_bytes = 0
        self._exporting: Counter[str] = Counter()
        self._prefer_retry = True
        self._instance_file = self._acquire_data_lock()
        try:
            self._initialize_database()
            self._recover()
            self._source_worker = threading.Thread(target=self._check_sources, name="nnapper-source-history", daemon=True)
            self._source_worker.start()
            self._scheduler = threading.Thread(target=self._schedule, name="nnapper-scheduler", daemon=True)
            self._scheduler.start()
        except BaseException:
            self._closing = True
            self._source_wake.set()
            if hasattr(self, "_source_worker"):
                self._source_worker.join(timeout=1)
            try:
                if hasattr(self, "_db"):
                    self._db.close()
            finally:
                self._release_data_lock()
            raise

    def _acquire_data_lock(self):
        """OS-owned lock, automatically released after a process crash.

        Never unlink the lock file: doing so could let two processes lock different
        inodes at the same pathname. Its contents are informational, not authority.
        """
        descriptor = os.open(self.data_dir / ".nnapper.lock", os.O_CREAT | os.O_RDWR, 0o600)
        stream = os.fdopen(descriptor, "r+b")
        try:
            if os.name == "posix":
                import fcntl
                os.fchmod(stream.fileno(), 0o600)
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            elif os.name == "nt":
                import msvcrt
                # Windows byte-range locking requires a byte to exist at offset 0.
                if os.fstat(stream.fileno()).st_size == 0:
                    stream.write(b" ")
                    stream.flush()
                stream.seek(0)
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                raise ValueError("Nnapper cannot safely lock its data directory on this platform.")
            stream.seek(0)
            stream.write((str(os.getpid()) + "\n").encode("ascii").ljust(64, b" "))
            stream.flush()
            return stream
        except OSError as exc:
            stream.close()
            raise ValueError(f"Cannot lock Nnapper data directory {self.data_dir}. Another Nnapper instance may already be using it. Stop that instance or choose a different --data-dir.") from exc
        except BaseException:
            stream.close()
            raise

    def _release_data_lock(self) -> None:
        stream = self._instance_file
        if stream is None:
            return
        try:
            if os.name == "posix":
                import fcntl
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
            elif os.name == "nt":
                import msvcrt
                stream.seek(0)
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
        finally:
            stream.close()
            self._instance_file = None

    def _initialize_database(self) -> None:
        database_path = self.data_dir / "nnapper.sqlite3"
        descriptor = os.open(database_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            if os.name == "posix":
                os.fchmod(descriptor, 0o600)
        finally:
            os.close(descriptor)
        self._db = sqlite3.connect(database_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.executescript("""
            PRAGMA journal_mode=WAL;
            PRAGMA foreign_keys=ON;
            CREATE TABLE IF NOT EXISTS jobs (
                id TEXT PRIMARY KEY, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                status TEXT NOT NULL, demo INTEGER NOT NULL, plan TEXT NOT NULL,
                error TEXT NOT NULL DEFAULT '', name TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS targets (
                job_id TEXT NOT NULL REFERENCES jobs(id), id INTEGER NOT NULL,
                ip TEXT NOT NULL, group_no INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'queued', next_batch INTEGER NOT NULL DEFAULT 0,
                ports_complete INTEGER NOT NULL DEFAULT 0, open_ports TEXT NOT NULL DEFAULT '[]',
                service_status TEXT NOT NULL DEFAULT 'waiting', error TEXT NOT NULL DEFAULT '',
                PRIMARY KEY(job_id,id)
            );
            CREATE INDEX IF NOT EXISTS target_dispatch ON targets(job_id,status,next_batch,id);
            CREATE TABLE IF NOT EXISTS work (
                id TEXT PRIMARY KEY, job_id TEXT NOT NULL REFERENCES jobs(id),
                target_id INTEGER NOT NULL, key TEXT NOT NULL, base_index INTEGER NOT NULL,
                phase TEXT NOT NULL, ports TEXT NOT NULL, parent_id TEXT, depth INTEGER NOT NULL,
                status TEXT NOT NULL, attempt_count INTEGER NOT NULL DEFAULT 0,
                failures INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL,
                error TEXT NOT NULL DEFAULT '', UNIQUE(job_id,target_id,key)
            );
            CREATE INDEX IF NOT EXISTS work_queue ON work(job_id,status,created_at);
            CREATE INDEX IF NOT EXISTS work_target ON work(job_id,target_id,base_index,key);
            CREATE TABLE IF NOT EXISTS attempts (
                id TEXT PRIMARY KEY, work_id TEXT NOT NULL REFERENCES work(id),
                job_id TEXT NOT NULL, target_id INTEGER NOT NULL, number INTEGER NOT NULL,
                phase TEXT NOT NULL, command TEXT NOT NULL, argv TEXT NOT NULL,
                started_at TEXT NOT NULL, ended_at TEXT, status TEXT NOT NULL,
                returncode INTEGER, error TEXT NOT NULL DEFAULT '', error_kind TEXT NOT NULL DEFAULT '',
                output_dir TEXT NOT NULL, console_file TEXT NOT NULL, raw_file TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS attempts_target ON attempts(job_id,target_id,started_at,id);
            CREATE INDEX IF NOT EXISTS attempts_phase ON attempts(job_id,target_id,phase,started_at,id);
            CREATE TABLE IF NOT EXISTS source_observations (
                id TEXT PRIMARY KEY, job_id TEXT NOT NULL REFERENCES jobs(id),
                event TEXT NOT NULL, requested_at TEXT NOT NULL, completed_at TEXT,
                status TEXT NOT NULL, results TEXT NOT NULL DEFAULT '[]'
            );
            CREATE INDEX IF NOT EXISTS source_history ON source_observations(job_id,requested_at,id);
            CREATE TABLE IF NOT EXISTS scheduler_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT, job_id TEXT NOT NULL REFERENCES jobs(id),
                target_id INTEGER, at TEXT NOT NULL, kind TEXT NOT NULL, details TEXT NOT NULL DEFAULT '{}'
            );
            CREATE INDEX IF NOT EXISTS scheduler_event_history ON scheduler_events(job_id,id);
            CREATE TABLE IF NOT EXISTS runner_settings (
                id INTEGER PRIMARY KEY CHECK(id=1), global_workers INTEGER NOT NULL
            );
            INSERT OR IGNORE INTO runner_settings(id,global_workers) VALUES(1,5);
        """)
        with self._db:
            if "name" not in {row[1] for row in self._db.execute("PRAGMA table_info(jobs)")}:
                self._db.execute("ALTER TABLE jobs ADD COLUMN name TEXT NOT NULL DEFAULT ''")
        columns = {row[1] for row in self._db.execute("PRAGMA table_info(attempts)")}
        if "source_observation_id" not in columns:
            with self._db:
                self._db.execute("ALTER TABLE attempts ADD COLUMN source_observation_id TEXT REFERENCES source_observations(id)")
        # Existing numeric jobs retain their single bare-IP context.
        with self._db:
            for table in ("work", "attempts"):
                if "hostname" not in {row[1] for row in self._db.execute(f"PRAGMA table_info({table})")}:
                    self._db.execute(f"ALTER TABLE {table} ADD COLUMN hostname TEXT")
            target_columns = {row[1] for row in self._db.execute("PRAGMA table_info(targets)")}
            for column, default in (("coverage_by_protocol", "{}"), ("uncertain_ports", "[]"),
                                    ("unclassified_ports", "[]"), ("service_open_ports", "[]")):
                if column not in target_columns:
                    self._db.execute(f"ALTER TABLE targets ADD COLUMN {column} TEXT NOT NULL DEFAULT '{default}'")
            for column, definition in (("control_state", "TEXT NOT NULL DEFAULT 'active'"),
                                       ("discarded", "INTEGER NOT NULL DEFAULT 0"),
                                       ("skip_to_service", "INTEGER NOT NULL DEFAULT 0"),
                                       ("stopped_protocols", "TEXT NOT NULL DEFAULT '[]'"),
                                       ("cancelled_indices", "TEXT NOT NULL DEFAULT '[]'"),
                                       ("next_start_at", "REAL NOT NULL DEFAULT 0"),
                                       ("current_rate", "REAL NOT NULL DEFAULT 0"),
                                       ("health_failures", "INTEGER NOT NULL DEFAULT 0"),
                                       ("stable_successes", "INTEGER NOT NULL DEFAULT 0")):
                if column not in target_columns:
                    self._db.execute(f"ALTER TABLE targets ADD COLUMN {column} {definition}")
            attempt_columns = {row[1] for row in self._db.execute("PRAGMA table_info(attempts)")}
            for column in ("effective_rate", "deadline_seconds"):
                if column not in attempt_columns:
                    self._db.execute(f"ALTER TABLE attempts ADD COLUMN {column} REAL")
            if "superseded" not in attempt_columns:
                self._db.execute("ALTER TABLE attempts ADD COLUMN superseded INTEGER NOT NULL DEFAULT 0")
            work_columns = {row[1] for row in self._db.execute("PRAGMA table_info(work)")}
            if "rerun_pending" not in work_columns:
                self._db.execute("ALTER TABLE work ADD COLUMN rerun_pending INTEGER NOT NULL DEFAULT 0")
            if "rerun_warning" not in target_columns:
                self._db.execute("ALTER TABLE targets ADD COLUMN rerun_warning TEXT NOT NULL DEFAULT ''")
            if "service_stale" not in target_columns:
                self._db.execute("ALTER TABLE targets ADD COLUMN service_stale INTEGER NOT NULL DEFAULT 0")

    def _recover(self) -> None:
        """A restart never silently resumes scans or destroys partial attempts."""
        timestamp = now()
        with self._db:
            self._db.execute("UPDATE attempts SET status='cancelled',ended_at=?,error=? WHERE status='running' AND job_id IN (SELECT id FROM jobs WHERE status IN ('cancelling','cancelled','failed'))",
                             (timestamp, "The job had already stopped before Nnapper restarted."))
            self._db.execute("UPDATE attempts SET status='interrupted',ended_at=?,error=? WHERE status='running'",
                             (timestamp, "Nnapper stopped before this attempt finished."))
            self._db.execute("UPDATE work SET status='cancelled' WHERE status='running' AND job_id IN (SELECT id FROM jobs WHERE status IN ('cancelling','cancelled','failed'))")
            self._db.execute("UPDATE work SET status='queued' WHERE status='running'")
            self._db.execute("UPDATE jobs SET status='cancelled',updated_at=? WHERE status='cancelling'", (timestamp,))
            self._db.execute("UPDATE jobs SET status='paused',updated_at=? WHERE status IN ('running','pausing')", (timestamp,))
            self._db.execute("UPDATE targets SET status='queued' WHERE status IN ('running','retry') AND control_state='active'")
            self._db.execute("UPDATE targets SET status='paused' WHERE control_state='paused'")
            self._db.execute("UPDATE targets SET service_status='queued' WHERE service_status='running'")
            self._db.execute("UPDATE source_observations SET status='interrupted',completed_at=? WHERE status='checking'", (timestamp,))

    def _job_row(self, job_id: str) -> sqlite3.Row:
        row = self._db.execute("SELECT * FROM jobs WHERE id=?", (str(job_id),)).fetchone()
        if row is None:
            raise KeyError("Unknown job")
        return row

    def _target_row(self, job_id: str, target_id: int) -> sqlite3.Row:
        self._job_row(job_id)
        row = self._db.execute("SELECT * FROM targets WHERE job_id=? AND id=?", (job_id, int(target_id))).fetchone()
        if row is None:
            raise KeyError("Unknown target")
        return row

    def _plan(self, job_id: str) -> dict:
        if job_id not in self._plans:
            self._plans[job_id] = json.loads(self._job_row(job_id)["plan"])
            if len(self._plans) > 4:
                self._plans.popitem(last=False)
        self._plans.move_to_end(job_id)
        return self._plans[job_id]

    def _target_batches(self, job_id: str, target_id: int, plan: dict | None = None) -> tuple[list, list]:
        """Bounded cache for one IP's immutable discovery groups.

        No per-IP port lists are copied into SQLite. A restarted process derives
        the identical groups from the job's saved seed and target address.
        """
        plan = plan if plan is not None else self._plan(job_id)
        if plan.get("per_ip_batching") != "v1":
            return plan["port_batches"], plan.get("batch_stages") or ["standard"] * len(plan["port_batches"])
        key = (job_id, target_id)
        if key not in self._batch_cache:
            batches, stages = batches_for_target(plan, plan["targets"][target_id]["ip"])
            estimated_bytes = len(plan["ports"]) * 8 + len(batches) * 80
            self._batch_cache[key] = (batches, stages, estimated_bytes)
            self._batch_cache_bytes += estimated_bytes
            while len(self._batch_cache) > 128 or (self._batch_cache_bytes > 64 * 1024 * 1024 and len(self._batch_cache) > 1):
                _, (_, _, evicted_bytes) = self._batch_cache.popitem(last=False)
                self._batch_cache_bytes -= evicted_bytes
        self._batch_cache.move_to_end(key)
        batches, stages, _ = self._batch_cache[key]
        return batches, stages

    @staticmethod
    def _safe_ip(ip: str) -> str:
        # Planner accepts canonical IP literals only; retain IPv6 safely on Windows.
        return ip.replace(":", "_").replace("%", "_")

    @staticmethod
    def target_export_name(target: dict) -> str:
        """Name a target from its saved hostname and pinned IP, without resolving DNS."""
        address = Engine._safe_ip(target["ip"])
        hostnames = target.get("hostnames") or []
        if not hostnames:
            return address
        hostname = str(hostnames[0])
        # Planner names are IDNA ASCII. Also keep older/imported labels safe for
        # path components and Content-Disposition on every supported platform.
        label = "".join(ch if ch.isascii() and (ch.isalnum() or ch in ".-") else "_" for ch in hostname).strip("._") or "target"
        if len(label) > 180:
            label = label[:160].rstrip(".-") + "-" + hashlib.sha256(hostname.encode("utf-8")).hexdigest()[:10]
        return f"{label} ({address})"

    @staticmethod
    def _source_observation(row: sqlite3.Row) -> dict:
        return {"id": row["id"], "event": row["event"], "requested_at": row["requested_at"],
                "completed_at": row["completed_at"], "status": row["status"],
                "results": json.loads(row["results"])}

    def _source_summary(self, job_id: str) -> dict:
        count = self._db.execute("SELECT COUNT(*),COALESCE(SUM(status='checking'),0) FROM source_observations WHERE job_id=?", (job_id,)).fetchone()
        latest = self._db.execute("SELECT * FROM source_observations WHERE job_id=? ORDER BY rowid DESC LIMIT 1", (job_id,)).fetchone()
        return {"pending": bool(count[1]), "total": count[0], "interval_seconds": self._source_interval,
                "latest": self._source_observation(latest) if latest else None}

    def _history_result(self, job_id: str, rows: list[sqlite3.Row], offset: int, limit: int) -> dict:
        summary = self._source_summary(job_id)
        return {"format": "nnapper-source-ip-history-v1", "job_id": job_id,
                "label": "Observed public egress IP", "interval_seconds": self._source_interval,
                "scope_note": "HTTP observation; target-specific routing may differ.",
                "items": [self._source_observation(row) for row in rows],
                "total": summary["total"], "offset": offset, "limit": limit, "pending": summary["pending"]}

    def source_history(self, job_id: str, offset: int = 0, limit: int = 100, tail: bool = True) -> dict:
        """Read recorded samples only. Newest-first pages never trigger a lookup."""
        offset, limit = max(0, int(offset)), max(1, min(1000, int(limit)))
        with self._lock:
            self._job_row(job_id)
            order = "DESC" if tail else "ASC"
            rows = self._db.execute(f"SELECT * FROM source_observations WHERE job_id=? ORDER BY rowid {order} LIMIT ? OFFSET ?",
                                    (job_id, limit, offset)).fetchall()
            return self._history_result(job_id, rows, offset, limit)

    def _source_export_snapshot(self, job_id: str) -> dict:
        with self._lock:
            self._job_row(job_id)
            rows = self._db.execute("SELECT * FROM source_observations WHERE job_id=? ORDER BY rowid", (job_id,)).fetchall()
            return self._history_result(job_id, rows, 0, len(rows))

    def wait_source_history(self, job_id: str, timeout: float = 15) -> bool:
        """Wait for currently queued observations, without blocking scan workers."""
        deadline = time.monotonic() + max(0, float(timeout))
        with self._source_changed:
            if self._closing:
                return False
            self._job_row(job_id)
            while self._db.execute("SELECT 1 FROM source_observations WHERE job_id=? AND status='checking' LIMIT 1", (job_id,)).fetchone():
                remaining = deadline - time.monotonic()
                if remaining <= 0 or self._closing:
                    return False
                self._source_changed.wait(remaining)
                if self._closing:
                    return False
            return True

    def _queue_source(self, job_id: str, event: str, *, gate: bool = False) -> str | None:
        """Called under the engine lock; persist before exposing a worker request."""
        if self._closing or self._source_checker is None or self._job_row(job_id)["demo"]:
            return None
        duplicate = self._db.execute("SELECT id FROM source_observations WHERE job_id=? AND event=? AND status='checking' ORDER BY rowid DESC LIMIT 1", (job_id, event)).fetchone()
        if duplicate:
            if gate:
                self._source_gate[job_id] = duplicate[0]
            return duplicate[0]
        # One terminal sample per event, including failed/interrupted samples. A
        # later read/restart cannot silently manufacture fresh historical evidence.
        if event in ("finish", "cancel", "failed"):
            # Allow another final observation if an operator explicitly
            # reactivates a finished job. Repeated polling without a new
            # start/resume event still creates no duplicate finish samples.
            last_terminal = self._db.execute("SELECT COALESCE(MAX(rowid),0) FROM source_observations WHERE job_id=? AND event=?",
                                             (job_id, event)).fetchone()[0]
            last_start = self._db.execute("SELECT COALESCE(MAX(rowid),0) FROM source_observations WHERE job_id=? AND event IN ('start','resume')",
                                          (job_id,)).fetchone()[0]
            if last_terminal and last_terminal > last_start:
                return None
        families = sorted({ipaddress.ip_address(target["ip"]).version for target in self._plan(job_id)["targets"]})
        observation_id = uuid.uuid4().hex
        self._db.execute("INSERT INTO source_observations(id,job_id,event,requested_at,status) VALUES(?,?,?,?,'checking')",
                         (observation_id, job_id, event, now()))
        if gate:
            self._source_gate[job_id] = observation_id
        self._source_due[job_id] = time.monotonic() + self._source_interval
        self._source_queue.append((observation_id, job_id, families))
        self._source_wake.set()
        return observation_id

    def _queue_due_source(self, job_id: str) -> None:
        due = self._source_due.get(job_id)
        if due is not None and time.monotonic() >= due and not self._db.execute("SELECT 1 FROM source_observations WHERE job_id=? AND status='checking' LIMIT 1", (job_id,)).fetchone():
            self._queue_source(job_id, "periodic")

    def _previous_source_ips(self, job_id: str, families: list[int]) -> dict[int, str]:
        previous: dict[int, str] = {}
        for row in self._db.execute("SELECT results FROM source_observations WHERE job_id=? AND status='complete' ORDER BY rowid DESC", (job_id,)):
            for result in json.loads(row[0]):
                family = result.get("family")
                if family in families and family not in previous and result.get("status") == "ok":
                    previous[family] = result["ip"]
            if len(previous) == len(families):
                break
        return previous

    @staticmethod
    def _source_results(families: list[int], results: Any, previous: dict[int, str], error: str | None = None) -> list[dict]:
        """A bad or missing response becomes an explicit failure for that family."""
        by_family = {r["family"]: r for r in results if isinstance(r, dict) and r.get("family") in (4, 6)} if isinstance(results, list) else {}
        normalized = []
        for family in families:
            result = dict(by_family.get(family, {}))
            failure = error or result.get("error") or "The source-IP checker returned no valid result."
            ip = None
            if not error and result.get("status") == "ok":
                try:
                    address = ipaddress.ip_address(result.get("ip"))
                    if address.version != family:
                        raise ValueError("Address family mismatch")
                    ip = str(address)
                except (TypeError, ValueError):
                    failure = "The source-IP checker returned an invalid address for this family."
            normalized.append({"family": family, "status": "ok" if ip is not None else "failed",
                               "ip": ip, "checked_at": result.get("checked_at") or now(),
                               "provider": result.get("provider"), "error": None if ip is not None else str(failure),
                               "changed": ip != previous[family] if ip is not None and family in previous else None})
        return normalized

    def _check_sources(self) -> None:
        """Serialize bounded checker calls; never hold the engine lock over I/O."""
        while True:
            with self._lock:
                if self._closing:
                    return
                request = self._source_queue.popleft() if self._source_queue else None
            if request is None:
                self._source_wake.wait(0.25)
                self._source_wake.clear()
                continue
            observation_id, job_id, families = request
            error = None
            try:
                results = self._source_checker(families) if self._source_checker else []
            except Exception as exc:
                results, error = [], "Source-IP check failed: " + str(exc)
            with self._lock:
                # Shutdown has already marked all unresolved observations interrupted.
                # A non-cooperative checker may return after the database was closed.
                if self._closing:
                    return
                with self._db:
                    row = self._db.execute("SELECT status FROM source_observations WHERE id=?", (observation_id,)).fetchone()
                    if row and row["status"] == "checking":
                        normalized = self._source_results(families, results, self._previous_source_ips(job_id, families), error)
                        self._db.execute("UPDATE source_observations SET completed_at=?,status='complete',results=? WHERE id=? AND status='checking'",
                                         (now(), _json(normalized), observation_id))
                    if self._source_gate.get(job_id) == observation_id:
                        self._source_gate.pop(job_id, None)
                    if self._db.execute("SELECT 1 FROM jobs WHERE id=?", (job_id,)).fetchone():
                        self._source_due[job_id] = time.monotonic() + self._source_interval
                self._source_changed.notify_all()
            self._wake.set()

    def _insert_job(self, plan: dict, demo: bool = False) -> str:
        """Called inside one transaction and scheduler lock."""
        if not plan.get("targets") or not plan.get("port_batches"):
            raise ValueError("A job needs targets and explicit port batches")
        saved = json.loads(_json(plan))
        saved["output_formats"] = normalize_output_formats(saved.get("output_formats"))
        name = validate_name(saved.get("job_name", ""))
        job_id, timestamp = uuid.uuid4().hex, now()
        name = name or job_id
        saved["job_name"] = name
        self._db.execute("INSERT INTO jobs(id,created_at,updated_at,status,demo,plan,name) VALUES(?,?,?,?,?,?,?)",
                         (job_id, timestamp, timestamp, "ready", int(demo), _json(saved), name))
        self._db.executemany("INSERT INTO targets(job_id,id,ip,group_no,service_status,current_rate) VALUES(?,?,?,?,?,?)",
                             ((job_id, i, item["ip"], 1, "waiting" if saved["needs_enrichment"] else "not_requested",
                               float(saved["settings"].get("discovery_rate", 20)))
                              for i, item in enumerate(saved["targets"])))
        return job_id

    def create_jobs(self, plans: list[dict], demo: bool = False) -> list[dict]:
        """Create all grouped jobs or none; never start network activity here."""
        if not isinstance(plans, list) or not 1 <= len(plans) <= 40:
            raise ValueError("A scan submission must contain between 1 and 40 jobs.")
        # Validate every plan before writing any new jobs.
        for plan in plans:
            if not isinstance(plan, dict) or not plan.get("targets") or not plan.get("port_batches"):
                raise ValueError("Each job requires at least one target and discovery batch.")
            validate_name(plan.get("job_name", ""))
            normalize_output_formats(plan.get("output_formats"))
        with self._lock, self._db:
            ids = [self._insert_job(plan, demo) for plan in plans]
        return [self.get_job(job_id) for job_id in ids]

    def create_job(self, plan: dict, demo: bool = False) -> dict:
        return self.create_jobs([plan], demo)[0]

    def rename_job(self, job_id: str, new_name: str) -> dict:
        name = validate_name(new_name) or job_id
        with self._lock, self._db:
            self._job_row(job_id)
            self._db.execute("UPDATE jobs SET name=?,updated_at=? WHERE id=?", (name, now(), job_id))
        return self.get_job(job_id)

    def runner_settings(self) -> dict:
        with self._lock:
            limit = int(self._db.execute("SELECT global_workers FROM runner_settings WHERE id=1").fetchone()[0])
            return {"global_workers": limit, "active_workers": len(self._active),
                    "running_jobs": self._db.execute("SELECT COUNT(*) FROM jobs WHERE status='running'").fetchone()[0]}

    def set_global_workers(self, count: int) -> dict:
        if type(count) is not int or not 1 <= count <= 64:
            raise ValueError("Global worker limit must be an integer between 1 and 64")
        with self._lock, self._db:
            self._db.execute("UPDATE runner_settings SET global_workers=? WHERE id=1", (count,))
        self._wake.set()
        return self.runner_settings()

    def rerun_job(self, job_id: str, target_id: int | None = None) -> dict:
        """Create a fresh job from the saved, pinned scan plan; never overwrite evidence.

        This deliberately does not resolve DNS again or start network activity.
        An operator must explicitly start the new ready job.
        """
        with self._lock:
            old = self._job_row(job_id)
            if old["demo"]:
                raise ValueError("Legacy demonstration jobs cannot be rerun as real scans")
            copied_plan = json.loads(_json(self._plan(job_id)))
            copied_plan.pop("_protocol_totals", None)
            copied_plan["rerun_of_job_id"] = job_id
            # An auto-generated name belongs to the old job. A new unnamed
            # rerun must get its own ID, while custom names are preserved.
            copied_plan["job_name"] = old["name"] if old["name"] and old["name"] != job_id else ""
            if target_id is not None:
                selected = self._target_row(job_id, target_id)
                original_target = copied_plan["targets"][selected["id"]]
                copied_plan["targets"] = [original_target]
                copied_plan["rerun_of_target_id"] = target_id
                report = copied_plan.get("import_report", {})
                report.update(total_targets=1, unique_targets=1,
                              initial_discovery_tasks=len(copied_plan["port_batches"]))
                if "dns_resolution" in copied_plan:
                    dns = copied_plan["dns_resolution"]
                    allowed = set(original_target.get("hostnames", []))
                    dns["records"] = [record for record in dns.get("records", [])
                                      if record.get("hostname") in allowed]
                    for record in dns["records"]:
                        record["selected_addresses"] = [ip for ip in record.get("selected_addresses", [])
                                                        if ip == selected["ip"]]
                    dns["selected_target_count"] = 1
            return self.create_job(copied_plan)

    @contextmanager
    def export_guard(self, job_id: str):
        """Keep a job from disappearing while an HTTP response is being assembled/sent."""
        with self._lock:
            self._job_row(job_id)
            self._exporting[job_id] += 1
        try:
            yield
        finally:
            with self._lock:
                self._exporting[job_id] -= 1
                if not self._exporting[job_id]:
                    del self._exporting[job_id]

    def delete_job(self, job_id: str) -> None:
        """Permanently remove one idle job and its app-managed files.

        The original ZIPs already downloaded by the operator are outside the
        app's data directory and cannot be removed from here.
        """
        with self._lock:
            job = self._job_row(job_id)
            if job["status"] in ("running", "pausing") or any(jid == job_id for _, _, jid, _ in self._active.values()):
                raise ValueError("Pause or cancel the scan and let its active processes stop before deleting it.")
            if self._exporting.get(job_id, 0):
                raise ValueError("This scan is currently being downloaded. Retry deletion when its download finishes.")
            # The job ID comes from our own database; avoid using arbitrary path parts.
            if len(job_id) != 32 or any(ch not in "0123456789abcdef" for ch in job_id):
                raise ValueError("Cannot delete a job with an invalid storage identifier.")
            job_directory = self.data_dir / "jobs" / job_id
            archive_directory = self.data_dir / "exports" / job_id
            trash = self.data_dir / ".delete-pending"
            staged = []
            try:
                for directory in (job_directory, archive_directory):
                    if directory.is_symlink():
                        raise ValueError("Refusing to delete a symlinked job directory.")
                    if directory.exists():
                        trash.mkdir(exist_ok=True, mode=0o700)
                        staged_path = trash / (job_id + "-" + uuid.uuid4().hex)
                        directory.rename(staged_path)
                        staged.append((staged_path, directory))
                with self._db:
                    self._db.execute("DELETE FROM attempts WHERE job_id=?", (job_id,))
                    self._db.execute("DELETE FROM work WHERE job_id=?", (job_id,))
                    self._db.execute("DELETE FROM targets WHERE job_id=?", (job_id,))
                    self._db.execute("DELETE FROM source_observations WHERE job_id=?", (job_id,))
                    self._db.execute("DELETE FROM scheduler_events WHERE job_id=?", (job_id,))
                    self._db.execute("DELETE FROM jobs WHERE id=?", (job_id,))
            except BaseException:
                for source, destination in reversed(staged):
                    source.rename(destination)
                raise
            self._plans.pop(job_id, None)
            for key in [key for key in self._batch_cache if key[0] == job_id]:
                self._batch_cache_bytes -= self._batch_cache.pop(key)[2]
            self._source_queue = deque(item for item in self._source_queue if item[1] != job_id)
            self._source_gate.pop(job_id, None)
            self._source_due.pop(job_id, None)
            self._source_changed.notify_all()
            # Legacy whole-job archives used a job-ID prefix in the disposable
            # export cache. Never glob by target name: it is not a unique ID.
            obsolete = list((self.data_dir / "exports").glob("nnapper-" + job_id[:10] + "-*.zip")) if (self.data_dir / "exports").exists() else []
        for source, _ in staged:
            shutil.rmtree(source)
        for archive in obsolete:
            if archive.is_file() and not archive.is_symlink():
                archive.unlink(missing_ok=True)
        self._wake.set()

    def list_jobs(self) -> list[dict]:
        with self._lock:
            ids = [r[0] for r in self._db.execute("SELECT id FROM jobs ORDER BY created_at DESC")]
            return [self.get_job(job_id) for job_id in ids]

    def get_job(self, job_id: str) -> dict:
        with self._lock:
            row, plan = self._job_row(job_id), self._plan(job_id)
            counts = {r[0]: r[1] for r in self._db.execute("SELECT status,COUNT(*) FROM targets WHERE job_id=? GROUP BY status", (job_id,))}
            covered = self._db.execute("SELECT COALESCE(SUM(ports_complete),0) FROM targets WHERE job_id=?", (job_id,)).fetchone()[0]
            active = self._db.execute("SELECT COUNT(*) FROM attempts WHERE job_id=? AND status='running'", (job_id,)).fetchone()[0]
            total = len(plan["targets"])
            summary = {
                "targets_total": total, "targets_complete": counts.get("complete", 0),
                "targets_failed": counts.get("failed", 0) + counts.get("down", 0),
                "targets_running": counts.get("running", 0) + counts.get("service", 0),
                "targets_queued": counts.get("queued", 0) + counts.get("retry", 0),
                "targets_cancelled": counts.get("cancelled", 0) + counts.get("aborted", 0), "active_processes": active,
                "ports_total": total * len(plan["ports"]), "ports_complete": covered,
                "initial_batches": total * len(plan["port_batches"]), "states": counts,
            }
            summary["targets_attention"] = self._db.execute(
                "SELECT COUNT(*) FROM targets WHERE job_id=? AND (service_stale=1 OR rerun_warning!='')",
                (job_id,)).fetchone()[0]
            scheduler = self._schedule_summary(job_id, plan)
            result = {"id": row["id"], "name": str(row["name"] or "").strip() or row["id"], "created_at": row["created_at"], "updated_at": row["updated_at"],
                    "status": row["status"], "demo": bool(row["demo"]), "error": row["error"],
                    "command": plan["command"], "settings": plan["settings"],
                    "rerun_of_job_id": plan.get("rerun_of_job_id"),
                    "rerun_of_target_id": plan.get("rerun_of_target_id"),
                    "protocols": list(self._protocol_totals(plan)),
                    "port_counts_by_protocol": self._protocol_totals(plan),
                    "output_formats": normalize_output_formats(plan.get("output_formats")),
                    "port_selection": plan.get("port_selection", {"mode": "explicit", "count": len(plan["ports"])}),
                    "source_ip": self._source_summary(job_id),
                    "warnings": plan.get("warnings", []), "import_report": plan.get("import_report", {}),
                    "needs_enrichment": plan["needs_enrichment"], "scheduler": scheduler,
                    "summary": summary, **summary}
            if "dns_resolution" in plan:
                result["dns_resolution"] = plan["dns_resolution"]
            return result

    @staticmethod
    def _protocol_totals(plan: dict) -> dict[str, int]:
        # The same large immutable port plan is shared by every target. Avoid
        # regrouping all requested ports for each row in a target-list page.
        if "_protocol_totals" not in plan:
            plan["_protocol_totals"] = {protocol: len(ports) for protocol, ports in group_ports(plan["ports"]).items()}
        return plan["_protocol_totals"]

    @classmethod
    def _coverage_counts(cls, row: sqlite3.Row, plan: dict) -> dict[str, int]:
        counts = json.loads(row["coverage_by_protocol"])
        if not counts and list(cls._protocol_totals(plan)) == ["tcp"]:
            # Existing releases recorded only TCP coverage. Preserve it when
            # opening or resuming those jobs after the additive migration.
            counts = {"tcp": row["ports_complete"]}
        return counts

    @staticmethod
    def _batch_label(ports: list) -> str:
        grouped = group_ports(ports)
        text = format_scan_ports(ports)
        return ("T:" if "tcp" in grouped else "U:") + text if len(grouped) == 1 else text

    @staticmethod
    def _service_context_names(plan: dict, target_id: int) -> list[str | None]:
        planned = plan["targets"][target_id]
        hostnames = list(dict.fromkeys(planned.get("hostnames", [])))
        if not hostnames:
            return [None]
        return ([None] if planned.get("direct_input", False) else []) + hostnames

    def _service_counts(self, row: sqlite3.Row, plan: dict, counts: dict[str, int]) -> dict:
        expected = len(self._service_context_names(plan, row["id"])) if plan["needs_enrichment"] else 0
        if row["service_status"] in ("not_requested", "blocked", "skipped", "skipped_no_open_ports"):
            expected = 0
        return {"total": max(expected, sum(counts.values())), "complete": counts.get("complete", 0),
                "failed": counts.get("failed", 0), "running": counts.get("running", 0),
                "queued": counts.get("queued", 0), "cancelled": counts.get("cancelled", 0)}

    def _target_dict(self, row: sqlite3.Row, plan: dict, service_counts: dict[str, int] | None = None) -> dict:
        planned = plan["targets"][row["id"]]
        hostnames = list(planned.get("hostnames", []))
        totals = self._protocol_totals(plan)
        coverage = self._coverage_counts(row, plan)
        discovery_open = group_ports(json.loads(row["open_ports"]))
        service_open = group_ports(json.loads(row["service_open_ports"]))
        confirmed = {protocol: sorted(set(discovery_open.get(protocol, [])) | set(service_open.get(protocol, [])))
                     for protocol in totals}
        uncertain = group_ports(json.loads(row["uncertain_ports"]))
        unclassified = group_ports(json.loads(row["unclassified_ports"]))
        if service_counts is None:
            if planned.get("hostnames"):
                service_counts = {r[0]: r[1] for r in self._db.execute(
                    "SELECT status,COUNT(*) FROM work WHERE job_id=? AND target_id=? AND phase='service' GROUP BY status",
                    (row["job_id"], row["id"]))}
            else:
                service_counts = ({row["service_status"]: 1}
                                  if row["service_status"] in ("queued", "running", "complete", "failed") else {})
        cooldown = row["next_start_at"] > time.time() and row["status"] in ("queued", "retry", "service")
        return {"id": row["id"], "ip": row["ip"], "status": row["status"],
                "schedule_state": "cooldown" if cooldown else "ready",
                "next_start_at": row["next_start_at"] if cooldown else None,
                "current_discovery_rate": row["current_rate"],
                "control_state": row["control_state"], "discarded": bool(row["discarded"]),
                "rerun_warning": row["rerun_warning"], "service_stale": bool(row["service_stale"]),
                "skip_to_service": bool(row["skip_to_service"]),
                "stopped_protocols": json.loads(row["stopped_protocols"]),
                "hostnames": hostnames,
                "display_name": hostnames[0] if hostnames else row["ip"],
                "export_name": self.target_export_name({"ip": row["ip"], "hostnames": hostnames}),
                "direct_input": bool(planned.get("direct_input", not planned.get("hostnames"))),
                "service_contexts": self._service_counts(row, plan, service_counts),
                "ports_complete": row["ports_complete"], "ports_total": len(plan["ports"]),
                "open_ports": discovery_open.get("tcp", []), "service_status": row["service_status"],
                "protocols": list(totals), "open_ports_by_protocol": confirmed,
                "discovery_open_ports_by_protocol": discovery_open,
                "service_open_ports_by_protocol": service_open,
                "uncertain_ports_by_protocol": {p: uncertain.get(p, []) for p in totals},
                "unclassified_ports_by_protocol": {p: unclassified.get(p, []) for p in totals},
                "coverage_by_protocol": {p: {"complete": coverage.get(p, 0), "total": count} for p, count in totals.items()},
                "error": row["error"], "initial_batches": len(plan["port_batches"])}

    def list_targets(self, job_id: str, offset: int = 0, limit: int = 500,
                     status: str = "", group: str | int = "") -> dict:
        # Retain the legacy argument for callers loading older jobs; grouping no longer filters targets.
        offset, limit = max(0, int(offset)), max(1, min(5000, int(limit)))
        with self._lock:
            plan = self._plan(job_id)
            where, values = "job_id=?", [job_id]
            if status and status != "all":
                if status == "attention":
                    where += " AND (status IN ('failed','down','retry','aborted','cancelled') OR service_stale=1 OR rerun_warning!='')"
                else:
                    states = ("running", "service") if status == "running" else (status,)
                    where += " AND status IN (" + ",".join("?" for _ in states) + ")"
                    values.extend(states)
            total = self._db.execute("SELECT COUNT(*) FROM targets WHERE " + where, values).fetchone()[0]
            rows = self._db.execute("SELECT * FROM targets WHERE " + where + " ORDER BY id LIMIT ? OFFSET ?", values + [limit, offset]).fetchall()
            # Batch service counts rather than issuing a query for every row in
            # a large target dropdown. Chunks also support SQLite variable caps.
            services: dict[int, dict[str, int]] = {}
            ids = [row["id"] for row in rows if plan["targets"][row["id"]].get("hostnames")]
            for start in range(0, len(ids), 500):
                selected = ids[start:start + 500]
                query = ("SELECT target_id,status,COUNT(*) FROM work WHERE job_id=? AND phase='service' AND target_id IN ("
                         + ",".join("?" for _ in selected) + ") GROUP BY target_id,status")
                for tid, status_value, count in self._db.execute(query, [job_id, *selected]):
                    services.setdefault(tid, {})[status_value] = count
            return {"items": [self._target_dict(r, plan, services.get(r["id"], {}) if plan["targets"][r["id"]].get("hostnames") else None) for r in rows],
                    "total": total, "offset": offset, "limit": limit}

    def target_detail(self, job_id: str, target_id: int) -> dict:
        with self._lock:
            return self._target_dict(self._target_row(job_id, target_id), self._plan(job_id))

    def list_batches(self, job_id: str, target_id: int, offset: int = 0, limit: int = 200) -> dict:
        """Expose initial unscheduled work and split leaves as one stable ordered list."""
        offset, limit = max(0, int(offset)), max(1, min(1000, int(limit)))
        with self._lock:
            target, plan = self._target_row(job_id, target_id), self._plan(job_id)
            rows = self._db.execute("SELECT * FROM work WHERE job_id=? AND target_id=? ORDER BY base_index,key", (job_id, int(target_id))).fetchall()
            discovery: dict[int, list[sqlite3.Row]] = {}
            for row in rows:
                if row["phase"] == "discovery" and row["status"] != "split":
                    discovery.setdefault(row["base_index"], []).append(row)
            # Only one target's leaves are materialized, never the whole job queue.
            result, total = [], 0
            target_batches, target_stages = self._target_batches(job_id, target_id, plan)
            for i, ports in enumerate(target_batches):
                entries = discovery.get(i)
                if entries:
                    for entry in entries:
                        if offset <= total < offset + limit:
                            item = self._batch_dict(entry)
                            item["stage"] = target_stages[entry["base_index"]]
                            item["pattern"] = plan["settings"].get("batch_pattern", "range")
                            result.append(item)
                        total += 1
                else:
                    if offset <= total < offset + limit:
                        stopped = json.loads(target["stopped_protocols"])
                        protocol = next(iter(group_ports(ports)), "")
                        state = ("cancelled" if target["status"] in ("cancelled", "aborted") or protocol in stopped or target["skip_to_service"] or i in json.loads(target["cancelled_indices"])
                                 else "skipped" if target["status"] in ("down", "failed") else "paused" if target["control_state"] == "paused" else "queued")
                        result.append({"id": f"D{i + 1:06d}", "key": f"D{i + 1:06d}", "label": self._batch_label(ports),
                                       "protocols": list(group_ports(ports)),
                                       "phase": "discovery", "stage": target_stages[i],
                                       "pattern": plan["settings"].get("batch_pattern", "range"),
                                       "status": state, "port_count": len(ports),
                                       "parent_id": None, "attempt_count": 0, "error": "", "depth": 0})
                    total += 1
            services = [row for row in rows if row["phase"] == "service"]
            return {"items": result, "total": total, "offset": offset, "limit": limit,
                    "services": [self._batch_dict(row) for row in services[:min(limit, 100)]],
                    "services_total": len(services)}

    @staticmethod
    def _batch_dict(row: sqlite3.Row) -> dict:
        ports = json.loads(row["ports"])
        return {"id": row["id"], "key": row["key"], "label": Engine._batch_label(ports), "phase": row["phase"],
                "protocols": list(group_ports(ports)),
                "hostname": row["hostname"],
                "status": row["status"], "port_count": len(ports), "parent_id": row["parent_id"],
                "attempt_count": row["attempt_count"], "error": row["error"], "depth": row["depth"]}

    def _attempt_dict(self, row: sqlite3.Row, include_console: bool = True) -> dict:
        result = dict(row)
        result["argv"] = json.loads(result["argv"])
        result["console_bytes"] = 0
        if include_console:
            # Share byte boundaries with subsequent on-screen output sections.
            chunk = read_console_chunk(Path(row["console_file"]), 0, 128 * 1024)
            result.update(console_text=chunk["text"], console_bytes=chunk["total"],
                          console_next_offset=chunk["next_offset"], console_truncated=chunk["truncated"])
        return result

    def list_attempts(self, job_id: str, target_id: int, offset: int = 0, limit: int = 8, tail: bool = True,
                      phase: str = "") -> dict:
        offset, limit = max(0, int(offset)), max(1, min(50, int(limit)))
        if phase not in ("", "discovery", "service"):
            raise ValueError("Attempt phase must be discovery, service, or omitted.")
        with self._lock:
            self._target_row(job_id, target_id)
            where, parameters = "job_id=? AND target_id=?", [job_id, int(target_id)]
            if phase:
                where += " AND phase=?"
                parameters.append(phase)
            total = self._db.execute("SELECT COUNT(*) FROM attempts WHERE " + where, parameters).fetchone()[0]
            order = "DESC" if tail else "ASC"
            rows = self._db.execute(f"SELECT * FROM attempts WHERE {where} ORDER BY started_at {order},rowid {order} LIMIT ? OFFSET ?",
                                    parameters + [limit, offset]).fetchall()
            if tail:
                rows.reverse()
            return {"items": [self._attempt_dict(r) for r in rows], "total": total, "offset": offset, "limit": limit, "phase": phase}

    def attempt_detail(self, job_id: str, target_id: int, attempt_id: str) -> dict:
        with self._lock:
            self._target_row(job_id, target_id)
            row = self._db.execute("SELECT * FROM attempts WHERE id=? AND job_id=? AND target_id=?", (attempt_id, job_id, int(target_id))).fetchone()
            if row is None:
                raise KeyError("Unknown attempt")
            return self._attempt_dict(row)

    def start(self, job_id: str) -> dict:
        with self._lock, self._db:
            row = self._job_row(job_id)
            if row["status"] == "running":
                return self.get_job(job_id)
            if row["status"] not in ("ready", "paused"):
                raise ValueError("Only a ready or paused job can start")
            self._db.execute("UPDATE jobs SET status='running',updated_at=? WHERE id=?", (now(), job_id))
            self._queue_source(job_id, "start" if row["status"] == "ready" else "resume", gate=True)
        self._wake.set()
        return self.get_job(job_id)

    def resume(self, job_id: str) -> dict:
        return self.start(job_id)

    def pause(self, job_id: str) -> dict:
        with self._lock, self._db:
            row = self._job_row(job_id)
            if row["status"] not in ("running", "pausing", "paused", "ready"):
                raise ValueError("This job cannot be paused")
            active = any(jid == job_id for _, _, jid, _ in self._active.values())
            self._db.execute("UPDATE jobs SET status=?,updated_at=? WHERE id=?", ("pausing" if active else "paused", now(), job_id))
        return self.get_job(job_id)

    def _preserve_queued_replacements(self, job_id: str, target_id: int | None = None,
                                      work_id: str | None = None) -> int:
        """Undo unstarted replacement requests before cancelling queued work.

        The old validated attempt remains authoritative until a completed
        replacement supersedes it. If the operator cancels a still-queued
        replacement, no replacement attempt runs, so restoring the work state
        must not erase old open ports or label their coverage incomplete.
        """
        sql = ("SELECT id,target_id FROM work WHERE job_id=? AND phase='discovery' "
               "AND status='queued' AND rerun_pending=1")
        args: list = [job_id]
        if target_id is not None:
            sql += " AND target_id=?"
            args.append(target_id)
        if work_id is not None:
            sql += " AND id=?"
            args.append(work_id)
        rows = self._db.execute(sql, args).fetchall()
        for row in rows:
            self._db.execute("UPDATE work SET status='complete',rerun_pending=0,error=? WHERE id=?",
                             ("Replacement cancelled; earlier successful result retained.", row["id"]))
            self._db.execute("UPDATE targets SET rerun_warning=? WHERE job_id=? AND id=?",
                             ("Replacement cancelled; earlier successful result retained.", job_id, row["target_id"]))
            self._scheduler_event(job_id, row["target_id"], "queued_rerun_cancelled",
                                  work_id=row["id"], previous_results_retained=True)
        return len(rows)

    def cancel(self, job_id: str) -> dict:
        with self._lock, self._db:
            row = self._job_row(job_id)
            if row["status"] in ("complete", "complete_with_errors", "cancelling", "cancelled"):
                return self.get_job(job_id)
            active = any(jid == job_id for _, _, jid, _ in self._active.values())
            # Do not tell the operator the job is cancelled while its Nmap
            # processes are still exiting. The scheduler only dispatches
            # status='running', so 'cancelling' cannot launch new attempts.
            self._db.execute("UPDATE jobs SET status=?,updated_at=? WHERE id=?",
                             ("cancelling" if active else "cancelled", now(), job_id))
            self._scheduler_event(job_id, None, "cancel_requested", active_processes=sum(
                jid == job_id for _, _, jid, _ in self._active.values()))
            self._preserve_queued_replacements(job_id)
            self._db.execute("UPDATE work SET status='cancelled' WHERE job_id=? AND status='queued'", (job_id,))
            self._db.execute("UPDATE targets SET status='cancelled',service_status=CASE WHEN service_status IN ('queued','waiting','running') THEN 'cancelled' ELSE service_status END WHERE job_id=? AND status NOT IN ('complete','failed','down')", (job_id,))
            for _, event, jid, _ in self._active.values():
                if jid == job_id:
                    event.set()
            self._refresh_job(job_id)
        self._wake.set()
        return self.get_job(job_id)

    def control_target(self, job_id: str, target_id: int, action: str, *, discard: bool = False) -> dict:
        """Per-IP pause/resume/abort/skip-to-service; never affects unrelated IPs."""
        if action not in ("pause", "resume", "resume_aborted", "abort", "skip_to_service"):
            raise ValueError("Unknown target action")
        with self._lock, self._db:
            target = self._target_row(job_id, target_id)
            job = self._job_row(job_id)
            if action == "resume":
                if target["control_state"] != "paused":
                    raise ValueError("Only a paused target can resume")
                if job["status"] not in ("running", "paused", "ready"):
                    raise ValueError("This job cannot resume its targets")
                self._db.execute("UPDATE targets SET control_state='active',status='queued' WHERE job_id=? AND id=?", (job_id, target_id))
            elif action == "resume_aborted":
                if target["control_state"] != "aborted" or target["status"] != "aborted":
                    raise ValueError("Only an aborted IP can be resumed")
                if target["discarded"]:
                    raise ValueError("This IP was aborted with results discarded. Rerun the scan as a new job instead.")
                if job["status"] not in ("running", "paused", "ready", "complete_with_errors"):
                    raise ValueError("This job cannot resume an aborted IP; rerun it as a new job.")
                if any(jid == job_id and tid == target_id for _, _, jid, tid in self._active.values()):
                    raise ValueError("The aborted IP still has a stopping process. Try again when it has exited.")
                plan = self._plan(job_id)
                previous = self._db.execute(
                    "SELECT MAX(base_index) FROM work WHERE job_id=? AND target_id=? AND phase='discovery'",
                    (job_id, target_id)).fetchone()[0]
                # The aborted target's cursor was moved to the end. Rows with
                # base_index <= previous already exist, while future lazy work
                # was never materialized. Do not rescan completed batches.
                cursor = int(previous) + 1 if previous is not None else 0
                if target["skip_to_service"]:
                    cursor = len(plan["port_batches"])
                stopped = set(json.loads(target["stopped_protocols"]))
                cancelled_indices = set(json.loads(target["cancelled_indices"]))
                rows = self._db.execute(
                    "SELECT * FROM work WHERE job_id=? AND target_id=? AND status='cancelled'",
                    (job_id, target_id)).fetchall()
                for work in rows:
                    if work["error"].startswith(("Terminated by operator", "Protocol stopped by operator")):
                        continue
                    if work["phase"] == "discovery" and (work["base_index"] in cancelled_indices or
                            any(protocol in stopped for protocol in group_ports(json.loads(work["ports"])))):
                        continue
                    self._db.execute("UPDATE work SET status='queued',failures=0,error='' WHERE id=?", (work["id"],))
                self._db.execute(
                    "UPDATE targets SET control_state='active',status='queued',next_batch=?,error='',"
                    "service_status=CASE WHEN service_status='cancelled' THEN 'waiting' ELSE service_status END "
                    "WHERE job_id=? AND id=?", (cursor, job_id, target_id))
                if job["status"] == "complete_with_errors":
                    self._db.execute("UPDATE jobs SET status='paused',updated_at=? WHERE id=?", (now(), job_id))
            elif action == "pause":
                if target["control_state"] != "active" or target["status"] in TERMINAL_TARGETS:
                    raise ValueError("Only an active unfinished target can be paused")
                self._db.execute("UPDATE targets SET control_state='paused',status='paused' WHERE job_id=? AND id=?", (job_id, target_id))
            elif action == "abort":
                if target["status"] in TERMINAL_TARGETS:
                    raise ValueError("Target is already finished")
                self._db.execute("UPDATE targets SET control_state='aborted',discarded=?,status='aborted',"
                                 "service_status='cancelled',next_batch=?,error=? WHERE job_id=? AND id=?",
                                 (int(discard), len(self._plan(job_id)["port_batches"]),
                                  "Aborted; results discarded." if discard else "Aborted; completed findings retained.", job_id, target_id))
                if not discard:
                    self._preserve_queued_replacements(job_id, target_id)
                self._db.execute("UPDATE work SET status='cancelled' WHERE job_id=? AND target_id=? AND status='queued'", (job_id, target_id))
                for _, event, jid, tid in self._active.values():
                    if jid == job_id and tid == target_id:
                        event.set()
                self._purge_discarded_target(job_id, target_id)
            elif action == "skip_to_service":
                if not self._plan(job_id)["needs_enrichment"]:
                    raise ValueError("This scan did not request service/NSE detection")
                if target["status"] in TERMINAL_TARGETS or target["control_state"] != "active":
                    raise ValueError("Only an active unfinished target can skip to service/NSE")
                self._db.execute("UPDATE targets SET skip_to_service=1,next_batch=?,error=? WHERE job_id=? AND id=?",
                                 (len(self._plan(job_id)["port_batches"]), "Discovery skipped; NSE uses only ports found so far.",job_id,target_id))
                self._db.execute("UPDATE work SET status='cancelled' WHERE job_id=? AND target_id=? AND phase='discovery' AND status='queued'", (job_id,target_id))
                for aid, (_, event, jid, tid) in self._active.items():
                    if jid == job_id and tid == target_id:
                        row = self._db.execute("SELECT phase FROM attempts WHERE id=?", (aid,)).fetchone()
                        if row and row["phase"] == "discovery":
                            event.set()
            self._scheduler_event(job_id,target_id,"target_" + action,discard=bool(discard))
            self._refresh_target(job_id,target_id)
            self._refresh_job(job_id)
        self._wake.set()
        return self.target_detail(job_id,target_id)

    def retry_batch(self, job_id: str, target_id: int, work_id: str) -> dict:
        """Explicitly retry one cancelled/failed leaf without repeating completed work."""
        with self._lock, self._db:
            target = self._target_row(job_id, target_id)
            job = self._job_row(job_id)
            if target["control_state"] == "aborted":
                raise ValueError("Resume the aborted IP first, then retry any remaining terminated batches.")
            if target["discarded"]:
                raise ValueError("The IP's results were discarded. Rerun the whole scan instead.")
            if target["skip_to_service"]:
                raise ValueError("This IP skipped to Service/NSE. Rerun the full scan to obtain a complete discovery result.")
            if job["status"] not in ("ready", "paused", "running", "complete_with_errors"):
                raise ValueError("This job is no longer resumable. Rerun the scan as a new job instead.")
            work = self._db.execute(
                "SELECT * FROM work WHERE id=? AND job_id=? AND target_id=?",
                (work_id, job_id, target_id)).fetchone()
            if work is not None:
                if work["phase"] != "discovery" or work["status"] not in ("cancelled", "failed"):
                    raise ValueError("Only cancelled or failed discovery batches can be retried.")
                if any(self._db.execute("SELECT 1 FROM attempts WHERE id=? AND work_id=?", (aid, work_id)).fetchone()
                       for aid in self._active):
                    raise ValueError("This batch is still stopping. Retry after its process exits.")
                if set(group_ports(json.loads(work["ports"]))) & set(json.loads(target["stopped_protocols"])):
                    raise ValueError("This protocol was stopped for the IP. Rerun the scan to restore that protocol.")
                self._db.execute("UPDATE work SET status='queued',error='',failures=0 WHERE id=?", (work_id,))
                key = work["key"]
            elif work_id.startswith("D") and work_id[1:].isdigit():
                index = int(work_id[1:]) - 1
                plan = self._plan(job_id)
                if not (0 <= index < len(plan["port_batches"])):
                    raise ValueError("Unknown discovery batch")
                cancelled = set(json.loads(target["cancelled_indices"]))
                if index not in cancelled:
                    raise ValueError("This discovery batch was not terminated")
                cancelled.remove(index)
                target_batches, _ = self._target_batches(job_id, target_id, plan)
                if set(group_ports(target_batches[index])) & set(json.loads(target["stopped_protocols"])):
                    raise ValueError("This protocol was stopped for the IP. Rerun the scan to restore that protocol.")
                self._db.execute("UPDATE targets SET cancelled_indices=? WHERE job_id=? AND id=?",
                                 (_json(sorted(cancelled)), job_id, target_id))
                if index < target["next_batch"]:
                    self._new_work(job_id, target_id, work_id, index, "discovery", target_batches[index])
                key = work_id
            else:
                raise ValueError("Unknown discovery batch")
            self._db.execute("UPDATE targets SET status='queued',error='',control_state='active',"
                             "service_status=CASE WHEN service_status='blocked' THEN 'waiting' ELSE service_status END "
                             "WHERE job_id=? AND id=?", (job_id, target_id))
            if job["status"] == "complete_with_errors":
                self._db.execute("UPDATE jobs SET status='paused',updated_at=? WHERE id=?", (now(), job_id))
            self._scheduler_event(job_id, target_id, "operator_batch_retry", batch=key)
            self._refresh_target(job_id, target_id)
        self._wake.set()
        return self.target_detail(job_id, target_id)

    def rerun_batch(self, job_id: str, target_id: int, work_id: str) -> dict:
        """Replace just one completed discovery leaf, preserving old evidence.

        The previous successful attempt stays authoritative until a successful
        new attempt validates its XML. Failed replacements never erase it.
        """
        with self._lock, self._db:
            job = self._job_row(job_id)
            target = self._target_row(job_id, target_id)
            if target["control_state"] != "active" or target["discarded"]:
                raise ValueError("Resume this IP, or create a new job if its results were discarded.")
            if target["skip_to_service"] or json.loads(target["stopped_protocols"]):
                raise ValueError("This IP intentionally skipped discovery work. Rerun it as a new job.")
            work = self._db.execute("SELECT * FROM work WHERE job_id=? AND target_id=? AND id=?",
                                    (job_id, target_id, work_id)).fetchone()
            if work is None:
                return self.retry_batch(job_id, target_id, work_id)
            if work["phase"] != "discovery":
                raise ValueError("Only individual discovery batches can be rerun here.")
            if work["status"] in ("cancelled", "failed"):
                return self.retry_batch(job_id, target_id, work_id)
            if work["status"] != "complete" or work["rerun_pending"]:
                raise ValueError("Choose a completed, failed or terminated discovery batch.")
            if job["status"] not in ("running", "paused", "ready", "complete", "complete_with_errors"):
                raise ValueError("The job cannot rerun a batch in its current state.")
            if any(jid == job_id and tid == target_id for _, _, jid, tid in self._active.values()):
                raise ValueError("Wait for the IP's active process to finish before rerunning a batch.")
            if self._db.execute("SELECT 1 FROM work WHERE job_id=? AND target_id=? AND phase='service' AND status IN ('running','queued') LIMIT 1",
                                (job_id, target_id)).fetchone():
                raise ValueError("Let this IP's queued Service/NSE follow-up finish before rerunning discovery.")
            successful = self._db.execute("SELECT 1 FROM attempts WHERE work_id=? AND status='complete' AND superseded=0 LIMIT 1",
                                          (work_id,)).fetchone()
            if successful is None:
                raise ValueError("The batch has no successful attempt to replace. Retry its failed attempt instead.")
            self._db.execute("UPDATE work SET status='queued',rerun_pending=1,error='',failures=0 WHERE id=?", (work_id,))
            self._db.execute("UPDATE targets SET status='queued',rerun_warning='' WHERE job_id=? AND id=?",
                             (job_id, target_id))
            if job["status"] in ("complete", "complete_with_errors"):
                self._db.execute("UPDATE jobs SET status='paused',updated_at=? WHERE id=?", (now(), job_id))
            self._scheduler_event(job_id, target_id, "operator_batch_rerun", batch=work["key"], previous_results_retained=True)
            self._refresh_target(job_id, target_id)
        self._wake.set()
        return self.target_detail(job_id, target_id)

    def terminate_batch(self, job_id: str, target_id: int, work_id: str) -> dict:
        with self._lock, self._db:
            work = self._db.execute("SELECT * FROM work WHERE id=? AND job_id=? AND target_id=?",(work_id,job_id,target_id)).fetchone()
            if work is None and work_id.startswith("D") and work_id[1:].isdigit():
                target = self._target_row(job_id,target_id)
                index = int(work_id[1:])-1
                if index < target["next_batch"] or index >= len(self._plan(job_id)["port_batches"]):
                    raise ValueError("That discovery batch was already scheduled or is unknown")
                cancelled = set(json.loads(target["cancelled_indices"]))
                cancelled.add(index)
                self._db.execute("UPDATE targets SET cancelled_indices=? WHERE job_id=? AND id=?",(_json(sorted(cancelled)),job_id,target_id))
                self._scheduler_event(job_id,target_id,"batch_terminated",batch=work_id,queued=True)
                self._refresh_target(job_id,target_id)
                self._refresh_job(job_id)
                self._wake.set()
                return self.target_detail(job_id,target_id)
            if work is None or work["phase"] != "discovery":
                raise ValueError("Select an active or queued discovery batch")
            if work["status"] not in ("running","queued"):
                raise ValueError("Only running or queued discovery batches can be terminated")
            if work["status"] == "queued" and work["rerun_pending"]:
                self._preserve_queued_replacements(job_id, target_id, work_id)
                self._refresh_target(job_id, target_id)
                self._refresh_job(job_id)
                self._wake.set()
                return self.target_detail(job_id, target_id)
            self._db.execute("UPDATE work SET status='cancelled',error=? WHERE id=?",("Terminated by operator",work_id))
            for aid, (_, event, jid, tid) in self._active.items():
                if jid == job_id and tid == target_id:
                    current = self._db.execute("SELECT work_id FROM attempts WHERE id=?",(aid,)).fetchone()
                    if current and current[0] == work_id:
                        event.set()
            self._scheduler_event(job_id,target_id,"batch_terminated",batch=work["key"])
            self._refresh_target(job_id,target_id)
            self._refresh_job(job_id)
        self._wake.set()
        return self.target_detail(job_id,target_id)

    def stop_protocol(self, job_id: str, protocol: str = "udp", target_id: int | None = None) -> dict:
        if protocol not in ("tcp","udp"):
            raise ValueError("Protocol must be tcp or udp")
        with self._lock, self._db:
            job = self._job_row(job_id)
            if job["status"] not in ("running","paused","ready"):
                raise ValueError("Only an unfinished job can stop a protocol")
            ids = ([int(target_id)] if target_id is not None else
                   [r[0] for r in self._db.execute("SELECT id FROM targets WHERE job_id=?", (job_id,))])
            for tid in ids:
                target = self._target_row(job_id,tid)
                if target["status"] in TERMINAL_TARGETS or target["control_state"] == "aborted":
                    continue
                stopped = set(json.loads(target["stopped_protocols"]))
                stopped.add(protocol)
                self._db.execute("UPDATE targets SET stopped_protocols=? WHERE job_id=? AND id=?",(_json(sorted(stopped)),job_id,tid))
                work_rows = self._db.execute("SELECT id,ports,status FROM work WHERE job_id=? AND target_id=? AND phase='discovery' AND status IN ('queued','running')",(job_id,tid)).fetchall()
                for work in work_rows:
                    if set(group_ports(json.loads(work["ports"]))) == {protocol}:
                        if work["status"] == "queued" and work["rerun_pending"]:
                            self._preserve_queued_replacements(job_id, tid, work["id"])
                        else:
                            self._db.execute("UPDATE work SET status='cancelled',error=? WHERE id=? AND status='queued'",("Protocol stopped by operator",work["id"]))
                        if work["status"] == "running":
                            for aid, (_, event, jid, current_tid) in self._active.items():
                                if jid == job_id and current_tid == tid:
                                    current = self._db.execute("SELECT work_id FROM attempts WHERE id=?",(aid,)).fetchone()
                                    if current and current[0] == work["id"]:
                                        event.set()
                self._scheduler_event(job_id,tid,"protocol_stopped",protocol=protocol)
                self._refresh_target(job_id,tid)
            self._refresh_job(job_id)
        self._wake.set()
        return self.get_job(job_id)

    def _purge_discarded_target(self, job_id: str, target_id: int) -> None:
        target = self._target_row(job_id,target_id)
        if not target["discarded"] or any(jid==job_id and tid==target_id for _,_,jid,tid in self._active.values()):
            return
        self._db.execute("DELETE FROM attempts WHERE job_id=? AND target_id=?",(job_id,target_id))
        self._db.execute("DELETE FROM work WHERE job_id=? AND target_id=?",(job_id,target_id))
        self._db.execute("UPDATE targets SET ports_complete=0,coverage_by_protocol='{}',open_ports='[]',"
                         "service_open_ports='[]',uncertain_ports='[]',unclassified_ports='[]' WHERE job_id=? AND id=?",(job_id,target_id))
        ip_path = self.data_dir / "jobs" / job_id / "targets" / self._safe_ip(target["ip"])
        # Numeric IP is the only path component and remains pinned by the planner.
        shutil.rmtree(ip_path,ignore_errors=True)

    def _new_work(self, job_id: str, target_id: int, key: str, base_index: int,
                  phase: str, ports: list[int], parent_id: str | None = None, depth: int = 0,
                  *, hostname: str | None = None) -> sqlite3.Row:
        work_id = uuid.uuid4().hex
        self._db.execute("INSERT INTO work(id,job_id,target_id,key,base_index,phase,ports,parent_id,depth,status,created_at,hostname) VALUES(?,?,?,?,?,?,?,?,?,'queued',?,?)",
                         (work_id, job_id, target_id, key, base_index, phase, _json(ports), parent_id, depth, now(), hostname))
        return self._db.execute("SELECT * FROM work WHERE id=?", (work_id,)).fetchone()

    def _scheduler_event(self, job_id: str, target_id: int | None, kind: str, **details) -> None:
        self._db.execute("INSERT INTO scheduler_events(job_id,target_id,at,kind,details) VALUES(?,?,?,?,?)",
                         (job_id, target_id, now(), kind, _json(details)))

    def _schedule_summary(self, job_id: str, plan: dict) -> dict:
        active_counts = Counter(tid for _, _, jid, tid in self._active.values() if jid == job_id)
        current = time.time()
        stats = self._db.execute("SELECT SUM(CASE WHEN next_start_at>? THEN 1 ELSE 0 END) AS cooling,"
                                 " MIN(CASE WHEN next_start_at>? THEN next_start_at END) AS next_ready,"
                                 " MIN(current_rate) AS rate_min,MAX(current_rate) AS rate_max"
                                 " FROM targets WHERE job_id=? AND status NOT IN ('complete','failed','down','cancelled','aborted')",
                                 (current, current, job_id)).fetchone()
        events = [dict(id=r["id"], at=r["at"], target_id=r["target_id"], kind=r["kind"], details=json.loads(r["details"]))
                  for r in self._db.execute("SELECT * FROM scheduler_events WHERE job_id=? ORDER BY id DESC LIMIT 8", (job_id,))]
        return {"profile": plan["settings"].get("scan_profile", "normal"),
                "pacing_enabled": plan["settings"].get("pacing_enabled", plan["settings"].get("scan_profile") == "low_profile"),
                "pause_enabled": plan["settings"].get("pause_enabled", plan["settings"].get("scan_profile") == "low_profile"),
                "workers_by_ip": [{"ip": plan["targets"][tid]["ip"], "workers": count} for tid, count in sorted(active_counts.items())],
                "cooling_targets": int(stats["cooling"] or 0),
                "next_ready_at": stats["next_ready"],
                "rate_min": stats["rate_min"],
                "rate_max": stats["rate_max"],
                "recent_events": events}

    def _eligible_work(self, job_id: str, *, exclude: list[int] = (), include: list[int] | None = None,
                       service_allowed: bool = True) -> sqlite3.Row | None:
        """Choose queued work or a lazy initial batch from an eligible IP set."""
        parameters = [job_id]
        condition = ""
        if exclude:
            condition += " AND t.id NOT IN (" + ",".join("?" for _ in exclude) + ")"
            parameters.extend(exclude)
        if include is not None:
            if not include:
                return None
            condition += " AND t.id IN (" + ",".join("?" for _ in include) + ")"
            parameters.extend(include)
        # Always use the actual clock for persisted eligible-start deadlines.
        condition += " AND t.next_start_at<=?"
        parameters.append(time.time())
        condition += " AND t.control_state='active'"
        phase_clause = "" if service_allowed else " AND w.phase='discovery'"
        queued = self._db.execute(
            "SELECT w.* FROM work w JOIN targets t ON t.job_id=w.job_id AND t.id=w.target_id "
            "WHERE w.job_id=? AND w.status='queued' AND t.status NOT IN ('complete','failed','down','cancelled','aborted')"
            + condition + phase_clause + " ORDER BY w.created_at,w.rowid LIMIT 1", parameters).fetchone()
        plan = self._plan(job_id)
        # Bounded lazy skipping: operator-terminated protocols or future batches
        # do not create thousands of work/attempt rows and never recurse.
        while True:
            target = self._db.execute(
                "SELECT t.* FROM targets t WHERE t.job_id=? AND t.next_batch<? "
                "AND t.status NOT IN ('complete','failed','down','cancelled','aborted')"
                + condition + " ORDER BY t.next_batch,t.id LIMIT 1",
                [job_id, len(plan["port_batches"]), *parameters[1:]]).fetchone()
            if queued is not None and (target is None or self._prefer_retry):
                self._prefer_retry = False
                return queued
            if target is None:
                return queued
            index = target["next_batch"]
            target_batches, _ = self._target_batches(job_id, target["id"], plan)
            stopped = set(json.loads(target["stopped_protocols"]))
            cancelled = set(json.loads(target["cancelled_indices"]))
            while index < len(target_batches):
                protocol = next(iter(group_ports(target_batches[index])), "")
                if protocol not in stopped and index not in cancelled:
                    break
                index += 1
            if index != target["next_batch"]:
                self._db.execute("UPDATE targets SET next_batch=? WHERE job_id=? AND id=?",(index,job_id,target["id"]))
                if index >= len(plan["port_batches"]):
                    self._refresh_target(job_id,target["id"])
                    continue
            self._prefer_retry = True
            self._db.execute("UPDATE targets SET next_batch=? WHERE job_id=? AND id=?", (index+1, job_id, target["id"]))
            return self._new_work(job_id, target["id"], f"D{index + 1:06d}", index, "discovery", target_batches[index])

    def _next_work(self, job_id: str) -> sqlite3.Row | None:
        plan = self._plan(job_id)
        settings = plan["settings"]
        # Apply per-IP limits across all running jobs.
        active_ips = Counter(self._plan(jid)["targets"][tid]["ip"] for _, _, jid, tid in self._active.values())
        counts = Counter(tid for _, _, jid, tid in self._active.values() if jid == job_id)
        busy_ids = [i for i, item in enumerate(plan["targets"]) if active_ips[item["ip"]] > 0]
        # Prefer distinct IPs before giving an IP any extra worker.
        chosen = self._eligible_work(job_id, exclude=busy_ids)
        if chosen is not None:
            return chosen
        if not settings.get("allow_worker_assist", False):
            return None
        limit = max(2, int(settings.get("max_workers_per_ip", 5)))
        busy_service_ips = {
            self._plan(jid)["targets"][tid]["ip"]
            for aid, (_, _, jid, tid) in self._active.items()
            if self._db.execute("SELECT 1 FROM attempts WHERE id=? AND phase='service'", (aid,)).fetchone()
        }
        # A stricter cap from another running job targeting the same IP wins.
        limits = {}
        for row in self._db.execute("SELECT id FROM jobs WHERE status IN ('running','pausing')"):
            other_plan = self._plan(row["id"])
            policy = other_plan["settings"]
            other_limit = (max(2, int(policy.get("max_workers_per_ip", 5)))
                           if policy.get("allow_worker_assist", False)
                           else 1)
            for item in other_plan["targets"]:
                ip = item["ip"]
                limits[ip] = min(limits.get(ip, other_limit), other_limit)
        # Extra workers are discovery-only. Prefer the least-busy eligible IP.
        for worker_count in range(1, limit):
            ids = [tid for tid, item in enumerate(plan["targets"])
                   if active_ips[item["ip"]] == worker_count and worker_count < limits.get(item["ip"], limit)
                   and item["ip"] not in busy_service_ips]
            result = self._eligible_work(job_id, include=ids, service_allowed=False)
            if result is not None:
                return result
        return None

    def _pace_after_result(self, work: sqlite3.Row, status: str, kind: str) -> None:
        """Persist cooldowns and adaptive changes. Never infer overload from silence alone."""
        plan = self._plan(work["job_id"])
        settings = plan["settings"]
        pacing_enabled = settings.get("pacing_enabled", settings.get("scan_profile") == "low_profile")
        pause_enabled = settings.get("pause_enabled", settings.get("scan_profile") == "low_profile")
        if not pacing_enabled and not pause_enabled:
            return
        target = self._target_row(work["job_id"], work["target_id"])
        cap = float(settings.get("discovery_rate", 20))
        rate = float(target["current_rate"] or cap)
        consecutive = int(target["health_failures"])
        stable = int(target["stable_successes"])
        if pacing_enabled and work["phase"] == "discovery" and settings.get("adaptive_throttling", False):
            if status == "complete":
                consecutive = 0
                stable += 1
                if stable >= 3 and rate < cap:
                    earlier = rate
                    rate = min(cap, round(rate * 1.25, 4))
                    stable = 0
                    self._scheduler_event(work["job_id"], work["target_id"], "rate_increased", from_rate=earlier, to_rate=rate, reason="Three successful discovery batches")
            elif status == "timeout" or (status == "failed" and kind in ("runtime", "network", "transient")):
                consecutive += 1
                stable = 0
                if consecutive >= 2:
                    earlier = rate
                    rate = max(1., round(rate / 2., 4))
                    consecutive = 0
                    if rate < earlier:
                        self._scheduler_event(work["job_id"], work["target_id"], "rate_reduced", from_rate=earlier, to_rate=rate, reason="Repeated discovery timeouts/failures")
        if status not in ("complete", "timeout", "failed") or kind in ("config", "privilege", "not_found", "host_down"):
            self._db.execute("UPDATE targets SET current_rate=?,health_failures=?,stable_successes=? WHERE job_id=? AND id=?",
                             (rate, consecutive, stable, work["job_id"], work["target_id"]))
            return
        minimum, maximum = float(settings.get("pause_min", 2)), float(settings.get("pause_max", 6))
        delay = random.uniform(minimum, maximum) if pause_enabled else 0.
        if pause_enabled and status == "timeout" and rate < cap:
            delay += min(60., 2 * maximum)
        next_ready = time.time() + delay
        self._db.execute("UPDATE targets SET current_rate=?,health_failures=?,stable_successes=?,next_start_at=MAX(next_start_at,?) WHERE job_id=? AND id=?",
                         (rate, consecutive, stable, next_ready, work["job_id"], work["target_id"]))
        if delay > 0:
            self._scheduler_event(work["job_id"], work["target_id"], "batch_pause", delay_seconds=round(delay,3), next_ready_at=next_ready, reason="Paced batch scheduling")

    def _dispatch(self, row: sqlite3.Row) -> None:
        plan, target = self._plan(row["job_id"]), self._target_row(row["job_id"], row["target_id"])
        number = row["attempt_count"] + 1
        attempt_id, timestamp = uuid.uuid4().hex, now()
        output_dir = self.data_dir / "jobs" / row["job_id"] / "targets" / self._safe_ip(target["ip"]) / ("services" if row["phase"] == "service" else "discovery") / f"{row['key']}-a{number}-{attempt_id[:8]}"
        output_dir.mkdir(parents=True, exist_ok=False)
        args = (with_hostname_args(plan["enrichment_args"], row["hostname"])
                if row["phase"] == "service" else plan["discovery_args"])
        ports = json.loads(row["ports"])
        args = scan_args_for_ports(args, ports)
        pacing_enabled = plan["settings"].get("pacing_enabled", plan["settings"].get("scan_profile") == "low_profile")
        rate = float(target["current_rate"] or plan["settings"].get("discovery_rate", 20)) if pacing_enabled else None
        if rate is not None:
            # Also cap the small port re-scan preceding service/NSE enrichment.
            # This does not cap version probes or NSE script traffic.
            args = apply_rate_limit(args, rate)
        deadline = (paced_deadline(plan["settings"]["timeout_seconds"], len(ports), rate, row["phase"])
                    if rate is not None else float(plan["settings"]["timeout_seconds"]))
        argv = [self.nmap_binary, *args]
        if ":" in target["ip"] and "-6" not in argv:
            argv.append("-6")
        argv += ["-p", format_scan_ports(ports), "-oA", str(output_dir / "scan"), target["ip"]]
        observation = self._db.execute("SELECT id FROM source_observations WHERE job_id=? AND status='complete' ORDER BY rowid DESC LIMIT 1", (row["job_id"],)).fetchone()
        self._db.execute("UPDATE work SET status='running',attempt_count=? WHERE id=?", (number, row["id"]))
        self._db.execute("INSERT INTO attempts(id,work_id,job_id,target_id,number,phase,command,argv,started_at,status,output_dir,console_file,raw_file,source_observation_id,hostname,effective_rate,deadline_seconds) VALUES(?,?,?,?,?,?,?,?,?,'running',?,?,?,?,?,?,?)",
                         (attempt_id, row["id"], row["job_id"], row["target_id"], number, row["phase"], shlex.join(argv), _json(argv), timestamp,
                          str(output_dir), str(output_dir / "console.txt"), str(output_dir / "console.raw"), observation[0] if observation else None, row["hostname"],
                          rate, deadline))
        self._db.execute("UPDATE targets SET status=?,service_status=CASE WHEN ?='service' THEN 'running' ELSE service_status END WHERE job_id=? AND id=?",
                         ("service" if row["phase"] == "service" else "running", row["phase"], row["job_id"], row["target_id"]))
        event = threading.Event()
        thread = threading.Thread(target=self._execute, args=(dict(row), attempt_id, argv, output_dir, event, deadline), name="nnapper-" + attempt_id[:8], daemon=True)
        self._active[attempt_id] = (thread, event, row["job_id"], row["target_id"])
        assigned = sum(1 for _, _, jid, tid in self._active.values() if jid == row["job_id"] and tid == row["target_id"])
        self._scheduler_event(row["job_id"], row["target_id"], "worker_assigned", attempt_id=attempt_id,
                              batch=row["key"], phase=row["phase"], workers_on_ip=assigned,
                              rate=rate, deadline_seconds=round(deadline, 2))
        self._db.commit()
        thread.start()

    def _schedule(self) -> None:
        while not self._closing:
            try:
                with self._lock:
                    jobs = [row[0] for row in self._db.execute(
                        "SELECT id FROM jobs WHERE status='running' ORDER BY created_at,id")]
                    for job_id in jobs:
                        self._queue_due_source(job_id)
                    global_limit = self.runner_settings()["global_workers"]
                    while not self._closing and jobs and len(self._active) < global_limit:
                        if self._last_dispatched_job in jobs:
                            pivot = (jobs.index(self._last_dispatched_job) + 1) % len(jobs)
                            rotated = jobs[pivot:] + jobs[:pivot]
                        else:
                            rotated = jobs
                        dispatched = False
                        for job_id in rotated:
                            if job_id in self._source_gate:
                                continue
                            per_job = max(1, min(64, int(self._plan(job_id)["settings"]["concurrency"])))
                            active_job = sum(jid == job_id for _, _, jid, _ in self._active.values())
                            if active_job >= per_job:
                                continue
                            work = self._next_work(job_id)
                            if work is None:
                                self._refresh_job(job_id)
                                continue
                            self._dispatch(work)
                            self._last_dispatched_job = job_id
                            dispatched = True
                            break
                        if not dispatched:
                            break
                    for paused in self._db.execute("SELECT id FROM jobs WHERE status='pausing'").fetchall():
                        if any(jid == paused["id"] for _, _, jid, _ in self._active.values()):
                            self._queue_due_source(paused["id"])
                    self._db.commit()
            except Exception as exc:
                # Surface scheduler failure instead of leaving a job apparently running forever.
                with self._lock, self._db:
                    failed = [r[0] for r in self._db.execute("SELECT id FROM jobs WHERE status='running'")]
                    self._db.execute("UPDATE jobs SET status='failed',error=?,updated_at=? WHERE status='running'",
                                     ("Scheduler error: " + str(exc), now()))
                    for _, event, _, _ in self._active.values():
                        event.set()
                    for job_id in failed:
                        self._refresh_job(job_id)
            self._wake.wait(0.08)
            self._wake.clear()

    def _execute(self, work: dict, attempt_id: str, argv: list[str], output_dir: Path, event: threading.Event,
                 timeout: float) -> None:
        try:
            with self._lock:
                job = self._job_row(work["job_id"])
                demo = bool(job["demo"])
            result = self.runner(argv, output_dir, event, timeout, demo=demo)
        except Exception as exc:
            result = {"status": "failed", "returncode": None, "error": str(exc), "error_kind": "runtime"}
        with self._lock:
            try:
                with self._db:
                    self._finish(work, attempt_id, result)
            except Exception as exc:
                with self._db:
                    self._db.execute("UPDATE attempts SET status='failed',ended_at=?,error=? WHERE id=?", (now(), "Result processing failed: " + str(exc), attempt_id))
                    self._db.execute("UPDATE work SET status='failed',error=? WHERE id=?", (str(exc), work["id"]))
                    self._db.execute("UPDATE jobs SET status='failed',updated_at=?,error=? WHERE id=?", (now(), "Result processing failed: " + str(exc), work["job_id"]))
            finally:
                self._active.pop(attempt_id, None)
                self._purge_discarded_target(work["job_id"],work["target_id"])
                self._refresh_job(work["job_id"])
                self._db.commit()
        self._wake.set()

    def _finish(self, original: dict, attempt_id: str, result: dict) -> None:
        work = self._db.execute("SELECT * FROM work WHERE id=?", (original["id"],)).fetchone()
        job_id, target_id = work["job_id"], work["target_id"]
        plan, job = self._plan(job_id), self._job_row(job_id)
        status = result.get("status", "failed")
        error, kind = str(result.get("error") or ""), str(result.get("error_kind") or "runtime")
        target_control = self._target_row(job_id,target_id)
        if work["status"] == "cancelled" or target_control["control_state"] == "aborted" or (work["phase"] == "discovery" and (target_control["skip_to_service"] or set(group_ports(json.loads(work["ports"]))) & set(json.loads(target_control["stopped_protocols"])))):
            status, kind, error = "cancelled", "operator", "Stopped by operator; previous successful results retained unless discarded."
        if status == "complete" and result.get("host_up") is False:
            status, kind, error = "failed", "host_down", "Host discovery reported the target down; ports were not scanned."
        if self._closing:
            status, error = "interrupted", "Nnapper shut down; resume this job to retry the interrupted work."
        elif job["status"] in ("cancelling", "cancelled", "failed") and status != "complete":
            status = "cancelled"
        self._db.execute("UPDATE attempts SET status=?,ended_at=?,returncode=?,error=?,error_kind=? WHERE id=?",
                         (status, result.get("ended_at") or now(), result.get("returncode"), error, kind, attempt_id))
        replacing = bool(work["rerun_pending"])
        if status == "interrupted":
            self._db.execute("UPDATE work SET status='queued',error=? WHERE id=?", (error, work["id"]))
            self._db.execute("UPDATE jobs SET status='paused',updated_at=? WHERE id=? AND status IN ('running','pausing','paused')", (now(), job_id))
        elif status == "complete":
            self._record_port_results(work, plan, result, replace=replacing)
            if replacing:
                self._db.execute("UPDATE attempts SET superseded=1 WHERE work_id=? AND id!=? AND status='complete'",
                                 (work["id"], attempt_id))
            self._db.execute("UPDATE work SET status='complete',error='',rerun_pending=0 WHERE id=?", (work["id"],))
            if replacing:
                self._db.execute("UPDATE targets SET rerun_warning='' WHERE job_id=? AND id=?", (job_id, target_id))
        elif replacing and status != "interrupted":
            # An unsuccessful replacement leaves the previous validated attempt
            # and its port findings untouched, even if this attempt was cancelled.
            warning = "Batch rerun did not complete; earlier successful results remain active."
            self._db.execute("UPDATE work SET status='complete',rerun_pending=0,error=? WHERE id=?",
                             (warning, work["id"]))
            self._db.execute("UPDATE targets SET rerun_warning=? WHERE job_id=? AND id=?",
                             (warning, job_id, target_id))
        elif status == "cancelled":
            self._db.execute("UPDATE work SET status='cancelled',error=? WHERE id=?", (error, work["id"]))
        elif kind in ("config", "privilege", "not_found"):
            self._db.execute("UPDATE work SET status='failed',error=? WHERE id=?", (error, work["id"]))
            self._db.execute("UPDATE targets SET status='failed',error=? WHERE job_id=? AND id=?", (error, job_id, target_id))
            self._db.execute("UPDATE jobs SET status='failed',error=?,updated_at=? WHERE id=?", (error, now(), job_id))
            self._db.execute("UPDATE work SET status='cancelled' WHERE job_id=? AND status='queued'", (job_id,))
            self._db.execute("UPDATE targets SET status='cancelled' WHERE job_id=? AND status NOT IN ('complete','failed','down')", (job_id,))
            for aid, (_, event, jid, _) in self._active.items():
                if jid == job_id and aid != attempt_id:
                    event.set()
        elif kind == "host_down":
            self._db.execute("UPDATE work SET status='failed',error=? WHERE id=?", (error, work["id"]))
            self._db.execute("UPDATE targets SET status='down',error=?,service_status='skipped' WHERE job_id=? AND id=?", (error, job_id, target_id))
            self._db.execute("UPDATE work SET status='skipped' WHERE job_id=? AND target_id=? AND status='queued'", (job_id, target_id))
            for aid, (_, event, jid, tid) in self._active.items():
                if jid == job_id and tid == target_id and aid != attempt_id:
                    event.set()
        else:
            failures = work["failures"] + 1
            ports, settings = json.loads(work["ports"]), plan["settings"]
            can_split = (work["phase"] == "discovery" and work["depth"] < int(settings["max_split_depth"])
                         and len(ports) >= 2 * int(settings["min_batch_ports"]))
            should_split = can_split and (status == "timeout" or failures > int(settings["max_retries"]))
            if should_split:
                middle = len(ports) // 2
                self._scheduler_event(job_id, target_id, "batch_split", parent=work["key"], depth=work["depth"],
                                      child_sizes=[middle, len(ports)-middle], reason=status)
                self._db.execute("UPDATE work SET status='split',failures=?,error=? WHERE id=?", (failures, error, work["id"]))
                for suffix, child in ((".1", ports[:middle]), (".2", ports[middle:])):
                    self._new_work(job_id, target_id, work["key"] + suffix, work["base_index"], "discovery", child, work["id"], work["depth"] + 1)
            elif failures <= int(settings["max_retries"]):
                self._scheduler_event(job_id, target_id, "retry_scheduled", batch=work["key"],
                                      attempt_count=work["attempt_count"], reason=status)
                self._db.execute("UPDATE work SET status='queued',failures=?,error=? WHERE id=?", (failures, error, work["id"]))
            else:
                self._db.execute("UPDATE work SET status='failed',failures=?,error=? WHERE id=?", (failures, error, work["id"]))
                if work["phase"] == "service":
                    self._db.execute("UPDATE targets SET service_status='failed',error=? WHERE job_id=? AND id=?", (error, job_id, target_id))
        self._scheduler_event(job_id, target_id, "attempt_finished", attempt_id=attempt_id,
                              batch=work["key"], status=status, phase=work["phase"])
        self._pace_after_result(work, status, kind)
        self._refresh_target(job_id, target_id)

    def _record_port_results(self, work: sqlite3.Row, plan: dict, result: dict, *, replace: bool = False) -> None:
        """Keep transport identity and UDP uncertainty separate from coverage.

        Only successful validated attempts reach here. Positive observations
        from enrichment are retained separately; closed/filtered enrichment
        can resolve an earlier ambiguous UDP observation without adding an
        open port. Failed or incomplete XML never changes these summaries.
        """
        job_id, target_id = work["job_id"], work["target_id"]
        target = self._target_row(job_id, target_id)
        requested = set(ordered_ports(json.loads(work["ports"])))

        def selected(values, udp_only=False):
            return {key for key in ordered_ports(values or []) if key in requested
                    and (not udp_only or port_parts(key)[0] == "udp")}

        opened = selected(result.get("open_ports", []))
        uncertain_result = selected(result.get("uncertain_ports", []), True)
        unresolved_result = selected(result.get("unresolved_ports", []), True)
        resolved = set()
        for record in result.get("port_states", []):
            key = port_key(record["protocol"], record["port"])
            if key in requested and record["protocol"] == "udp" and record.get("state") in ("open", "closed", "filtered", "unfiltered", "closed|filtered"):
                resolved.add(key)
        discovery_open = set(ordered_ports(json.loads(target["open_ports"])))
        service_open = set(ordered_ports(json.loads(target["service_open_ports"])))
        previous_candidates = (discovery_open | set(json.loads(target["uncertain_ports"]))
                               | set(json.loads(target["unclassified_ports"])))
        if replace and work["phase"] == "discovery":
            discovery_open -= requested
            # Superseded discovery observations must not survive in the active
            # result if the new scan reports a port closed or filtered.
            old_uncertain = set(json.loads(target["uncertain_ports"])) - requested
            old_unclassified = set(json.loads(target["unclassified_ports"])) - requested
        else:
            old_uncertain = set(json.loads(target["uncertain_ports"]))
            old_unclassified = set(json.loads(target["unclassified_ports"]))
        if work["phase"] == "discovery":
            discovery_open |= opened
        else:
            service_open |= opened
        confirmed = discovery_open | service_open
        uncertain = ((old_uncertain - resolved) | uncertain_result) - confirmed
        unclassified = ((old_unclassified - resolved - uncertain_result) | unresolved_result) - confirmed - uncertain
        coverage = self._coverage_counts(target, plan)
        increment = 0
        if work["phase"] == "discovery" and not replace:
            increment = len(requested)
            for protocol, values in group_ports(requested).items():
                coverage[protocol] = coverage.get(protocol, 0) + len(values)
        if replace and work["phase"] == "discovery":
            new_candidates = discovery_open | uncertain | unclassified
            if new_candidates != previous_candidates:
                has_service = self._db.execute("SELECT 1 FROM work WHERE job_id=? AND target_id=? AND phase='service' LIMIT 1",
                                               (job_id, target_id)).fetchone()
                if has_service:
                    self._db.execute("UPDATE targets SET service_stale=1,service_open_ports='[]' WHERE job_id=? AND id=?",
                                     (job_id, target_id))
                    self._db.execute("UPDATE attempts SET superseded=1 WHERE job_id=? AND target_id=? AND phase='service' AND status='complete'",
                                     (job_id, target_id))
                    service_open.clear()
                    confirmed = discovery_open
                    uncertain = ((old_uncertain - resolved) | uncertain_result) - confirmed
                    unclassified = ((old_unclassified - resolved - uncertain_result) | unresolved_result) - confirmed - uncertain
        self._db.execute("UPDATE targets SET ports_complete=ports_complete+?,coverage_by_protocol=?,open_ports=?,service_open_ports=?,uncertain_ports=?,unclassified_ports=? WHERE job_id=? AND id=?",
                         (increment, _json(coverage), _json(ordered_ports(discovery_open)), _json(ordered_ports(service_open)),
                          _json(ordered_ports(uncertain)), _json(ordered_ports(unclassified)), job_id, target_id))

    def _refresh_target(self, job_id: str, target_id: int) -> None:
        target, plan = self._target_row(job_id, target_id), self._plan(job_id)
        if target["control_state"] == "aborted" or target["status"] in ("down", "cancelled", "failed", "aborted"):
            return
        if target["control_state"] == "paused":
            self._db.execute("UPDATE targets SET status='paused' WHERE job_id=? AND id=?",(job_id,target_id))
            return
        counts = {r[0]: r[1] for r in self._db.execute("SELECT status,COUNT(*) FROM work WHERE job_id=? AND target_id=? AND phase='discovery' GROUP BY status", (job_id, target_id))}
        pending = target["next_batch"] < len(plan["port_batches"]) or counts.get("queued", 0) or counts.get("running", 0)
        if pending:
            state = "running" if counts.get("running", 0) else "retry" if counts.get("queued", 0) else "queued"
            self._db.execute("UPDATE targets SET status=? WHERE job_id=? AND id=?", (state, job_id, target_id))
            return
        partial_discovery = (target["ports_complete"] != len(plan["ports"]) or counts.get("failed", 0) or counts.get("cancelled", 0))
        intentional_skip = bool(target["skip_to_service"] or json.loads(target["stopped_protocols"]))
        if partial_discovery and not intentional_skip:
            self._db.execute("UPDATE targets SET status='failed',service_status='blocked',error=CASE WHEN error='' THEN 'Discovery finished with unresolved ports; service follow-up was not started.' ELSE error END WHERE job_id=? AND id=?", (job_id, target_id))
            return
        if not plan["needs_enrichment"]:
            self._db.execute("UPDATE targets SET status=?,service_status=? WHERE job_id=? AND id=?",
                             ("failed" if partial_discovery else "complete", "not_requested", job_id, target_id))
            return
        services = self._db.execute("SELECT * FROM work WHERE job_id=? AND target_id=? AND phase='service' ORDER BY key", (job_id, target_id)).fetchall()
        if not services:
            candidates = ordered_ports(json.loads(target["open_ports"]) + json.loads(target["uncertain_ports"]) + json.loads(target["unclassified_ports"]))
            if not candidates:
                self._db.execute("UPDATE targets SET status=?,service_status='skipped_no_open_ports' WHERE job_id=? AND id=?", ("failed" if partial_discovery else "complete", job_id, target_id))
                return
            for index, hostname in enumerate(self._service_context_names(plan, target_id), 1):
                self._new_work(job_id, target_id, f"S{index:06d}", len(plan["port_batches"]), "service", candidates, hostname=hostname)
            self._db.execute("UPDATE targets SET status='service',service_status='queued' WHERE job_id=? AND id=?", (job_id, target_id))
        else:
            # One context may fail while another remains queued/running. Keep
            # the IP schedulable until every hostname has reached an outcome.
            pending_service = any(service["status"] in ("queued", "running") for service in services)
            failed = [service for service in services if service["status"] != "complete"
                      and service["status"] not in ("queued", "running")]
            if pending_service:
                status = "running" if any(service["status"] == "running" for service in services) else "queued"
                self._db.execute("UPDATE targets SET status='service',service_status=? WHERE job_id=? AND id=?", (status, job_id, target_id))
            elif not failed:
                stale = bool(target["service_stale"])
                self._db.execute("UPDATE targets SET status=?,service_status=?,error=? WHERE job_id=? AND id=?",
                                 ("failed" if partial_discovery else "complete", "stale" if stale else "complete",
                                  "Service/NSE results are stale after a changed discovery batch. Rerun a new job for fresh enrichment." if stale
                                  else "Discovery intentionally incomplete; service/NSE scanned known ports only." if partial_discovery else "", job_id, target_id))
            else:
                first = failed[0]
                prefix = f"{first['hostname']}: " if first["hostname"] else ""
                self._db.execute("UPDATE targets SET status='failed',service_status='failed',error=? WHERE job_id=? AND id=?",
                                 (prefix + (first["error"] or "Service/NSE context did not complete."), job_id, target_id))

    def _refresh_job(self, job_id: str) -> None:
        job = self._job_row(job_id)
        active = any(jid == job_id for _, _, jid, _ in self._active.values())
        status = job["status"]
        if status == "pausing" and not active:
            status = "paused"
        elif status == "cancelling" and not active:
            status = "cancelled"
            self._scheduler_event(job_id, None, "cancel_complete", active_processes=0)
        elif status == "running" and not active:
            pending = self._db.execute("SELECT 1 FROM targets WHERE job_id=? AND status NOT IN ('complete','failed','down','cancelled','aborted') LIMIT 1", (job_id,)).fetchone()
            if pending is None:
                bad = self._db.execute("SELECT 1 FROM targets WHERE job_id=? AND (status!='complete' OR service_stale=1 OR rerun_warning!='') LIMIT 1", (job_id,)).fetchone()
                status = "complete_with_errors" if bad else "complete"
        self._db.execute("UPDATE jobs SET status=?,updated_at=? WHERE id=?", (status, now(), job_id))
        if not active and status in ("complete", "complete_with_errors", "cancelled", "failed"):
            event = "finish" if status in ("complete", "complete_with_errors") else "cancel" if status == "cancelled" else "failed"
            self._queue_source(job_id, event)

    def _export_snapshot(self, job_id: str, target_id: int) -> tuple[dict, list[dict]]:
        with self._lock:
            target = self._target_dict(self._target_row(job_id, target_id), self._plan(job_id))
            rows = self._db.execute("SELECT * FROM attempts WHERE job_id=? AND target_id=? ORDER BY started_at,rowid", (job_id, target_id)).fetchall()
            attempts = [self._attempt_dict(r, include_console=False) for r in rows]
            return target, attempts

    def _write_target_zip(self, archive: zipfile.ZipFile, job_id: str, target_id: int, prefix: str = "", *, write_source_history: bool = True, reports: ReportStore | None = None, open_ports_stream: Any = None, root: bool = False) -> str:
        with self._lock:
            target, attempts = self._export_snapshot(job_id, target_id)
            formats = normalize_output_formats(self._plan(job_id).get("output_formats"))
            job_status, snapshot_at = self._job_row(job_id)["status"], now()
        base = "" if root else prefix + target["export_name"] + "/"
        if root:
            archive = NamedArchive(archive, target["export_name"])
        public_path = lambda key: archive.path(ARCHIVE_PATHS[key]) if root else ARCHIVE_PATHS[key]
        manifest = {"format": "nnapper-target-v2", "snapshot_at": snapshot_at, "job_id": job_id,
                    "is_final": target["status"] in TERMINAL_TARGETS and not any(a["status"] == "running" for a in attempts),
                    "scan_complete": target["status"] == "complete", "target": target,
                    "consolidation_policy": "Successful attempts, whole scan blocks, command-start order.",
                    "xml_policy": "Original per-attempt Nmap XML files; no synthetic merged scan.",
                    "source_ip_history": public_path("sources_json"),
                    "open_ports_summary": public_path("open_ports"),
                    "output_formats": formats,
                    "scheduling": {"settings": self._plan(job_id)["settings"],
                                   "batch_stages": self._plan(job_id).get("batch_stages", []),
                                   "schedule_seed": self._plan(job_id).get("schedule_seed"),
                                   "per_ip_batching": self._plan(job_id).get("per_ip_batching"),
                                   "target_batch_seed_hex": format(target_batch_seed(self._plan(job_id), target["ip"]), "032x") if self._plan(job_id).get("per_ip_batching") else None,
                                   "recent_events": self._schedule_summary(job_id, self._plan(job_id))["recent_events"]},
                    "omitted_output_formats": [item for item in OUTPUT_FORMATS if item not in formats],
                    "originals_policy": "Selected original formats are included; all internal scan originals remain in the Nnapper data directory.",
                    "consolidated": {},
                    "attempts": [{k: v for k, v in a.items() if k not in ("console_file", "raw_file", "output_dir")} for a in attempts]}
        with self._lock:
            resolution = self._plan(job_id).get("dns_resolution")
            if resolution is not None:
                aliases = set(target["hostnames"])
                manifest["dns_resolution"] = {**resolution, "records": [record for record in resolution.get("records", [])
                                                                        if record.get("hostname") in aliases]}
        manifest_attempts = {attempt["id"]: attempt for attempt in manifest["attempts"]}
        originals = {}
        for attempt in attempts:
            directory = Path(attempt["output_dir"])
            stage = "services" if attempt["phase"] == "service" else "discovery"
            relative = "originals/" + stage + "/" + directory.name + "/"
            files = {}
            if directory.is_dir():
                for path in sorted(directory.iterdir()):
                    if path.is_file() and not path.is_symlink() and path.name in ("scan.nmap", "scan.xml", "scan.gnmap", "console.raw", "console.txt"):
                        files[path.name] = (path, relative + path.name, path.stat().st_size)
            originals[attempt["id"]] = files
            manifest_attempts[attempt["id"]]["files"] = [entry[1] for name, entry in files.items()
                                                               if self._include_original(name, formats)]

        # Stream bounded file snapshots: neither full histories nor archives need to fit in RAM.
        # Live files may still be changing; the manifest distinguishes a live export from final evidence.
        if "console" in formats:
            manifest["console"] = public_path("console")
            with open_zip_entry(archive, base + ARCHIVE_PATHS["console"]) as transcript:
                for attempt in attempts:
                    transcript.write(("[" + attempt["started_at"] + "] $ " + attempt["command"] + "\n").encode("utf-8"))
                    console = originals[attempt["id"]].get("console.txt")
                    if console:
                        self._copy_export_file(console[0], transcript, console[2])
                    transcript.write(b"\n\n")
            manifest["service_console"] = public_path("service_console")
            with open_zip_entry(archive, base + ARCHIVE_PATHS["service_console"]) as transcript:
                for attempt in attempts:
                    if attempt["phase"] != "service":
                        continue
                    transcript.write(("[" + attempt["started_at"] + "] $ " + attempt["command"] + "\n").encode("utf-8"))
                    console = originals[attempt["id"]].get("console.txt")
                    if console:
                        self._copy_export_file(console[0], transcript, console[2])
                    transcript.write(b"\n\n")

        for extension in ("nmap", "gnmap"):
            if extension not in formats:
                continue
            name = ARCHIVE_PATHS[extension]
            included = []
            missing = []
            with open_zip_entry(archive, base + name) as consolidated:
                consolidated.write(b"# Nnapper: successful scan attempts in command-start order.\n"
                                   b"# See details/manifest.json for coverage and originals/ for every attempt.\n\n")
                for attempt in attempts:
                    if attempt["status"] != "complete" or attempt.get("superseded"):
                        continue
                    original = originals[attempt["id"]].get("scan." + extension)
                    if not original:
                        missing.append(attempt["id"])
                        continue
                    path, relative, size = original
                    command_header = "[" + attempt["started_at"] + "] $ " + attempt["command"]
                    header = "".join("# " + line + "\n" for line in command_header.splitlines())
                    header += "# Original: " + relative + "\n"
                    consolidated.write(header.encode("utf-8"))
                    self._copy_export_file(path, consolidated, size)
                    consolidated.write(b"\n\n")
                    included.append(attempt["id"])
            manifest["consolidated"][archive.path(name) if root else name] = {"attempt_ids": included, "missing_original_attempt_ids": missing}

        for attempt in attempts:
            for filename, (path, relative, size) in originals[attempt["id"]].items():
                if not self._include_original(filename, formats):
                    continue
                info = zipfile.ZipInfo.from_file(path, base + relative, strict_timestamps=False)
                info.compress_type = archive.compression
                info.file_size = size
                with archive.open(info, "w", force_zip64=True) as original:
                    self._copy_export_file(path, original, size)
        if reports is not None:
            reports.add_sources(self._source_export_snapshot(job_id))
            reports.add_target(target, attempts, originals, base)
            manifest["reports"] = reports.write(archive, base, formats, target_id)
            if root:
                manifest["reports"]["files"] = [archive.path(name) for name in manifest["reports"].get("files", [])]
        open_ports_text = self._open_ports_target_text(target, snapshot_at, job_status)
        archive.writestr(base + ARCHIVE_PATHS["open_ports"], self._open_ports_header(job_id) + open_ports_text)
        if open_ports_stream is not None:
            open_ports_stream.write(open_ports_text)
        with self._lock:
            event_rows = self._db.execute("SELECT id,target_id,at,kind,details FROM scheduler_events WHERE job_id=? AND target_id=? ORDER BY id", (job_id, target_id)).fetchall()
        manifest["scheduler_events"] = [{"id": r["id"], "at": r["at"], "kind": r["kind"], "details": json.loads(r["details"])} for r in event_rows]
        with self._lock:
            plan = self._plan(job_id)
            assigned, stages = self._target_batches(job_id, target_id, plan)
        archive.writestr(base + "details/port-batches.json", json.dumps({
            "target_ip": target["ip"], "per_ip_batching": plan.get("per_ip_batching"),
            "target_batch_seed_hex": format(target_batch_seed(plan, target["ip"]), "032x") if plan.get("per_ip_batching") else None,
            "batch_stages": stages, "port_batches": assigned,
        }, ensure_ascii=False))
        archive.writestr(base + ARCHIVE_PATHS["manifest"], json.dumps(manifest, ensure_ascii=False, indent=2))
        if write_source_history:
            archive.writestr(base + ARCHIVE_PATHS["sources_json"], json.dumps(self._source_export_snapshot(job_id), ensure_ascii=False, indent=2))
        return base

    @staticmethod
    def _open_ports_header(job_id: str) -> bytes:
        return ("Nnapper - observed open ports by protocol\n"
                f"Job: {job_id}\n"
                "Source: validated successful discovery and service/NSE attempts. Failed/partial attempts are excluded.\n"
                "UDP open|filtered and unclassified aggregate results are separate from confirmed open ports.\n"
                "Each target has its own snapshot time. These are recorded observations, not a live reachability check.\n\n").encode("utf-8")

    @staticmethod
    def _open_ports_target_text(target: dict, snapshot_at: str, job_status: str) -> bytes:
        completed, total = target["ports_complete"], target["ports_total"]
        complete = total > 0 and completed >= total
        discovery = "complete" if complete else "partial" if completed else "incomplete" if target["status"] in TERMINAL_TARGETS else "pending"
        protocols = target.get("protocols", ["tcp"])
        opened = target.get("open_ports_by_protocol", {"tcp": target.get("open_ports", [])})
        uncertain = target.get("uncertain_ports_by_protocol", {})
        unclassified = target.get("unclassified_ports_by_protocol", {})
        coverage = target.get("coverage_by_protocol", {"tcp": {"complete": completed, "total": total}})
        unit = protocols[0].upper() + " ports" if len(protocols) == 1 else "protocol/port pairs"
        lines = [f"Target: {target['ip']}",
                 "FQDNs: " + (", ".join(target.get("hostnames", [])) or "none"),
                 f"Snapshot (UTC): {snapshot_at}",
                 f"Job state: {job_status}", f"Target state: {target['status']}",
                 "Protocol: " + ", ".join(p.upper() for p in protocols), f"Discovery: {discovery}",
                 f"Coverage: {completed} / {total} requested {unit} complete",
                 f"Open count: {sum(len(opened.get(p, [])) for p in protocols)}"]
        for protocol in protocols:
            ports = opened.get(protocol, [])
            pending = uncertain.get(protocol, []) or unclassified.get(protocol, [])
            counts = coverage.get(protocol, {"complete": 0, "total": 0})
            if ports:
                findings = ", ".join(map(str, ports))
            elif pending:
                findings = "none confirmed; ambiguous results remain"
            elif counts["total"] > 0 and counts["complete"] >= counts["total"]:
                findings = "none observed among the requested ports"
            else:
                findings = "none observed in completed batches yet; discovery is incomplete"
            lines += [f"{protocol.upper()} coverage: {counts['complete']} / {counts['total']}",
                      f"Open {protocol.upper()} ports: {findings}"]
            if protocol == "udp":
                lines += ["UDP open|filtered (not confirmed open): " + (", ".join(map(str, uncertain.get(protocol, []))) or "none"),
                          "UDP unclassified aggregate ports (not confirmed open): " + (", ".join(map(str, unclassified.get(protocol, []))) or "none")]
        lines += ["", ""]
        return "\n".join(lines).encode("utf-8")

    @staticmethod
    def _include_original(name: str, formats: list[str]) -> bool:
        return ("console" in formats if name in ("console.txt", "console.raw")
                else name.removeprefix("scan.") in formats)

    @staticmethod
    def _copy_export_file(path: Path, destination: Any, size: int) -> None:
        """Copy at most the size observed for this export, even if a live file grows."""
        with path.open("rb") as source:
            remaining = size
            while remaining > 0:
                chunk = source.read(min(64 * 1024, remaining))
                if not chunk:
                    break
                destination.write(chunk)
                remaining -= len(chunk)

    def export_target(self, job_id: str, target_id: int, *, progress=None) -> Path:
        target, job = self.target_detail(job_id, target_id), self.get_job(job_id)
        folder = self.data_dir / "exports" / job_id
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / (target["export_name"] + "-" + uuid.uuid4().hex[:10] + ".zip")
        enabled = any(item in job["output_formats"] for item in ("csv", "xlsx", "html"))
        try:
            if progress: progress("Preparing " + target["export_name"] + " (reports and original scans)")
            with ReportStore(job) if enabled else nullcontext() as reports:
                with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as archive:
                    self._write_target_zip(archive, job_id, int(target_id), reports=reports, root=True)
        except Exception:
            path.unlink(missing_ok=True)
            raise
        return path

    def _write_global_console_outputs(self, archive, job_id: str, formats: list[str]) -> None:
        """Chronological whole-command blocks across all targets, without mixing lines."""
        with self._lock:
            rows = self._db.execute("SELECT * FROM attempts WHERE job_id=? ORDER BY started_at,rowid",(job_id,)).fetchall()
        if "console" in formats:
            for phase, key in ((None,"console"),("service","service_console")):
                with open_zip_entry(archive, ARCHIVE_PATHS[key]) as output:
                    for row in rows:
                        if phase and row["phase"] != phase:
                            continue
                        output.write(("[" + row["started_at"] + "] $ " + row["command"] + "\n").encode("utf-8"))
                        console = Path(row["console_file"])
                        if console.is_file():
                            self._copy_export_file(console, output, console.stat().st_size)
                        output.write(b"\n\n")
        for extension in ("nmap","gnmap"):
            if extension not in formats:
                continue
            with open_zip_entry(archive, ARCHIVE_PATHS[extension]) as output:
                output.write(b"# Nnapper: complete scan blocks across all targets, ordered by command start.\n\n")
                for row in rows:
                    if row["status"] != "complete" or row["superseded"]:
                        continue
                    original = Path(row["output_dir"]) / ("scan." + extension)
                    if original.is_file():
                        output.write(("# [" + row["started_at"] + "] $ " + row["command"] + "\n").encode("utf-8"))
                        self._copy_export_file(original, output, original.stat().st_size)
                        output.write(b"\n\n")

    def export_job(self, job_id: str, *, progress=None) -> Path:
        job = self.get_job(job_id)
        folder = self.data_dir / "exports" / job_id
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / ("nnapper-" + job_id[:10] + "-" + uuid.uuid4().hex[:10] + ".zip")
        enabled = any(item in job["output_formats"] for item in ("csv", "xlsx", "html"))
        try:
            with ReportStore(job) if enabled else nullcontext() as reports:
                with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as real_archive:
                    archive = NamedArchive(real_archive,"All targets")
                    archive.writestr(ARCHIVE_PATHS["job"], json.dumps(job, ensure_ascii=False, indent=2))
                    plan = self._plan(job_id)
                    archive.writestr("details/scheduling-plan.json", json.dumps({
                        "settings": plan["settings"], "seed": plan.get("schedule_seed"),
                        "per_ip_batching": plan.get("per_ip_batching"),
                        "batch_stages": plan.get("batch_stages", []),
                        "port_batches": plan["port_batches"],
                        "port_batches_are_reference_only": bool(plan.get("per_ip_batching")),
                        "per_ip_seeds_hex": {item["ip"]: format(target_batch_seed(plan, item["ip"]), "032x")
                                             for item in plan["targets"]} if plan.get("per_ip_batching") else None,
                        "per_ip_details": "Each target ZIP has details/port-batches.json with exact assignments",
                        "selected_ports": plan["ports"]}, ensure_ascii=False, indent=2))
                    with self._lock:
                        event_rows = self._db.execute("SELECT id,target_id,at,kind,details FROM scheduler_events WHERE job_id=? ORDER BY id", (job_id,)).fetchall()
                        ids = [r[0] for r in self._db.execute("SELECT id FROM targets WHERE job_id=? ORDER BY id", (job_id,))]
                    with open_zip_entry(archive,"details/scheduler-events.jsonl") as stream:
                        for r in event_rows:
                            stream.write((_json({"id":r["id"],"target_id":r["target_id"],"at":r["at"],
                                                 "kind":r["kind"],"details":json.loads(r["details"])})+"\n").encode("utf-8"))
                    with tempfile.TemporaryFile(mode="w+b") as open_ports:
                        open_ports.write(self._open_ports_header(job_id))
                        for index, tid in enumerate(ids, 1):
                            target = self.target_detail(job_id,tid)
                            if progress: progress(f"Packaging IP {index} of {len(ids)}: {target['display_name']}")
                            with tempfile.TemporaryFile(mode="w+b") as target_file:
                                with zipfile.ZipFile(target_file,"w",zipfile.ZIP_DEFLATED,allowZip64=True) as target_zip:
                                    self._write_target_zip(target_zip,job_id,tid,reports=reports,
                                                           open_ports_stream=open_ports,root=True)
                                target_file.seek(0)
                                with open_zip_entry(archive,"targets/"+target["export_name"]+".zip") as output:
                                    while chunk := target_file.read(64*1024):
                                        output.write(chunk)
                            if reports is not None:
                                # The target workbook uses originals/ relative to its ZIP.
                                # Combined reports identify the containing IP ZIP as well.
                                for item in reports.db.execute("SELECT id,data FROM attempts WHERE target_id=?",(tid,)).fetchall():
                                    evidence = json.loads(item[1])
                                    if evidence.get("original_xml"):
                                        evidence["original_xml"] = "targets/" + target["export_name"] + ".zip!/" + evidence["original_xml"]
                                        reports.db.execute("UPDATE attempts SET data=? WHERE id=?",(_json(evidence),item[0]))
                                reports.db.commit()
                        open_ports.seek(0)
                        with open_zip_entry(archive,ARCHIVE_PATHS["open_ports"]) as stream:
                            while chunk := open_ports.read(64*1024):
                                stream.write(chunk)
                    if progress: progress("Writing job-wide reports and console history")
                    history = self._source_export_snapshot(job_id)
                    archive.writestr(ARCHIVE_PATHS["sources_json"],json.dumps(history,ensure_ascii=False,indent=2))
                    self._write_global_console_outputs(archive,job_id,job["output_formats"])
                    if reports is not None:
                        reports.add_sources(history)
                        reports.write(archive,"",job["output_formats"])
        except Exception:
            path.unlink(missing_ok=True)
            raise
        return path

    def close(self) -> None:
        with self._lock:
            if self._closing:
                return
            self._closing = True
            with self._db:
                self._db.execute("UPDATE source_observations SET status='interrupted',completed_at=? WHERE status='checking'", (now(),))
            self._source_queue.clear()
            self._source_gate.clear()
            self._source_changed.notify_all()
            workers = list(self._active.values())
            for _, event, _, _ in workers:
                event.set()
        self._wake.set()
        self._source_wake.set()
        self._scheduler.join(timeout=5)
        deadline = time.monotonic() + 10
        for thread, _, _, _ in workers:
            thread.join(timeout=max(0, deadline - time.monotonic()))
        # The checker is bounded in production. Even an injected checker that
        # outlives this join cannot touch SQLite after observing _closing.
        self._source_worker.join(timeout=min(1, max(0, deadline - time.monotonic())))
        with self._lock:
            if self._active:
                # Do not close a database still in use by a non-cooperative injected runner.
                return
            with self._db:
                self._db.execute("UPDATE jobs SET status='paused',updated_at=? WHERE status IN ('running','pausing')", (now(),))
            try:
                self._db.close()
                self._closed = True
            finally:
                self._release_data_lock()
