"""Bounded ZIP preparation for large downloads.

Prepare once in a background worker, expose explicit progress/errors, then
stream the completed archive to the browser without buffering it in memory.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import os
import secrets
import tempfile
import threading
import time


class ExportTasks:
    def __init__(self, engine, *, max_workers: int = 2, max_pending: int = 8, ttl: int = 1800):
        self.engine = engine
        self.ttl = ttl
        self.max_pending = max_pending
        self.lock = threading.RLock()
        self.tasks: dict[str, dict] = {}
        self.directory = tempfile.TemporaryDirectory(prefix=".prepared-", dir=engine.data_dir)
        self.pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="nnapper-export")

    def _prune_locked(self):
        now = time.monotonic()
        for key, task in list(self.tasks.items()):
            if task["status"] not in ("ready", "failed") or task["readers"]:
                continue
            if now - task["updated"] > self.ttl:
                if task["path"] is not None:
                    Path(task["path"]).unlink(missing_ok=True)
                del self.tasks[key]

    def prepare(self, job_id: str, target_id: int | None, filename: str) -> dict:
        with self.lock:
            self._prune_locked()
            pending = sum(t["status"] in ("queued", "preparing") for t in self.tasks.values())
            if pending >= self.max_pending:
                raise ValueError("Too many exports are being prepared. Retry after an existing export finishes.")
            task_id = secrets.token_hex(16)
            self.tasks[task_id] = {"id": task_id, "job_id": job_id, "target_id": target_id,
                                   "filename": filename, "status": "queued", "stage": "Waiting for export worker",
                                   "error": "", "path": None, "size": None, "created": time.monotonic(),
                                   "updated": time.monotonic(), "readers": 0}
            self.pool.submit(self._run, task_id)
            return self.status(task_id)

    def _run(self, task_id: str) -> None:
        with self.lock:
            task = self.tasks[task_id]
            task.update(status="preparing", stage="Preparing scan files", updated=time.monotonic())
            job_id, target_id = task["job_id"], task["target_id"]

        def progress(stage: str) -> None:
            with self.lock:
                task = self.tasks[task_id]
                task["stage"] = stage
                task["updated"] = time.monotonic()

        generated = None
        try:
            with self.engine.export_guard(job_id):
                if target_id is None:
                    generated = self.engine.export_job(job_id, progress=progress)
                else:
                    generated = self.engine.export_target(job_id, target_id, progress=progress)
                dest = Path(self.directory.name) / (task_id + ".zip")
                os.replace(generated, dest)
                generated = None
                size = dest.stat().st_size
            with self.lock:
                self.tasks[task_id].update(status="ready", stage="Ready to download",
                                           path=dest, size=size, updated=time.monotonic())
        except Exception as exc:
            with self.lock:
                self.tasks[task_id].update(status="failed", stage="Export failed", error=str(exc),
                                           updated=time.monotonic())
        finally:
            if generated is not None:
                Path(generated).unlink(missing_ok=True)

    def status(self, task_id: str) -> dict:
        with self.lock:
            self._prune_locked()
            task = self.tasks.get(task_id)
            if task is None:
                raise KeyError("Export request expired. Start the download again.")
            return {key: task[key] for key in ("id", "status", "stage", "error", "size", "filename")}

    def acquire(self, task_id: str) -> tuple[Path, str]:
        with self.lock:
            task = self.tasks.get(task_id)
            if task is None or task["status"] != "ready" or not task["path"] or not Path(task["path"]).is_file():
                raise ValueError("Export is not ready. Retry the download after preparation finishes.")
            task["readers"] += 1
            return Path(task["path"]), task["filename"]

    def release(self, task_id: str) -> None:
        with self.lock:
            task = self.tasks.get(task_id)
            if task is not None:
                task["readers"] = max(0, task["readers"] - 1)

    def close(self):
        # Finish currently preparing archives before deleting the temporary directory.
        self.pool.shutdown(wait=True, cancel_futures=True)
        self.directory.cleanup()
