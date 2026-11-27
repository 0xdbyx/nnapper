"""Command-line entry point: local GUI, plan preview, or headless job execution."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import sys
import time
import webbrowser
import zipfile

from . import __version__
from .engine import Engine
from .exports import ARCHIVE_PATHS, OUTPUT_FORMATS, PRIMARY_EXPORT_NAMES
from .planner import ValidationError
from .runner import run
from .server import NnapperServer, enriched_plan
from .source_ip import check_source_ips


def default_data_dir() -> Path:
    if os.name == "nt":
        return Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "Nnapper"
    return Path(os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local" / "share"))) / "nnapper"


def parser():
    p = argparse.ArgumentParser(prog="nnapper", description="Nnapper — persistent Nmap batches, per-IP outputs, and a local GUI")
    p.add_argument("--version", action="version", version="Nnapper " + __version__)
    sub = p.add_subparsers(dest="action")
    serve = sub.add_parser("serve", help="Open the local browser interface")
    serve.add_argument("--port", type=int, default=8765)
    serve.add_argument("--open-browser", action="store_true")
    for obj in (serve,):
        obj.add_argument("--data-dir", type=Path, default=default_data_dir())
        obj.add_argument("--nmap", default="nmap", help="Installed Nmap executable name or absolute path")
    for name in ("plan", "run"):
        obj = sub.add_parser(name, help="Preview a plan" if name == "plan" else "Run one job from the terminal")
        obj.add_argument("--config", type=Path, help="JSON configuration file")
        obj.add_argument("--command", default="sudo nmap -sT -sCV -p-", help="One quoted Nmap command")
        obj.add_argument("--nmap", default="nmap", help="Installed Nmap executable; also used to resolve default/top ports")
        obj.add_argument("--targets-file", type=Path, help="Text list of IP addresses, ranges or FQDNs")
        obj.add_argument("--exclusions-file", type=Path, help="Text list of IP addresses, ranges or FQDNs to exclude")
        obj.add_argument("--port-mode", choices=("size", "count"), default="size")
        obj.add_argument("--port-value", type=int, default=1000)
        obj.add_argument("--batch-pattern", choices=("range", "mixed"), default=None,
                         help="Sequential or randomized port groups (default: sequential)")
        # Accept old command lines without reintroducing target grouping.
        obj.add_argument("--target-mode", help=argparse.SUPPRESS)
        obj.add_argument("--target-value", help=argparse.SUPPRESS)
        obj.add_argument("--concurrency", type=int, default=4)
        obj.add_argument("--scan-profile", choices=("normal", "low_profile"), default=None, help=argparse.SUPPRESS)
        obj.add_argument("--pace-discovery", action="store_true", dest="pacing_enabled", default=None,
                         help="Apply --discovery-rate to each Nmap port-scan process")
        obj.add_argument("--pause-between-batches", action="store_true", dest="pause_enabled", default=None,
                         help="Pause between attempts using --pause-min/--pause-max")
        obj.add_argument("--allow-worker-assist", action="store_true", default=False,
                         help="Allow multiple concurrent discovery workers on the same IP, up to --max-workers-per-ip")
        obj.add_argument("--max-workers-per-ip", type=int, default=None)
        obj.add_argument("--discovery-rate", type=float, default=20., help="Discovery probe cap per Nmap process (requires --pace-discovery)")
        obj.add_argument("--pause-min", type=float, default=2., help="Minimum pause in seconds (requires --pause-between-batches)")
        obj.add_argument("--pause-max", type=float, default=6., help="Maximum pause in seconds (requires --pause-between-batches)")
        obj.add_argument("--randomize-batches", action="store_true", default=None, help="Shuffle port-batch execution order")
        obj.add_argument("--no-randomize-batches", action="store_false", dest="randomize_batches", help=argparse.SUPPRESS)
        obj.add_argument("--smart-progression", action="store_true", default=None, help="Scan common selected ports first")
        obj.add_argument("--no-smart-progression", action="store_false", dest="smart_progression", help=argparse.SUPPRESS)
        obj.add_argument("--adaptive-throttling", action="store_true", default=None, help="Reduce/restores paced rate after sustained failures/successes")
        obj.add_argument("--no-adaptive-throttling", action="store_false", dest="adaptive_throttling", help=argparse.SUPPRESS)
        obj.add_argument("--timeout", type=float, default=120, dest="timeout_seconds",
                         help="Wall-clock deadline per Nmap attempt, including service/NSE (default: 120s)")
        obj.add_argument("--retries", type=int, default=1, dest="max_retries",
                         help="Extra same-batch attempts; eligible discovery timeouts split immediately (default: 1)")
        obj.add_argument("--min-batch-ports", type=int, default=1,
                         help="Minimum ports in each child created by recovery splitting (default: 1)")
        obj.add_argument("--max-split-depth", type=int, default=5,
                         help="Maximum split levels along one branch; 0 disables splitting (default: 5)")
        obj.add_argument("--output-formats", nargs="+", choices=OUTPUT_FORMATS,
                         default=list(OUTPUT_FORMATS),
                         help="Formats included in the output ZIP (default: all); original XML is kept internally")
        if name == "run":
            obj.add_argument("--data-dir", type=Path, default=default_data_dir())
            obj.add_argument("--print-console", action="store_true", help="Print final complete command/output blocks to stdout")
    return p


def configuration(args) -> dict:
    if args.config:
        value = json.loads(args.config.read_text(encoding="utf-8-sig"))
        if not isinstance(value, dict):
            raise ValueError("Configuration must be a JSON object")
        return value
    keys = ("command", "port_mode", "port_value", "batch_pattern", "concurrency", "scan_profile", "pacing_enabled", "pause_enabled",
            "allow_worker_assist", "max_workers_per_ip", "discovery_rate", "pause_min", "pause_max",
            "randomize_batches", "smart_progression", "adaptive_throttling",
            "timeout_seconds", "max_retries", "min_batch_ports", "max_split_depth", "output_formats")
    config = {key: getattr(args, key) for key in keys if getattr(args, key) is not None}
    if args.scan_profile is None or any(getattr(args, key) is not None for key in
        ("pacing_enabled", "pause_enabled")):
        # New CLI invocations use independent switches. An explicitly supplied
        # legacy --scan-profile retains its former defaults unless overridden.
        for key in ("pacing_enabled", "pause_enabled", "randomize_batches",
                    "smart_progression", "adaptive_throttling"):
            config.setdefault(key, False)
    for key in ("target_mode", "target_value"):
        if getattr(args, key, None) is not None:
            config[key] = getattr(args, key)
    config["targets_text"] = args.targets_file.read_text(encoding="utf-8-sig") if args.targets_file else ""
    config["exclusions_text"] = args.exclusions_file.read_text(encoding="utf-8-sig") if args.exclusions_file else ""
    return config


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    if args.action is None:
        args = parser().parse_args(["serve"])
    try:
        if args.action == "serve":
            if not 0 <= args.port <= 65535:
                raise ValueError("Port must be 0–65535")
            server = NnapperServer(args.port, args.data_dir, args.nmap)
            url = "http://127.0.0.1:" + str(server.server_address[1])
            print(f"Nnapper {__version__}\nOpen {url}\nData: {args.data_dir.expanduser().resolve()}", flush=True)
            if not server.nmap_path:
                print("Nmap was not found. Install Nmap and restart Nnapper, or specify its path with --nmap.", flush=True)
            print("Ctrl+C stops the server and preserves unfinished work for manual resume.", flush=True)
            if args.open_browser:
                webbrowser.open(url)
            try:
                server.serve_forever(poll_interval=.2)
            except KeyboardInterrupt:
                print("\nStopping Nnapper; preserving attempts…", flush=True)
            finally:
                server.server_close()
            return 0
        plan = enriched_plan(configuration(args), nmap_binary=args.nmap)
        if args.action == "plan":
            print(json.dumps(plan, indent=2, ensure_ascii=False))
            return 0
        if args.print_console and "console" not in plan["output_formats"]:
            raise ValueError("--print-console requires 'console' in --output-formats or the configuration output_formats list.")
        binary = shutil.which(args.nmap)
        if not binary:
            raise ValueError("Nmap was not found. Install Nmap or specify its path with --nmap.")
        binary = str(Path(binary).resolve())
        engine = Engine(args.data_dir, run, binary, source_checker=check_source_ips)
        try:
            job = engine.create_job(plan)
            job_id = job["id"]
            print(f"Nnapper job {job_id}", file=sys.stderr)
            for warning in plan["warnings"]:
                print("Plan: " + warning, file=sys.stderr)
            engine.start(job_id)
            last = None
            try:
                while True:
                    job = engine.get_job(job_id)
                    s = job["summary"]
                    line = (f"{job['status']}: {s['targets_complete']}/{s['targets_total']} IPs complete; "
                            f"{s['ports_complete']}/{s['ports_total']} ports covered; {s['active_processes']} processes active")
                    if job.get("source_ip", {}).get("pending"):
                        line += "; recording source IP"
                    if line != last:
                        print(line, file=sys.stderr, flush=True)
                        last = line
                    if (job["status"] in ("complete", "complete_with_errors", "failed", "cancelled")
                            and s["active_processes"] == 0 and not job.get("source_ip", {}).get("pending")):
                        break
                    time.sleep(.25)
            except KeyboardInterrupt:
                engine.pause(job_id)
                print("\nJob saved. Reopen the GUI to resume it.", file=sys.stderr)
                return 130
            archive = engine.export_job(job_id)
            print("Output: " + str(archive), file=sys.stderr)
            if args.print_console:
                # The whole-job ZIP has a chronological combined transcript at root.
                # Do not expect the older loose per-target subfolders: each target
                # now lives in a self-contained nested IP ZIP.
                with zipfile.ZipFile(archive) as z:
                    with z.open("All targets - " + PRIMARY_EXPORT_NAMES["console.txt"]) as source:
                        while chunk := source.read(64 * 1024):
                            sys.stdout.write(chunk.decode("utf-8", "replace"))
            return 0 if job["status"] == "complete" else 2
        finally:
            engine.close()
    except (ValidationError, ValueError, OSError, json.JSONDecodeError) as exc:
        print("Nnapper: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

