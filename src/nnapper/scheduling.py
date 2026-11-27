"""Auditable worker and paced discovery scheduling helpers.

The static common-port preset prioritizes a small collection of familiar
services. This is not an authoritative Nmap frequency ranking, and neither
adds nor omits ports from the user's requested set.
"""
from __future__ import annotations

import hashlib
import math
import random
from typing import Iterable

from .ports import PortKey, port_parts

COMMON_TCP = frozenset((20, 21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
                       465, 587, 993, 995, 1433, 1521, 1723, 2049, 2375, 3000, 3306,
                       3389, 5432, 5900, 6379, 8000, 8080, 8443, 8888, 9200))
COMMON_UDP = frozenset((53, 67, 68, 69, 123, 137, 138, 161, 162, 500, 514, 520, 1194,
                       1900, 4500, 5353))


def is_common(key: PortKey) -> bool:
    protocol, number = port_parts(key)
    return number in (COMMON_TCP if protocol == "tcp" else COMMON_UDP)


def _partition_count(items: list[PortKey], count: int) -> list[list[PortKey]]:
    """Same 'remainder in final groups' rule as the planner."""
    if not items:
        return []
    count = min(count, len(items))
    base, remainder = divmod(len(items), count)
    sizes = [base] * (count - remainder) + [base + 1] * remainder
    batches, offset = [], 0
    for size in sizes:
        batches.append(items[offset:offset+size])
        offset += size
    return batches


def _partition_size(items: list[PortKey], size: int) -> list[list[PortKey]]:
    return [items[i:i+size] for i in range(0, len(items), size)]


def plan_batches(ports: list[PortKey], settings: dict, seed: int | None = None) -> tuple[list[list[PortKey]], list[str], int | None]:
    """Partition each selected protocol/port exactly once, with optional mixed batches.

    Mixed-port batching shuffles membership *before* partitioning, whereas
    randomize_batches shuffles the execution order *after* partitioning. These
    are independent controls. Stages never mix: common ports still run first.
    Store the returned seed and actual batches in the job plan; recovery and
    resume must always use that saved plan, never generate new assignments.
    """
    low = settings.get("scan_profile", "normal") == "low_profile"
    independent = "pacing_enabled" in settings or "pause_enabled" in settings
    pattern = settings.get("batch_pattern", "mixed" if low and not independent else "range")
    if pattern not in {"range", "mixed"}:
        raise ValueError("batch_pattern must be range or mixed")
    shuffle_order = settings.get("randomize_batches", False) if independent else low and settings.get("randomize_batches", True)
    prioritize = settings.get("smart_progression", False) if independent else low and settings.get("smart_progression", True)
    randomize = pattern == "mixed" or shuffle_order
    if randomize:
        if seed is None:
            seed = random.SystemRandom().getrandbits(64)
        rng = random.Random(seed)
    else:
        seed = None

    # Keep protocols in separate Nmap invocations. UDP timeouts and recovery
    # must never affect a TCP batch, even with mixed-port membership.
    if prioritize:
        categories = [("common", [p for p in ports if is_common(p)]),
                      ("remaining", [p for p in ports if not is_common(p)])]
    else:
        categories = [("remaining" if low else "standard", list(ports))]
    phases = []
    for name, values in categories:
        for protocol in ("tcp", "udp"):
            selected = [key for key in values if port_parts(key)[0] == protocol]
            if selected:
                phases.append((name, protocol, selected))
    if pattern == "mixed":
        for _, _, values in phases:
            rng.shuffle(values)

    if settings["port_mode"] == "size":
        batch_groups = [_partition_size(values, settings["port_value"]) for _, _, values in phases]
    else:
        total = min(len(ports), max(settings["port_value"], len(phases)))
        counts = [1] * len(phases)
        for _ in range(total - len(phases)):
            eligible = [i for i, (_, _, values) in enumerate(phases) if counts[i] < len(values)]
            if not eligible:
                break
            index = max(eligible, key=lambda i: (len(phases[i][2]) / counts[i] - len(phases[i][2]) / (counts[i] + 1), -i))
            counts[index] += 1
        batch_groups = [_partition_count(values, counts[i]) for i, (_, _, values) in enumerate(phases)]

    if shuffle_order:
        for group in batch_groups:
            rng.shuffle(group)
    batches: list[list[PortKey]] = []
    stages: list[str] = []
    for (name, protocol, _), group in zip(phases, batch_groups):
        batches.extend(group)
        stages.extend([name] * len(group))
    assert len(batches) == len(stages)
    assert all(len({port_parts(k)[0] for k in batch}) == 1 for batch in batches)
    assert len(ports) == sum(map(len, batches)) and set(ports) == set(x for batch in batches for x in batch)
    return batches, stages, seed


def target_batch_seed(plan: dict, ip: str) -> int | None:
    """Stable, versioned per-address seed; older shared-batch jobs return None.

    Derive instead of storing a complete port list for each IP. The base seed
    and numeric address are already immutable in a saved plan. This mapping
    must remain stable for the lifetime of jobs using per_ip_batching=v1.
    """
    if plan.get("per_ip_batching") != "v1":
        return None
    seed = plan.get("schedule_seed")
    if type(seed) is not int:
        raise ValueError("Per-IP randomized batches require a saved schedule seed")
    payload = f"nnapper-per-ip-v1:{seed}:{ip}".encode("ascii")
    return int.from_bytes(hashlib.sha256(payload).digest()[:16], "big")


def batches_for_target(plan: dict, ip: str) -> tuple[list[list[PortKey]], list[str]]:
    """Reproduce one IP's batches without changing the saved job or DNS values.

    Existing jobs without per_ip_batching retain their original shared plan.
    """
    seed = target_batch_seed(plan, ip)
    if seed is None:
        return plan["port_batches"], plan.get("batch_stages", ["standard"] * len(plan["port_batches"]))
    batches, stages, _ = plan_batches(plan["ports"], plan["settings"], seed=seed)
    if len(batches) != len(plan["port_batches"]):
        raise ValueError("Target port plan has an inconsistent batch count")
    return batches, stages


def paced_deadline(configured: float, count: int, rate: float, phase: str) -> float:
    """A conservative minimum attempt deadline; retransmissions can still be slower."""
    # The service pass still re-scans discovered ports before version detection.
    # NSE traffic itself is not covered by Nmap --max-rate.
    overhead = 600.0 if phase == "service" else 60.0
    return min(86400.0, max(float(configured), overhead + (3.0 * count / max(0.1, rate))))


def apply_rate_limit(args: Iterable[str], effective_rate: float) -> list[str]:
    """Pin a per-process discovery cap without changing NSE arguments.

    A user-specified --max-rate that is lower than the profile cap wins.
    The planner rejects --min-rate for adaptive runs, since it would conflict.
    """
    raw = list(args)
    output, i, cap = [], 0, float(effective_rate)
    while i < len(raw):
        if raw[i] == "--max-rate":
            if i+1 >= len(raw):
                raise ValueError("--max-rate requires a value")
            cap = min(cap, float(raw[i+1]))
            i += 2
        else:
            output.append(raw[i])
            i += 1
    return [*output, "--max-rate", f"{cap:.4f}".rstrip("0").rstrip(".")]
