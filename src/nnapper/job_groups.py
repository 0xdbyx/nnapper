"""Optional inline scan-job boundaries in the existing targets text field."""
from __future__ import annotations

import re
from .planner import ValidationError

MAX_GROUPS = 40
MAX_JOB_NAME = 80
_HEADER = re.compile(r"\[Job:\s*(.*?)\s*\]", flags=re.IGNORECASE)


def validate_name(value: object) -> str:
    if not isinstance(value, str):
        raise ValidationError("The job name must be text.")
    name = value.strip()
    if len(name) > MAX_JOB_NAME or any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        raise ValidationError(f"Job names must be at most {MAX_JOB_NAME} characters without control characters.")
    return name


def split_target_jobs(text: str) -> tuple[list[dict], bool]:
    """Return named blocks; no headers means the unchanged single-job path.

    Targets before a header belong to an unnamed first job. [Job:] creates a
    separate unnamed job. A header is never sent to Nmap as a hostname.
    """
    if not isinstance(text, str):
        raise ValidationError("Target list must be text.")
    groups: list[dict] = []
    current: dict | None = None
    explicit = False
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        match = _HEADER.fullmatch(line)
        if match:
            explicit = True
            if current is not None and not current["targets"]:
                raise ValidationError(f"Job header on line {current['line']} has no targets.")
            if len(groups) >= MAX_GROUPS:
                raise ValidationError(f"Maximum {MAX_GROUPS} jobs per scan submission.")
            current = {"name": validate_name(match.group(1)), "targets": [], "line": number}
            groups.append(current)
            continue
        if line.lower().startswith("[job:"):
            raise ValidationError(f"Target list line {number}: use [Job: Name] on its own line.")
        if not line or line.startswith("#"):
            continue
        if current is None:
            current = {"name": "", "targets": [], "line": number}
            groups.append(current)
        current["targets"].append(raw)
    if explicit:
        for group in groups:
            if not group["targets"]:
                raise ValidationError(f"Job header on line {group['line']} has no targets.")
    if len(groups) > MAX_GROUPS:
        raise ValidationError(f"Maximum {MAX_GROUPS} jobs per scan submission.")
    return groups, explicit


def flat_configuration(config: dict) -> tuple[dict, list[dict], bool]:
    if not isinstance(config, dict):
        raise ValidationError("Scan configuration must be an object.")
    groups, explicit = split_target_jobs(config.get("targets_text", ""))
    combined = dict(config)
    if explicit:
        combined["targets_text"] = "\n".join(line for group in groups for line in group["targets"])
    return combined, groups, explicit
