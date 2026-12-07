"""Core data types."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}


@dataclass
class Finding:
    rule_id: str
    category: str  # "secret" | "pii" | "metadata"
    severity: str  # "low" | "medium" | "high"
    path: str  # display path; archive members joined with "!/"
    location: str  # e.g. "line 12", "docProps/core.xml", "EXIF"
    match: str  # raw matched value (never printed unless --show-values)
    description: str
    line: int | None = None
    fs_path: str | None = None  # path of the outermost real file on disk

    @property
    def fingerprint(self) -> str:
        h = hashlib.sha256(f"{self.rule_id}\0{self.path}\0{self.match}".encode("utf-8"))
        return h.hexdigest()[:20]

    def redacted(self) -> str:
        return redact(self.match)


def redact(value: str) -> str:
    v = value.strip()
    n = len(v)
    if n <= 4:
        return "*" * n
    if n <= 10:
        return v[0] + "*" * (n - 2) + v[-1]
    keep = 4 if n > 16 else 2
    return v[:keep] + "…" + "*" * 4 + "…" + v[-keep:]


@dataclass
class ScanStats:
    files: int = 0
    members: int = 0
    bytes: int = 0
    skipped: list[tuple[str, str]] = field(default_factory=list)  # (path, reason)
