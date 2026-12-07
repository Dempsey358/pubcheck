"""Walk files and archives, run extractors and detectors, collect findings."""
from __future__ import annotations

import fnmatch
import os
from typing import Iterable, Iterator

from .detectors import TextScanner
from .extractors import LIMITS, META_RULES, extract
from .models import Finding, ScanStats

DEFAULT_EXCLUDES = (
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__",
    ".mypy_cache", ".pytest_cache", ".tox", ".idea", ".vscode",
)

MAX_FILE_BYTES = 200 * 1024 * 1024


class Scanner:
    def __init__(self, text_scanner: TextScanner | None = None, excludes: Iterable[str] = (),
                 lang: str = "en", use_default_excludes: bool = True):
        self.text = text_scanner or TextScanner()
        self.excludes = list(excludes) + (list(DEFAULT_EXCLUDES) if use_default_excludes else [])
        self.lang = lang
        self.stats = ScanStats()

    # ------------------------------------------------------------ paths
    def _excluded(self, rel: str) -> bool:
        rel = rel.replace("\\", "/")
        parts = rel.split("/")
        for pat in self.excludes:
            pat = pat.replace("\\", "/").rstrip("/")
            if fnmatch.fnmatch(rel, pat) or any(fnmatch.fnmatch(p, pat) for p in parts):
                return True
        return False

    def iter_files(self, paths: Iterable[str]) -> Iterator[tuple[str, str]]:
        """Yield (fs_path, display_path)."""
        for root in paths:
            if os.path.isfile(root):
                yield root, root.replace("\\", "/")
                continue
            if not os.path.isdir(root):
                self.stats.skipped.append((root, "not found"))
                continue
            for dirpath, dirnames, filenames in os.walk(root):
                rel_dir = os.path.relpath(dirpath, root)
                rel_dir = "" if rel_dir == "." else rel_dir
                dirnames[:] = sorted(d for d in dirnames if not self._excluded(os.path.join(rel_dir, d)))
                for fn in sorted(filenames):
                    rel = os.path.join(rel_dir, fn)
                    if self._excluded(rel):
                        continue
                    fs = os.path.join(dirpath, fn)
                    if os.path.islink(fs):
                        continue
                    yield fs, fs.replace("\\", "/")

    # ------------------------------------------------------------ scanning
    def scan(self, paths: Iterable[str]) -> list[Finding]:
        findings: list[Finding] = []
        for fs, display in self.iter_files(paths):
            findings.extend(self.scan_file(fs, display))
        return findings

    def scan_file(self, fs: str, display: str) -> list[Finding]:
        try:
            size = os.path.getsize(fs)
            if size > MAX_FILE_BYTES:
                self.stats.skipped.append((display, "file too large"))
                return []
            with open(fs, "rb") as f:
                data = f.read()
        except OSError as e:
            self.stats.skipped.append((display, f"cannot read ({e.__class__.__name__})"))
            return []
        self.stats.files += 1
        self.stats.bytes += len(data)
        budget = {"members": 0, "bytes": 0}
        out: list[Finding] = []
        try:
            self._scan_blob(os.path.basename(fs), data, display, fs, 0, budget, out)
        except Exception as e:  # never let one hostile file stop the whole scan
            self.stats.skipped.append((display, f"error while scanning ({e.__class__.__name__})"))
        return out

    def scan_bytes(self, name: str, data: bytes) -> list[Finding]:
        out: list[Finding] = []
        self._scan_blob(name, data, name, None, 0, {"members": 0, "bytes": 0}, out)
        return out

    def _desc(self, rule) -> str:
        return rule.ja if self.lang == "ja" else rule.en

    def _scan_blob(self, name, data, display, fs, depth, budget, out):
        for item in extract(name, data, budget):
            kind = item[0]
            if kind == "text":
                _, loc, text = item
                for lineno, rule, value in self.text.scan_text(text):
                    where = f"line {lineno}" if not loc else f"{loc}, line {lineno}"
                    out.append(Finding(rule.id, rule.category, rule.severity, display, where, value,
                                       self._desc(rule), line=lineno if not loc else None, fs_path=fs))
            elif kind == "meta":
                _, rid, loc, value = item
                rule = META_RULES[rid]
                if rid in self.text.disabled:
                    continue
                if self.text._allowed(value):
                    continue
                out.append(Finding(rule.id, rule.category, rule.severity, display, loc, value,
                                   self._desc(rule), fs_path=fs))
            elif kind == "child":
                _, member, blob = item
                self.stats.members += 1
                child_display = f"{display}!/{member}"
                if depth + 1 >= LIMITS["depth"]:
                    self.stats.skipped.append((child_display, "archive nesting too deep"))
                    continue
                self._scan_blob(member.rsplit("/", 1)[-1], blob, child_display, fs, depth + 1, budget, out)
            elif kind == "skip":
                self.stats.skipped.append((display, item[1]))
