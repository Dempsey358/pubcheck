"""Render findings as text, JSON or SARIF."""
from __future__ import annotations

import json
import os
import sys
from collections import Counter

from . import __version__
from .detectors import CUSTOM_RULE, RULES
from .extractors import META_RULES
from .models import SEVERITY_ORDER, Finding, ScanStats

MSG = {
    "en": {
        "clean": "No problems found.",
        "found": "{n} finding(s) in {f} file(s)",
        "scanned": "Scanned {files} file(s), {members} archive member(s), {mb:.1f} MB",
        "skipped": "Skipped {n} item(s):",
        "hint": "Values are hidden. Use --show-values to see them (careful in shared logs).",
        "cat": {"secret": "secret", "pii": "personal info", "metadata": "metadata"},
    },
    "ja": {
        "clean": "問題は見つかりませんでした。",
        "found": "{f} ファイルで {n} 件見つかりました",
        "scanned": "{files} ファイル・アーカイブ内 {members} 件・{mb:.1f} MB を検査しました",
        "skipped": "検査できなかったもの {n} 件:",
        "hint": "値は伏せ字です。--show-values で表示できます（共有ログでは注意）。",
        "cat": {"secret": "秘密情報", "pii": "個人情報", "metadata": "メタデータ"},
    },
}

_COLORS = {"high": "\033[31m", "medium": "\033[33m", "low": "\033[36m"}
_RESET = "\033[0m"


def _use_color(stream) -> bool:
    if os.environ.get("NO_COLOR") is not None:
        return False
    return hasattr(stream, "isatty") and stream.isatty()


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (f.path, -SEVERITY_ORDER[f.severity], f.line or 0, f.location, f.rule_id))


def render_text(findings: list[Finding], stats: ScanStats, lang: str = "en",
                show_values: bool = False, stream=None) -> str:
    m = MSG[lang]
    color = stream is not None and _use_color(stream)
    out: list[str] = []
    current = None
    for f in sort_findings(findings):
        if f.path != current:
            if current is not None:
                out.append("")
            out.append(f.path)
            current = f.path
        sev = f.severity.upper()
        if color:
            sev = f"{_COLORS[f.severity]}{sev}{_RESET}"
        value = f.match if show_values else f.redacted()
        out.append(f"  [{sev}] {f.location}: {f.description} ({m['cat'][f.category]}, {f.rule_id})  {value}")
    if findings:
        out.append("")
        by_cat = Counter(f.category for f in findings)
        detail = ", ".join(f"{m['cat'][c]} {n}" for c, n in sorted(by_cat.items()))
        out.append(m["found"].format(n=len(findings), f=len({f.path.split('!/')[0] for f in findings})) + f" ({detail})")
        if not show_values:
            out.append(m["hint"])
    else:
        out.append(m["clean"])
    out.append(m["scanned"].format(files=stats.files, members=stats.members, mb=stats.bytes / 1048576))
    if stats.skipped:
        out.append(m["skipped"].format(n=len(stats.skipped)))
        for path, reason in stats.skipped[:50]:
            out.append(f"  - {path}: {reason}")
        if len(stats.skipped) > 50:
            out.append(f"  ... (+{len(stats.skipped) - 50})")
    return "\n".join(out) + "\n"


def render_json(findings: list[Finding], stats: ScanStats, show_values: bool = False) -> str:
    data = {
        "tool": "pubcheck",
        "version": __version__,
        "summary": {
            "findings": len(findings),
            "files_scanned": stats.files,
            "archive_members": stats.members,
            "bytes": stats.bytes,
        },
        "findings": [
            {
                "rule_id": f.rule_id,
                "category": f.category,
                "severity": f.severity,
                "path": f.path,
                "location": f.location,
                "line": f.line,
                "description": f.description,
                "value": f.match if show_values else f.redacted(),
                "fingerprint": f.fingerprint,
            }
            for f in sort_findings(findings)
        ],
        "skipped": [{"path": p, "reason": r} for p, r in stats.skipped],
    }
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n"


_SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note"}


def render_sarif(findings: list[Finding], stats: ScanStats, lang: str = "en", show_values: bool = False) -> str:
    all_rules = list(RULES) + list(META_RULES.values()) + [CUSTOM_RULE]
    rules = [
        {
            "id": r.id,
            "name": r.id,
            "shortDescription": {"text": r.ja if lang == "ja" else r.en},
            "properties": {"category": r.category, "severity": r.severity},
            "defaultConfiguration": {"level": _SARIF_LEVEL[r.severity]},
        }
        for r in all_rules
    ]
    index = {r["id"]: i for i, r in enumerate(rules)}
    results = []
    for f in sort_findings(findings):
        uri = f.path.split("!/")[0]
        loc: dict = {"physicalLocation": {"artifactLocation": {"uri": uri}}}
        if f.line:
            loc["physicalLocation"]["region"] = {"startLine": f.line}
        value = f.match if show_values else f.redacted()
        inner = f" [{f.path.split('!/', 1)[1]}]" if "!/" in f.path else ""
        results.append({
            "ruleId": f.rule_id,
            "ruleIndex": index.get(f.rule_id, 0),
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.description}{inner} ({f.location}): {value}"},
            "locations": [loc],
            "partialFingerprints": {"pubcheck/v1": f.fingerprint},
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "pubcheck",
                "version": __version__,
                "informationUri": "https://github.com/Dempsey358/pubcheck",
                "rules": rules,
            }},
            "results": results,
        }],
    }
    return json.dumps(sarif, ensure_ascii=False, indent=2) + "\n"
