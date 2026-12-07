"""Command line interface."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .detectors import RULES, TextScanner
from .extractors import META_RULES
from .models import SEVERITY_ORDER
from .report import render_json, render_sarif, render_text
from .scanner import Scanner

CONFIG_NAME = ".pubcheck.json"

EPILOG = """\
exit codes: 0 = nothing at or above --fail-on, 1 = findings, 2 = usage or config error

examples:
  pubcheck .                         scan the current folder
  pubcheck release.zip slides.pptx   scan files and archives
  pubcheck . --format sarif > out.sarif
  pubcheck . --write-baseline .pubcheck-baseline.json
"""


def _load_json(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError(f"{path}: top level must be a JSON object")
    return data


def _read_list(path: str) -> list[str]:
    with open(path, encoding="utf-8-sig") as f:
        return [ln.strip() for ln in f if ln.strip() and not ln.lstrip().startswith("#")]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pubcheck",
        description="Find secrets, personal information and hidden metadata in files before you publish them.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("paths", nargs="*", default=["."], help="files or folders to scan (default: .)")
    p.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    p.add_argument("-o", "--output", help="write the report to this file instead of stdout")
    p.add_argument("--lang", choices=["en", "ja"], help="message language (default: from LANG, else en)")
    p.add_argument("--show-values", action="store_true", help="print matched values unmasked")
    p.add_argument("--fail-on", choices=["low", "medium", "high", "never"], default="low",
                   help="lowest severity that makes the exit code 1 (default: low)")
    p.add_argument("--min-severity", choices=["low", "medium", "high"], default="low",
                   help="hide findings below this severity")
    p.add_argument("--config", help=f"config file (default: {CONFIG_NAME} in the current folder if present)")
    p.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip matching paths (repeatable)")
    p.add_argument("--no-default-excludes", action="store_true", help="also scan .git, node_modules, etc.")
    p.add_argument("--disable", action="append", default=[], metavar="RULE", help="turn a rule off (repeatable)")
    p.add_argument("--allow", action="append", default=[], metavar="REGEX",
                   help="ignore matched values that match this regex (repeatable)")
    p.add_argument("--deny-list", metavar="FILE",
                   help="file with one term per line (e.g. your real name) to always report")
    p.add_argument("--baseline", metavar="FILE", help="ignore findings recorded in this baseline")
    p.add_argument("--write-baseline", metavar="FILE", help="record current findings as accepted and exit 0")
    p.add_argument("--list-rules", action="store_true", help="list rule ids and exit")
    p.add_argument("--version", action="version", version=f"pubcheck {__version__}")
    return p


def _detect_lang() -> str:
    for var in ("LC_ALL", "LC_MESSAGES", "LANG"):
        v = os.environ.get(var, "")
        if v:
            return "ja" if v.lower().startswith("ja") else "en"
    return "en"


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    lang = args.lang or _detect_lang()

    if args.list_rules:
        for r in list(RULES) + list(META_RULES.values()):
            print(f"{r.id:28} {r.category:9} {r.severity:7} {r.ja if lang == 'ja' else r.en}")
        return 0

    try:
        cfg: dict = {}
        cfg_path = args.config or (CONFIG_NAME if os.path.isfile(CONFIG_NAME) else None)
        if cfg_path:
            cfg = _load_json(cfg_path)
        excludes = list(cfg.get("exclude", [])) + args.exclude
        disabled = set(cfg.get("disable", [])) | set(args.disable)
        allow = list(cfg.get("allow", [])) + args.allow
        deny = list(cfg.get("deny", []))
        if args.deny_list:
            deny += _read_list(args.deny_list)
        known = {r.id for r in RULES} | set(META_RULES) | {"custom-deny"}
        unknown = sorted(disabled - known)
        if unknown:
            raise ValueError(f"unknown rule id(s): {', '.join(unknown)} (see --list-rules)")
        text = TextScanner(disabled=disabled, deny_terms=deny, allow_patterns=allow)
        baseline: set[str] = set()
        if args.baseline:
            baseline = set(_load_json(args.baseline).get("fingerprints", []))
    except (OSError, ValueError) as e:
        print(f"pubcheck: error: {e}", file=sys.stderr)
        return 2
    except Exception as e:  # e.g. bad regex in --allow
        print(f"pubcheck: error: {e.__class__.__name__}: {e}", file=sys.stderr)
        return 2

    scanner = Scanner(text, excludes=excludes, lang=lang, use_default_excludes=not args.no_default_excludes)
    # never scan the report file we are about to write
    if args.output:
        scanner.excludes.append(os.path.basename(args.output))
    findings = scanner.scan(args.paths)
    if not scanner.stats.files and all(r == "not found" for _, r in scanner.stats.skipped) and scanner.stats.skipped:
        for path, _ in scanner.stats.skipped:
            print(f"pubcheck: error: not found: {path}", file=sys.stderr)
        return 2

    if args.write_baseline:
        data = {"tool": "pubcheck", "version": __version__,
                "fingerprints": sorted({f.fingerprint for f in findings})}
        with open(args.write_baseline, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.write("\n")
        print(f"pubcheck: wrote {len(data['fingerprints'])} fingerprint(s) to {args.write_baseline}", file=sys.stderr)
        return 0

    min_sev = SEVERITY_ORDER[args.min_severity]
    findings = [f for f in findings if SEVERITY_ORDER[f.severity] >= min_sev and f.fingerprint not in baseline]

    stream = sys.stdout
    if args.format == "json":
        out = render_json(findings, scanner.stats, args.show_values)
    elif args.format == "sarif":
        out = render_sarif(findings, scanner.stats, lang, args.show_values)
    else:
        out = render_text(findings, scanner.stats, lang, args.show_values,
                          stream=None if args.output else stream)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(out)
    else:
        try:
            stream.write(out)
        except UnicodeEncodeError:
            stream.buffer.write(out.encode("utf-8"))
        stream.flush()

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on]
    return 1 if any(SEVERITY_ORDER[f.severity] >= threshold for f in findings) else 0
