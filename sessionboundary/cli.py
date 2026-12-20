from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
from . import __version__
from .core import analyze_snapshot, compare_snapshots, init_lab, make_snapshot, write_report


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sessionboundary", description="Android session lifecycle and residual-data assessment")
    p.add_argument("--version", action="version", version=f"SessionBoundary {__version__}")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("capture", help="Capture app-private evidence or a supplied evidence directory")
    source = s.add_mutually_exclusive_group(required=True)
    source.add_argument("--evidence-dir", type=Path, help="Directory containing authorized app evidence")
    source.add_argument("--package", help="Android package name (debuggable build required for adb run-as)")
    s.add_argument("--label", required=True, choices=["before", "after", "checkpoint"])
    s.add_argument("--out", type=Path, default=Path("evidence"))
    s.add_argument("--adb", default="adb")

    a = sub.add_parser("analyze", help="Analyze one captured snapshot for residual indicators")
    a.add_argument("--snapshot", type=Path, required=True)
    a.add_argument("--canary", action="append", default=[], help="Known synthetic/test marker; may be supplied more than once")
    a.add_argument("--format", choices=["json", "html"], default="json")
    a.add_argument("--output", type=Path, default=Path("sessionboundary-analysis.json"))

    c = sub.add_parser("compare", help="Compare pre- and post-termination snapshots")
    c.add_argument("--before", type=Path, required=True)
    c.add_argument("--after", type=Path, required=True)
    c.add_argument("--canary", action="append", default=[])
    c.add_argument("--format", choices=["json", "html"], default="html")
    c.add_argument("--output", type=Path, default=Path("sessionboundary-report.html"))

    d = sub.add_parser("lab-init", help="Create synthetic local fixtures for a safe demo")
    d.add_argument("--out", type=Path, default=Path("lab-evidence"))
    return p


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    try:
        if args.command == "capture":
            root = make_snapshot(args.evidence_dir, args.package, args.out, args.label, args.adb)
            print(f"[+] Snapshot captured: {root}")
            print("[!] Protect evidence: it may contain sensitive app data.")
            return 0
        if args.command == "analyze":
            findings = analyze_snapshot(args.snapshot / "data" if (args.snapshot / "data").is_dir() else args.snapshot, args.canary)
            result = {"tool": "SessionBoundary", "version": __version__, "findings": [f.__dict__ for f in findings], "limitations": ["Indicator detection is heuristic; validate findings manually.", "Local evidence cannot prove server-side session invalidation."]}
            write_report(result, args.output, args.format)
            print(f"[+] {len(findings)} finding(s); report: {args.output}")
            return 0
        if args.command == "compare":
            before = args.before / "data" if (args.before / "data").is_dir() else args.before
            after = args.after / "data" if (args.after / "data").is_dir() else args.after
            result = compare_snapshots(before, after, args.canary)
            write_report(result, args.output, args.format)
            print(f"[+] Compared snapshots; {len(result['findings'])} finding(s); report: {args.output}")
            return 0
        if args.command == "lab-init":
            init_lab(args.out)
            print(f"[+] Synthetic lab evidence created: {args.out}")
            print("[!] All values are fake; this is a local parser demo, not an Android app test.")
            return 0
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"[-] {exc}", file=sys.stderr)
        return 2
    return 1

if __name__ == "__main__":
    raise SystemExit(main())
