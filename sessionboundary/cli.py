from __future__ import annotations
import argparse
import os
import sys
from pathlib import Path
from . import __version__
from .core import (
    analyze_snapshot,
    compare_accounts,
    compare_snapshots,
    init_lab,
    make_snapshot,
    write_report,
)
from .server import check_session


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

    x = sub.add_parser("cross-account", help="Check account B's evidence for account A's canaries")
    x.add_argument("--account-a", type=Path, required=True, help="Account A snapshot directory (for reference in the report)")
    x.add_argument("--account-b", type=Path, required=True, help="Account B snapshot directory to search")
    x.add_argument("--canary-a", action="append", required=True, dest="canary_a", help="Canary seeded into account A; may be supplied more than once")
    x.add_argument("--output", type=Path, default=Path("sessionboundary-cross-account.json"))

    sc = sub.add_parser("server-check", help="Check a tester-supplied HTTPS test endpoint with a test token")
    sc.add_argument("--url", required=True)
    sc.add_argument("--method", choices=["GET", "POST"], default="GET")
    sc.add_argument("--token-env", default="SB_TEST_TOKEN", help="Environment variable holding the test token (default: SB_TEST_TOKEN)")
    sc.add_argument("--expect", type=int, action="append", help="HTTP status code(s) considered 'rejected as expected'; default 401,403")
    sc.add_argument("--output", type=Path, default=Path("sessionboundary-server-check.json"))

    lp = sub.add_parser("lifecycle-plan", help="Generate a repeatable manual test plan for logout/timeout/account-switch cases")
    lp.add_argument("--output", type=Path, default=Path("lifecycle-plan.json"))

    return p


def _snapshot_data_dir(path: Path) -> Path:
    return path / "data" if (path / "data").is_dir() else path


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    try:
        if args.command == "capture":
            root = make_snapshot(args.evidence_dir, args.package, args.out, args.label, args.adb)
            print(f"[+] Snapshot captured: {root}")
            print("[!] Protect evidence: it may contain sensitive app data.")
            return 0

        if args.command == "analyze":
            findings = analyze_snapshot(_snapshot_data_dir(args.snapshot), args.canary)
            result = {
                "tool": "SessionBoundary", "version": __version__,
                "findings": [f.__dict__ for f in findings],
                "limitations": [
                    "Indicator detection is heuristic; validate findings manually.",
                    "Local evidence cannot prove server-side session invalidation.",
                ],
            }
            write_report(result, args.output, args.format)
            print(f"[+] {len(findings)} finding(s); report: {args.output}")
            return 0

        if args.command == "compare":
            result = compare_snapshots(_snapshot_data_dir(args.before), _snapshot_data_dir(args.after), args.canary)
            write_report(result, args.output, args.format)
            print(f"[+] Compared snapshots; {len(result['findings'])} finding(s); report: {args.output}")
            return 0

        if args.command == "lab-init":
            init_lab(args.out)
            print(f"[+] Synthetic lab evidence created: {args.out}")
            print("[!] All values are fake; this is a local parser demo, not an Android app test.")
            return 0

        if args.command == "cross-account":
            result = compare_accounts(args.account_a, _snapshot_data_dir(args.account_b), args.canary_a)
            write_report(result, args.output, "json")
            print(f"[+] Cross-account check: {result['assessment']}; report: {args.output}")
            return 0

        if args.command == "server-check":
            token = os.getenv(args.token_env)
            if not token:
                parser().error(f"Environment variable {args.token_env} is not set")
                return 2
            result = check_session(args.url, token, args.method, args.expect)
            write_report(result, args.output, "json")
            print(f"[+] {result.get('assessment', result.get('status'))}; report: {args.output}")
            return 0

        if args.command == "lifecycle-plan":
            cases = [
                {"id": "logout", "steps": [
                    "Authenticate as test account A", "Capture baseline (before)",
                    "Logout in app", "Capture after-logout evidence",
                    "Check protected API using a test token via server-check",
                    "Record UI/API outcome",
                ]},
                {"id": "timeout", "steps": [
                    "Authenticate as test account A", "Wait for the documented idle timeout",
                    "Capture after-timeout evidence", "Check protected API via server-check",
                    "Record timeout behavior",
                ]},
                {"id": "account_switch", "steps": [
                    "Authenticate as account A and seed a unique canary A",
                    "Capture account A evidence", "Logout",
                    "Authenticate as account B", "Capture account B evidence",
                    "Run cross-account to search B's evidence for canary A",
                    "Verify any hit is actually accessible in B's context",
                ]},
            ]
            result = {
                "status": "MANUAL_TEST_PLAN", "cases": cases,
                "note": "The tool cannot safely automate app UI interactions without app-specific instrumentation.",
            }
            write_report(result, args.output, "json")
            print(f"[+] Lifecycle plan written: {args.output}")
            return 0

    except (OSError, ValueError, RuntimeError) as exc:
        print(f"[-] {exc}", file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
