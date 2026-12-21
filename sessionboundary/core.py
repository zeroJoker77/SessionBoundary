from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import time
import uuid
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath
from typing import Iterable

TOOL_VERSION = "2.0.0"
MAX_FILE_SIZE = 25 * 1024 * 1024
SENSITIVE_KEY_RE = re.compile(
    r"(?i)(access[_-]?token|refresh[_-]?token|id[_-]?token|session[_-]?id|authorization|password|passwd|secret|api[_-]?key|cookie)"
)
JWT_RE = re.compile(rb"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])")
EMAIL_RE = re.compile(rb"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")

@dataclass
class Finding:
    id: str
    category: str
    severity: str
    confidence: str
    title: str
    path: str
    evidence: str
    recommendation: str
    status: str = "OBSERVED"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_rel(raw: str) -> str | None:
    normalized = raw.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    p = PurePosixPath(normalized)
    if p.is_absolute() or ".." in p.parts:
        return None
    return str(p)


def collect_directory(source: Path, destination: Path) -> list[dict]:
    """Copy evidence files into a snapshot, rejecting symlinks and oversized files."""
    if not source.is_dir():
        raise ValueError(f"Evidence directory does not exist: {source}")
    destination.mkdir(parents=True, exist_ok=True)
    manifest = []
    for item in sorted(source.rglob("*")):
        if item.is_symlink() or not item.is_file():
            continue
        rel = item.relative_to(source).as_posix()
        safe = _safe_rel(rel)
        if not safe:
            continue
        try:
            size = item.stat().st_size
            if size > MAX_FILE_SIZE:
                manifest.append({"path": safe, "status": "skipped_oversize", "size": size})
                continue
            data = item.read_bytes()
        except OSError as exc:
            manifest.append({"path": safe, "status": "read_error", "error": str(exc)})
            continue
        target = destination / safe
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        try:
            target.chmod(0o600)
        except OSError:
            pass
        manifest.append({"path": safe, "status": "captured", "size": len(data), "sha256": sha256(data)})
    return manifest


def adb_capture(package: str, destination: Path, adb: str = "adb") -> list[dict]:
    """Collect app-private files through run-as; works only for debuggable/test builds."""
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+", package):
        raise ValueError("Invalid Android package name")
    def run(args: list[str], *, binary=False):
        return subprocess.run([adb, *args], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    try:
        run(["get-state"])
        listing = run(["shell", "run-as", package, "sh", "-c", "cd /data/user/0/" + package + " && find . -type f -print"])
    except FileNotFoundError as exc:
        raise RuntimeError("ADB executable not found. Install Android platform-tools and add adb to PATH.") from exc
    except subprocess.CalledProcessError as exc:
        err = exc.stderr.decode("utf-8", "replace")[-500:]
        raise RuntimeError("ADB run-as failed. The app must be installed as a debuggable build. " + err) from exc
    destination.mkdir(parents=True, exist_ok=True)
    manifest = []
    paths = listing.stdout.decode("utf-8", "replace").splitlines()
    for raw in paths:
        rel = _safe_rel(raw)
        if not rel or rel == ".":
            continue
        try:
            result = run(["exec-out", "run-as", package, "cat", "/data/user/0/" + package + "/" + rel])
            data = result.stdout
            if len(data) > MAX_FILE_SIZE:
                manifest.append({"path": rel, "status": "skipped_oversize", "size": len(data)})
                continue
            target = destination / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            target.chmod(0o600)
            manifest.append({"path": rel, "status": "captured", "size": len(data), "sha256": sha256(data)})
        except (subprocess.CalledProcessError, OSError) as exc:
            manifest.append({"path": rel, "status": "read_error", "error": str(exc)[:200]})
    return manifest


def _text_findings(path: str, data: bytes, canaries: Iterable[str]) -> list[Finding]:
    findings: list[Finding] = []
    lower_path = path.lower()
    decoded = data.decode("utf-8", "ignore")
    if any(part in lower_path for part in ("shared_prefs", "datastore", "database", "webview", "cache", "files")):
        location = "app-private persistent storage"
    else:
        location = "app evidence file"

    for canary in canaries:
        if canary and canary.encode("utf-8") in data:
            findings.append(Finding(
                id="SB-RESIDUAL-CANARY", category="residual_sensitive_data", severity="high",
                confidence="high", title="Test canary remains in captured app data", path=path,
                evidence=f"Configured canary '{canary[:4]}…' was found in {location}; value redacted.",
                recommendation="Verify whether the value is sensitive and should have been cleared at session termination. Inspect the owning record and lifecycle logic.",
            ))

    for match in JWT_RE.finditer(data):
        findings.append(Finding(
            id="SB-TOKEN-JWT", category="credential_residue", severity="medium", confidence="medium",
            title="JWT-like value remains in captured data", path=path,
            evidence=f"JWT-shaped string detected (length {len(match.group(0))}); token contents are not stored or displayed.",
            recommendation="Determine whether this is an active credential, test fixture, or stale value. Never treat format detection alone as proof of session validity.",
        ))
        break

    if SENSITIVE_KEY_RE.search(decoded):
        keys = sorted(set(m.group(0) for m in SENSITIVE_KEY_RE.finditer(decoded)))[:8]
        findings.append(Finding(
            id="SB-SENSITIVE-KEY", category="credential_residue", severity="low", confidence="low",
            title="Sensitive-data field names found", path=path,
            evidence="Sensitive field-name indicators: " + ", ".join(keys) + ". Values are not displayed.",
            recommendation="Review the associated values and confirm whether they are cleared or rendered inaccessible after logout.",
        ))
    if EMAIL_RE.search(data):
        findings.append(Finding(
            id="SB-PII-EMAIL", category="personal_data_residue", severity="low", confidence="medium",
            title="Email-like personal data remains in captured data", path=path,
            evidence="At least one email-shaped value was detected; values are redacted.",
            recommendation="Check whether this personal data is expected to persist after logout and whether it is account-specific.",
        ))
    return findings


def analyze_snapshot(snapshot_dir: Path, canaries: list[str] | None = None) -> list[Finding]:
    canaries = canaries or []
    findings: list[Finding] = []
    for item in sorted(snapshot_dir.rglob("*")):
        if not item.is_file() or item.name == "snapshot.json":
            continue
        try:
            if item.stat().st_size > MAX_FILE_SIZE:
                continue
            data = item.read_bytes()
        except OSError:
            continue
        rel = item.relative_to(snapshot_dir).as_posix()
        findings.extend(_text_findings(rel, data, canaries))
        if item.suffix.lower() in {".xml", ".json"}:
            try:
                if item.suffix.lower() == ".xml":
                    ET.fromstring(data)
                else:
                    json.loads(data.decode("utf-8"))
            except (ET.ParseError, json.JSONDecodeError, UnicodeDecodeError):
                findings.append(Finding(
                    id="SB-MALFORMED-ARTIFACT", category="evidence_integrity", severity="info", confidence="high",
                    title="Structured artifact could not be parsed", path=rel,
                    evidence="XML/JSON parsing failed; raw indicator scan was still performed.",
                    recommendation="Validate whether the file is truncated, encrypted, compressed, or uses a non-standard format.",
                ))
    return _dedupe(findings)


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen = set(); result = []
    for f in findings:
        key = (f.id, f.path, f.evidence)
        if key not in seen:
            seen.add(key); result.append(f)
    return result


def compare_snapshots(before: Path, after: Path, canaries: list[str] | None = None) -> dict:
    before_map = {p.relative_to(before).as_posix(): sha256(p.read_bytes()) for p in before.rglob("*") if p.is_file() and p.name != "snapshot.json"}
    after_map = {p.relative_to(after).as_posix(): sha256(p.read_bytes()) for p in after.rglob("*") if p.is_file() and p.name != "snapshot.json"}
    common = sorted(set(before_map) & set(after_map))
    added = sorted(set(after_map) - set(before_map))
    removed = sorted(set(before_map) - set(after_map))
    changed = sorted(p for p in common if before_map[p] != after_map[p])
    findings = analyze_snapshot(after, canaries)
    return {
        "before": str(before), "after": str(after),
        "files_before": len(before_map), "files_after": len(after_map),
        "added": added, "removed": removed, "changed": changed,
        "unchanged": sorted(p for p in common if before_map[p] == after_map[p]),
        "findings": [asdict(f) for f in findings],
        "limitations": [
            "A local artifact comparison cannot prove that a server-side session was invalidated.",
            "A detected token-shaped value is not proof that the token is still valid.",
            "A clean snapshot does not prove that no sensitive data remains in process memory, screenshots, notifications, backups, or remote services.",
            "Use controlled test accounts and verify old credentials against the authorized test API separately."
        ]
    }


def make_snapshot(source: Path | None, package: str | None, out: Path, label: str, adb: str = "adb") -> Path:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    snapshot_id = f"{stamp}-{label}-{uuid.uuid4().hex[:6]}"
    root = out / snapshot_id
    data_dir = root / "data"
    if package:
        manifest = adb_capture(package, data_dir, adb)
    elif source:
        manifest = collect_directory(source, data_dir)
    else:
        raise ValueError("Provide either --evidence-dir or --package")
    meta = {
        "tool": "SessionBoundary", "version": TOOL_VERSION, "snapshot_id": snapshot_id,
        "label": label, "package": package, "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "collection_method": "adb-run-as" if package else "evidence-directory",
        "manifest": manifest,
        "note": "Evidence may contain sensitive application data. Protect this directory and obtain authorization."
    }
    root.mkdir(parents=True, exist_ok=True)
    (root / "snapshot.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    try: (root / "snapshot.json").chmod(0o600)
    except OSError: pass
    return root


def write_report(result: dict, output: Path, fmt: str) -> Path:
    output.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "json":
        output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    elif fmt == "html":
        rows = "".join(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>".format(
                _esc(f.get("severity", "")), _esc(f.get("confidence", "")), _esc(f.get("title", "")),
                _esc(f.get("status", "")), _esc(f.get("path", ""))) for f in result.get("findings", [])
        )
        summary = "".join(f"<li>{_esc(k)}: {len(result.get(k, []))}</li>" for k in ("added", "removed", "changed", "unchanged"))
        html = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>SessionBoundary Report</title><style>body{font:15px system-ui;max-width:1100px;margin:40px auto;padding:0 20px;color:#172033}table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #ddd;padding:10px;text-align:left}code{overflow-wrap:anywhere}.note{background:#fff7df;padding:14px;border-radius:8px}h1{margin-bottom:4px}</style></head><body><h1>SessionBoundary Assessment</h1><p>Evidence-based local session residue assessment</p><h2>Snapshot comparison</h2><ul>""" + summary + """</ul><h2>Findings</h2><table><thead><tr><th>Severity</th><th>Confidence</th><th>Finding</th><th>Status</th><th>Evidence path</th></tr></thead><tbody>""" + rows + """</tbody></table><h2>Limitations</h2><div class="note"><ul>""" + "".join(f"<li>{_esc(x)}</li>" for x in result.get("limitations", [])) + """</ul></div><p>Generated by SessionBoundary. Findings require analyst validation.</p></body></html>"""
        output.write_text(html, encoding="utf-8")
    else:
        raise ValueError("Unsupported report format")
    return output


def _esc(value: str) -> str:
    return (str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;").replace("'", "&#x27;"))


def compare_accounts(account_a: Path, account_b: Path, canaries_a: list[str]) -> dict:
    """Search account B's captured evidence for account A's canaries.

    A hit is a potential cross-account exposure indicator, not confirmed proof
    that account B's user interface or API actually exposes the data.
    """
    findings = analyze_snapshot(account_b, canaries_a)
    matches = [f for f in findings if f.id == "SB-RESIDUAL-CANARY"]
    return {
        "account_a_snapshot": str(account_a),
        "account_b_snapshot": str(account_b),
        "cross_account_indicators": [asdict(f) for f in matches],
        "assessment": "POTENTIAL_CROSS_ACCOUNT_EXPOSURE" if matches else "NO_CONFIGURED_CANARY_FOUND",
        "limitation": (
            "A marker found in account B's captured evidence is an indicator, not proof of "
            "UI/API accessibility or exploitability. Validate the account context and access "
            "path manually."
        ),
    }


def init_lab(path: Path) -> None:
    """Create synthetic, non-realistic app evidence for safe local demonstration."""
    (path / "shared_prefs").mkdir(parents=True, exist_ok=True)
    (path / "databases").mkdir(parents=True, exist_ok=True)
    (path / "app_webview" / "Local Storage").mkdir(parents=True, exist_ok=True)
    (path / "shared_prefs" / "session.xml").write_text(
        '<?xml version="1.0"?><map><string name="refresh_token">LAB_ONLY_FAKE_TOKEN_7f31</string><string name="last_email">alice@example.invalid</string></map>', encoding="utf-8")
    db = sqlite3.connect(path / "databases" / "app.db")
    db.execute("CREATE TABLE IF NOT EXISTS profile (id INTEGER PRIMARY KEY, note TEXT)")
    db.execute("INSERT INTO profile(note) VALUES (?)", ("SB-LAB-CANARY-ALICE-001",))
    db.commit(); db.close()
    (path / "app_webview" / "Local Storage" / "leveldb.log").write_text(
        'account_cache=SB-LAB-CANARY-ALICE-001\n', encoding="utf-8")

