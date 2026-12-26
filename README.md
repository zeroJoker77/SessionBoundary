# SessionBoundary

**Android Session Lifecycle & Residual-Data Assessment Toolkit**

SessionBoundary helps mobile application security testers collect and compare authorized Android app-private evidence around logout, timeout, and account-switching events, and optionally cross-check server-side session revocation. It focuses on a practical testing gap related to [OWASP MASWE-0024](https://mas.owasp.org/MASWE-0024/): sensitive data or authenticated state remaining accessible after session termination.

> Status: research prototype. It is an evidence collection and triage helper, not an automated proof of session invalidation or a replacement for a full mobile penetration test.
> Originally built in 2020; substantially rebuilt in 2026 (v2.0.0) with cross-account checks and server-side revocation checks on top of the original capture/analyze/compare workflow (v1.0.0).

## What it does

- Capture app-private files from a supplied evidence directory.
- Capture app-private files from an installed **debuggable** Android build using `adb run-as`.
- Create timestamped, hashed snapshots with a manifest.
- Compare pre- and post-logout snapshots (added, removed, changed, unchanged files).
- Search captured artifacts for tester-provided canary markers, JWT-shaped strings, sensitive field-name indicators, and email-shaped data.
- Redact detected values: reports contain paths and indicator descriptions, not token or email values.
- Generate JSON and HTML reports.
- Provide synthetic local fixtures for repeatable tests and demonstrations (`lab-init`), no device required.
- Check a second account's evidence for a first account's seeded canary (`cross-account`).
- Optionally check a tester-supplied HTTPS test endpoint with a test token to see whether it is rejected after termination (`server-check`).
- Generate a repeatable manual test plan for logout/timeout/account-switch cases (`lifecycle-plan`).

## What's new in v2

- `cross-account`: searches one account's captured evidence for another account's seeded canary and reports a potential cross-account exposure indicator (not confirmed proof of accessibility).
- `server-check`: optionally checks a tester-provided HTTPS test endpoint using a token supplied through an environment variable. It requires HTTPS, never follows redirects, and never prints the token.
- `lifecycle-plan`: generates a repeatable manual test plan (Logout, Timeout, Account Switching) as structured JSON.
- `--version` and all v1 commands (`capture`, `analyze`, `compare`, `lab-init`) are unchanged and still fully supported.

## What it does not claim

- It does not prove that a detected JWT or token is still valid.
- It does not verify server-side logout/revocation on its own; `server-check` tests one supplied token against one tester-provided endpoint, it does not infer token validity globally or prove all server-side revocation paths.
- It does not automatically inspect arbitrary production app sandboxes on non-rooted devices. Android `run-as` normally requires a debuggable build.
- It does not currently inspect process memory, screenshots/Recents thumbnails, notifications, clipboard, hardware-backed Keystore contents, or remote backups.
- A `cross-account` hit is an indicator, not confirmed proof that the second account can actually access or display the data.
- It does not infer that every email or sensitive-looking key is a vulnerability. Findings require analyst validation.

## Requirements

- Python 3.10+
- Android Platform Tools (`adb`) only for device capture
- No third-party Python dependencies

## Install

```bash
python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e .
sessionboundary --version
```

## Recommended workflow

Use a dedicated test device/emulator, an app build you are authorized to assess, and synthetic test accounts/data. Put unique canaries in account-specific fields (for example a profile note) before beginning.

### 1. Capture before logout

```bash
sessionboundary capture --package com.example.testapp --label before --out evidence
```

### 2. Perform logout manually

Log out through the app UI. Do not clear app data or force-stop the app unless that is part of the test case; doing so can destroy the evidence.

### 3. Capture after logout

```bash
sessionboundary capture --package com.example.testapp --label after --out evidence
```

### 4. Compare and report

```bash
sessionboundary compare \
  --before evidence/BEFORE_SNAPSHOT_ID \
  --after evidence/AFTER_SNAPSHOT_ID \
  --canary 'SB-TEST-CANARY-ACCOUNT-A-001' \
  --format html --output reports/logout-assessment.html
```

The capture command prints each snapshot directory. Replace the example paths with those exact paths.

### Evidence-directory mode

For exported evidence, backups, or files collected through another authorized method:

```bash
sessionboundary capture --evidence-dir ./collected-app-data --label before --out evidence
```

### Cross-account check

After capturing evidence for account A and account B (each with its own seeded canary):

```bash
sessionboundary cross-account \
  --account-a evidence/ACCOUNT_A_SNAPSHOT_ID \
  --account-b evidence/ACCOUNT_B_SNAPSHOT_ID \
  --canary-a 'SB-A-UNIQUE-001' \
  --output reports/cross-account.json
```

### Server-side revocation check

```bash
export SB_TEST_TOKEN='test-token-value'
sessionboundary server-check --url https://test-api.example.invalid/me
```

`server-check` defaults to treating HTTP 401/403 as expected rejection. Set `--expect` to match the documented behavior of your test API. Use only a dedicated test token and endpoint you are authorized to assess.

### Lifecycle test plan

```bash
sessionboundary lifecycle-plan --output lifecycle-plan.json
```

### Synthetic demo (no device required)

```bash
sessionboundary lab-init --out ./lab-evidence
sessionboundary analyze --snapshot ./lab-evidence \
  --canary 'SB-LAB-CANARY-ALICE-001' \
  --format html --output ./lab-report.html
```

The fixture values are fake and deliberately contain canaries. This validates the parser/report pipeline only; it is not evidence that an Android app was tested. See [`examples/`](examples/) for sample output.

## Test suite

```bash
python -m unittest discover -s tests -v
```

## Evidence handling and safety

Only assess applications, devices and APIs for which you have explicit authorization. Snapshot directories may contain credentials, personal information, and application data. Store them encrypted, restrict access, redact before sharing, and delete them according to your engagement's evidence-retention policy. SessionBoundary does not upload evidence; the only network request it makes is the one explicit, tester-initiated `server-check` call to a URL you supply.

## Interpretation guide

| Observation | Meaning | Next validation |
|---|---|---|
| Canary remains in app-private storage after logout | Residual test data exists | Confirm whether it is sensitive, account-specific, and accessible to the next user/session |
| JWT-shaped value remains | Credential-shaped residue | Determine token type and test expiry/revocation only against an authorized test API |
| File changed or disappeared | Artifact changed during logout | Inspect the diff and relevant application behavior |
| Canary from account A found in account B's evidence | Potential cross-account exposure indicator | Confirm actual accessibility in account B's context before reporting as a finding |
| `server-check` returns a non-rejection status | Test token was not rejected as expected | Confirm against your documented revocation contract; do not assume compromise from one call |
| No indicators found | No configured indicators were detected | Do not treat this as proof of secure logout; expand evidence sources and manual checks |

## Roadmap

- Optional Frida-assisted in-memory canary checks for authorized test builds.
- App-switcher/Recents screenshot and notification validation workflow.
- Structured SQLite/WAL-aware inspection with explicit evidence controls.
- Test-case templates mapped to MASWE-0024 and related MASTG techniques.

## Standards

- [OWASP MASWE-0024](https://mas.owasp.org/MASWE-0024/)
- [OWASP MASTG](https://mas.owasp.org/MASTG/)
- [OWASP MASVS](https://mas.owasp.org/MASVS/)

## License

MIT. See [LICENSE](LICENSE).
