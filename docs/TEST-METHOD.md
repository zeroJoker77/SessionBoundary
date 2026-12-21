# SessionBoundary test method

## Objective

Assess whether account-specific client-side artifacts remain accessible after an authorized session termination event. The tool supports a repeatable before/after evidence workflow; it does not independently decide whether a server session is revoked.

## Minimum test setup

- A dedicated Android emulator or test device.
- An application build and test accounts explicitly authorized for assessment.
- A debuggable build if collecting app-private data through `adb run-as`.
- A unique synthetic canary placed in a profile field or other account-specific data location.
- A written scope and evidence-retention plan.

## Procedure

1. Install the test build and sign in as test account A.
2. Populate account-specific fields with unique canary strings that do not contain real personal data.
3. Exercise normal app functions so caches, databases, WebView storage, and preferences are populated.
4. Capture a `before` snapshot.
5. Trigger exactly one termination event (explicit logout, inactivity timeout, password change, or remote sign-out). Record which event was used.
6. Without clearing app data, capture an `after` snapshot.
7. Compare snapshots and investigate changed, added, or removed artifacts.
8. Search for canaries and credential-shaped indicators. Validate whether remaining data is actually accessible to a subsequent session or local attacker within the engagement threat model.
9. If server-side revocation is in scope, use a separately captured test credential against an authorized test API and verify the server rejects it after termination. SessionBoundary's `server-check` command can perform this single-request check against a tester-supplied HTTPS test endpoint; it still cannot infer every server-side revocation path on its own.
10. Repeat independently for each termination event and, where applicable, for account B.

## Interpretation

A canary found after logout proves that the canary string remains in the collected artifact. It does not automatically prove exploitable cross-account disclosure. Establish the data classification, accessibility boundary, and whether the next authenticated account can retrieve or display it.

A JWT-shaped string is only a format indicator. It may be expired, revoked, synthetic, or unrelated. Only an authorized server-side validation can establish whether it remains accepted.

A clean diff is not proof of secure termination. Consider sources not collected by this MVP: process memory, screenshots and Recents thumbnails, notifications, clipboard, external/shared storage, OS backup, Keystore-backed secrets, and server-side session state.

## Evidence hygiene

Snapshots may contain credentials and personal information. Restrict filesystem access, encrypt evidence at rest, avoid committing evidence to Git, redact report attachments, and follow the engagement retention policy.
