# Permissions by skill

Every skill documents the smallest role or scope it needs. None of them require Global Admin.

| Skill | Changes tenant | Module | Least-privilege role / scope |
|---|---|---|---|
| `login-audit` | No | ExchangeOnlineManagement 3.x | View-Only Audit Logs (or Audit Logs) |

## Authentication

- Interactive sign-in or an existing session only.
- No client secrets, certificates or tokens are stored in this repo or written to disk by the scripts.
- For unattended use, use certificate-based app-only auth with a dedicated, scoped app registration, and keep the certificate out of the repo.

## Data handling

- Reports are written to `~/.m365-admin-skills/reports/` on the machine running the skill. It sits outside any project, so sign-in data can't be committed to whatever repo Claude is working in. On macOS and Linux the folder is `700` and each CSV is `600`.
- Values that would run as spreadsheet formulas (starting with `=`, `+`, `-`, `@`, tab or carriage return) get a leading apostrophe before they're written to CSV, because fields like user agents are attacker controlled.
- Each summary reports `Complete`, `ExpectedRecords` and `RetrievedRecords`, so a short read from the audit service is never presented as a full result.
- Skills summarize findings in chat and don't paste full exports.
