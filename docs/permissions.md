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

- Reports are written to `./reports/` on the machine running the skill. That folder is git-ignored.
- Skills summarize findings in chat and don't paste full exports.
