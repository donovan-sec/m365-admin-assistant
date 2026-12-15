# m365-admin

Chat-driven Microsoft 365 tenant audits for Claude. Each skill wraps a tested PowerShell script (Exchange Online or Microsoft Graph), runs it with least privilege, and reports security findings in plain language.

## Skills

- `login-audit`: sign-in history for one user over up to 180 days from the Unified Audit Log, with failures by error code, top IPs, lockouts, Conditional Access blocks and legacy auth. Read-only. Needs the View-Only Audit Logs role.

## Install

```
/plugin marketplace add donovan-sec/m365-admin-skills
/plugin install m365-admin@donovan-sec
```

## Setup

Install PowerShell 7 and `ExchangeOnlineManagement` 3.x. Sign-in is interactive; no secrets are stored.

Full docs and security model: https://github.com/donovan-sec/m365-admin-skills
