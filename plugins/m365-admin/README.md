# m365-admin

Chat-driven Microsoft 365 tenant audits for Claude, ChatGPT and other agents that support skills. Each skill wraps a tested PowerShell script (Exchange Online or Microsoft Graph), runs it with least privilege, and reports security findings in plain language.

## Skills

- `login-audit`: sign-in history for one user over up to 180 days from the Unified Audit Log, with failures by error code, top IPs, lockouts, Conditional Access blocks and legacy auth. Read-only. Needs the View-Only Audit Logs role.
- `mail-forwarding`: mailbox forwarding, forwarding inbox rules (including hidden ones) and the org controls on external forwarding. Read-only.
- `privileged-roles`: every Entra admin role holder, active and PIM eligible, groups expanded, checked against Microsoft's guidance. Read-only.
- `stale-accounts`: enabled members and guests with no successful sign in for N days. Read-only.
- `mfa-gaps`: users without MFA, phone only MFA, and admins without a phishing-resistant method. Read-only.
- `ediscovery-access`: who can search, export or purge other people's content with Purview eDiscovery. Read-only, but needs the Role Management role; see the permissions doc.

## Install

```
/plugin marketplace add donovan-sec/m365-admin-assistant
/plugin install m365-admin@donovan-sec
```

## Setup

Install PowerShell 7.4+, `ExchangeOnlineManagement` 3.x and `Microsoft.Graph.Authentication`. Sign-in is interactive; no secrets are stored. Roles, scopes and licenses per skill: https://github.com/donovan-sec/m365-admin-assistant/blob/main/docs/permissions.md

Full docs and security model: https://github.com/donovan-sec/m365-admin-assistant
