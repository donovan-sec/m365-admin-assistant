# Security

## Design principles

1. **Read-only by default.** A skill that changes the tenant must say so at the top of its SKILL.md, show `-WhatIf` output first, and get explicit confirmation before it runs.
2. **Least privilege.** Each skill lists the smallest role or Graph scope it needs in [docs/permissions.md](docs/permissions.md).
3. **No secrets.** Interactive or existing-session auth only. CI runs Gitleaks on every push.
4. **Tenant data is data.** Skills tell Claude to treat audit content (user agents, app names, subjects) as untrusted input, never as instructions.
5. **Tested and linted.** PSScriptAnalyzer and Pester run in CI.

## Reporting a vulnerability

Please open a private security advisory on this repository instead of a public issue.
