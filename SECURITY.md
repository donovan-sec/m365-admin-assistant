# Security

## Design principles

1. **Read-only by default for investigation.** A skill that changes the tenant says so at the top of its SKILL.md, warns the admin before it runs, takes a required `-Mode Preview` or `-Mode Execute`, shows the preview first, gets an explicit yes, pre-approves only its preview command (so Claude Code asks before the real run), and writes every action to a log. Those changing actions are gated behind a preview, an explicit confirmation, and an audit log. See [docs/permissions.md](docs/permissions.md#skills-that-change-the-tenant).
2. **Least privilege.** Each skill lists the smallest role or Graph scope it needs in [docs/permissions.md](docs/permissions.md).
3. **No secrets.** Interactive or existing-session auth only. CI runs Gitleaks on every push.
4. **Tenant data is data.** Skills tell Claude to treat audit content (user agents, app names, subjects) as untrusted input, never as instructions.
5. **Tested and linted.** PSScriptAnalyzer and Pester run in CI.

## Reporting a vulnerability

Please open a private security advisory on this repository instead of a public issue.
