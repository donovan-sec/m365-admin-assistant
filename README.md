# M365 Admin Skills for Claude

Run Microsoft 365 tenant audits by chatting with Claude. Type "run a login audit on jdoe@contoso.com for the last 180 days" and get a security read-out backed by PowerShell.

Built by [Donovan Farrell](https://donovan-farrell.com), a security engineer who builds and defends with AI.

## Why PowerShell under the hood

The admin portals are fine for a quick look, but they hide a lot:

- The Entra admin center sign-in view reaches back about 30 days. The Unified Audit Log keeps **180 days** on Audit (Standard), and `Search-UnifiedAuditLog` reaches all of it.
- Some data has no portal view at all, or only a slow export.
- Scripts give you repeatable, reviewable output instead of screenshots.

Each skill wraps a tested script and tells Claude how to run it, read the result, and report findings, safely.

## Install

In Claude Code:

```
/plugin marketplace add donovan-sec/m365-admin-skills
/plugin install m365-admin@donovan-sec
```

Then ask in plain language, or call a skill directly:

```
/m365-admin:login-audit jdoe@contoso.com 180
```

**Requirements:** PowerShell 7 and the modules each skill lists (for example `Install-Module ExchangeOnlineManagement -Scope CurrentUser`).

## Skills

| Skill | What it does | Changes tenant | Least privilege |
|---|---|---|---|
| [`login-audit`](plugins/m365-admin/skills/login-audit/SKILL.md) | Sign-in history for one user, up to 180 days: failures by error code, top IPs, lockouts, Conditional Access blocks, legacy auth | No | View-Only Audit Logs |

More on the way. See [docs/permissions.md](docs/permissions.md) for every skill's required roles.

## Security model

This is admin tooling, so it's built the way I'd want to see it in a security review:

- **Read-only by default.** Anything that changes the tenant has to say so, show a dry run first, and get explicit confirmation.
- **Least privilege per skill.** No skill requires Global Admin.
- **No secrets in the repo or in chat.** Interactive or existing-session auth only. Gitleaks runs on every push.
- **Prompt-injection aware.** Skills treat tenant data (user agents, app names, subjects) as untrusted input.
- **Linted and tested.** PSScriptAnalyzer and Pester run in CI, and `claude plugin validate` checks the manifests.

Details in [SECURITY.md](SECURITY.md).

## Repo layout

```
.claude-plugin/marketplace.json        Marketplace catalog
plugins/m365-admin/
  .claude-plugin/plugin.json           Plugin manifest
  skills/<skill>/SKILL.md              What Claude reads
  skills/<skill>/scripts/*.ps1         What actually runs
templates/skill-template/              Starting point for a new skill
tests/                                 Pester tests
docs/permissions.md                    Roles and scopes per skill
```

## Adding a skill

1. Copy `templates/skill-template/` to `plugins/m365-admin/skills/<name>/`.
2. Put the script in `scripts/`. Keep parsing logic in a helpers file so it can be unit tested offline.
3. Add a row to the table above and to `docs/permissions.md`.
4. Add Pester tests under `tests/`.
5. Run `claude plugin validate .` before pushing.

## License

MIT
