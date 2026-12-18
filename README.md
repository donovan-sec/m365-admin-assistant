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
/plugin marketplace add donovan-sec/m365-admin-assistant
/plugin install m365-admin@donovan-sec
```

Then ask in plain language, or call a skill directly:

```
/m365-admin:login-audit jdoe@contoso.com 180
```

**Requirements:** PowerShell 7.4+ (7.6+ with ExchangeOnlineManagement 3.10 or later) and the modules each skill lists: `ExchangeOnlineManagement` for Exchange and Purview skills, `Microsoft.Graph.Authentication` for Entra skills (for example `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser`).

## Skills

| Skill | What it does | Changes tenant | Least privilege |
|---|---|---|---|
| [`login-audit`](plugins/m365-admin/skills/login-audit/SKILL.md) | Sign-in history for one user, up to 180 days: failures by error code, top IPs, lockouts, Conditional Access blocks, legacy auth | No | View-Only Audit Logs |
| [`mail-forwarding`](plugins/m365-admin/skills/mail-forwarding/SKILL.md) | Every place forwarding hides: mailbox settings, inbox rules (including hidden ones and rules that hide what they do), and the org controls that decide whether external forwards leave | No | Global Reader, plus `Get-InboxRule` for rules |
| [`privileged-roles`](plugins/m365-admin/skills/privileged-roles/SKILL.md) | Every Entra admin role holder, active and PIM eligible, groups expanded to people, checked against Microsoft's guidance (Global Admin count, guests, disabled and synced admins) | No | Global Reader |
| [`stale-accounts`](plugins/m365-admin/skills/stale-accounts/SKILL.md) | Enabled members and guests with no successful sign in for N days, never used accounts, and dormant accounts still getting sign in attempts | No | Reports Reader |
| [`mfa-gaps`](plugins/m365-admin/skills/mfa-gaps/SKILL.md) | Users with no MFA, phone or SMS only MFA, and admins without a phishing-resistant method | No | Reports Reader |
| [`ediscovery-access`](plugins/m365-admin/skills/ediscovery-access/SKILL.md) | Who can search, export or purge everyone's mail and files, through Purview role groups, inherited Entra roles and nested groups, plus recent exports and purges | No | Role Management (Purview), activated just in time |

See [docs/permissions.md](docs/permissions.md) for every skill's roles, Graph scopes, license needs, the Microsoft docs behind each one, and which skills have been verified against a live tenant.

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
  skills/<skill>/SKILL.md              What the model reads
  skills/<skill>/scripts/*.ps1         What actually runs, including a copy of the shared helpers
  evals/                               Trigger evals (claude plugin eval)
lib/M365Admin.Common.ps1               Shared helpers: sign in, retry, paging, safe CSV output (edit here)
tools/Sync-SharedLib.ps1               Copies lib/ into every skill so each one is self contained
tools/Build-OpenAIZip.ps1              Builds the OpenAI upload ZIP (adds the Desktop only flag)
templates/skill-template/              Starting point for a new skill
tests/                                 Pester tests
docs/permissions.md                    Roles and scopes per skill
```

## Adding a skill

1. Copy `templates/skill-template/` to `plugins/m365-admin/skills/<name>/`.
2. Put the script in `scripts/`. Keep parsing logic in a `*.Helpers.ps1` file that dot-sources `M365Admin.Common.ps1` from its own folder, so it can be unit tested offline and reuses the shared sign in, retry and report helpers. Run `pwsh tools/Sync-SharedLib.ps1` to copy the helpers in. Skills never load files from outside their own folder, so they work in any agent that supports skills.
3. Add a row to the table above and to `docs/permissions.md`.
4. Add Pester tests under `tests/`.
5. Run `claude plugin validate .` before pushing.

## License

MIT
