<p align="center">
  <img src="plugins/m365-admin-assistant/assets/banner.jpg" alt="M365 Admin Assistant: your Microsoft 365 PowerShell, run for you by Claude" width="100%">
</p>

<p align="center">
  <a href="https://github.com/donovan-sec/m365-admin-assistant/actions/workflows/ci.yml"><img src="https://github.com/donovan-sec/m365-admin-assistant/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/version-0.5.1-1D4ED8" alt="Version 0.5.1">
  <img src="https://img.shields.io/badge/Claude_Code-plugin-D97757" alt="Claude Code plugin">
  <img src="https://img.shields.io/badge/PowerShell-7.6%2B-012456?logo=powershell&logoColor=white" alt="PowerShell 7.6+">
  <img src="https://img.shields.io/badge/tenant_changes-only_after_you_say_yes-D97706" alt="Tenant changes only after you say yes">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-64748B" alt="MIT license"></a>
</p>

<p align="center">
  <b>Ask Claude about your Microsoft 365 tenant in plain English. It runs the PowerShell and tells you what it found.</b><br>
  No scripts to remember, no modules to wrangle by hand, no command line.
</p>

---

## Why

A lot of Microsoft 365 admin work only really works in PowerShell. The portals cap sign in history at about 30 days, hide inbox rules, and show admin roles one at a time. So you end up digging through old scripts, looking up cmdlet parameters and pasting JSON into Excel.

M365 Admin Assistant wraps that PowerShell as Claude skills. You ask a question, Claude picks the right script, runs it with the least privilege it needs, and explains the results. Investigation is read-only by default. When something goes wrong, four skills can also act: sign a user out, block a phishing sender, pull the email out of every mailbox, lock down a hacked account. Those actions need a preview and your explicit yes, and every one is logged.

It's built for small IT teams, often one to three people covering all of Microsoft 365, who'd rather not drop to a shell, and for admins who were never comfortable there in the first place.

<table>
<tr>
<th width="50%">Without it</th>
<th width="50%">With it (example)</th>
</tr>
<tr>
<td>

```powershell
Connect-ExchangeOnline -UserPrincipalName admin@contoso.com
$logs = Search-UnifiedAuditLog `
  -StartDate (Get-Date).AddDays(-180) -EndDate (Get-Date) `
  -UserIds jdoe@contoso.com `
  -Operations UserLoggedIn,UserLoginFailed `
  -SessionCommand ReturnLargeSet -ResultSize 5000
$logs | ForEach-Object { $_.AuditData | ConvertFrom-Json } |
  Group-Object ClientIP | Sort-Object Count -Descending
# ...then page the rest, decode error codes, build a CSV
```

</td>
<td>

> **You:** Check jdoe@contoso.com's sign ins for the last 180 days. Anything odd?
>
> **Claude:** Ran `login-audit` (View-Only Audit Logs, read only). 412 sign ins. 37 failures, most of them from two IP addresses, one lockout on the 3rd, and legacy auth still in use from one client. Full detail is in your private CSV report.

</td>
</tr>
</table>

## What you can ask

### Check your tenant (read only)

| | Skill | Try asking | Minimum role |
|---|---|---|---|
| 🔑 | [`login-audit`](plugins/m365-admin-assistant/skills/login-audit/SKILL.md) | "Show me failed logins for jdoe@contoso.com over 180 days" | View-Only Audit Logs |
| 📬 | [`mail-forwarding`](plugins/m365-admin-assistant/skills/mail-forwarding/SKILL.md) | "Is anyone forwarding mail outside the company?" | Global Reader ([inbox rules need more](docs/permissions.md#inbox-rules)) |
| 👑 | [`privileged-roles`](plugins/m365-admin-assistant/skills/privileged-roles/SKILL.md) | "Who are all our admins, including PIM eligible ones?" | Global Reader |
| 💤 | [`stale-accounts`](plugins/m365-admin-assistant/skills/stale-accounts/SKILL.md) | "Which accounts haven't signed in for 90 days?" | Reports Reader |
| 🛡️ | [`mfa-gaps`](plugins/m365-admin-assistant/skills/mfa-gaps/SKILL.md) | "Who has no MFA, and which admins rely on SMS?" | Reports Reader |
| 🔍 | [`ediscovery-access`](plugins/m365-admin-assistant/skills/ediscovery-access/SKILL.md) | "Who can search or export everyone's email?" | Role Management (Purview) |
| 🚩 | [`risky-users`](plugins/m365-admin-assistant/skills/risky-users/SKILL.md) | "Which accounts does Microsoft think are compromised?" | Security Reader |

### Respond to an incident (changes your tenant, asks first)

| | Skill | Try asking | Minimum role |
|---|---|---|---|
| 🚨 | [`compromised-account`](plugins/m365-admin-assistant/skills/compromised-account/SKILL.md) | "I think jdoe got hacked. What happened, and lock it down" | User Administrator and Global Reader ([inbox rules need more](docs/permissions.md#inbox-rules)) |
| 🚪 | [`revoke-sessions`](plugins/m365-admin-assistant/skills/revoke-sessions/SKILL.md) | "Sign jdoe out of everything" | Helpdesk Administrator |
| ⛔ | [`block-sender`](plugins/m365-admin-assistant/skills/block-sender/SKILL.md) | "Block billing@evil.example for 30 days" | Security Operator |
| 🧹 | [`purge-email`](plugins/m365-admin-assistant/skills/purge-email/SKILL.md) | "Pull the 'Invoice overdue' phishing email out of every mailbox" | Compliance Search and Search And Purge (Purview) |

These four always run a preview first, tell you exactly what will change, and wait for your yes. Then they log every action to a private CSV.

You can also call a skill directly, like `/m365-admin-assistant:login-audit jdoe@contoso.com 180`. Every role, Graph scope, license and Microsoft source is in [docs/permissions.md](docs/permissions.md), along with which skills have been verified against a live tenant.

## Get started

**1. Add the plugin in Claude Code**

```
/plugin marketplace add donovan-sec/m365-admin-assistant
/plugin install m365-admin-assistant@donovan-sec
```

**2. One time setup on your machine**

Install [PowerShell 7.6 or later](https://learn.microsoft.com/powershell/scripting/install/installing-powershell), then the two Microsoft modules the skills use:

```powershell
Install-Module ExchangeOnlineManagement -Scope CurrentUser
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
```

Not sure how? Ask Claude to walk you through it.

**3. Ask a question**

When a skill needs to connect, you get Microsoft's normal sign in window and sign in as yourself. The plugin never asks for or stores your password.

## Safe by design

This is admin tooling, so it's built the way I'd want to see it in a security review.

- ✅ **Read-only by default.** Seven skills only read. The four incident response skills warn you up front, preview exactly what they'll change, wait for your OK, and log every action. Claude Code also asks permission before the real run. The `purge-email` preview is the exception: it creates and starts a Purview content search before approval. It deletes no mail, but the search stays in Purview until someone removes it. [How it works](docs/permissions.md#skills-that-change-the-tenant).
- ✅ **Least privilege.** Each skill asks for the smallest role that works. None needs Global Admin.
- ✅ **No secrets.** Interactive sign in only. No passwords or tokens in the repo or the chat, and Gitleaks scans every push.
- ✅ **Reports stay on your machine.** Reports are saved locally in `~/.m365-admin-skills/reports/` by default, outside the project you have open. On macOS and Linux only your account can read them. The summaries Claude reads go to Anthropic as part of the conversation. Optional IP lookups go to whatever search or lookup service Claude uses. See the [privacy policy](plugins/m365-admin-assistant/PRIVACY.md).
- ✅ **Injection aware.** Tenant data like rule names and user agents is treated as untrusted input, not instructions.
- ✅ **Tested.** PSScriptAnalyzer, 350+ Pester tests, including end to end runs of every script against a simulated tenant, and `claude plugin validate` run in CI on every push.

More in [SECURITY.md](SECURITY.md) and the [privacy policy](plugins/m365-admin-assistant/PRIVACY.md).

<details>
<summary><b>Add your own skill</b></summary>
<br>

1. Copy `templates/skill-template/` to `plugins/m365-admin-assistant/skills/<name>/`.
2. Put the script in `scripts/`. Keep parsing logic in a `*.Helpers.ps1` file that dot sources `M365Admin.Common.ps1` from its own folder, so it can be unit tested offline and reuses the shared sign in, retry and report helpers. Run `pwsh tools/Sync-SharedLib.ps1` to copy the shared files in. A skill never loads files from outside its own folder, so it works in any agent that supports skills.
3. Add a row to the table above and to `docs/permissions.md`. If it changes the tenant, follow [the change pattern](docs/permissions.md#skills-that-change-the-tenant) and copy one of the incident response skills.
4. Add Pester tests under `tests/`.
5. Add a trigger case under `plugins/m365-admin-assistant/evals/` and run `claude plugin eval plugins/m365-admin-assistant`.
6. Run `claude plugin validate .` before pushing.

</details>

<details>
<summary><b>Repo layout</b></summary>
<br>

```
.claude-plugin/marketplace.json            Marketplace catalog
plugins/m365-admin-assistant/
  .claude-plugin/plugin.json               Plugin manifest and icon
  skills/<skill>/SKILL.md                  What the model reads
  skills/<skill>/scripts/*.ps1             What actually runs, with synced copies of shared files
  evals/                                   Trigger evals (claude plugin eval)
lib/M365Admin.Common.ps1                   Shared sign in, retry, paging and safe CSV output (edit here)
tools/shared-files.psd1                    Which shared files each skill gets
tools/Sync-SharedLib.ps1                   Copies shared files into each skill
tools/Build-OpenAIZip.ps1                  Builds the OpenAI upload ZIP (Desktop only flag)
templates/skill-template/                  Starting point for a new skill
tests/                                     Pester tests
docs/permissions.md                        Roles and scopes per skill
docs/live-testing.md                       How to verify each skill in a test tenant
assets/brand/                              Icon and banner sources
```

</details>

---

<p align="center">
  Built by <a href="https://donovan-farrell.com">Donovan Farrell</a>, a security engineer who builds and defends with AI.<br>
  Not affiliated with or endorsed by Microsoft. MIT licensed.
</p>
