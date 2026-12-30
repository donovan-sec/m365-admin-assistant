![M365 Admin Assistant: your Microsoft 365 PowerShell, run for you by Claude](assets/banner.jpg)

# M365 Admin Assistant

Ask Claude about your Microsoft 365 tenant in plain English, and it runs the right PowerShell for you and explains what it found. It's made for admins who'd rather not drop to a command line, and for admins who were never comfortable there.

Every skill wraps a tested Exchange Online or Microsoft Graph PowerShell script and signs in with the smallest role that works. The plugin is read-only by default for investigation. Seven skills only read. Four incident response skills can change the tenant, and those changing actions are gated behind a preview, an explicit confirmation, and an audit log. It's built for small IT teams who cover all of Microsoft 365 with one to three people.

## What you can ask

Read only:

- **Sign in history** (`login-audit`): "Show me failed logins for jdoe@contoso.com over 180 days." Up to 180 days from the Unified Audit Log, with failures by error code, top IP addresses, lockouts, Conditional Access blocks and legacy auth. Needs View-Only Audit Logs.
- **Mail forwarding** (`mail-forwarding`): "Is anyone forwarding mail outside the company?" Mailbox forwarding, forwarding inbox rules (hidden ones too) and the org controls on external forwarding. Needs Global Reader, plus a role that can run `Get-InboxRule` for inbox rules.
- **Admin roles** (`privileged-roles`): "Who are all our admins?" Every Entra admin role holder, active and PIM eligible, groups expanded to people, checked against Microsoft's guidance. Needs Global Reader.
- **Stale accounts** (`stale-accounts`): "Which accounts haven't signed in for 90 days?" Enabled members and guests with no successful sign in for a set number of days. Needs Reports Reader.
- **MFA gaps** (`mfa-gaps`): "Who has no MFA, and which admins rely on SMS?" Users with no MFA, phone only MFA, and admins without a phishing resistant method. Needs Reports Reader.
- **eDiscovery access** (`ediscovery-access`): "Who can search or export everyone's email?" Every person who can search, export or purge other people's content through Purview eDiscovery, and how they got that access. Needs Role Management in Purview.
- **Risky users** (`risky-users`): "Which accounts does Microsoft think are compromised?" Users Entra ID Protection flags as at risk or confirmed compromised, with the detections behind each. Needs Security Reader and Entra ID P2.

Incident response (changes your tenant; gated behind a preview, an explicit confirmation, and an audit log):

- **Compromised account** (`compromised-account`): "I think jdoe got hacked." Gathers recent sign ins, newly added MFA methods, forwarding and suspicious inbox rules, then disables the account and signs it out everywhere. Needs User Administrator and Global Reader, plus a role that can run `Get-InboxRule` for inbox rules.
- **Revoke sessions** (`revoke-sessions`): "Sign jdoe out of everything." Revokes refresh tokens and browser sessions for one or more users. Needs Helpdesk Administrator.
- **Block sender** (`block-sender`): "Block billing@evil.example." Adds senders or domains to the Tenant Allow/Block List with an expiry, and refuses to block your own domain. Needs Security Operator.
- **Purge email** (`purge-email`): "Pull this phishing email out of every mailbox." Searches every mailbox, shows the counts, then soft deletes the copies. Needs the Compliance Search and Search And Purge roles in Purview.

## Install

```
/plugin install m365-admin-assistant --marketplace donovan-sec/m365-admin-assistant
```

On Claude Code older than 2.1.275, add the marketplace first with `/plugin marketplace add donovan-sec/m365-admin-assistant`, then run `/plugin install m365-admin-assistant@donovan-sec`.

## Setup

One time: install PowerShell 7.6 or later plus the `ExchangeOnlineManagement` and `Microsoft.Graph.Authentication` modules. Claude can walk you through it. Sign in is interactive with your own account, and no passwords or secrets are stored. Reports are saved to `~/.m365-admin-skills/reports/` by default.

## What it runs, sends and stores

- **Runs:** the PowerShell scripts in this plugin's `skills/*/scripts` folders, on your machine, through `pwsh`. There are no hooks, no MCP servers and no background processes. The scripts don't install software. Microsoft's Exchange module creates temporary files when it connects.
- **Connects to:** Microsoft only, as you: Microsoft Graph, Exchange Online and Microsoft Purview, through Microsoft's own PowerShell modules.
- **Changes:** nothing in the seven read only skills. The four incident response skills change your tenant only after a preview, an explicit confirmation, and an audit log. The `purge-email` preview creates a content search in Purview, which deletes no mail.
- **Shares with Claude:** each script's summary goes into your Claude conversation so Claude can explain it. That includes names, email addresses, IP addresses, your tenant ID and the account you signed in with. Claude can also open the detailed CSV, which holds more, such as phone numbers registered for MFA and inbox rule names. The privacy policy lists it all. If you ask Claude to look up an IP address, that address goes to the lookup service it uses.
- **Stores:** CSV reports and action logs in `~/.m365-admin-skills/reports/`, or a folder you choose, until you delete them. On macOS and Linux only your account can read the default folder.
- **Developer telemetry:** none.

[Privacy policy](https://github.com/donovan-sec/m365-admin-assistant/blob/main/plugins/m365-admin-assistant/PRIVACY.md)

## Troubleshooting

- **A module is not installed:** run the `Install-Module` command in the error message, then ask again.
- **Graph didn't grant a scope:** an admin needs to consent to that scope for Microsoft Graph Command Line Tools.
- **"A session is already open as...":** the open session belongs to a different account. Disconnect it, or name the account you want.
- **The result says it's incomplete:** Claude tells you what it couldn't read, usually a missing role or license. The permissions page linked below lists what each skill needs.
- **Purview sign in fails on a Mac:** Microsoft only supports `purge-email` and `ediscovery-access` sign in on Windows. It often works on macOS, but use Windows if it doesn't.

## Support

Questions and bugs: https://github.com/donovan-sec/m365-admin-assistant/issues. Please leave tenant data out of issues. Report security problems privately at https://github.com/donovan-sec/m365-admin-assistant/security/advisories/new.

Roles, Graph scopes and licenses for each skill: https://github.com/donovan-sec/m365-admin-assistant/blob/main/docs/permissions.md

Full docs and security model: https://github.com/donovan-sec/m365-admin-assistant

Not affiliated with or endorsed by Microsoft.
