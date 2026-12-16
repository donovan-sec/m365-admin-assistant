![M365 Admin Assistant: your Microsoft 365 PowerShell, run for you by Claude](assets/banner.jpg)

# M365 Admin Assistant

Ask Claude about your Microsoft 365 tenant in plain English, and it runs the right PowerShell for you and explains what it found. It's made for admins who'd rather not drop to a command line, and for admins who were never comfortable there.

Every skill wraps a tested Exchange Online or Microsoft Graph PowerShell script and signs in with the smallest role that works. Seven skills only read. Four incident response skills can change the tenant, and they always preview the change, wait for your yes, and log what they did. It's built for small IT teams who cover all of Microsoft 365 with one to three people.

## What you can ask

Read only:

- **Sign in history** (`login-audit`): "Show me failed logins for jdoe@contoso.com over 180 days." Up to 180 days from the Unified Audit Log, with failures by error code, top IP addresses, lockouts, Conditional Access blocks and legacy auth. Needs View-Only Audit Logs.
- **Mail forwarding** (`mail-forwarding`): "Is anyone forwarding mail outside the company?" Mailbox forwarding, forwarding inbox rules (hidden ones too) and the org controls on external forwarding. Needs Global Reader.
- **Admin roles** (`privileged-roles`): "Who are all our admins?" Every Entra admin role holder, active and PIM eligible, groups expanded to people, checked against Microsoft's guidance. Needs Global Reader.
- **Stale accounts** (`stale-accounts`): "Which accounts haven't signed in for 90 days?" Enabled members and guests with no successful sign in for a set number of days. Needs Reports Reader.
- **MFA gaps** (`mfa-gaps`): "Who has no MFA, and which admins rely on SMS?" Users with no MFA, phone only MFA, and admins without a phishing resistant method. Needs Reports Reader.
- **eDiscovery access** (`ediscovery-access`): "Who can search or export everyone's email?" Every person who can search, export or purge other people's content through Purview eDiscovery, and how they got that access. Needs Role Management in Purview.
- **Risky users** (`risky-users`): "Which accounts does Microsoft think are compromised?" Users Entra ID Protection flags as at risk or confirmed compromised, with the detections behind each. Needs Security Reader and Entra ID P2.

Incident response (changes your tenant, previews and asks first):

- **Compromised account** (`compromised-account`): "I think jdoe got hacked." Gathers recent sign ins, newly added MFA methods, forwarding and suspicious inbox rules, then disables the account and signs it out everywhere. Needs User Administrator.
- **Revoke sessions** (`revoke-sessions`): "Sign jdoe out of everything." Revokes refresh tokens and browser sessions for one or more users. Needs Helpdesk Administrator.
- **Block sender** (`block-sender`): "Block billing@evil.example." Adds senders or domains to the Tenant Allow/Block List with an expiry, and refuses to block your own domain. Needs Security Operator.
- **Purge email** (`purge-email`): "Pull this phishing email out of every mailbox." Searches every mailbox, shows the counts, then soft deletes the copies. Windows only. Needs the Search And Purge role in Purview.

## Install

```
/plugin install m365-admin-assistant --marketplace donovan-sec/m365-admin-assistant
```

On Claude Code older than 2.1.275, add the marketplace first with `/plugin marketplace add donovan-sec/m365-admin-assistant`, then run `/plugin install m365-admin-assistant@donovan-sec`.

## Setup

One time: install PowerShell 7.4 or later plus the `ExchangeOnlineManagement` and `Microsoft.Graph.Authentication` modules. Claude can walk you through it. Sign in is interactive with your own account, and no passwords or secrets are stored. Reports are saved to `~/.m365-admin-skills/reports/` with owner only permissions.

Roles, Graph scopes and licenses for each skill: https://github.com/donovan-sec/m365-admin-assistant/blob/main/docs/permissions.md

Full docs and security model: https://github.com/donovan-sec/m365-admin-assistant

Not affiliated with or endorsed by Microsoft.
