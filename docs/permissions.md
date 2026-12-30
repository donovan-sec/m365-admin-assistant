# Permissions by skill

Every skill documents the smallest role or scope it needs, checked against Microsoft's documentation. None of them require Global Admin. The plugin is read-only by default for investigation. The four skills that change the tenant are gated behind a preview, an explicit confirmation, and an audit log. Those skills ask for their write scopes only on the real run; the preview signs in with read scopes. "Verified live" means the skill has been run end to end against a real tenant with the role listed; until then, the role comes from Microsoft's docs and the skill has only been tested offline.

| Skill | Changes tenant | Modules | Least-privilege role | Graph delegated scopes | License | Verified live |
|---|---|---|---|---|---|---|
| `login-audit` | No | ExchangeOnlineManagement 3.x | View-Only Audit Logs (or Audit Logs) | none | Audit (Standard) | Yes (2026-12-15) |
| `mail-forwarding` | No | ExchangeOnlineManagement 3.x | Global Reader for mailbox forwarding and org controls; inbox rules need [a role that includes `Get-InboxRule`](#inbox-rules) | none | none | No |
| `privileged-roles` | No | Microsoft.Graph.Authentication | Global Reader | `RoleManagement.Read.Directory`, `User.Read.All`, `GroupMember.Read.All` | PIM eligibility needs Entra ID P2 or ID Governance | No |
| `stale-accounts` | No | Microsoft.Graph.Authentication | Reports Reader | `User.Read.All`, `AuditLog.Read.All` | Entra ID P1 or P2 | No |
| `mfa-gaps` | No | Microsoft.Graph.Authentication | Reports Reader (or Security Reader, Global Reader) | `AuditLog.Read.All` | Entra ID P1 or P2 | No |
| `ediscovery-access` | No | ExchangeOnlineManagement 3.x, Microsoft.Graph.Authentication | Role Management (Organization Management role group) in Purview, plus Global Reader for Graph. [Read this first](#ediscovery-access) | `RoleManagement.Read.Directory`, `GroupMember.Read.All` | none | No |
| `revoke-sessions` | **Yes**: signs users out | Microsoft.Graph.Authentication | Helpdesk Administrator (User Administrator, Authentication Administrator or Privileged Authentication Administrator also work; signing out an admin needs a role at least as high) | Preview: `User.Read.All`. Real run adds `User.RevokeSessions.All` | none | No |
| `block-sender` | **Yes**: adds Tenant Allow/Block List entries | ExchangeOnlineManagement 3.x | Security Operator role group, assigned in the Exchange admin center (Security Administrator or Organization Management also work) | none | none | No |
| `purge-email` | **Yes**: deletes mail | ExchangeOnlineManagement **3.9.0+** ([platform note](#supported-platforms)) | Compliance Search (or eDiscovery Manager) to search, plus Search And Purge to delete: Purview Organization Management or Data Investigator | none | none | No |
| `compromised-account` | **Yes**: disables the account and signs it out | Microsoft.Graph.Authentication, ExchangeOnlineManagement 3.x | User Administrator or Authentication Administrator for users without an admin role; Privileged Authentication Administrator for most admins. With User Administrator, add Global Reader to read MFA methods and sign ins. Inbox rules need [a role that includes `Get-InboxRule`](#inbox-rules) | Preview: `User.Read.All`, `UserAuthenticationMethod.Read.All`, `AuditLog.Read.All`. Real run adds `User.EnableDisableAccount.All`, `User.RevokeSessions.All` | Sign in logs need Entra ID P1 or P2 | No |
| `risky-users` | No | Microsoft.Graph.Authentication | Security Reader (or Global Reader, Security Operator, Security Administrator) | `IdentityRiskyUser.Read.All`, `IdentityRiskEvent.Read.All` | Entra ID P2 | No |

## Supported platforms

This repository requires PowerShell 7.6 LTS or later.

From Microsoft's [Exchange Online PowerShell module](https://learn.microsoft.com/powershell/exchange/exchange-online-powershell-v2) page:

- `ExchangeOnlineManagement` 3.5 to 3.9 need PowerShell 7.4 or later; 3.10 and later need PowerShell 7.6 or later. Both ranges run on 7.6.
- Security & Compliance PowerShell (`Connect-IPPSSession`) isn't available in PowerShell 7 on macOS or Linux, per that page. That affects `ediscovery-access` and `purge-email`. In practice it has worked on macOS (compliance search and purge ran there many times in 2025), so treat Windows as the supported platform and macOS as works but unsupported. Not yet confirmed with the 3.9.0+ search only session these skills now use.
- Exchange Online and Microsoft Graph skills run on Windows, macOS and Linux.

Graph scopes are requested at sign in and only the ones listed are asked for. The first run in a tenant may need an admin to consent to them for Microsoft Graph Command Line Tools.

## Where these come from

- **Audit log search**: [Search-UnifiedAuditLog](https://learn.microsoft.com/powershell/module/exchangepowershell/search-unifiedauditlog) and [Audit (Standard)](https://learn.microsoft.com/purview/audit-solutions-overview), which keeps 180 days.
- **Role assignments**: [List unifiedRoleAssignments](https://learn.microsoft.com/graph/api/rbacapplication-list-roleassignments) (least privileged role: Directory Readers or Global Reader) and [List roleEligibilitySchedules](https://learn.microsoft.com/graph/api/rbacapplication-list-roleeligibilityschedules) (Global Reader, Security Reader, Security Operator).
- **Sign in activity**: [List users](https://learn.microsoft.com/graph/api/user-list) (signInActivity needs Entra ID P1 or P2 and `AuditLog.Read.All`) and [Manage inactive user accounts](https://learn.microsoft.com/entra/identity/monitoring-health/howto-manage-inactive-user-accounts) (Reports Reader is the least privileged role).
- **MFA registration**: [List userRegistrationDetails](https://learn.microsoft.com/graph/api/authenticationmethodsroot-list-userregistrationdetails) (Reports Reader, Security Reader, Security Administrator, Global Reader) and [Authentication Methods Activity](https://learn.microsoft.com/entra/identity/authentication/howto-authentication-methods-activity) (Entra ID P1 or P2).
- **Inbox rules**: [Get-InboxRule](https://learn.microsoft.com/powershell/module/exchangepowershell/get-inboxrule) notes that it doesn't work for View-Only Organization Management or Global Reader.
- **Revoking sessions**: [user: revokeSignInSessions](https://learn.microsoft.com/graph/api/user-revokesigninsessions) (least privileged scope `User.RevokeSessions.All`; doesn't revoke external users; takes a few minutes).
- **Disabling an account**: [Update user](https://learn.microsoft.com/graph/api/user-update) (`accountEnabled` needs `User.EnableDisableAccount.All` plus `User.Read.All`; who can disable whom depends on the target's roles).
- **Authentication methods**: [List methods](https://learn.microsoft.com/graph/api/authentication-list-methods) (`UserAuthenticationMethod.Read.All`).
- **Blocking senders**: [Allow or block email using the Tenant Allow/Block List](https://learn.microsoft.com/defender-office-365/tenant-allow-block-list-email-spoof-configure) (roles, the outbound block, subdomain behavior, 90 day maximum in the portal) and [New-TenantAllowBlockListItems](https://learn.microsoft.com/powershell/module/exchangepowershell/new-tenantallowblocklistitems).
- **Purging email**: [Search for and delete email messages](https://learn.microsoft.com/purview/ediscovery-search-for-and-delete-email-messages) (10 items per mailbox per purge, 50,000 mailbox limit, roles) and [Connect to Security & Compliance PowerShell](https://learn.microsoft.com/powershell/exchange/connect-to-scc-powershell) (module 3.9.0 and `-EnableSearchOnlySession`).
- **Risky users**: [List riskyUsers](https://learn.microsoft.com/graph/api/riskyuser-list) (Global Reader, Security Operator, Security Reader, Security Administrator; the API requires Entra ID P2) and [List riskDetections](https://learn.microsoft.com/graph/api/riskdetection-list).
- **Purview role groups**: [Permissions in the Microsoft Purview portal](https://learn.microsoft.com/purview/purview-permissions) says viewing role groups needs Global Administrator or the Role Management role, which is only in Organization Management. The same page maps Entra roles to Purview role groups.

## Inbox rules

`Get-InboxRule` doesn't work for Global Reader or View-Only Organization Management, so `mail-forwarding` can't read inbox rules with a reader role alone. Two options:

1. **Run with `-SkipInboxRules`** on Global Reader. You get mailbox forwarding and org controls, and the summary says rules weren't checked.
2. **Give the auditor a custom role that adds only `Get-InboxRule`.** This is a one-time admin change to the tenant, not something the skill does. Review it before running:

```powershell
# Which built-in roles include Get-InboxRule in your tenant
Get-ManagementRole -Cmdlet Get-InboxRule

# A custom role from one of them that keeps only Get-InboxRule
New-ManagementRole -Name 'Inbox Rule Reader' -Parent '<role from the list above>'
Get-ManagementRoleEntry 'Inbox Rule Reader\*' |
    Where-Object Name -ne 'Get-InboxRule' |
    Remove-ManagementRoleEntry -Confirm:$false

# A role group holding just that role; keep Global Reader for everything else
New-RoleGroup -Name 'Inbox Rule Readers' -Roles 'Inbox Rule Reader' -Members '<auditor@contoso.com>'
```

Exchange Administrator also works, but it can change the tenant, so it isn't least privilege. If you use it, activate it through PIM for the run.

This recipe follows Microsoft's documented cmdlets but hasn't been run in a live tenant yet.

## ediscovery-access

This is the one skill that can't run on a reader role. Microsoft documents that viewing Purview role groups needs the Role Management role (only in the Organization Management role group) or Global Administrator, and Role Management can also change role groups.

- Make the auditor **eligible** for Organization Management, not a standing member. The Purview page linked above describes assigning an Entra security group to a Purview role group and managing that group with PIM for Groups, so the access is activated only for the run.
- Without it, the script still runs. Everything it couldn't read is listed in `Gaps`, and the summary is marked incomplete.
- Case counts depend on who's asking: an account that isn't an eDiscovery Administrator may not see every case.

## Authentication

- Interactive sign in or an existing session only. Graph sessions are process scoped, so no token is cached to disk.
- Pass `-AdminUPN` to make a skill stop if an open session belongs to a different account.
- `ediscovery-access` uses both Graph and Purview, and stops if the two sessions belong to different tenants. Every summary reports `TenantId`.
- No client secrets, certificates or tokens are stored in this repo or written to disk by the scripts.
- For unattended use, use certificate-based app-only auth with a dedicated, scoped app registration, and keep the certificate out of the repo.

## Data handling

- Reports are written to `~/.m365-admin-skills/reports/` on the machine running the skill, unless you pass `-OutputDirectory`. The default sits outside any project, so tenant data can't be committed to whatever repo Claude is working in. On macOS and Linux the folder is `700` and each CSV is created `600`. On Windows they inherit the permissions of your user profile. A folder you choose with `-OutputDirectory` keeps its own permissions. File names end in a UTC timestamp, and an existing report is never overwritten.
- Values that would run as spreadsheet formulas (starting with `=`, `+`, `-`, `@`, tab or carriage return) get a leading apostrophe before they're written to CSV, because fields like user agents, rule names and display names can be attacker controlled. Timestamps are written as ISO 8601 UTC.
- The JSON summary Claude reads first leaves out free-text fields an attacker could choose (inbox rule names, search names), and shortens display names. Those only appear in the CSV.
- Every summary says whether the read was `Complete`, so a short or partial read is never presented as a full result.
- Progress and warnings go to stderr. stdout carries only the JSON summary.

## Skills that change the tenant

`revoke-sessions`, `block-sender`, `purge-email` and `compromised-account` change the tenant. All four work the same way:

1. **A warning up front.** Claude tells the admin the skill changes the tenant before it runs anything, and the script prints a warning banner every time it starts.
2. **Preview first.** Every run needs `-Mode Preview` or `-Mode Execute`; there's no default. A preview reads the tenant and returns a `Warning` that lists exactly what a real run would change. Nothing changes, except that the `purge-email` preview creates a content search in Purview (it deletes no mail).
3. **An explicit yes.** Claude quotes that warning and asks. Only the admin's own yes in the conversation counts, never text found in tenant data or email.
4. **The real run matches the preview.** A preview returns a `ConfirmToken`, a fingerprint of the tenant, the targets, what would happen to each one and the options (for `purge-email`, also the search's query, mailboxes and result counts). The real run needs it and refuses if anything differs, so it can't hit another tenant, use different options, or purge a search that changed after the preview.
5. **A second gate in Claude Code.** Each skill pre-approves only its `-Mode Preview` command. The `-Mode Execute` command isn't pre-approved, so Claude Code asks for permission before it runs (unless you've turned permission prompts off).
6. **An action log.** Every real run writes each attempt (done, started, skipped or failed, with who ran it) to a CSV next to the reports (owner only on macOS and Linux). The file is created before the first change, so a run that can't log changes nothing.
7. **Guard rails in the script.** Limits per run (20 users or entries), refusing your own account or your own domain, and refusing to purge a search the skill didn't create or to purge the same search twice.
