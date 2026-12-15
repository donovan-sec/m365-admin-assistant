# Permissions by skill

Every skill documents the smallest role or scope it needs, checked against Microsoft's documentation. None of them require Global Admin. "Verified live" means the skill has been run end to end against a real tenant with the role listed; until then, the role comes from Microsoft's docs and the skill has only been tested offline.

| Skill | Changes tenant | Modules | Least-privilege role | Graph delegated scopes | License | Verified live |
|---|---|---|---|---|---|---|
| `login-audit` | No | ExchangeOnlineManagement 3.x | View-Only Audit Logs (or Audit Logs) | none | Audit (Standard) | Yes (2026-12-15) |
| `mail-forwarding` | No | ExchangeOnlineManagement 3.x | Global Reader for mailbox forwarding and org controls; inbox rules need [a role that includes `Get-InboxRule`](#inbox-rules) | none | none | No |
| `privileged-roles` | No | Microsoft.Graph.Authentication | Global Reader | `RoleManagement.Read.Directory`, `User.Read.All`, `GroupMember.Read.All` | PIM eligibility needs Entra ID P2 or ID Governance | No |
| `stale-accounts` | No | Microsoft.Graph.Authentication | Reports Reader | `User.Read.All`, `AuditLog.Read.All` | Entra ID P1 or P2 | No |
| `mfa-gaps` | No | Microsoft.Graph.Authentication | Reports Reader (or Security Reader, Global Reader) | `AuditLog.Read.All` | Entra ID P1 or P2 | No |
| `ediscovery-access` | No | ExchangeOnlineManagement 3.x, Microsoft.Graph.Authentication | Role Management (Organization Management role group) in Purview, plus Global Reader for Graph. [Read this first](#ediscovery-access) | `RoleManagement.Read.Directory`, `GroupMember.Read.All` | none | No |

## Supported platforms

From Microsoft's [Exchange Online PowerShell module](https://learn.microsoft.com/powershell/exchange/exchange-online-powershell-v2) page:

- `ExchangeOnlineManagement` 3.5 to 3.9 need PowerShell 7.4 or later; 3.10 and later need PowerShell 7.6 or later.
- Security & Compliance PowerShell (`Connect-IPPSSession`) isn't available in PowerShell 7 on macOS or Linux. That affects `ediscovery-access` only; run it on Windows.
- Exchange Online and Microsoft Graph skills run on Windows, macOS and Linux.

Graph scopes are requested at sign in and only the ones listed are asked for. The first run in a tenant may need an admin to consent to them for Microsoft Graph Command Line Tools.

## Where these come from

- **Audit log search**: [Search-UnifiedAuditLog](https://learn.microsoft.com/powershell/module/exchangepowershell/search-unifiedauditlog) and [Audit (Standard)](https://learn.microsoft.com/purview/audit-solutions-overview), which keeps 180 days.
- **Role assignments**: [List unifiedRoleAssignments](https://learn.microsoft.com/graph/api/rbacapplication-list-roleassignments) (least privileged role: Directory Readers or Global Reader) and [List roleEligibilitySchedules](https://learn.microsoft.com/graph/api/rbacapplication-list-roleeligibilityschedules) (Global Reader, Security Reader, Security Operator).
- **Sign in activity**: [List users](https://learn.microsoft.com/graph/api/user-list) (signInActivity needs Entra ID P1 or P2 and `AuditLog.Read.All`) and [Manage inactive user accounts](https://learn.microsoft.com/entra/identity/monitoring-health/howto-manage-inactive-user-accounts) (Reports Reader is the least privileged role).
- **MFA registration**: [List userRegistrationDetails](https://learn.microsoft.com/graph/api/authenticationmethodsroot-list-userregistrationdetails) (Reports Reader, Security Reader, Security Administrator, Global Reader) and [Authentication Methods Activity](https://learn.microsoft.com/entra/identity/authentication/howto-authentication-methods-activity) (Entra ID P1 or P2).
- **Inbox rules**: [Get-InboxRule](https://learn.microsoft.com/powershell/module/exchangepowershell/get-inboxrule) notes that it doesn't work for View-Only Organization Management or Global Reader.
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

- Reports are written to `~/.m365-admin-skills/reports/` on the machine running the skill. It sits outside any project, so tenant data can't be committed to whatever repo Claude is working in. On macOS and Linux the folder is `700` and each CSV is created `600`. File names end in a UTC timestamp, and an existing report is never overwritten.
- Values that would run as spreadsheet formulas (starting with `=`, `+`, `-`, `@`, tab or carriage return) get a leading apostrophe before they're written to CSV, because fields like user agents, rule names and display names can be attacker controlled. Timestamps are written as ISO 8601 UTC.
- The JSON summary Claude reads first leaves out free-text fields an attacker could choose (inbox rule names, search names), and shortens display names. Those only appear in the CSV.
- Every summary says whether the read was `Complete`, so a short or partial read is never presented as a full result.
- Progress and warnings go to stderr. stdout carries only the JSON summary.
