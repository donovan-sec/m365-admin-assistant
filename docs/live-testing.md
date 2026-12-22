# Live testing

The automated tests run every script against a simulated tenant. They can't prove that Microsoft's services accept the calls, or that the documented role is enough. This checklist does. Mark a skill "Verified live" in [permissions.md](permissions.md) only after it passes here.

Use a test tenant with made up users, never a production or client tenant. It needs Entra ID P2 for `risky-users` and PIM, and Exchange Online mailboxes.

## Set up the test tenant

1. Create `test1` and `test2` as normal users with mailboxes. Sign in once as `test1`, register Microsoft Authenticator, and leave `test2` unused with no MFA.
2. On `test1`, set mailbox forwarding to an outside address you own, and add an inbox rule that forwards to it and marks mail as read.
3. Send both users an email with the subject `Purge test 8841` from an outside address you own.
4. Create an auditor account and give it only the role in the table. Change the role between skills. Testing as Global Administrator doesn't prove least privilege.

## Read only skills

Run these from the `skills` folder. Each should exit 0, print one JSON object, say `Complete` is true where it has that field (except the first `mail-forwarding` run), and leave a CSV.

| Skill | Role | Command | Check |
|---|---|---|---|
| `login-audit` | View-Only Audit Logs | `pwsh -NoProfile -File login-audit/scripts/Invoke-LoginAudit.ps1 -UserPrincipalName test1@TENANT -Days 7` | Your sign ins as test1 are there. Audit records can take a while to arrive |
| `mail-forwarding` | Global Reader | `pwsh -NoProfile -File mail-forwarding/scripts/Invoke-MailForwardingAudit.ps1` | Mailbox forward found, `Complete` is false and it says rules weren't checked. Add [a role with `Get-InboxRule`](permissions.md#inbox-rules) and run again: the rule is found and `Complete` is true |
| `privileged-roles` | Global Reader | `pwsh -NoProfile -File privileged-roles/scripts/Invoke-PrivilegedRoleAudit.ps1` | Matches Entra admin center, Roles |
| `stale-accounts` | Reports Reader | `pwsh -NoProfile -File stale-accounts/scripts/Invoke-StaleAccountAudit.ps1 -Days 1` | test2 shows as never used |
| `mfa-gaps` | Reports Reader | `pwsh -NoProfile -File mfa-gaps/scripts/Invoke-MfaGapAudit.ps1` | test2 has no MFA |
| `risky-users` | Security Reader | `pwsh -NoProfile -File risky-users/scripts/Invoke-RiskyUsers.ps1` | Matches ID Protection. An empty list is fine |
| `ediscovery-access` | Organization Management in Purview, plus Global Reader | `pwsh -NoProfile -File ediscovery-access/scripts/Invoke-EDiscoveryAccessAudit.ps1` | Matches Purview role groups, `Gaps` is empty |

## Skills that change the tenant

For each one: run the preview, check in the portal that nothing changed, then run it for real with the `ConfirmToken` and check that only the previewed change happened. The action log should match. The `purge-email` preview is the exception: it creates a content search in Purview, and deletes no mail.

| Skill | Role | Preview | After the real run |
|---|---|---|---|
| `block-sender` | Security Operator (Exchange) | `pwsh -NoProfile -File block-sender/scripts/Invoke-BlockSender.ps1 -Mode Preview -Entry test@example.com -Days 1` | Entry is in the Tenant Allow/Block List with a 1 day expiry. Remove it |
| `revoke-sessions` | Helpdesk Administrator | `pwsh -NoProfile -File revoke-sessions/scripts/Invoke-RevokeSessions.ps1 -Mode Preview -User test1@TENANT` | test1 has to sign in again, within an hour or so |
| `purge-email` | Data Investigator (Purview) | `pwsh -NoProfile -File purge-email/scripts/Invoke-PurgeEmail.ps1 -Mode Preview -From YOU@OUTSIDE -Subject "Purge test 8841"` | The email is gone from both inboxes and is in Recoverable Items. Running it again is refused |
| `compromised-account` | User Administrator and Global Reader, plus a role with `Get-InboxRule` | `pwsh -NoProfile -File compromised-account/scripts/Invoke-CompromisedAccount.ps1 -Mode Preview -User test1@TENANT` | Before the real run, check the preview: `Complete` is true, and it found the forward, the inbox rule and a recent MFA method. After: test1 is disabled and signed out. Turn it back on |

The real runs, with the token from each preview:

```
pwsh -NoProfile -File block-sender/scripts/Invoke-BlockSender.ps1 -Mode Execute -Entry test@example.com -Days 1 -ConfirmToken TOKEN
pwsh -NoProfile -File revoke-sessions/scripts/Invoke-RevokeSessions.ps1 -Mode Execute -User test1@TENANT -ConfirmToken TOKEN
pwsh -NoProfile -File purge-email/scripts/Invoke-PurgeEmail.ps1 -Mode Execute -SearchName SEARCHNAME -PurgeType SoftDelete -ConfirmToken TOKEN
pwsh -NoProfile -File compromised-account/scripts/Invoke-CompromisedAccount.ps1 -Mode Execute -User test1@TENANT -ConfirmToken TOKEN
```

For `purge-email`, wait until the preview says `SearchStatus` is `Completed`. If it isn't, run the preview again with `-SearchName SEARCHNAME`.

Before the real purge, check that the preview found exactly the two test emails. Afterwards `PurgeStatus` should be `Completed`.

Also run `purge-email` and `ediscovery-access` once on Windows, the only platform Microsoft supports for them.

## Through Claude

Install the plugin and ask in plain English, once per skill. Use the default permission mode, with no allow rule that already covers `-Mode Execute`. For the four that change the tenant, check that Claude shows the preview, asks, and that Claude Code asks permission again before the real run.
