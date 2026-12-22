#Requires -Version 7.6
<#
.SYNOPSIS
  Read-only audit of every place mail forwarding can hide in Exchange Online.

.DESCRIPTION
  1. Mailbox forwarding: ForwardingSmtpAddress (user or OWA set, any address) and
     ForwardingAddress (admin set, points at a recipient object).
  2. Inbox rules (including hidden ones) that forward, forward as attachment, or redirect,
     plus actions that hide the forward from the owner (delete, mark read, move to RSS Feeds).
  3. Org controls: the outbound spam policy's AutoForwardingMode and the Default remote
     domain's AutoForwardEnabled, which decide whether external forwards actually leave.

  Writes every finding to a CSV and prints a JSON summary to stdout.
  Only Get-* cmdlets touch tenant data. This script makes no changes to the tenant.

.PARAMETER PartnerDomains
  Domains you forward to by design (a parent company, a managed service). Forwards to them are
  counted as Partner, not External. Subdomains match too.

.PARAMETER SkipInboxRules
  Mailbox level forwarding and org controls only. Inbox rules need one call per mailbox, so this
  is much faster, and it runs with Global Reader alone.

.PARAMETER OutputDirectory
  Where the CSV is written. Default ~/.m365-admin-skills/reports (owner only on macOS and Linux).

.PARAMETER AdminUPN
  Optional admin account for the interactive Exchange Online sign in.

.NOTES
  Roles: https://github.com/donovan-sec/m365-admin-assistant/blob/main/docs/permissions.md
  Get-InboxRule does not work for Global Reader or
  View-Only Organization Management, so the inbox rule pass needs a role that includes it.
  Module: ExchangeOnlineManagement 3.x
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Parameters are used inside the Invoke-SkillMain scriptblock, which the analyzer cannot follow.')]
# Named parameters only: a stray space in "a, b" must fail, not land in another parameter
[CmdletBinding(PositionalBinding = $false)]
param(
    [string[]]$PartnerDomains = @(),
    [switch]$SkipInboxRules,
    [string]$OutputDirectory,
    [string]$AdminUPN
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'MailForwarding.Helpers.ps1')

# Only the JSON summary reaches stdout; warnings and host output go to stderr
Invoke-SkillMain -ScriptBlock {
    # pwsh -File passes "a.com,b.com" as one string
    $PartnerDomains = ConvertTo-InputList -Value $PartnerDomains

    # 1. Sign in (interactive or existing session only, never stored secrets)
    $exo = Connect-ExoSession -AdminUPN $AdminUPN

    $accepted = @(Invoke-WithRetry -What 'Get-AcceptedDomain' -ScriptBlock { Get-AcceptedDomain -ErrorAction Stop } |
        ForEach-Object { "$($_.DomainName)".ToLowerInvariant() })

    # 2. Mailboxes and mailbox level forwarding
    $props = 'ForwardingSmtpAddress', 'ForwardingAddress', 'DeliverToMailboxAndForward', 'AccountDisabled', 'EmailAddresses', 'LegacyExchangeDN'
    $mailboxes = try {
        @(Invoke-WithRetry -What 'Get-EXOMailbox' -ScriptBlock { Get-EXOMailbox -ResultSize Unlimited -Properties $props -ErrorAction Stop })
    }
    catch {
        Write-Diagnostic "Get-EXOMailbox couldn't return these properties ($($_.Exception.Message)); falling back to Get-Mailbox."
        @(Invoke-WithRetry -What 'Get-Mailbox' -ScriptBlock { Get-Mailbox -ResultSize Unlimited -ErrorAction Stop })
    }
    Write-Diagnostic "Mailboxes scanned: $($mailboxes.Count)"

    # Every SMTP address of a mailbox (aliases too) and its LegacyExchangeDN point at its state, so a
    # forward to an alias or to an internal EX: address still resolves to the person behind it
    $stateByAddress = @{}
    $addressByLegacyDn = @{}
    foreach ($m in $mailboxes) {
        $state = Get-MailboxAccountState -Mailbox $m
        $primary = "$($m.PrimarySmtpAddress)".ToLowerInvariant()
        $stateByAddress[$primary] = $state
        foreach ($a in @($m.EmailAddresses)) {
            if ("$a" -match '^(?i)smtp:(.+)$') { $stateByAddress[$Matches[1].ToLowerInvariant()] = $state }
        }
        if ($m.LegacyExchangeDN) { $addressByLegacyDn["$($m.LegacyExchangeDN)".ToLowerInvariant()] = $primary }
    }

    $findings = [System.Collections.Generic.List[object]]::new()
    foreach ($m in $mailboxes) {
        $resolved = $null
        if ($m.ForwardingAddress) {
            try {
                $r = Invoke-WithRetry -What 'Get-Recipient' -ScriptBlock { Get-Recipient -Identity "$($m.ForwardingAddress)" -ErrorAction Stop }
                $resolved = if ($r.ExternalEmailAddress) { "$($r.ExternalEmailAddress)" -replace '^(?i)smtp:', '' } else { "$($r.PrimarySmtpAddress)" }
            }
            catch { Write-Diagnostic "Could not resolve ForwardingAddress on $($m.PrimarySmtpAddress); it's listed as unresolved." }
        }
        foreach ($f in @(Get-MailboxForwardingFinding -Mailbox $m -AcceptedDomains $accepted -PartnerDomains $PartnerDomains -ResolvedForwardingAddress $resolved)) {
            $findings.Add($f)
        }
    }

    # 3. Inbox rules, one call per mailbox
    $ruleErrors = 0
    $ruleOk = 0
    $rulesUnavailable = $false
    if (-not $SkipInboxRules) {
        if (-not (Get-Command Get-InboxRule -ErrorAction SilentlyContinue)) {
            $rulesUnavailable = $true
        }
        else {
            $i = 0
            foreach ($m in $mailboxes) {
                $i++
                if ($i % 50 -eq 0) { Write-Diagnostic "Inbox rules: $i of $($mailboxes.Count)" }
                try {
                    $rules = @(Invoke-WithRetry -What 'Get-InboxRule' -ScriptBlock {
                        Get-InboxRule -Mailbox "$($m.PrimarySmtpAddress)" -IncludeHidden -WarningAction SilentlyContinue -ErrorAction Stop
                    })
                    $ruleOk++
                }
                catch {
                    $ruleErrors++
                    if ($ruleErrors -le 3) { Write-Diagnostic "Get-InboxRule failed for $($m.PrimarySmtpAddress): $($_.Exception.Message)" }
                    # Five failures and no successes means the role can't read rules: stop early
                    if ($ruleErrors -ge 5 -and $ruleOk -eq 0) { $rulesUnavailable = $true; break }
                    continue
                }
                foreach ($rule in $rules) {
                    foreach ($f in @(Get-InboxRuleForwardingFinding -Rule $rule -Mailbox $m -AcceptedDomains $accepted -PartnerDomains $PartnerDomains -AddressByLegacyDn $addressByLegacyDn)) {
                        $findings.Add($f)
                    }
                }
            }
        }
    }

    # 4. Org controls. Context only, so a failure here mustn't lose the mailbox results
    $policies = @()
    $unread = [System.Collections.Generic.List[string]]::new()
    try {
        $policies = @(Invoke-WithRetry -What 'Get-HostedOutboundSpamFilterPolicy' -ScriptBlock { Get-HostedOutboundSpamFilterPolicy -ErrorAction Stop } |
            Select-Object Name, IsDefault, AutoForwardingMode)
    }
    catch {
        $unread.Add('the outbound spam policies')
        Write-Diagnostic "Outbound spam policy lookup failed, continuing without it: $($_.Exception.Message)"
    }

    $remoteDomainAutoForward = $null
    try {
        $rd = Invoke-WithRetry -What 'Get-RemoteDomain' -ScriptBlock { Get-RemoteDomain -Identity Default -ErrorAction Stop }
        $remoteDomainAutoForward = [bool]$rd.AutoForwardEnabled
    }
    catch {
        $unread.Add('the default remote domain')
        Write-Diagnostic "Default remote domain lookup failed, continuing without it: $($_.Exception.Message)"
    }

    # 5. Who receives each forward, then write the CSV and the summary
    $all = @($findings | Add-ForwardingTargetState -StateByAddress $stateByAddress)

    $csvPath = Initialize-ReportFile -Skill 'mail-forwarding' -Label 'tenant' -OutputDirectory $OutputDirectory
    Export-ReportCsv -Path $csvPath -Records $all

    $checked = -not $SkipInboxRules -and -not $rulesUnavailable
    $summary = Get-MailForwardingSummary -Mailboxes $mailboxes -Findings $all -InboxRulesChecked $checked -InboxRuleErrors $ruleErrors
    if ($rulesUnavailable) {
        $summary.Complete = $false
        $summary.Warning = "This account can't run Get-InboxRule, so inbox rules were not checked. Global Reader and View-Only Organization Management can't run it; see https://github.com/donovan-sec/m365-admin-assistant/blob/main/docs/permissions.md for a least privilege role, or re-run with -SkipInboxRules to make the skip explicit."
    }
    if ($unread.Count) {
        $summary.Complete = $false
        $summary.Warning = "$($summary.Warning) Couldn't read $($unread -join ' or '), so the organization's external forwarding controls are only partly known.".Trim()
    }
    $summary | Add-Member -NotePropertyName SignedInAs -NotePropertyValue $exo.Account
    $summary | Add-Member -NotePropertyName TenantId -NotePropertyValue $exo.TenantId
    $summary | Add-Member -NotePropertyName ExternalForwardingControl -NotePropertyValue (Get-ExternalForwardingControl -Policies $policies)
    $summary | Add-Member -NotePropertyName DefaultRemoteDomainAutoForwardEnabled -NotePropertyValue $remoteDomainAutoForward
    $summary | Add-Member -NotePropertyName CsvPath -NotePropertyValue $csvPath

    $summary | ConvertTo-Json -Depth 6
}
