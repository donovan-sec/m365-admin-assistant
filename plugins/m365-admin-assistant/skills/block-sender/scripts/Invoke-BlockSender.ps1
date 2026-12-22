#Requires -Version 7.6
<#
.SYNOPSIS
  CHANGES THE TENANT. Blocks email addresses or domains in the Tenant Allow/Block List.

.DESCRIPTION
  -Mode Preview (the first run) checks each entry against the tenant's own domains and the
  sender entries already in the list, and says what a real run would do. It changes nothing.

  -Mode Execute adds a block entry (New-TenantAllowBlockListItems -ListType Sender -Block) for
  each entry the preview cleared, and writes every attempt to an action log CSV. Run it only
  after the admin has seen the preview and said yes.

  Mail from a blocked sender is quarantined as high confidence phishing. Users can't send to a
  blocked sender either. A domain entry doesn't cover subdomains and *.domain doesn't cover the
  domain itself. Entries take effect within about 5 minutes. Mail already delivered is not
  touched (purge-email removes it).

  Refuses the tenant's own domains and users, whole top level domains, and entries that already
  have an allow entry.

.PARAMETER Mode
  Preview or Execute. Required, so every command says which one it is.

.PARAMETER Entry
  Email addresses, domains or *.domain values, comma separated. At most 20 per run.

.PARAMETER Days
  How long the block lasts, 1 to 90 days. Default 30.

.PARAMETER NoExpiration
  Keep the block until someone removes it.

.PARAMETER Reason
  Short note saved on each entry, for whoever looks at the list later.

.PARAMETER ConfirmToken
  Execute only: the ConfirmToken the preview returned. The run refuses if the tenant, the
  entries, what would happen to each one, the days or the reason differ from the preview.

.PARAMETER OutputDirectory
  Where the action log is written. Default ~/.m365-admin-skills/reports (owner only on macOS and Linux).

.PARAMETER AdminUPN
  Optional. The account you expect to sign in as; the script stops if the session belongs to
  someone else.

.NOTES
  Roles: Security Administrator (Microsoft Entra), or the Exchange Online role groups
  Organization Management or Security Administrator. Least privilege: the Security Operator
  role group, assigned in the Exchange admin center (Tenant AllowBlockList Manager role).
  Module: ExchangeOnlineManagement
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Parameters are used inside the Invoke-SkillMain scriptblock, which the analyzer cannot follow.')]
# Named parameters only: a stray space in "a, b" must fail, not land in another parameter
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory)][ValidateSet('Preview', 'Execute')][string]$Mode,
    [Parameter(Mandatory)][string[]]$Entry,
    [int]$Days = 30,
    [switch]$NoExpiration,
    [string]$Reason,
    [string]$ConfirmToken,
    [string]$OutputDirectory,
    [string]$AdminUPN
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'BlockSender.Helpers.ps1')

Invoke-SkillMain -ScriptBlock {
    Write-ChangeBanner -Skill 'block-sender' -Mode $Mode

    $entries = ConvertTo-InputList -Value $Entry
    if ($entries.Count -eq 0) { throw 'Name at least one email address or domain.' }
    if ($entries.Count -gt $script:MaxEntriesPerRun) { throw "At most $($script:MaxEntriesPerRun) entries per run, as a guard against mistakes. Split the list." }
    $expiration = Get-BlockExpiration -Days $Days -NoExpiration:$NoExpiration
    if ($Mode -eq 'Execute' -and [string]::IsNullOrWhiteSpace($ConfirmToken)) { throw 'A real run needs -ConfirmToken, the code the preview returned.' }

    # 1. Sign in
    $session = Connect-ExoSession -AdminUPN $AdminUPN
    $expiry = if ($NoExpiration) { 'noexpiry' } else { "days=$Days" }

    # 2. The tenant's own domains and the sender entries already in the list
    $accepted = @(Invoke-WithRetry -What 'Get-AcceptedDomain' -ScriptBlock { Get-AcceptedDomain -ErrorAction Stop } | ForEach-Object { "$($_.DomainName)" })
    if (-not (Get-Command New-TenantAllowBlockListItems -ErrorAction SilentlyContinue)) {
        throw 'The Tenant Allow/Block List cmdlets are not available to this account. It needs the Security Operator role group in the Exchange admin center (least privilege), or Security Administrator or Organization Management.'
    }
    $existing = @(Invoke-WithRetry -What 'Get-TenantAllowBlockListItems' -ScriptBlock { Get-TenantAllowBlockListItems -ListType Sender -ErrorAction Stop })
    Write-Diagnostic "Sender entries already in the list: $($existing.Count)"

    # 3. Decide what to do with each entry
    $plans = @(foreach ($e in $entries) { Get-BlockPlan -Entry $e -AcceptedDomains $accepted -Existing $existing })
    # The token covers what happens to each entry, so a change since the preview needs a new one
    $token = Get-ConfirmToken -Skill 'block-sender' -Parts (@($session.TenantId, $expiry, "reason=$Reason") + @($plans | ForEach-Object { "$($_.Entry)|$($_.Plan)" } | Sort-Object))
    if ($Mode -eq 'Execute') { Assert-ConfirmToken -Expected $token -Given $ConfirmToken }

    # 4. Block, only in Execute mode
    $log = [System.Collections.Generic.List[object]]::new()
    $actionLogPath = $null
    if ($Mode -eq 'Execute') {
        $note = Get-BlockNote -Reason $Reason -Actor $session.Account
        # Made before the first change, so a run that can't log stops here
        $actionLogPath = Initialize-ReportFile -Skill 'block-sender' -Label 'actions' -OutputDirectory $OutputDirectory
        foreach ($p in $plans) {
            if ($p.Plan -ne 'Block') {
                Add-ActionLogEntry -Log $log -Path $actionLogPath -Entry (New-ActionLogEntry -Action 'BlockSender' -Target $p.Entry -Result Skipped -Actor $session.Account -Detail ($p.Notes -join ' '))
                continue
            }
            $params = @{ ListType = 'Sender'; Block = $true; Entries = @($p.Entry); Notes = $note; ErrorAction = 'Stop' }
            if ($expiration) { $params.ExpirationDate = $expiration } else { $params.NoExpiration = $true }
            try {
                New-TenantAllowBlockListItems @params | Out-Null
                $detail = if ($expiration) { 'Expires ' + $expiration.ToString('yyyy-MM-ddTHH:mm:ssZ') } else { 'No expiry' }
                Add-ActionLogEntry -Log $log -Path $actionLogPath -Entry (New-ActionLogEntry -Action 'BlockSender' -Target $p.Entry -Result Done -Actor $session.Account -Detail $detail)
                Write-Diagnostic "Blocked $($p.Entry)"
            }
            catch {
                Add-ActionLogEntry -Log $log -Path $actionLogPath -Entry (New-ActionLogEntry -Action 'BlockSender' -Target $p.Entry -Result Failed -Actor $session.Account -Detail $_.Exception.Message)
                Write-Diagnostic "Failed to block $($p.Entry): $($_.Exception.Message)"
            }
        }
    }

    # 5. Summary
    $done = @($log | Where-Object Result -eq 'Done' | ForEach-Object Target)
    $failed = @($log | Where-Object Result -eq 'Failed' | ForEach-Object Target)
    $changes = if ($Mode -eq 'Preview') { Get-BlockChangeList -Plans $plans -Expiration $expiration }
               elseif ($done) { Get-BlockChangeList -Plans @($plans | Where-Object { $done -contains $_.Entry }) -Expiration $expiration | ForEach-Object { $_ -replace '^Block ', 'Blocked ' } }
               else { @('Nothing. No entries were added.') }
    $notice = Get-ChangeNotice -Mode $Mode -Changes $changes

    [pscustomobject]@{
        ChangesTenant = $notice.ChangesTenant
        Mode          = $notice.Mode
        Warning       = $notice.Warning
        SignedInAs    = $session.Account
        TenantId      = $session.TenantId
        ConfirmToken  = $token
        ExpiresUtc    = if ($expiration) { $expiration.ToString('yyyy-MM-ddTHH:mm:ssZ') } else { 'Never' }
        Entries       = $plans
        Blocked       = $done
        Failed        = $failed
        ActionLogPath = $actionLogPath
        Notes         = 'Blocks take effect within about 5 minutes. Mail that already arrived stays in mailboxes; the purge-email skill removes it.'
    } | ConvertTo-Json -Depth 6
}
