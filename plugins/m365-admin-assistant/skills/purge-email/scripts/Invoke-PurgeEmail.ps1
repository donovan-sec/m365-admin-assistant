#Requires -Version 7.4
<#
.SYNOPSIS
  CHANGES THE TENANT. Finds a phishing or malicious email in every mailbox and deletes it.

.DESCRIPTION
  -Mode Preview creates and runs a content search (New-ComplianceSearch) for a sender address,
  an exact subject phrase and a received date range, waits for it, and reports how many
  messages it found in which mailboxes. A search changes no mail. Pass -SearchName instead of
  the search terms to check on a search that was still running.

  -Mode Execute takes the SearchName from the preview and runs New-ComplianceSearchAction
  -Purge on it, then waits for the purge and writes it to an action log CSV. Run it only after
  the admin has seen the preview and said yes.

  SoftDelete (the default) moves messages to Recoverable Items, where they can be restored
  until the retention period ends. HardDelete marks them for permanent removal and can't be
  undone. Microsoft removes at most 10 items per mailbox per purge, doesn't purge unindexed
  items or Teams messages, and keeps anything under a hold.

  Platforms: Microsoft's docs say Security & Compliance PowerShell (Connect-IPPSSession) isn't
  available in PowerShell 7 on macOS or Linux, but it has worked on macOS in practice. The
  script tries anywhere and explains the docs if the sign in fails off Windows.

.PARAMETER Mode
  Preview or Execute. Required, so every command says which one it is.

.PARAMETER From
  Preview: one full sender address.

.PARAMETER Subject
  Preview: an exact phrase from the subject line. No double quotes.

.PARAMETER StartDate
  Preview: first received date, yyyy-MM-dd. Default 7 days ago.

.PARAMETER EndDate
  Preview: last received date, yyyy-MM-dd. Default today.

.PARAMETER Mailbox
  Preview: limit the search to these mailboxes, comma separated. Default all mailboxes.

.PARAMETER SearchName
  The search the preview created. Required for Execute.

.PARAMETER PurgeType
  SoftDelete (default) or HardDelete.

.PARAMETER OutputDirectory
  Where reports are written. Default ~/.m365-admin-skills/reports (owner only).

.PARAMETER AdminUPN
  Optional. The account you expect to sign in as; the script stops if the session belongs to
  someone else.

.NOTES
  Needs ExchangeOnlineManagement 3.9.0 or later.
  Roles: Compliance Search or eDiscovery Manager to search, plus the Search And Purge role
  (Purview role groups Organization Management or Data Investigator) to delete.
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Parameters are used inside the Invoke-SkillMain scriptblock, which the analyzer cannot follow.')]
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Preview', 'Execute')][string]$Mode,
    [string]$From,
    [string]$Subject,
    [string]$StartDate = ([datetime]::UtcNow.AddDays(-7).ToString('yyyy-MM-dd')),
    [string]$EndDate = ([datetime]::UtcNow.ToString('yyyy-MM-dd')),
    [string[]]$Mailbox,
    [string]$SearchName,
    [ValidateSet('SoftDelete', 'HardDelete')][string]$PurgeType = 'SoftDelete',
    [string]$OutputDirectory,
    [string]$AdminUPN,
    [int]$WaitMinutes = 10,
    [int]$PollSeconds = 15
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'PurgeEmail.Helpers.ps1')

Invoke-SkillMain -ScriptBlock {
    Write-ChangeBanner -Skill 'purge-email' -Mode $Mode

    # Check every input before signing in
    $query = $null
    if ($Mode -eq 'Execute' -or $SearchName) {
        if (-not (Test-PurgeSearchName -Name $SearchName)) {
            throw "Give -SearchName exactly as the preview returned it (it starts with $($script:SearchNamePrefix)). This skill only purges searches it created."
        }
    }
    else {
        $query = Get-PurgeQuery -From $From -Subject $Subject -StartDate $StartDate -EndDate $EndDate
    }
    $locations = ConvertTo-InputList -Value $Mailbox
    $bad = @($locations | Where-Object { -not (Test-UserIdentifier -Value $_) })
    if ($bad) { throw "Not a mailbox address: $($bad -join ', ')" }
    if (-not $locations) { $locations = @('All') }

    # 1. Sign in to Security & Compliance with a search only session
    try {
        $session = Connect-ExoSession -SearchOnlySession -AdminUPN $AdminUPN
    }
    catch {
        if ($IsWindows) { throw }
        throw "Security & Compliance sign in failed. Microsoft's docs say Connect-IPPSSession isn't supported in PowerShell 7 on macOS or Linux, although it often works; if this keeps failing, run the skill on Windows or use the Defender or Purview portal. Raw error: $($_.Exception.Message)"
    }

    $waitFor = {
        param([scriptblock]$Read, [string]$What)
        $deadline = [datetime]::UtcNow.AddMinutes($WaitMinutes)
        do {
            $item = & $Read
            if ("$($item.Status)" -eq 'Completed') { return $item }
            Write-Diagnostic "$What status: $($item.Status). Waiting..."
            Start-Sleep -Seconds $PollSeconds
        } while ([datetime]::UtcNow -lt $deadline)
        return $item
    }
    $readSearch = { Invoke-WithRetry -What 'Get-ComplianceSearch' -ScriptBlock { Get-ComplianceSearch -Identity $name -ErrorAction Stop } | Select-Object -First 1 }

    # 2. Preview: create and run the search, or check on one that was still running
    if ($Mode -eq 'Preview') {
        $name = $SearchName
        if (-not $name) {
            $name = Get-PurgeSearchName
            New-ComplianceSearch -Name $name -ExchangeLocation $locations -ContentMatchQuery $query -Description 'Created by M365 Admin Assistant purge-email. Safe to delete after the incident.' -ErrorAction Stop | Out-Null
            Start-ComplianceSearch -Identity $name -ErrorAction Stop | Out-Null
            Write-Diagnostic "Started content search $name"
        }
        $search = & $waitFor $readSearch 'Search'
    }
    else {
        $name = $SearchName
        $search = & $readSearch
        $notReady = Test-SearchReadyToPurge -Search $search
        if ($notReady) { throw $notReady }
    }

    $hits = @(ConvertFrom-SearchSuccessResult -Text "$($search.SuccessResults)" | Sort-Object ItemCount -Descending)
    $items = [int]$search.Items
    $query = "$($search.ContentMatchQuery)"

    # 3. Execute: purge
    $log = [System.Collections.Generic.List[object]]::new()
    $actionLogPath = $null
    $purge = $null
    if ($Mode -eq 'Execute') {
        try {
            try {
                # Not retried: a second purge action on the same search must never be sent by accident
                New-ComplianceSearchAction -SearchName $name -Purge -PurgeType $PurgeType -Confirm:$false -ErrorAction Stop | Out-Null
                Write-Diagnostic "Purge started on $name ($PurgeType)"
                $purge = & $waitFor { Invoke-WithRetry -What 'Get-ComplianceSearchAction' -ScriptBlock { Get-ComplianceSearchAction -Identity "$($name)_Purge" -ErrorAction Stop } | Select-Object -First 1 } 'Purge'
                $log.Add((New-ActionLogEntry -Action "Purge$PurgeType" -Target $name -Result Done -Actor $session.Account -Detail ("Status: $($purge.Status). Query: $query. " + (Format-UntrustedText -Value $purge.Results -MaxLength 400))))
            }
            catch {
                $msg = $_.Exception.Message
                if ($msg -match "parameter name 'Purge'") {
                    $msg = "This account doesn't have the Search And Purge role. Add it to a Purview role group that has it, such as Organization Management or Data Investigator. Raw error: $msg"
                }
                $log.Add((New-ActionLogEntry -Action "Purge$PurgeType" -Target $name -Result Failed -Actor $session.Account -Detail $msg))
                throw $msg
            }
        }
        finally {
            $actionLogPath = Save-ActionLog -Skill 'purge-email' -Entries $log.ToArray() -OutputDirectory $OutputDirectory
        }
    }

    # 4. Per mailbox report and summary
    $csvPath = $null
    if ($hits) {
        $csvPath = Initialize-ReportFile -Skill 'purge-email' -Label ($Mode.ToLowerInvariant()) -OutputDirectory $OutputDirectory
        Export-ReportCsv -Path $csvPath -Records $hits
    }

    $purgeStatus = if ($purge) { "$($purge.Status)" } else { $null }
    $changes = if ($Mode -eq 'Preview' -and "$($search.Status)" -ne 'Completed') { @("Not known yet: the search is still running (status: $($search.Status)). Run the preview again with -SearchName $name to see what a purge would delete") }
               elseif ($Mode -eq 'Preview') { Get-PurgeChangeList -Items $items -Mailboxes $hits -PurgeType $PurgeType -Query $query }
               elseif ($purgeStatus -eq 'Completed') { @("Purged ($PurgeType) the messages matching $query, up to $($script:PurgeLimitPerMailbox) per mailbox, from $($hits.Count) mailboxes") }
               else { @("Started a $PurgeType purge of the messages matching $query. It was still running (status: $purgeStatus) when this script stopped waiting; check it in the Purview portal or with Get-ComplianceSearchAction $($name)_Purge") }
    $notice = Get-ChangeNotice -Mode $Mode -Changes $changes

    [pscustomobject]@{
        ChangesTenant       = $notice.ChangesTenant
        Mode                = $notice.Mode
        Warning             = $notice.Warning
        SignedInAs          = $session.Account
        TenantId            = $session.TenantId
        SearchName          = $name
        Query               = $query
        SearchStatus        = "$($search.Status)"
        ItemsFound          = $items
        MailboxesWithHits   = $hits.Count
        MailboxesOverLimit  = @($hits | Where-Object OverPurgeLimit).Count
        PurgeType           = $PurgeType
        PurgeStatus         = $purgeStatus
        CsvPath             = $csvPath
        ActionLogPath       = $actionLogPath
        Notes               = 'Microsoft removes at most 10 items per mailbox per purge, skips unindexed items and Teams messages, and keeps anything under a litigation or retention hold. The content search itself changes no mail and can be deleted in the Purview portal after the incident.'
    } | ConvertTo-Json -Depth 6
}
