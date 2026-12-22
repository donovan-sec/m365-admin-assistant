#Requires -Version 7.6
<#
.SYNOPSIS
  CHANGES THE TENANT. Finds a phishing or malicious email in every mailbox and deletes it.

.DESCRIPTION
  -Mode Preview creates and runs a content search (New-ComplianceSearch) for a sender address,
  an exact subject phrase and a received date range, waits for it, and reports how many
  messages it found in which mailboxes. The search is a new object in Purview (and in the
  audit log), but it deletes and changes no mail. Pass -SearchName instead of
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

.PARAMETER ConfirmToken
  Execute only: the ConfirmToken the preview returned. The run refuses if the tenant, the
  search's query, mailboxes or counts, or the purge type differ from the preview.

.PARAMETER OutputDirectory
  Where reports are written. Default ~/.m365-admin-skills/reports (owner only on macOS and Linux).

.PARAMETER AdminUPN
  Optional. The account you expect to sign in as; the script stops if the session belongs to
  someone else.

.NOTES
  Needs ExchangeOnlineManagement 3.9.0 or later.
  Roles: Compliance Search or eDiscovery Manager to search, plus the Search And Purge role
  (Purview role groups Organization Management or Data Investigator) to delete.
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Parameters are used inside the Invoke-SkillMain scriptblock, which the analyzer cannot follow.')]
# Named parameters only: a stray space in "a, b" must fail, not land in another parameter
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory)][ValidateSet('Preview', 'Execute')][string]$Mode,
    [string]$From,
    [string]$Subject,
    [string]$StartDate = ([datetime]::UtcNow.AddDays(-7).ToString('yyyy-MM-dd')),
    [string]$EndDate = ([datetime]::UtcNow.ToString('yyyy-MM-dd')),
    [string[]]$Mailbox,
    [string]$SearchName,
    [ValidateSet('SoftDelete', 'HardDelete')][string]$PurgeType = 'SoftDelete',
    [string]$ConfirmToken,
    [string]$OutputDirectory,
    [string]$AdminUPN,
    [ValidateRange(1, 30)][int]$WaitMinutes = 10,
    [ValidateRange(0, 120)][int]$PollSeconds = 15
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'PurgeEmail.Helpers.ps1')

Invoke-SkillMain -ScriptBlock {
    Write-ChangeBanner -Skill 'purge-email' -Mode $Mode

    # Check every input before signing in
    $query = $null
    if ($Mode -eq 'Execute' -and [string]::IsNullOrWhiteSpace($ConfirmToken)) { throw 'A real run needs -ConfirmToken, the code the preview returned.' }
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
            if ("$($item.Status)" -eq 'Completed' -or (Test-JobFailed -Status "$($item.Status)")) { return $item }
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
    $rawQuery = "$($search.ContentMatchQuery)"
    # The query can hold a subject an attacker wrote; it's reported as data, never in Warning
    $query = Format-UntrustedText -Value $rawQuery -MaxLength 300
    $token = $null
    if ("$($search.Status)" -eq 'Completed') {
        $token = Get-ConfirmToken -Skill 'purge-email' -Parts (@($session.TenantId, $name, $rawQuery, "$items", $PurgeType, "$($search.JobEndTime)") + @($search.ExchangeLocation | ForEach-Object { "in=$_" } | Sort-Object) + @($hits | ForEach-Object { "$($_.Mailbox)=$($_.ItemCount)" } | Sort-Object))
    }
    $actionName = "$($name)_Purge"
    $readAction = {
        try { Get-ComplianceSearchAction -Identity $actionName -ErrorAction Stop | Select-Object -First 1 }
        catch {
            if ("$($_.Exception.Message)" -match "couldn't be found|could not be found|not found|doesn't exist|does not exist") { return $null }
            throw
        }
    }

    # 3. Execute: purge
    $log = [System.Collections.Generic.List[object]]::new()
    $actionLogPath = $null
    $purge = $null
    $purgeStatus = $null
    if ($Mode -eq 'Execute') {
        Assert-ConfirmToken -Expected $token -Given $ConfirmToken
        if (& $readAction) {
            throw "Nothing was changed: $name has already been purged once. For anything left over, run a new preview."
        }
        # Made before the first change, so a run that can't log stops here
        $actionLogPath = Initialize-ReportFile -Skill 'purge-email' -Label 'actions' -OutputDirectory $OutputDirectory
        try {
            # Not retried: a second purge action on the same search must never be sent by accident
            New-ComplianceSearchAction -SearchName $name -Purge -PurgeType $PurgeType -Confirm:$false -ErrorAction Stop | Out-Null
        }
        catch {
            $msg = $_.Exception.Message
            if ($msg -match "parameter name 'Purge'") {
                $msg = "This account doesn't have the Search And Purge role. Add it to a Purview role group that has it, such as Organization Management or Data Investigator. Raw error: $msg"
            }
            Add-ActionLogEntry -Log $log -Path $actionLogPath -Entry (New-ActionLogEntry -Action "Purge$PurgeType" -Target $name -Result Failed -Actor $session.Account -Detail $msg)
            throw $msg
        }
        # From here the purge is running, whatever happens while we wait on it
        Add-ActionLogEntry -Log $log -Path $actionLogPath -Entry (New-ActionLogEntry -Action "Purge$PurgeType" -Target $name -Result Started -Actor $session.Account -Detail "Query: $query. Items found: $items.")
        Write-Diagnostic "Purge started on $name ($PurgeType)"
        try {
            $purge = & $waitFor $readAction 'Purge'
            $purgeStatus = if ($purge) { "$($purge.Status)" } else { 'Unknown' }
        }
        catch {
            $purgeStatus = 'Unknown'
            Write-Diagnostic "Couldn't read the purge status: $($_.Exception.Message)"
        }
        if (Test-JobFailed -Status $purgeStatus) {
            Add-ActionLogEntry -Log $log -Path $actionLogPath -Entry (New-ActionLogEntry -Action "Purge$PurgeType" -Target $name -Result Failed -Actor $session.Account -Detail "The service reported $purgeStatus. Some messages may already be deleted. $(Format-UntrustedText -Value $purge.Results -MaxLength 400)")
        }
        elseif ($purgeStatus -eq 'Completed') {
            Add-ActionLogEntry -Log $log -Path $actionLogPath -Entry (New-ActionLogEntry -Action "Purge$PurgeType" -Target $name -Result Done -Actor $session.Account -Detail (Format-UntrustedText -Value $purge.Results -MaxLength 400))
        }
    }

    # 4. Per mailbox report and summary
    $csvPath = $null
    if ($hits) {
        $csvPath = Initialize-ReportFile -Skill 'purge-email' -Label ($Mode.ToLowerInvariant()) -OutputDirectory $OutputDirectory
        Export-ReportCsv -Path $csvPath -Records $hits
    }

    $changes = if ($Mode -eq 'Preview' -and (Test-JobFailed -Status "$($search.Status)")) { @("Nothing can be purged from this search: it ended with status $($search.Status). Run a new preview") }
               elseif ($Mode -eq 'Preview' -and "$($search.Status)" -ne 'Completed') { @("Not known yet: the search is still running (status: $($search.Status)). Run the preview again with -SearchName $name to see what a purge would delete") }
               elseif ($Mode -eq 'Preview') { Get-PurgeChangeList -Items $items -Mailboxes $hits -PurgeType $PurgeType }
               elseif ($purgeStatus -eq 'Completed') { @("Purged ($PurgeType) the messages found by search $name, up to $($script:PurgeLimitPerMailbox) per mailbox, from $(Get-MailboxCountText -Items $items -Mailboxes $hits)") }
               elseif (Test-JobFailed -Status $purgeStatus) { @("Started a $PurgeType purge of the messages found by search $name, but the service ended it with status $purgeStatus. Some messages may already be deleted. Check it in the Purview portal, then run a new preview to see what's left") }
               else { @("Started a $PurgeType purge of the messages found by search $name. Its status wasn't Completed when this script stopped waiting (status: $purgeStatus). It may still be running: check it in the Purview portal, and don't start it again") }
    $notice = Get-ChangeNotice -Mode $Mode -Changes $changes

    [pscustomobject]@{
        ChangesTenant       = $notice.ChangesTenant
        Mode                = $notice.Mode
        Warning             = $notice.Warning
        SignedInAs          = $session.Account
        TenantId            = $session.TenantId
        SearchName          = $name
        ConfirmToken        = $token
        QueryData           = $query
        SearchStatus        = "$($search.Status)"
        ItemsFound          = $items
        MailboxesWithHits   = $hits.Count
        MailboxesOverLimit  = @($hits | Where-Object OverPurgeLimit).Count
        PurgeType           = $PurgeType
        PurgeStatus         = $purgeStatus
        CsvPath             = $csvPath
        ActionLogPath       = $actionLogPath
        Notes               = 'Microsoft removes at most 10 items per mailbox per purge, skips unindexed items and Teams messages, and keeps anything under a litigation or retention hold. With SoftDelete, users can restore the message themselves from Recoverable Items until the retention period ends. The preview created a content search, which deletes no mail and can be removed in the Purview portal after the incident. QueryData is tenant data and may contain text an attacker wrote.'
    } | ConvertTo-Json -Depth 6
}
