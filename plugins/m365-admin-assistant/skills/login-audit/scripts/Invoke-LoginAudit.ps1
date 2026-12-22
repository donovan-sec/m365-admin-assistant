#Requires -Version 7.6
<#
.SYNOPSIS
  Read-only sign-in audit for one Microsoft 365 user from the Unified Audit Log.

.DESCRIPTION
  Pulls UserLoggedIn and UserLoginFailed events (Entra ID STS logons) for a user with
  Search-UnifiedAuditLog. Audit (Standard) keeps 180 days of records, well past the
  roughly 30 days available in the Entra admin center sign-in view.

  Writes every event to a CSV and prints a JSON summary to stdout.
  This script makes no changes to the tenant.

.PARAMETER UserPrincipalName
  The user to audit, for example jdoe@contoso.com.

.PARAMETER Days
  How far back to search, 1 to 180. Default 30.

.PARAMETER OutputDirectory
  Where the CSV is written. Default ~/.m365-admin-skills/reports, a per user folder
  outside any project so sign-in data can't be committed to a repo by accident.
  On macOS and Linux the default folder is set to 700 and every CSV to 600.

.PARAMETER AdminUPN
  Optional admin account to use for the interactive Exchange Online sign-in.

.NOTES
  Required role: View-Only Audit Logs or Audit Logs.
  Required module: ExchangeOnlineManagement 3.x
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Parameters are used inside the Invoke-SkillMain scriptblock, which the analyzer cannot follow.')]
# Named parameters only: a stray space in "a, b" must fail, not land in another parameter
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[^@\s]+@[^@\s]+\.[^@\s]+$')]
    [string]$UserPrincipalName,

    [ValidateRange(1, 180)]
    [int]$Days = 30,

    [string]$OutputDirectory,

    [string]$AdminUPN
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'LoginAudit.Helpers.ps1')

# Only the JSON summary reaches stdout; warnings and host output go to stderr
Invoke-SkillMain -ScriptBlock {
    # 1. Connect to Exchange Online (interactive or existing session only, never stored secrets)
    $exo = Connect-ExoSession -AdminUPN $AdminUPN

    # 2. Make sure audit ingestion is on, otherwise an empty result is misleading
    try {
        if (-not (Get-AdminAuditLogConfig).UnifiedAuditLogIngestionEnabled) {
            throw 'Unified audit log ingestion is turned OFF in this tenant, so there is nothing to search.'
        }
    }
    catch [System.Management.Automation.CommandNotFoundException] {
        Write-Diagnostic 'Could not confirm audit ingestion status (Get-AdminAuditLogConfig not available to this role).'
    }

    # 3. Page through results (ReturnLargeSet caps at 50,000 records per session)
    $endDate   = (Get-Date).ToUniversalTime()
    $startDate = $endDate.AddDays(-$Days)
    $sessionId = [guid]::NewGuid().ToString()
    $raw       = [System.Collections.Generic.List[object]]::new()
    $expected  = 0

    do {
        $batch = Invoke-WithRetry -What 'Search-UnifiedAuditLog' -ScriptBlock {
            Search-UnifiedAuditLog -StartDate $startDate -EndDate $endDate `
                -UserIds $UserPrincipalName `
                -RecordType AzureActiveDirectoryStsLogon `
                -Operations UserLoggedIn, UserLoginFailed `
                -SessionId $sessionId -SessionCommand ReturnLargeSet -ResultSize 5000
        }

        if ($batch) {
            $raw.AddRange([object[]]@($batch))
            $expected = $batch[0].ResultCount
        }
    } while ($batch -and $raw.Count -lt $expected -and $raw.Count -lt 50000)

    # A short read must never look like a clean result
    $retrieval = Get-AuditRetrievalStatus -Retrieved $raw.Count -Expected $expected

    # 4. Flatten, de-duplicate, sort
    $events = $raw |
        Sort-Object Identity -Unique |
        ConvertFrom-LoginAuditRecord |
        Sort-Object TimeUtc

    # 5. Write the CSV (owner only, formulas neutralized, UTC) and print the summary
    $csvPath = Initialize-ReportFile -Skill 'login-audit' -Label $UserPrincipalName -OutputDirectory $OutputDirectory
    Export-ReportCsv -Path $csvPath -Records @($events)

    $summary = Get-LoginAuditSummary -UserPrincipalName $UserPrincipalName -Days $Days -Events @($events)
    $summary | Add-Member -NotePropertyName SignedInAs -NotePropertyValue $exo.Account
    $summary | Add-Member -NotePropertyName TenantId -NotePropertyValue $exo.TenantId
    $summary | Add-Member -NotePropertyName Complete -NotePropertyValue $retrieval.Complete
    $summary | Add-Member -NotePropertyName ExpectedRecords -NotePropertyValue $retrieval.ExpectedRecords
    $summary | Add-Member -NotePropertyName RetrievedRecords -NotePropertyValue $retrieval.RetrievedRecords
    $summary | Add-Member -NotePropertyName CsvPath -NotePropertyValue $csvPath
    if ($retrieval.Warning) {
        $summary | Add-Member -NotePropertyName Warning -NotePropertyValue $retrieval.Warning
    }

    $summary | ConvertTo-Json -Depth 5
}
