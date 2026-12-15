#Requires -Version 7.0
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
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[^@\s]+@[^@\s]+\.[^@\s]+$')]
    [string]$UserPrincipalName,

    [ValidateRange(1, 180)]
    [int]$Days = 30,

    [string]$OutputDirectory = (Join-Path $HOME '.m365-admin-skills' 'reports'),

    [string]$AdminUPN
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'LoginAudit.Helpers.ps1')

# 1. Connect to Exchange Online (interactive or existing session only, never stored secrets)
if (-not (Get-Module -ListAvailable -Name ExchangeOnlineManagement)) {
    throw 'ExchangeOnlineManagement is not installed. Run: Install-Module ExchangeOnlineManagement -Scope CurrentUser'
}
Import-Module ExchangeOnlineManagement

$connected = Get-ConnectionInformation -ErrorAction SilentlyContinue |
    Where-Object { $_.State -eq 'Connected' } | Select-Object -First 1
if ($connected -and $AdminUPN -and $connected.UserPrincipalName -ne $AdminUPN) {
    throw "An Exchange Online session is already open as $($connected.UserPrincipalName), not $AdminUPN. Run Disconnect-ExchangeOnline first, or drop -AdminUPN."
}
if (-not $connected) {
    $connectParams = @{ ShowBanner = $false }
    if ($AdminUPN) { $connectParams.UserPrincipalName = $AdminUPN }
    Connect-ExchangeOnline @connectParams
}

# 2. Make sure audit ingestion is on, otherwise an empty result is misleading
try {
    if (-not (Get-AdminAuditLogConfig).UnifiedAuditLogIngestionEnabled) {
        throw 'Unified audit log ingestion is turned OFF in this tenant, so there is nothing to search.'
    }
}
catch [System.Management.Automation.CommandNotFoundException] {
    Write-Warning 'Could not confirm audit ingestion status (Get-AdminAuditLogConfig not available to this role).'
}

# 3. Page through results (ReturnLargeSet caps at 50,000 records per session)
$endDate   = (Get-Date).ToUniversalTime()
$startDate = $endDate.AddDays(-$Days)
$sessionId = [guid]::NewGuid().ToString()
$raw       = [System.Collections.Generic.List[object]]::new()
$expected  = 0

do {
    $batch = Search-UnifiedAuditLog -StartDate $startDate -EndDate $endDate `
        -UserIds $UserPrincipalName `
        -RecordType AzureActiveDirectoryStsLogon `
        -Operations UserLoggedIn, UserLoginFailed `
        -SessionId $sessionId -SessionCommand ReturnLargeSet -ResultSize 5000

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

# 5. Write the CSV (owner only, formulas neutralized) and print the summary
$isDefaultDir = -not $PSBoundParameters.ContainsKey('OutputDirectory')
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
if ($isDefaultDir -and -not $IsWindows) { & chmod 700 $OutputDirectory }

$safeName = $UserPrincipalName -replace '[^A-Za-z0-9._-]', '_'
$csvPath  = Join-Path $OutputDirectory ("login-audit_{0}_{1:yyyyMMddTHHmmssZ}.csv" -f $safeName, (Get-Date).ToUniversalTime())
# No -Force: a name collision fails loudly instead of overwriting an earlier report
New-Item -ItemType File -Path $csvPath | Out-Null
if (-not $IsWindows) { & chmod 600 $csvPath }
@($events) | ConvertTo-CsvSafeRecord | Export-Csv -Path $csvPath -Encoding utf8

$summary = Get-LoginAuditSummary -UserPrincipalName $UserPrincipalName -Days $Days -Events @($events)
$summary | Add-Member -NotePropertyName Complete -NotePropertyValue $retrieval.Complete
$summary | Add-Member -NotePropertyName ExpectedRecords -NotePropertyValue $retrieval.ExpectedRecords
$summary | Add-Member -NotePropertyName RetrievedRecords -NotePropertyValue $retrieval.RetrievedRecords
$summary | Add-Member -NotePropertyName CsvPath -NotePropertyValue (Resolve-Path $csvPath).Path
if ($retrieval.Warning) {
    $summary | Add-Member -NotePropertyName Warning -NotePropertyValue $retrieval.Warning
}

$summary | ConvertTo-Json -Depth 5
