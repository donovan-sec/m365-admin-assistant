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
  Where the CSV is written. Default ./reports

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

    [string]$OutputDirectory = (Join-Path (Get-Location) 'reports'),

    [string]$AdminUPN
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'LoginAudit.Helpers.ps1')

# 1. Connect to Exchange Online (interactive or existing session only, never stored secrets)
if (-not (Get-Module -ListAvailable -Name ExchangeOnlineManagement)) {
    throw 'ExchangeOnlineManagement is not installed. Run: Install-Module ExchangeOnlineManagement -Scope CurrentUser'
}
Import-Module ExchangeOnlineManagement

$connected = Get-ConnectionInformation -ErrorAction SilentlyContinue | Where-Object { $_.State -eq 'Connected' }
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

# 4. Flatten, de-duplicate, sort
$events = $raw |
    Sort-Object Identity -Unique |
    ConvertFrom-LoginAuditRecord |
    Sort-Object TimeUtc

# 5. Write the CSV and print the summary
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$safeName = $UserPrincipalName -replace '[^A-Za-z0-9._-]', '_'
$csvPath  = Join-Path $OutputDirectory ("login-audit_{0}_{1:yyyyMMdd-HHmm}.csv" -f $safeName, (Get-Date))
@($events) | Export-Csv -Path $csvPath -NoTypeInformation -Encoding utf8

$summary = Get-LoginAuditSummary -UserPrincipalName $UserPrincipalName -Days $Days -Events @($events)
$summary | Add-Member -NotePropertyName CsvPath -NotePropertyValue (Resolve-Path $csvPath).Path
if ($raw.Count -ge 50000) {
    $summary | Add-Member -NotePropertyName Warning -NotePropertyValue 'Hit the 50,000 record limit. Narrow -Days for a complete picture.'
}

$summary | ConvertTo-Json -Depth 5
