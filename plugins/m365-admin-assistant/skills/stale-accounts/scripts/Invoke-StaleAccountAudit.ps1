#Requires -Version 7.6
<#
.SYNOPSIS
  Read-only report of enabled Entra ID accounts, members and guests, with no successful sign in
  for -Days.

.DESCRIPTION
  Reads every user's signInActivity from Microsoft Graph and classifies each enabled account as
  Active, Stale, NeverSignedIn or NewNeverUsed (created inside the window, no sign in yet).
  The last successful sign in wins over attempt timestamps, so a dormant account under password
  spray doesn't look active. Disabled accounts are kept in the CSV for reference only.

  Writes every account to a CSV and prints a JSON summary to stdout.
  Only GET requests touch tenant data. This script makes no changes to the tenant.

.PARAMETER Days
  The inactivity window, 1 to 3650. Default 180.

.PARAMETER OutputDirectory
  Where the CSV is written. Default ~/.m365-admin-skills/reports (owner only on macOS and Linux).

.PARAMETER AdminUPN
  Optional. The account you expect to sign in as; the script stops if the session belongs to
  someone else.

.PARAMETER UseDeviceCode
  Sign in with a device code instead of a browser window.

.NOTES
  Needs Microsoft Entra ID P1 or P2 for signInActivity.
  Graph delegated scopes: User.Read.All, AuditLog.Read.All
  Least privileged role: Reports Reader. Module: Microsoft.Graph.Authentication
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Parameters are used inside the Invoke-SkillMain scriptblock, which the analyzer cannot follow.')]
# Named parameters only: a stray space in "a, b" must fail, not land in another parameter
[CmdletBinding(PositionalBinding = $false)]
param(
    [ValidateRange(1, 3650)]
    [int]$Days = 180,

    [string]$OutputDirectory,
    [string]$AdminUPN,
    [switch]$UseDeviceCode
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'StaleAccounts.Helpers.ps1')

# Only the JSON summary reaches stdout; warnings and host output go to stderr
Invoke-SkillMain -ScriptBlock {
    # 1. Sign in with read scopes only
    $ctx = Connect-GraphSession -Scopes 'User.Read.All', 'AuditLog.Read.All' -AdminUPN $AdminUPN -UseDeviceCode:$UseDeviceCode

    # 2. Every user with sign in activity. Graph caps these pages at 500
    $select = 'id,displayName,userPrincipalName,userType,accountEnabled,createdDateTime,onPremisesSyncEnabled,assignedLicenses,signInActivity'
    try {
        $users = @(Invoke-GraphPagedRequest -Uri "https://graph.microsoft.com/v1.0/users?`$select=$select&`$top=500")
    }
    catch {
        $status = Get-HttpStatusCode -Exception $_.Exception
        if ($status -eq 403 -or "$($_.Exception.Message)" -match 'premium|license|Authorization_RequestDenied') {
            throw "Graph refused signInActivity. It needs a Microsoft Entra ID P1 or P2 license in the tenant, consent for AuditLog.Read.All, and a role such as Reports Reader or Global Reader. Raw error: $($_.Exception.Message)"
        }
        throw
    }
    Write-Diagnostic "Accounts read: $($users.Count)"

    # 3. Classify
    $now = [datetime]::UtcNow
    $cutoff = $now.AddDays(-$Days)
    $rows = @($users | ForEach-Object { ConvertTo-StaleAccountRow -User $_ -Now $now -Cutoff $cutoff })

    # 4. CSV (enabled first, never used and oldest at the top) and summary
    $sorted = @($rows | Sort-Object @{ e = 'AccountEnabled'; Descending = $true }, @{ e = { if ($_.LastSeen) { 1 } else { 0 } } }, LastSeen, UserPrincipalName)
    $csvPath = Initialize-ReportFile -Skill 'stale-accounts' -Label "${Days}d" -OutputDirectory $OutputDirectory
    Export-ReportCsv -Path $csvPath -Records $sorted

    $summary = Get-StaleAccountSummary -Rows $rows -Days $Days
    $summary | Add-Member -NotePropertyName SignedInAs -NotePropertyValue "$($ctx.Account)"
    $summary | Add-Member -NotePropertyName TenantId -NotePropertyValue "$($ctx.TenantId)"
    $summary | Add-Member -NotePropertyName CutoffUtc -NotePropertyValue $cutoff
    $summary | Add-Member -NotePropertyName CsvPath -NotePropertyValue $csvPath

    $summary | ConvertTo-Json -Depth 6
}
