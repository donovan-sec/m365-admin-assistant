#Requires -Version 7.6
<#
.SYNOPSIS
  Read only report of users Microsoft Entra ID Protection flags as at risk or confirmed
  compromised, with the risk detections behind them.

.DESCRIPTION
  Reads riskyUsers and riskDetections from Microsoft Graph. Users whose risk was remediated or
  dismissed are left out unless -IncludeRemediated is set.

  Microsoft documents that the riskyUsers API requires a Microsoft Entra ID P2 license. If the
  risk detections can't be read, the rest of the report still runs and the summary says so.

  Writes every risky user to a CSV and prints a JSON summary to stdout.
  Only GET requests touch tenant data. This script makes no changes to the tenant.

.PARAMETER Days
  How far back to read risk detections, 1 to 90. Default 30.

.PARAMETER IncludeRemediated
  Also list users whose risk was remediated or dismissed.

.PARAMETER OutputDirectory
  Where the CSV is written. Default ~/.m365-admin-skills/reports (owner only on macOS and Linux).

.PARAMETER AdminUPN
  Optional. The account you expect to sign in as; the script stops if the session belongs to
  someone else.

.PARAMETER UseDeviceCode
  Sign in with a device code instead of a browser window.

.NOTES
  Needs Microsoft Entra ID P2.
  Graph delegated scopes: IdentityRiskyUser.Read.All, IdentityRiskEvent.Read.All
  Roles: Security Reader, Global Reader, Security Operator or Security Administrator.
  Module: Microsoft.Graph.Authentication
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Parameters are used inside the Invoke-SkillMain scriptblock, which the analyzer cannot follow.')]
# Named parameters only: a stray space in "a, b" must fail, not land in another parameter
[CmdletBinding(PositionalBinding = $false)]
param(
    [ValidateRange(1, 90)][int]$Days = 30,
    [switch]$IncludeRemediated,
    [string]$OutputDirectory,
    [string]$AdminUPN,
    [switch]$UseDeviceCode
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'RiskyUsers.Helpers.ps1')

Invoke-SkillMain -ScriptBlock {
    $gaps = [System.Collections.Generic.List[string]]::new()

    # 1. Sign in with read scopes only
    $ctx = Connect-GraphSession -Scopes 'IdentityRiskyUser.Read.All', 'IdentityRiskEvent.Read.All' -AdminUPN $AdminUPN -UseDeviceCode:$UseDeviceCode

    # 2. Risky users
    try {
        $all = @(Invoke-GraphPagedRequest -Uri 'https://graph.microsoft.com/v1.0/identityProtection/riskyUsers?$top=500')
    }
    catch {
        if ((Get-HttpStatusCode -Exception $_.Exception) -eq 403 -or "$($_.Exception.Message)" -match 'premium|license|Authorization_RequestDenied') {
            throw "Graph refused the risky users list. It needs a Microsoft Entra ID P2 license, consent for IdentityRiskyUser.Read.All, and a role such as Security Reader, Global Reader, Security Operator or Security Administrator. Raw error: $($_.Exception.Message)"
        }
        throw
    }
    $risky = @(if ($IncludeRemediated) { $all } else { $all | Where-Object { Test-OpenRisk -RiskyUser $_ } })
    Write-Diagnostic "Risky users: $($risky.Count) of $($all.Count) in the list"

    # 3. Risk detections in the window
    $detections = @()
    try {
        $since = [datetime]::UtcNow.AddDays(-$Days).ToString('yyyy-MM-ddTHH:mm:ssZ')
        $uri = 'https://graph.microsoft.com/v1.0/identityProtection/riskDetections?$filter=' + [uri]::EscapeDataString("detectedDateTime ge $since") + '&$top=500'
        $detections = @(Invoke-GraphPagedRequest -Uri $uri)
    }
    catch {
        $gaps.Add("Risk detections not read (needs IdentityRiskEvent.Read.All): $($_.Exception.Message)")
    }

    # 4. CSV and summary
    $rows = @($risky | ForEach-Object { ConvertTo-RiskyUserRow -RiskyUser $_ -Detections $detections })
    $summary = Get-RiskyUserSummary -Rows $rows -Detections $detections
    $csvPath = Initialize-ReportFile -Skill 'risky-users' -Label 'tenant' -OutputDirectory $OutputDirectory
    Export-ReportCsv -Path $csvPath -Records $summary.Sorted


    [pscustomobject]@{
        ChangesTenant        = $false
        SignedInAs           = "$($ctx.Account)"
        TenantId             = "$($ctx.TenantId)"
        IncludesRemediated   = [bool]$IncludeRemediated
        DetectionWindowDays  = $Days
        RiskyUsers           = $summary.RiskyUsers
        ConfirmedCompromised = $summary.ConfirmedCompromised
        High                 = $summary.High
        Medium               = $summary.Medium
        Low                  = $summary.Low
        Hidden               = $summary.Hidden
        Detections           = $detections.Count
        DetectionTypes       = $summary.DetectionTypes
        TopUsers             = $summary.TopUsers
        Complete             = $gaps.Count -eq 0
        Gaps                 = $gaps.ToArray()
        CsvPath              = $csvPath
        Notes                = 'Risk comes from Microsoft Entra ID Protection signals. An empty list means Microsoft flagged nobody, not that nobody is compromised. Confirm, dismiss or remediate users in the Entra admin center under ID Protection.'
    } | ConvertTo-Json -Depth 6
}
