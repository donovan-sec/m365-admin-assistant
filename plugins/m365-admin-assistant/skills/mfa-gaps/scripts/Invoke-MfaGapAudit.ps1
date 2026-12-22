#Requires -Version 7.6
<#
.SYNOPSIS
  Read-only report of who has no MFA method registered, who relies on phone or email only, and
  which admins lack a phishing-resistant method.

.DESCRIPTION
  Reads the authentication methods registration report (userRegistrationDetails) from Microsoft
  Graph and classifies each user's strongest registered method: PhishingResistant (FIDO2,
  passkeys, Windows Hello for Business), AppOrToken (Authenticator, OATH), PhoneOrEmail, or None.

  Registration is not enforcement. Whether MFA is actually required at sign in depends on
  Conditional Access or security defaults, which this script doesn't evaluate.

  Writes every user to a CSV and prints a JSON summary to stdout.
  Only GET requests touch tenant data. This script makes no changes to the tenant.

.PARAMETER OutputDirectory
  Where the CSV is written. Default ~/.m365-admin-skills/reports (owner only on macOS and Linux).

.PARAMETER AdminUPN
  Optional. The account you expect to sign in as; the script stops if the session belongs to
  someone else.

.PARAMETER UseDeviceCode
  Sign in with a device code instead of a browser window.

.NOTES
  Needs Microsoft Entra ID P1 or P2. Graph delegated scope: AuditLog.Read.All
  Least privileged roles: Reports Reader, Security Reader or Global Reader.
  Module: Microsoft.Graph.Authentication
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Parameters are used inside the Invoke-SkillMain scriptblock, which the analyzer cannot follow.')]
# Named parameters only: a stray space in "a, b" must fail, not land in another parameter
[CmdletBinding(PositionalBinding = $false)]
param(
    [string]$OutputDirectory,
    [string]$AdminUPN,
    [switch]$UseDeviceCode
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'MfaGaps.Helpers.ps1')

# Only the JSON summary reaches stdout; warnings and host output go to stderr
Invoke-SkillMain -ScriptBlock {
    # 1. Sign in with read scopes only
    $ctx = Connect-GraphSession -Scopes 'AuditLog.Read.All' -AdminUPN $AdminUPN -UseDeviceCode:$UseDeviceCode

    # 2. Registration details for every enabled user
    try {
        $details = @(Invoke-GraphPagedRequest -Uri 'https://graph.microsoft.com/v1.0/reports/authenticationMethods/userRegistrationDetails')
    }
    catch {
        $status = Get-HttpStatusCode -Exception $_.Exception
        if ($status -eq 403 -or "$($_.Exception.Message)" -match 'premium|license|Authorization_RequestDenied') {
            throw "Graph refused the registration report. It needs a Microsoft Entra ID P1 or P2 license, consent for AuditLog.Read.All, and a role such as Reports Reader, Security Reader or Global Reader. Raw error: $($_.Exception.Message)"
        }
        throw
    }
    Write-Diagnostic "Users in report: $($details.Count)"

    # 3. Classify, write the CSV (admins and gaps first) and the summary
    $rows = @($details | ForEach-Object { ConvertTo-MfaGapRow -Detail $_ })
    $gapOrder = @{ NoMfa = 0; PhoneOnly = 1; AdminNotPhishingResistant = 2; None = 3 }
    $sorted = @($rows | Sort-Object @{ e = 'IsAdmin'; Descending = $true }, @{ e = { $gapOrder[$_.Gap] } }, UserType, UserPrincipalName)

    $csvPath = Initialize-ReportFile -Skill 'mfa-gaps' -Label 'tenant' -OutputDirectory $OutputDirectory
    Export-ReportCsv -Path $csvPath -Records $sorted

    $summary = Get-MfaGapSummary -Rows $rows
    $summary | Add-Member -NotePropertyName SignedInAs -NotePropertyValue "$($ctx.Account)"
    $summary | Add-Member -NotePropertyName TenantId -NotePropertyValue "$($ctx.TenantId)"
    $summary | Add-Member -NotePropertyName CsvPath -NotePropertyValue $csvPath

    $summary | ConvertTo-Json -Depth 6
}
