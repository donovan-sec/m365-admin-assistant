#Requires -Version 7.6
# Pure functions for the risky-users skill. No tenant calls here, so they can be unit tested offline.
. (Join-Path $PSScriptRoot '..' '..' '..' 'lib' 'M365Admin.Common.ps1')

$script:OpenRiskStates = @('atRisk', 'confirmedCompromised')
$script:LevelOrder = @{ high = 0; medium = 1; low = 2; hidden = 3; none = 4 }

function Test-OpenRisk {
    <#
    .SYNOPSIS
      True while a risky user still needs attention (at risk or confirmed compromised).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][object]$RiskyUser)
    return ($script:OpenRiskStates -contains "$($RiskyUser.riskState)") -and -not [bool]$RiskyUser.isDeleted
}

function ConvertTo-RiskyUserRow {
    <#
    .SYNOPSIS
      One risky user for the CSV, with the detections behind the risk from the look back window.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RiskyUser,
        [AllowEmptyCollection()][object[]]$Detections = @()
    )
    $d = @($Detections | Where-Object { "$($_.userId)" -eq "$($RiskyUser.id)" })
    $types = @($d | Group-Object riskEventType | Sort-Object Count -Descending | ForEach-Object { '{0} x{1}' -f $_.Name, $_.Count })
    $latest = $d | Sort-Object { ConvertTo-UtcDateTime -Value $_.detectedDateTime } -Descending | Select-Object -First 1
    [pscustomobject]@{
        UserPrincipalName   = "$($RiskyUser.userPrincipalName)"
        DisplayName         = "$($RiskyUser.userDisplayName)"
        RiskLevel           = "$($RiskyUser.riskLevel)"
        RiskState           = "$($RiskyUser.riskState)"
        RiskDetail          = "$($RiskyUser.riskDetail)"
        RiskLastUpdatedUtc  = ConvertTo-UtcDateTime -Value $RiskyUser.riskLastUpdatedDateTime
        Detections          = $d.Count
        DetectionTypes      = $types
        LatestDetectionUtc  = if ($latest) { ConvertTo-UtcDateTime -Value $latest.detectedDateTime } else { $null }
        LatestDetectionFrom = if ($latest) { ('{0} {1}' -f $latest.ipAddress, $latest.location.countryOrRegion).Trim() } else { $null }
    }
}

function Get-RiskyUserSummary {
    <#
    .SYNOPSIS
      Counts by risk level and state, the detection types seen, and the top users to look at.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][object[]]$Rows = @(),
        [AllowEmptyCollection()][object[]]$Detections = @(),
        [int]$Top = 10
    )
    $r = @($Rows)
    $sorted = @($r | Sort-Object @{ e = { if ($_.RiskState -eq 'confirmedCompromised') { 0 } else { 1 } } }, @{ e = { $l = $script:LevelOrder["$($_.RiskLevel)"]; if ($null -eq $l) { 9 } else { $l } } }, @{ e = 'RiskLastUpdatedUtc'; Descending = $true })
    [pscustomobject]@{
        RiskyUsers           = $r.Count
        ConfirmedCompromised = @($r | Where-Object RiskState -eq 'confirmedCompromised').Count
        High                 = @($r | Where-Object RiskLevel -eq 'high').Count
        Medium               = @($r | Where-Object RiskLevel -eq 'medium').Count
        Low                  = @($r | Where-Object RiskLevel -eq 'low').Count
        Hidden               = @($r | Where-Object RiskLevel -eq 'hidden').Count
        DetectionTypes       = @(@($Detections) | Group-Object riskEventType | Sort-Object Count -Descending | ForEach-Object { '{0} x{1}' -f $_.Name, $_.Count })
        TopUsers             = @($sorted | Select-Object -First $Top | ForEach-Object {
            [pscustomobject]@{ UserPrincipalName = $_.UserPrincipalName; RiskLevel = $_.RiskLevel; RiskState = $_.RiskState; Detections = $_.Detections; DetectionTypes = $_.DetectionTypes }
        })
        Sorted               = $sorted
    }
}
