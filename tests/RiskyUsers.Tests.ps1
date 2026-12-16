BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'plugins' 'm365-admin-assistant' 'skills' 'risky-users' 'scripts' 'RiskyUsers.Helpers.ps1')
    function New-Risky { param([string]$Id, [string]$Level, [string]$State, [bool]$Deleted = $false, [string]$Updated = '2026-12-15T00:00:00Z')
        [pscustomobject]@{ id = $Id; userPrincipalName = "$Id@contoso.com"; userDisplayName = $Id; riskLevel = $Level; riskState = $State; riskDetail = 'none'; riskLastUpdatedDateTime = $Updated; isDeleted = $Deleted }
    }
    $script:Detections = @(
        [pscustomobject]@{ userId = 'jane'; riskEventType = 'leakedCredentials'; detectedDateTime = '2026-12-14T00:00:00Z' },
        [pscustomobject]@{ userId = 'jane'; riskEventType = 'unfamiliarFeatures'; detectedDateTime = '2026-12-15T03:00:00Z'; ipAddress = '203.0.113.9'; location = @{ countryOrRegion = 'NG' } },
        [pscustomobject]@{ userId = 'bob'; riskEventType = 'anonymizedIPAddress'; detectedDateTime = '2026-12-09T00:00:00Z' }
    )
}

Describe 'Test-OpenRisk' {
    It 'keeps at risk and confirmed compromised users' -ForEach @(@{ S = 'atRisk' }, @{ S = 'confirmedCompromised' }) {
        Test-OpenRisk -RiskyUser (New-Risky -Id 'x' -Level 'high' -State $S) | Should -BeTrue
    }

    It 'drops remediated, dismissed and deleted users' {
        Test-OpenRisk -RiskyUser (New-Risky -Id 'x' -Level 'none' -State 'remediated') | Should -BeFalse
        Test-OpenRisk -RiskyUser (New-Risky -Id 'x' -Level 'none' -State 'dismissed') | Should -BeFalse
        Test-OpenRisk -RiskyUser (New-Risky -Id 'x' -Level 'high' -State 'atRisk' -Deleted $true) | Should -BeFalse
    }
}

Describe 'ConvertTo-RiskyUserRow' {
    It 'joins the user''s detections, newest first' {
        $row = ConvertTo-RiskyUserRow -RiskyUser (New-Risky -Id 'jane' -Level 'high' -State 'atRisk') -Detections $script:Detections
        $row.Detections | Should -Be 2
        $row.LatestDetectionFrom | Should -Be '203.0.113.9 NG'
        $row.DetectionTypes | Should -Contain 'leakedCredentials x1'
    }
}

Describe 'Get-RiskyUserSummary' {
    It 'puts confirmed compromised first, then by level' {
        $rows = @(
            (ConvertTo-RiskyUserRow -RiskyUser (New-Risky -Id 'low1' -Level 'low' -State 'atRisk') -Detections @()),
            (ConvertTo-RiskyUserRow -RiskyUser (New-Risky -Id 'jane' -Level 'high' -State 'atRisk') -Detections $script:Detections),
            (ConvertTo-RiskyUserRow -RiskyUser (New-Risky -Id 'bob' -Level 'medium' -State 'confirmedCompromised') -Detections $script:Detections)
        )
        $s = Get-RiskyUserSummary -Rows $rows -Detections $script:Detections
        $s.TopUsers.UserPrincipalName | Should -Be @('bob@contoso.com', 'jane@contoso.com', 'low1@contoso.com')
        $s.ConfirmedCompromised | Should -Be 1
        $s.High | Should -Be 1
        $s.Low | Should -Be 1
        $s.DetectionTypes.Count | Should -Be 3
    }
}
