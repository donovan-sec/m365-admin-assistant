BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'plugins' 'm365-admin-assistant' 'skills' 'login-audit' 'scripts' 'LoginAudit.Helpers.ps1')

    function New-FakeRecord {
        param([string]$Operation, [string]$Ip, [int]$ErrorNumber = 0, [string]$UserAgent = 'Mozilla/5.0', [string]$Time = '2026-12-01T14:00:00')
        $data = @{
            CreationTime       = $Time
            Operation          = $Operation
            ClientIP           = $Ip
            ErrorNumber        = "$ErrorNumber"
            ApplicationId      = '00000002-0000-0ff1-ce00-000000000000'
            ExtendedProperties = @(
                @{ Name = 'UserAgent'; Value = $UserAgent },
                @{ Name = 'RequestType'; Value = 'OAuth2:Token' },
                @{ Name = 'ResultStatusDetail'; Value = 'Success' }
            )
            DeviceProperties   = @(
                @{ Name = 'OS'; Value = 'Windows10' },
                @{ Name = 'BrowserType'; Value = 'Edge' }
            )
        } | ConvertTo-Json -Depth 5
        [pscustomobject]@{ AuditData = $data }
    }
}

Describe 'ConvertFrom-LoginAuditRecord' {
    It 'flattens a successful sign-in' {
        $e = New-FakeRecord -Operation 'UserLoggedIn' -Ip '203.0.113.10' | ConvertFrom-LoginAuditRecord
        $e.Succeeded   | Should -BeTrue
        $e.ClientIP    | Should -Be '203.0.113.10'
        $e.OS          | Should -Be 'Windows10'
        $e.ErrorNumber | Should -Be 0
    }

    It 'keeps audit timestamps in UTC regardless of machine time zone' {
        $e = New-FakeRecord -Operation 'UserLoggedIn' -Ip '203.0.113.10' -Time '2026-12-01T14:00:00' | ConvertFrom-LoginAuditRecord
        $e.TimeUtc.Kind | Should -Be 'Utc'
        $e.TimeUtc.Hour | Should -Be 14
    }

    It 'maps known error codes' {
        $e = New-FakeRecord -Operation 'UserLoginFailed' -Ip '198.51.100.7' -ErrorNumber 50126 | ConvertFrom-LoginAuditRecord
        $e.Succeeded    | Should -BeFalse
        $e.ErrorMeaning | Should -Be 'Invalid username or password'
    }

    It 'flags legacy auth by user agent' {
        $e = New-FakeRecord -Operation 'UserLoggedIn' -Ip '198.51.100.7' -UserAgent 'BAV2ROPC' | ConvertFrom-LoginAuditRecord
        $e.LegacyAuthIndicator | Should -BeTrue
    }
}

Describe 'Get-LoginAuditSummary' {
    It 'counts successes, failures and IPs' {
        $events = @(
            New-FakeRecord -Operation 'UserLoggedIn'    -Ip '203.0.113.10'
            New-FakeRecord -Operation 'UserLoginFailed' -Ip '198.51.100.7' -ErrorNumber 50126
            New-FakeRecord -Operation 'UserLoginFailed' -Ip '198.51.100.7' -ErrorNumber 50053
        ) | ConvertFrom-LoginAuditRecord

        $s = Get-LoginAuditSummary -UserPrincipalName 'jdoe@contoso.com' -Days 30 -Events $events
        $s.TotalEvents        | Should -Be 3
        $s.Successes          | Should -Be 1
        $s.Failures           | Should -Be 2
        $s.DistinctIPs        | Should -Be 2
        $s.TopIPs[0].IP       | Should -Be '198.51.100.7'
        $s.TopIPs[0].Failures | Should -Be 2
    }

    It 'handles an empty result' {
        $s = Get-LoginAuditSummary -UserPrincipalName 'jdoe@contoso.com' -Days 30 -Events @()
        $s.TotalEvents | Should -Be 0
        $s.Failures    | Should -Be 0
    }
}

