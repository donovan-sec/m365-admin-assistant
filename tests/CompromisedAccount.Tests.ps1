BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'plugins' 'm365-admin-assistant' 'skills' 'compromised-account' 'scripts' 'CompromisedAccount.Helpers.ps1')
    function New-User { param([string]$Upn = 'jane@contoso.com', [string]$Type = 'Member', [bool]$Enabled = $true)
        [pscustomobject]@{ id = 'u1'; userPrincipalName = $Upn; userType = $Type; accountEnabled = $Enabled }
    }
}

Describe 'Get-CompromisePlan' {
    It 'disables, then revokes, an active member' {
        $p = @(Get-CompromisePlan -User (New-User) -SignedInAccount 'admin@contoso.com')
        $p.Step | Should -Be @('DisableAccount', 'RevokeSessions')
        $p.Plan | Should -Be @('Do', 'Do')
    }

    It 'skips disabling an account that is already off' {
        (Get-CompromisePlan -User (New-User -Enabled $false))[0].Plan | Should -Be 'Skip'
    }

    It 'skips revoking a guest' {
        (Get-CompromisePlan -User (New-User -Type Guest))[1].Plan | Should -Be 'Skip'
    }

    It 'refuses the admin''s own account' {
        { Get-CompromisePlan -User (New-User -Upn 'admin@contoso.com') -SignedInAccount 'admin@contoso.com' } | Should -Throw '*lock you out*'
    }
}

Describe 'Get-CompromiseChangeList' {
    It 'lists each step that will run' {
        $lines = Get-CompromiseChangeList -Plan (Get-CompromisePlan -User (New-User)) -UserPrincipalName 'jane@contoso.com'
        $lines.Count | Should -Be 2
        $lines[0] | Should -Match '^Disable jane'
    }

    It 'says nothing will change when no step runs' {
        $lines = Get-CompromiseChangeList -Plan (Get-CompromisePlan -User (New-User -Type Guest -Enabled $false)) -UserPrincipalName 'g@contoso.com'
        $lines[0] | Should -Match '^Nothing'
    }
}

Describe 'Sign in evidence' {
    BeforeAll {
        $script:SignIns = @(
            [pscustomobject]@{ createdDateTime = '2026-12-15T03:00:00Z'; appDisplayName = 'Exchange'; ipAddress = '203.0.113.9'; clientAppUsed = 'IMAP4'; status = @{ errorCode = 0 }; riskLevelDuringSignIn = 'high'; location = @{ city = 'Lagos'; countryOrRegion = 'NG' } },
            [pscustomobject]@{ createdDateTime = '2026-12-15T02:59:00Z'; appDisplayName = 'Portal'; ipAddress = '203.0.113.9'; clientAppUsed = 'Browser'; status = @{ errorCode = 50126 }; riskLevelDuringSignIn = 'none'; location = @{ city = 'Lagos'; countryOrRegion = 'NG' } },
            [pscustomobject]@{ createdDateTime = '2026-12-14T15:00:00Z'; appDisplayName = 'Teams'; ipAddress = '198.51.100.4'; clientAppUsed = 'Mobile Apps and Desktop clients'; status = @{ errorCode = 0 }; riskLevelDuringSignIn = 'none'; location = @{ city = 'Dallas'; countryOrRegion = 'US' } }
        )
    }

    It 'flags failures, risk and legacy authentication' {
        $rows = @($script:SignIns | ConvertTo-SignInEvidence)
        $rows[0].Flag | Should -Be 'Risk:high LegacyAuth'
        $rows[1].Flag | Should -Be 'Failed'
        $rows[2].Flag | Should -Be ''
    }

    It 'summarises countries, IPs and flags' {
        $s = Get-SignInSummary -Evidence @($script:SignIns | ConvertTo-SignInEvidence) -Truncated $true
        $s.Count | Should -Be 3
        $s.Countries | Should -Be @('NG (2)', 'US (1)')
        $s.DistinctIps | Should -Be 2
        $s.Failed | Should -Be 1
        $s.Risky | Should -Be 1
        $s.LegacyAuth | Should -Be 1
        $s.Truncated | Should -BeTrue
    }
}

Describe 'ConvertTo-AuthMethodEvidence' {
    It 'flags a method added inside the window' {
        $m = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod'; displayName = 'Pixel'; createdDateTime = '2026-12-15T03:05:00Z' }
        $r = $m | ConvertTo-AuthMethodEvidence -Since ([datetime]::new(2026, 12, 9, 0, 0, 0, [DateTimeKind]::Utc))
        $r.Item | Should -Be 'microsoftAuthenticator'
        $r.Flag | Should -Be 'RecentlyAdded'
    }

    It 'does not flag an older method or one without a date' {
        $since = [datetime]::new(2026, 12, 9, 0, 0, 0, [DateTimeKind]::Utc)
        ([pscustomobject]@{ '@odata.type' = '#microsoft.graph.fido2AuthenticationMethod'; createdDateTime = '2025-01-01T00:00:00Z' } | ConvertTo-AuthMethodEvidence -Since $since).Flag | Should -Be ''
        ([pscustomobject]@{ '@odata.type' = '#microsoft.graph.passwordAuthenticationMethod' } | ConvertTo-AuthMethodEvidence -Since $since).Flag | Should -Be ''
    }
}

Describe 'Get-InboxRuleRisk' {
    It 'flags the classic attacker rule' {
        $r = [pscustomobject]@{ Name = '.'; MoveToFolder = 'Jane\RSS Feeds'; MarkAsRead = $true }
        Get-InboxRuleRisk -Rule $r | Should -Be @('MovesTo:RSS Feeds', 'MarksRead', 'ThrowawayName')
    }

    It 'flags forwarding and deletes' {
        $r = [pscustomobject]@{ Name = 'Keep tidy'; ForwardTo = @('"X" [SMTP:x@evil.example]'); DeleteMessage = $true }
        Get-InboxRuleRisk -Rule $r | Should -Be @('Forwards', 'Deletes')
    }

    It 'leaves an ordinary rule alone' {
        @(Get-InboxRuleRisk -Rule ([pscustomobject]@{ Name = 'Newsletters'; MoveToFolder = 'Jane\Newsletters' })).Count | Should -Be 0
    }
}
