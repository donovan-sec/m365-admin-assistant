BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'plugins' 'm365-admin-assistant' 'skills' 'stale-accounts' 'scripts' 'StaleAccounts.Helpers.ps1')

    $script:now = [datetime]::SpecifyKind([datetime]'2026-12-15T12:00:00', 'Utc')
    $script:cutoff = $script:now.AddDays(-180)

    function New-User {
        param([string]$Upn = 'a@contoso.com', [string]$Type = 'Member', [bool]$Enabled = $true, $Success, $Interactive, $NonInteractive,
              [string]$Created = '2022-01-01T00:00:00Z', [bool]$Licensed = $true, [bool]$Synced = $false)
        [pscustomobject]@{
            userPrincipalName = $Upn; displayName = $Upn; userType = $Type; accountEnabled = $Enabled; createdDateTime = $Created
            onPremisesSyncEnabled = $Synced; assignedLicenses = if ($Licensed) { @(@{ skuId = 'x' }) } else { @() }
            signInActivity = [pscustomobject]@{ lastSuccessfulSignInDateTime = $Success; lastSignInDateTime = $Interactive; lastNonInteractiveSignInDateTime = $NonInteractive }
        }
    }

    function Convert { param($User) ConvertTo-StaleAccountRow -User $User -Now $script:now -Cutoff $script:cutoff }
}

Describe 'ConvertTo-StaleAccountRow' {
    It 'calls a recent successful sign in Active' {
        $r = Convert (New-User -Success '2026-12-01T09:00:00Z')
        $r.Category      | Should -Be 'Active'
        $r.LastSeenBasis | Should -Be 'Successful'
        $r.DaysSince     | Should -Be 14
    }

    It 'calls an old successful sign in Stale' {
        (Convert (New-User -Success '2026-01-01T00:00:00Z')).Category | Should -Be 'Stale'
    }

    It 'does not let recent failed attempts make an unused account look active' {
        # Password spray: attempts last week, last success a year ago
        $r = Convert (New-User -Success '2025-12-01T00:00:00Z' -Interactive '2026-12-10T00:00:00Z')
        $r.Category                 | Should -Be 'Stale'
        $r.AttemptsAfterLastSuccess | Should -BeTrue
    }

    It 'treats attempts with no recorded success as not active once success tracking covers the window' {
        # Success is recorded from December 2023, so for a 180 day window a missing success is conclusive
        $r = Convert (New-User -Interactive '2026-11-01T00:00:00Z' -NonInteractive '2026-11-20T00:00:00Z')
        $r.Category                 | Should -Be 'Stale'
        $r.LastSeenBasis            | Should -Be 'Attempt'
        $r.AttemptsWithNoSuccess    | Should -BeTrue
    }

    It 'catches a dormant account being sprayed when it has never had a recorded success' {
        $r = Convert (New-User -Created '2022-01-01T00:00:00Z' -Interactive '2026-12-14T00:00:00Z')
        $r.Category              | Should -Be 'Stale'
        $r.AttemptsWithNoSuccess | Should -BeTrue
    }

    It 'still falls back to attempts when the window reaches back before success tracking began' {
        $longCutoff = [datetime]::SpecifyKind([datetime]'2023-01-01', 'Utc')
        $r = ConvertTo-StaleAccountRow -User (New-User -Interactive '2023-06-01T00:00:00Z') -Now $script:now -Cutoff $longCutoff
        $r.Category      | Should -Be 'Active'
        $r.LastSeenBasis | Should -Be 'Attempt'
    }

    It 'separates never used new accounts from old ones' {
        (Convert (New-User -Created '2026-12-01T00:00:00Z')).Category | Should -Be 'NewNeverUsed'
        (Convert (New-User -Created '2023-01-01T00:00:00Z')).Category | Should -Be 'NeverSignedIn'
    }

    It 'notes accounts created before Entra kept sign in activity' {
        (Convert (New-User -Created '2019-06-01T00:00:00Z')).CreatedBeforeTracking | Should -BeTrue
    }

    It 'reads timestamps as UTC' {
        (Convert (New-User -Success '2026-12-01T09:00:00Z')).LastSeen.Kind | Should -Be 'Utc'
    }
}

Describe 'Get-StaleAccountSummary' {
    BeforeAll {
        $users = @(
            New-User -Upn 'active@contoso.com' -Success '2026-12-01T00:00:00Z'
            New-User -Upn 'stale@contoso.com' -Success '2025-06-01T00:00:00Z'
            New-User -Upn 'stale-free@contoso.com' -Success '2025-07-01T00:00:00Z' -Licensed $false
            New-User -Upn 'never@contoso.com' -Created '2023-01-01T00:00:00Z'
            New-User -Upn 'g_x.com#EXT#@contoso.onmicrosoft.com' -Type 'Guest' -Success '2024-01-01T00:00:00Z' -Licensed $false
            New-User -Upn 'left@contoso.com' -Enabled $false -Success '2024-01-01T00:00:00Z'
        )
        $script:rows = @($users | ForEach-Object { Convert $_ })
        $script:s = Get-StaleAccountSummary -Rows $script:rows -Days 180
    }

    It 'counts only enabled accounts in the findings' {
        $s.EnabledAccounts  | Should -Be 5
        $s.DisabledAccounts | Should -Be 1
    }

    It 'splits members and guests' {
        $s.Members.Stale         | Should -Be 2
        $s.Members.NeverSignedIn | Should -Be 1
        $s.Guests.Stale          | Should -Be 1
    }

    It 'counts stale accounts that still hold a license' {
        $s.StaleOrUnusedLicensed | Should -Be 2
    }

    It 'lists the oldest first, never used accounts at the top' {
        $s.Oldest[0].UserPrincipalName | Should -Be 'never@contoso.com'
        $s.Oldest[1].UserPrincipalName | Should -Be 'g_x.com#EXT#@contoso.onmicrosoft.com'
    }
}
