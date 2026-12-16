BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'plugins' 'm365-admin-assistant' 'skills' 'revoke-sessions' 'scripts' 'RevokeSessions.Helpers.ps1')
    function New-User { param([string]$Upn = 'jane@contoso.com', [string]$Type = 'Member')
        [pscustomobject]@{ id = 'aaaaaaaa-0000-0000-0000-000000000001'; userPrincipalName = $Upn; userType = $Type; accountEnabled = $true }
    }
}

Describe 'Get-RevokePlan' {
    It 'plans a revoke for a member' {
        $p = Get-RevokePlan -Requested 'jane@contoso.com' -User (New-User) -SignedInAccount 'admin@contoso.com'
        $p.Plan | Should -Be 'Revoke'
        $p.Note | Should -BeNullOrEmpty
    }

    It 'skips a user that was not found' {
        (Get-RevokePlan -Requested 'nobody@contoso.com' -User $null).Plan | Should -Be 'Skip'
    }

    It 'skips guests, because Microsoft does not revoke external users' {
        $p = Get-RevokePlan -Requested 'g@contoso.com' -User (New-User -Type Guest)
        $p.Plan | Should -Be 'Skip'
        $p.Note | Should -Match 'external'
    }

    It 'still revokes your own account but says so' {
        $p = Get-RevokePlan -Requested 'admin@contoso.com' -User (New-User -Upn 'admin@contoso.com') -SignedInAccount 'admin@contoso.com'
        $p.Plan | Should -Be 'Revoke'
        $p.Note | Should -Match 'your own account'
    }
}

Describe 'Get-RevokeChangeList' {
    It 'lists only the users that will be revoked' {
        $plans = @(
            (Get-RevokePlan -Requested 'jane@contoso.com' -User (New-User)),
            (Get-RevokePlan -Requested 'nobody@contoso.com' -User $null)
        )
        $lines = Get-RevokeChangeList -Plans $plans
        $lines.Count | Should -Be 1
        $lines[0] | Should -Match 'jane@contoso.com'
    }

    It 'says nothing will change when no user qualifies' {
        $lines = Get-RevokeChangeList -Plans @((Get-RevokePlan -Requested 'x@contoso.com' -User $null))
        $lines[0] | Should -Match '^Nothing'
    }
}
