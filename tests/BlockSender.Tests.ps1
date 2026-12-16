BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'plugins' 'm365-admin-assistant' 'skills' 'block-sender' 'scripts' 'BlockSender.Helpers.ps1')
    $script:Accepted = @('contoso.com', 'mail.contoso.com')
}

Describe 'Get-SenderEntryKind' {
    It 'recognises <V> as <K>' -ForEach @(
        @{ V = 'bad@evil.example'; K = 'Address' }, @{ V = 'evil.example'; K = 'Domain' }, @{ V = '*.evil.example'; K = 'Wildcard' },
        @{ V = 'not an entry'; K = 'Invalid' }, @{ V = 'evil'; K = 'Invalid' }, @{ V = 'a@b'; K = 'Invalid' }, @{ V = 'http://evil.example'; K = 'Invalid' }
    ) {
        Get-SenderEntryKind -Entry $V | Should -Be $K
    }
}

Describe 'Test-CoversAcceptedDomain' {
    It 'catches the tenant''s own domain, its users and wildcards over it' -ForEach @(
        @{ V = 'contoso.com' }, @{ V = 'ceo@contoso.com' }, @{ V = '*.contoso.com' }, @{ V = 'MAIL.CONTOSO.COM' }
    ) {
        Test-CoversAcceptedDomain -Entry $V.ToLowerInvariant() -AcceptedDomains $script:Accepted | Should -BeTrue
    }

    It 'leaves lookalike domains alone' {
        Test-CoversAcceptedDomain -Entry 'contoso.com.evil.example' -AcceptedDomains $script:Accepted | Should -BeFalse
        Test-CoversAcceptedDomain -Entry 'notcontoso.com' -AcceptedDomains $script:Accepted | Should -BeFalse
    }
}

Describe 'Get-BlockPlan' {
    It 'blocks an outside address and warns about outbound mail' {
        $p = Get-BlockPlan -Entry 'Bad@Evil.Example' -AcceptedDomains $script:Accepted
        $p.Plan | Should -Be 'Block'
        $p.Entry | Should -Be 'bad@evil.example'
        $p.Notes -join ' ' | Should -Match '5\.7\.703'
    }

    It 'tells the admin a domain block misses subdomains' {
        (Get-BlockPlan -Entry 'evil.example').Notes -join ' ' | Should -Match '\*\.evil\.example'
    }

    It 'tells the admin a wildcard misses the domain itself' {
        (Get-BlockPlan -Entry '*.evil.example').Notes -join ' ' | Should -Match 'not evil\.example itself'
    }

    It 'warns before blocking a shared consumer domain' {
        $p = Get-BlockPlan -Entry 'gmail.com'
        $p.Plan | Should -Be 'Block'
        $p.Notes -join ' ' | Should -Match 'shared consumer'
    }

    It 'does not warn about a single address at a consumer domain' {
        (Get-BlockPlan -Entry 'scammer@gmail.com').Notes -join ' ' | Should -Not -Match 'shared consumer'
    }

    It 'refuses <V>' -ForEach @(
        @{ V = 'contoso.com'; R = 'own domain' }, @{ V = '*.com'; R = 'Too broad' }, @{ V = 'junk'; R = 'Not an email' }
    ) {
        $p = Get-BlockPlan -Entry $V -AcceptedDomains $script:Accepted
        $p.Plan | Should -Be 'Skip'
        $p.Notes -join ' ' | Should -Match $R
    }

    It 'skips a sender that is already blocked' {
        $existing = @([pscustomobject]@{ Value = 'bad@evil.example'; Action = 'Block'; ExpirationDate = '2027-01-10T00:00:00Z' })
        $p = Get-BlockPlan -Entry 'bad@evil.example' -Existing $existing
        $p.Plan | Should -Be 'Skip'
        $p.Notes[0] | Should -Match '2027-01-10'
    }

    It 'skips a sender someone allowed on purpose' {
        $existing = @([pscustomobject]@{ Value = 'partner.example'; Action = 'Allow' })
        (Get-BlockPlan -Entry 'partner.example' -Existing $existing).Plan | Should -Be 'Skip'
    }
}

Describe 'Get-BlockExpiration' {
    It 'defaults to 30 days from now' {
        $now = [datetime]::new(2026, 12, 1, 0, 0, 0, [DateTimeKind]::Utc)
        Get-BlockExpiration -Now $now | Should -Be $now.AddDays(30)
    }

    It 'returns nothing for -NoExpiration' {
        Get-BlockExpiration -NoExpiration | Should -BeNullOrEmpty
    }

    It 'refuses <D> days' -ForEach @(@{ D = 0 }, @{ D = 91 }) {
        { Get-BlockExpiration -Days $D } | Should -Throw '*between 1 and 90*'
    }
}

Describe 'Get-BlockNote and Get-BlockChangeList' {
    It 'records who blocked it and why, on one line' {
        Get-BlockNote -Reason "INC-42`nsecond line" -Actor 'admin@contoso.com' | Should -Be 'Blocked with M365 Admin Assistant by admin@contoso.com: INC-42 second line'
    }

    It 'lists only entries that will be blocked, with the expiry' {
        $plans = @((Get-BlockPlan -Entry 'evil.example'), (Get-BlockPlan -Entry 'junk'))
        $lines = Get-BlockChangeList -Plans $plans -Expiration ([datetime]::new(2026, 12, 31, 0, 0, 0, [DateTimeKind]::Utc))
        $lines.Count | Should -Be 1
        $lines[0] | Should -Match 'from and to the domain evil\.example until 2026-12-31 00:00 UTC'
    }

    It 'says nothing will change when nothing qualifies' {
        (Get-BlockChangeList -Plans @((Get-BlockPlan -Entry 'junk')))[0] | Should -Match '^Nothing'
    }
}
