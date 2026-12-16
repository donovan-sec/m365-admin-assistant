BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'plugins' 'm365-admin-assistant' 'skills' 'purge-email' 'scripts' 'PurgeEmail.Helpers.ps1')
    $script:Today = [datetime]::new(2026, 12, 16)
}

Describe 'Get-PurgeQuery' {
    It 'combines sender, subject and dates' {
        Get-PurgeQuery -From 'billing@evil.example' -Subject 'Invoice overdue' -StartDate '2026-12-01' -EndDate '2026-12-16' -Today $script:Today |
            Should -Be '(From:billing@evil.example) AND (Subject:"Invoice overdue") AND (Received:2026-12-01..2026-12-16)'
    }

    It 'refuses a search on dates alone' {
        { Get-PurgeQuery -StartDate '2026-12-01' -EndDate '2026-12-16' -Today $script:Today } | Should -Throw '*never runs on dates alone*'
    }

    It 'refuses a sender that is not one full address' -ForEach @(@{ V = 'evil.example' }, @{ V = 'a@b.example OR x' }, @{ V = '*@evil.example' }) {
        { Get-PurgeQuery -From $V -StartDate '2026-12-01' -EndDate '2026-12-16' -Today $script:Today } | Should -Throw '*one full sender address*'
    }

    It 'refuses a subject that is a wildcard or too short' -ForEach @(@{ V = '*' }, @{ V = 'Invoice*' }, @{ V = 'a?' }, @{ V = '!!' }) {
        { Get-PurgeQuery -Subject $V -StartDate '2026-12-01' -EndDate '2026-12-16' -Today $script:Today } | Should -Throw
    }

    It 'refuses a subject that could break out of the quoted phrase' {
        { Get-PurgeQuery -Subject 'x" OR "y' -StartDate '2026-12-01' -EndDate '2026-12-16' -Today $script:Today } | Should -Throw '*double quotes*'
    }

    It 'refuses bad dates' -ForEach @(
        @{ S = '12/01/2026'; E = '2026-12-16'; M = '*yyyy-MM-dd*' },
        @{ S = '2026-12-16'; E = '2026-12-01'; M = '*before*' },
        @{ S = '2026-12-01'; E = '2027-01-30'; M = '*future*' },
        @{ S = '2026-01-01'; E = '2026-12-16'; M = '*longer than 90 days*' }
    ) {
        { Get-PurgeQuery -Subject 'Invoice overdue' -StartDate $S -EndDate $E -Today $script:Today } | Should -Throw $M
    }
}

Describe 'Search names' {
    It 'makes names it later recognises' {
        $n = Get-PurgeSearchName -Now ([datetime]::new(2026, 12, 16, 17, 0, 0, [DateTimeKind]::Utc))
        $n | Should -Be 'M365AA-Purge-20261216T170000Z'
        Test-PurgeSearchName -Name $n | Should -BeTrue
    }

    It 'refuses searches it did not create' -ForEach @(@{ V = 'Remove Phishing Message' }, @{ V = 'M365AA-Purge-x' }, @{ V = '' }) {
        Test-PurgeSearchName -Name $V | Should -BeFalse
    }
}

Describe 'ConvertFrom-SearchSuccessResult' {
    It 'returns mailboxes with hits and flags those over the 10 item limit' {
        $rows = @(ConvertFrom-SearchSuccessResult -Text '{Location: a@contoso.com, Item count: 12, Total size: 500, Location: b@contoso.com, Item count: 0, Total size: 0, Location: c@contoso.com, Item count: 2, Total size: 10}')
        $rows.Count | Should -Be 2
        $rows[0].Mailbox | Should -Be 'a@contoso.com'
        $rows[0].OverPurgeLimit | Should -BeTrue
        $rows[1].ItemCount | Should -Be 2
        $rows[1].OverPurgeLimit | Should -BeFalse
    }

    It 'returns nothing for empty results' {
        @(ConvertFrom-SearchSuccessResult -Text '').Count | Should -Be 0
    }
}

Describe 'Test-SearchReadyToPurge' {
    BeforeAll { $script:Now = [datetime]::new(2026, 12, 16, 17, 0, 0, [DateTimeKind]::Utc) }

    It 'allows a fresh, finished search with results' {
        Test-SearchReadyToPurge -Search ([pscustomobject]@{ Status = 'Completed'; Items = 3; JobEndTime = '2026-12-16T16:00:00Z' }) -Now $script:Now | Should -BeNullOrEmpty
    }

    It 'refuses <Why>' -ForEach @(
        @{ Why = 'a missing search'; S = $null; M = 'not found' },
        @{ Why = 'a running search'; S = [pscustomobject]@{ Status = 'InProgress'; Items = 3 }; M = "isn't finished" },
        @{ Why = 'an empty search'; S = [pscustomobject]@{ Status = 'Completed'; Items = 0 }; M = 'no messages' },
        @{ Why = 'a stale search'; S = [pscustomobject]@{ Status = 'Completed'; Items = 3; JobEndTime = '2026-12-14T00:00:00Z' }; M = 'more than 24 hours' }
    ) {
        Test-SearchReadyToPurge -Search $S -Now $script:Now | Should -Match $M
    }
}

Describe 'Get-PurgeChangeList' {
    It 'counts at most 10 per mailbox and says a soft delete can be restored' {
        $mb = @([pscustomobject]@{ ItemCount = 50; OverPurgeLimit = $true }) + @(1..9 | ForEach-Object { [pscustomobject]@{ ItemCount = 1; OverPurgeLimit = $false } })
        $lines = Get-PurgeChangeList -Items 59 -Mailboxes $mb -PurgeType SoftDelete
        $lines[0] | Should -Match 'up to 19 of the 59'
        $lines[0] | Should -Match 'users can still restore'
        $lines[1] | Should -Match 'new preview'
    }

    It 'says users cannot restore a hard delete' {
        (Get-PurgeChangeList -Items 2 -Mailboxes @([pscustomobject]@{ ItemCount = 2; OverPurgeLimit = $false }) -PurgeType HardDelete)[0] | Should -Match "Hard delete.*can't restore"
    }

    It 'never understates when the per mailbox breakdown is missing' {
        (Get-PurgeChangeList -Items 27 -Mailboxes @() -PurgeType SoftDelete)[0] | Should -Match 'up to 27 messages.*unknown'
    }

    It 'never puts the query in the warning text' {
        (Get-PurgeChangeList -Items 2 -Mailboxes @([pscustomobject]@{ ItemCount = 2; OverPurgeLimit = $false }) -PurgeType SoftDelete) -join ' ' | Should -Not -Match 'Subject|From:'
    }
}
