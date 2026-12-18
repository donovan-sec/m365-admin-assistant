Describe 'Shared library copies' {
    BeforeDiscovery {
        $repo = Join-Path $PSScriptRoot '..'
        $skills = Get-ChildItem (Join-Path $repo 'plugins' 'm365-admin' 'skills') -Directory |
            Where-Object { Test-Path (Join-Path $_.FullName 'scripts') } |
            ForEach-Object { @{ Name = $_.Name; Dir = $_.FullName } }
    }

    BeforeAll {
        $source = Join-Path $PSScriptRoot '..' 'lib' 'M365Admin.Common.ps1'
        $sourceHash = (Get-FileHash $source).Hash
    }

    It '<Name> carries an identical copy of lib/M365Admin.Common.ps1' -ForEach $skills {
        $copy = Join-Path $Dir 'scripts' 'M365Admin.Common.ps1'
        $copy | Should -Exist
        (Get-FileHash $copy).Hash | Should -Be $sourceHash -Because 'run tools/Sync-SharedLib.ps1 after editing lib/'
    }

    It '<Name> loads nothing from outside its own folder' -ForEach $skills {
        $hits = Get-ChildItem (Join-Path $Dir 'scripts') -Filter *.ps1 |
            Select-String -Pattern "'\.\.'\s+'\.\.'|\.\./\.\." -List
        $hits | Should -BeNullOrEmpty
    }
}
