Describe 'Self contained skills' {
    BeforeDiscovery {
        $repo = Join-Path $PSScriptRoot '..'
        $config = Import-PowerShellDataFile -LiteralPath (Join-Path $repo 'tools' 'shared-files.psd1')
        $skills = Get-ChildItem -LiteralPath (Join-Path $repo 'plugins' 'm365-admin-assistant' 'skills') -Directory | ForEach-Object {
            @{
                Name       = $_.Name
                Dir        = $_.FullName
                HasScripts = Test-Path -LiteralPath (Join-Path $_.FullName 'scripts') -PathType Container
            }
        }
        $scripted = @($skills | Where-Object HasScripts)

        $copies = foreach ($s in $scripted) {
            foreach ($relative in @($config.AllSkills) + @($config.PerSkill[$s.Name] | Where-Object { $_ })) {
                $target = Join-Path $s.Dir 'scripts' (Split-Path $relative -Leaf)
                $source = Join-Path $repo $relative
                if ([System.IO.Path]::GetFullPath($source) -ne [System.IO.Path]::GetFullPath($target)) {
                    @{ Name = $s.Name; File = (Split-Path $relative -Leaf); Source = $source; Target = $target }
                }
            }
        }
    }

    BeforeAll {
        # Each skill gets its own empty folder, with a space and brackets in the path, the way an agent
        # that installs one skill would see it. Nothing outside that skill's folder can resolve.
        $isolatedRoot = Join-Path ([System.IO.Path]::GetTempPath()) "skill isolation [$([guid]::NewGuid().ToString('N').Substring(0, 8))]"
        New-Item -ItemType Directory -Path $isolatedRoot | Out-Null
    }

    AfterAll {
        if ($isolatedRoot) { Remove-Item -LiteralPath $isolatedRoot -Recurse -Force }
    }

    It 'shared-files.psd1 names only real skills and no skill has orphan copies' {
        $out = pwsh -NoProfile -NonInteractive -File (Join-Path $PSScriptRoot '..' 'tools' 'Sync-SharedLib.ps1') -Check
        $LASTEXITCODE | Should -Be 0 -Because ($out -join "`n")
    }

    It '<Name> has a scripts folder if SKILL.md runs one' -ForEach $skills {
        $mentionsScripts = Select-String -LiteralPath (Join-Path $Dir 'SKILL.md') -Pattern '/scripts/' -SimpleMatch -Quiet
        if ($mentionsScripts) { $HasScripts | Should -BeTrue }
    }

    It '<Name> carries an identical copy of <File>' -ForEach $copies {
        Test-Path -LiteralPath $Target | Should -BeTrue -Because "$Target should exist"
        (Get-FileHash -LiteralPath $Target).Hash | Should -Be (Get-FileHash -LiteralPath $Source).Hash -Because 'run tools/Sync-SharedLib.ps1 after editing the source'
    }

    It '<Name> loads its helpers from its own folder alone' -ForEach $scripted {
        $alone = Join-Path $isolatedRoot $Name
        New-Item -ItemType Directory -Path $alone | Out-Null
        Copy-Item -Path (Join-Path ([WildcardPattern]::Escape($Dir)) '*') -Destination $alone -Recurse

        $helpers = Get-ChildItem -LiteralPath (Join-Path $alone 'scripts') -Filter *.Helpers.ps1 -Recurse
        $helpers | Should -Not -BeNullOrEmpty
        foreach ($h in $helpers) {
            # A fresh process, so functions already loaded by other tests can't mask a broken path
            $found = pwsh -NoProfile -NonInteractive -Command "
                `$ErrorActionPreference = 'Stop'
                . '$($h.FullName -replace "'", "''")'
                @('Invoke-WithRetry', 'Connect-GraphSession', 'Connect-ExoSession') |
                    Where-Object { Get-Command `$_ -ErrorAction SilentlyContinue } | Measure-Object | ForEach-Object Count"
            $LASTEXITCODE | Should -Be 0 -Because "$($h.Name) failed to load with only its own skill folder present"
            $found | Should -Be 3
        }
    }

    It '<Name> scripts parse' -ForEach $scripted {
        foreach ($f in Get-ChildItem -LiteralPath $Dir -Include *.ps1, *.psm1 -Recurse) {
            $errors = $null
            [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$errors) | Out-Null
            $errors | Should -BeNullOrEmpty -Because $f.Name
        }
    }
}
