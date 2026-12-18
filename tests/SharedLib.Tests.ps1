Describe 'Self contained skills' {
    BeforeDiscovery {
        $skillsRoot = Join-Path $PSScriptRoot '..' 'plugins' 'm365-admin' 'skills'
        $skills = Get-ChildItem -LiteralPath $skillsRoot -Directory | ForEach-Object {
            @{
                Name       = $_.Name
                Dir        = $_.FullName
                HasScripts = Test-Path -LiteralPath (Join-Path $_.FullName 'scripts') -PathType Container
            }
        }
        $scripted = @($skills | Where-Object HasScripts)
    }

    BeforeAll {
        $source = Join-Path $PSScriptRoot '..' 'lib' 'M365Admin.Common.ps1'
        $sourceHash = (Get-FileHash -LiteralPath $source).Hash

        # Copy only skills/ somewhere with a space and brackets in the path, the way a
        # skills-only install would, so a path that escapes the skill folder can't resolve.
        $isolated = Join-Path ([System.IO.Path]::GetTempPath()) "skills only [$([guid]::NewGuid().ToString('N').Substring(0, 8))]"
        New-Item -ItemType Directory -Path $isolated | Out-Null
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot '..' 'plugins' 'm365-admin' 'skills') -Destination $isolated -Recurse
        $isolatedSkills = Join-Path $isolated 'skills'
    }

    AfterAll {
        if ($isolated) { Remove-Item -LiteralPath $isolated -Recurse -Force }
    }

    It '<Name> has a scripts folder if SKILL.md runs one' -ForEach $skills {
        $mentionsScripts = Select-String -LiteralPath (Join-Path $Dir 'SKILL.md') -Pattern '/scripts/' -SimpleMatch -Quiet
        if ($mentionsScripts) { $HasScripts | Should -BeTrue }
    }

    It '<Name> carries an identical copy of lib/M365Admin.Common.ps1' -ForEach $scripted {
        $copy = Join-Path $Dir 'scripts' 'M365Admin.Common.ps1'
        $copy | Should -Exist
        (Get-FileHash -LiteralPath $copy).Hash | Should -Be $sourceHash -Because 'run tools/Sync-SharedLib.ps1 after editing lib/'
    }

    It '<Name> loads its helpers with nothing but its own folder' -ForEach $scripted {
        $scripts = Join-Path $isolatedSkills $Name 'scripts'
        $helpers = Get-ChildItem -LiteralPath $scripts -Filter *.Helpers.ps1 -Recurse
        $helpers | Should -Not -BeNullOrEmpty
        foreach ($h in $helpers) {
            # A fresh process, so functions already loaded by other tests can't mask a broken path
            $found = pwsh -NoProfile -NonInteractive -Command "
                `$ErrorActionPreference = 'Stop'
                . '$($h.FullName -replace "'", "''")'
                @('Invoke-WithRetry', 'Connect-GraphSession', 'Connect-ExoSession') |
                    Where-Object { Get-Command `$_ -ErrorAction SilentlyContinue } | Measure-Object | ForEach-Object Count"
            $LASTEXITCODE | Should -Be 0 -Because "$($h.Name) failed to load in isolation"
            $found | Should -Be 3
        }
    }

    It '<Name> scripts parse in isolation' -ForEach $scripted {
        $files = Get-ChildItem -LiteralPath (Join-Path $isolatedSkills $Name) -Include *.ps1, *.psm1 -Recurse
        foreach ($f in $files) {
            $errors = $null
            [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$errors) | Out-Null
            $errors | Should -BeNullOrEmpty -Because $f.Name
        }
    }
}
