#Requires -Version 7.6
<#
.SYNOPSIS
    Copies shared PowerShell files into each skill's scripts/ folder, as listed in tools/shared-files.psd1.
.DESCRIPTION
    Each skill has to work from its own folder: agents load a skill by itself, and OpenAI's plugin
    directory makes no promise to keep files outside skills/. Edit the source file named in
    shared-files.psd1, then run this. tests/SharedLib.Tests.ps1 fails if any copy drifts.
.PARAMETER Check
    Report stale or missing copies and exit 1 instead of writing them.
#>
[CmdletBinding()]
param([switch]$Check)

$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
$config = Import-PowerShellDataFile -LiteralPath (Join-Path $PSScriptRoot 'shared-files.psd1')
$skillsRoot = Join-Path $repo 'plugins' 'm365-admin-assistant' 'skills'
$stale = @()

foreach ($skill in Get-ChildItem -LiteralPath $skillsRoot -Directory) {
    $scripts = Join-Path $skill.FullName 'scripts'
    if (-not (Test-Path -LiteralPath $scripts -PathType Container)) {
        # Fine for an instructions-only skill; an error if SKILL.md expects scripts it doesn't have
        $md = Join-Path $skill.FullName 'SKILL.md'
        if ((Test-Path -LiteralPath $md) -and (Select-String -LiteralPath $md -Pattern '/scripts/' -SimpleMatch -Quiet)) {
            throw "$($skill.Name)/SKILL.md references scripts/ but the folder is missing."
        }
        continue
    }

    $sources = @($config.AllSkills) + @($config.PerSkill[$skill.Name] | Where-Object { $_ })
    foreach ($relative in $sources) {
        $source = Join-Path $repo $relative
        $target = Join-Path $scripts (Split-Path $relative -Leaf)
        # A skill's own file is its source, not a copy (mail-forwarding owns MailForwarding.Helpers.ps1)
        if ([System.IO.Path]::GetFullPath($source) -eq [System.IO.Path]::GetFullPath($target)) { continue }

        $sourceBytes = [System.IO.File]::ReadAllBytes($source)
        $same = (Test-Path -LiteralPath $target) -and
            [System.Linq.Enumerable]::SequenceEqual([byte[]]$sourceBytes, [byte[]][System.IO.File]::ReadAllBytes($target))
        if ($same) { continue }

        $stale += "$($skill.Name)/scripts/$(Split-Path $relative -Leaf)"
        if (-not $Check) {
            [System.IO.File]::WriteAllBytes($target, $sourceBytes)
            Write-Output "updated $($stale[-1])"
        }
    }
}

if ($Check -and $stale) {
    Write-Output "Stale or missing copies: $($stale -join ', '). Run tools/Sync-SharedLib.ps1."
    exit 1
}
if (-not $stale) { Write-Output 'All shared file copies match their sources.' }
