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
.NOTES
    Always fails, with or without -Check, on a PerSkill key that isn't a skill folder and on an
    orphan: a file in scripts/ named like a shared file that the skill isn't declared to get.
#>
[CmdletBinding()]
param([switch]$Check)

$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
$config = Import-PowerShellDataFile -LiteralPath (Join-Path $PSScriptRoot 'shared-files.psd1')
$skillsRoot = Join-Path $repo 'plugins' 'm365-admin-assistant' 'skills'
$stale = @()
$problems = @()

$skillNames = @(Get-ChildItem -LiteralPath $skillsRoot -Directory | ForEach-Object Name)
foreach ($key in $config.PerSkill.Keys) {
    if ($key -notin $skillNames) { $problems += "shared-files.psd1 lists '$key', which isn't a skill folder" }
}
# Every file name the config shares, so a leftover copy under any skill can be spotted
$sharedLeaves = @(@($config.AllSkills) + @($config.PerSkill.Values | ForEach-Object { $_ }) | ForEach-Object { Split-Path $_ -Leaf } | Sort-Object -Unique)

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
    $declared = @($sources | ForEach-Object { Split-Path $_ -Leaf })
    foreach ($file in Get-ChildItem -LiteralPath $scripts -File) {
        if ($file.Name -notin $sharedLeaves -or $file.Name -in $declared) { continue }
        # A skill's own source file isn't a copy (mail-forwarding owns MailForwarding.Helpers.ps1)
        $ownsIt = $sources + @($config.PerSkill.Values | ForEach-Object { $_ }) | Where-Object {
            [System.IO.Path]::GetFullPath((Join-Path $repo $_)) -eq $file.FullName
        }
        if (-not $ownsIt) { $problems += "$($skill.Name)/scripts/$($file.Name) is a copy the skill isn't declared to get (orphan)" }
    }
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

if ($problems) {
    $problems | ForEach-Object { Write-Output "ERROR: $_" }
    exit 1
}
if ($Check -and $stale) {
    Write-Output "Stale or missing copies: $($stale -join ', '). Run tools/Sync-SharedLib.ps1."
    exit 1
}
if (-not $stale) { Write-Output 'All shared file copies match their sources.' }
exit 0
