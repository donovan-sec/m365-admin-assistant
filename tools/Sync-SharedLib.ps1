#Requires -Version 7.4
<#
.SYNOPSIS
    Copies lib/M365Admin.Common.ps1 into every skill's scripts/ folder.
.DESCRIPTION
    Each skill has to be self contained: Claude and OpenAI both load a skill from its own folder,
    and OpenAI's directory makes no promise to keep files outside skills/. lib/ is the one copy you
    edit. Run this after changing it. tests/SharedLib.Tests.ps1 fails if any copy drifts.
.PARAMETER Check
    Report stale copies and exit 1 instead of writing them.
#>
[CmdletBinding()]
param([switch]$Check)

$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
$source = Join-Path $repo 'lib' 'M365Admin.Common.ps1'
$sourceBytes = [System.IO.File]::ReadAllBytes($source)
$stale = @()

foreach ($skill in Get-ChildItem -LiteralPath (Join-Path $repo 'plugins' 'm365-admin' 'skills') -Directory) {
    $scripts = Join-Path $skill.FullName 'scripts'
    if (-not (Test-Path -LiteralPath $scripts -PathType Container)) {
        # Fine for an instructions-only skill; an error if SKILL.md expects scripts it doesn't have
        $md = Join-Path $skill.FullName 'SKILL.md'
        if ((Test-Path -LiteralPath $md) -and (Select-String -LiteralPath $md -Pattern '/scripts/' -SimpleMatch -Quiet)) {
            throw "$($skill.Name)/SKILL.md references scripts/ but the folder is missing."
        }
        continue
    }
    $target = Join-Path $scripts 'M365Admin.Common.ps1'
    $same = (Test-Path -LiteralPath $target) -and
        [System.Linq.Enumerable]::SequenceEqual([byte[]]$sourceBytes, [byte[]][System.IO.File]::ReadAllBytes($target))
    if ($same) { continue }
    $stale += $skill.Name
    if (-not $Check) {
        [System.IO.File]::WriteAllBytes($target, $sourceBytes)
        Write-Output "updated $($skill.Name)"
    }
}

if ($Check -and $stale) {
    Write-Output "Stale copies of M365Admin.Common.ps1: $($stale -join ', '). Run tools/Sync-SharedLib.ps1."
    exit 1
}
if (-not $stale) { Write-Output 'All skill copies match lib/M365Admin.Common.ps1.' }
