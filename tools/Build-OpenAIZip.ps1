#Requires -Version 7.6
<#
.SYNOPSIS
    Builds the ZIP to upload to OpenAI's plugin portal (Create plugin, Skills only).
.DESCRIPTION
    Packages plugins/m365-admin-assistant (manifest, icon, skills, README and its banner; not evals) and adds
    a generated root plugin.json that marks the plugin Desktop only and names no specific assistant. The skills run local PowerShell with
    interactive sign in, so they can't run in a hosted thread. OpenAI documents the flag at
    https://developers.openai.com/plugins/deploy/desktop-only as
    extensions.com.openai.requires_local_executor in a root plugin.json.
    .claude-plugin/plugin.json stays the one manifest in the repo; this file only exists in the ZIP.
.PARAMETER OutputDirectory
    Where to write m365-admin-assistant-<version>-openai.zip. Default: dist/ in the repo.
#>
[CmdletBinding()]
param([string]$OutputDirectory)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem

$repo = Split-Path $PSScriptRoot -Parent
$plugin = Join-Path $repo 'plugins' 'm365-admin-assistant'
if (-not $OutputDirectory) { $OutputDirectory = Join-Path $repo 'dist' }

& (Join-Path $PSScriptRoot 'Sync-SharedLib.ps1') -Check | Out-Null
if ($LASTEXITCODE) { throw 'Shared file copies are stale. Run tools/Sync-SharedLib.ps1 first.' }

$manifest = Get-Content -LiteralPath (Join-Path $plugin '.claude-plugin' 'plugin.json') -Raw | ConvertFrom-Json -AsHashtable
# The Claude manifest's listing copy says "asking Claude"; OpenAI's guide asks for provider neutral text.
$manifest['description'] = $manifest['description'] -replace '\basking Claude\b', 'asking'
if ($manifest['description'] -match '\bClaude\b') { throw 'plugin.json description still names Claude; update the neutral rewrite above.' }
$manifest['extensions'] = [ordered]@{ 'com.openai' = [ordered]@{ requires_local_executor = $true } }

$stage = Join-Path ([System.IO.Path]::GetTempPath()) "m365-admin-assistant-openai-$([guid]::NewGuid().ToString('N'))"
try {
    New-Item -ItemType Directory -Path $stage | Out-Null
    foreach ($item in '.claude-plugin', 'assets', 'skills', 'README.md') {
        Copy-Item -LiteralPath (Join-Path $plugin $item) -Destination $stage -Recurse
    }
    Get-ChildItem -LiteralPath $stage -Recurse -Force -Filter '.DS_Store' | Remove-Item -Force
    $manifest | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $stage 'plugin.json') -Encoding utf8NoBOM

    if (Get-ChildItem -LiteralPath $stage -Recurse -Force | Where-Object { $_.LinkType }) {
        throw 'Symlinks found; OpenAI rejects them.'
    }

    New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
    $zip = Join-Path (Resolve-Path -LiteralPath $OutputDirectory) "m365-admin-assistant-$($manifest.version)-openai.zip"
    if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip }
    [System.IO.Compression.ZipFile]::CreateFromDirectory($stage, $zip, [System.IO.Compression.CompressionLevel]::Optimal, $false)

    # OpenAI's archive rules: forward slashes, no parent segments, no more than 5,000 entries
    $archive = [System.IO.Compression.ZipFile]::OpenRead($zip)
    try {
        $names = $archive.Entries.FullName
        if ($names | Where-Object { $_ -match '\\|(^|/)\.\.(/|$)' }) { throw 'ZIP has backslash or .. paths.' }
        if ($names.Count -gt 5000) { throw 'ZIP has more than 5,000 entries.' }
        if (-not ($names -contains 'plugin.json')) { throw 'ZIP is missing the root plugin.json.' }
        $skills = @($names | Where-Object { $_ -match '^skills/[^/]+/SKILL\.md$' }).Count
    }
    finally { $archive.Dispose() }

    Write-Output ("{0} ({1:N0} KB, {2} entries, {3} skills)" -f $zip, ((Get-Item -LiteralPath $zip).Length / 1KB), $names.Count, $skills)
}
finally {
    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
}
