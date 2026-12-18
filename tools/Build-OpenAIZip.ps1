#Requires -Version 7.6
<#
.SYNOPSIS
    Builds the ZIP to upload to OpenAI's plugin portal (Create plugin, Skills only).
.DESCRIPTION
    Packages plugins/m365-admin-assistant (manifest, icon, skills, README and its banner; no evals or
    tests) with a generated root plugin.json in the Agent Plugins 1.0.0 format:
      - only the fields that schema allows (it rejects unknown root keys such as displayName and icon)
      - extensions.com.openai.requires_local_executor = true, which marks the plugin Desktop only
        (https://developers.openai.com/plugins/deploy/desktop-only). The skills run local PowerShell
        with interactive sign in, so they can't run in a hosted thread.
      - listing name and icon under extensions.com.openai.interface
      - a description that names no specific assistant
    The generated manifest is validated against tools/agent-plugins.schema.json, a copy of
    https://agent-plugins.org/schemas/1.0.0/plugin.schema.json. .claude-plugin/plugin.json stays the
    one manifest in the repo; this file only exists in the ZIP.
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
$packaged = '.claude-plugin', 'assets', 'skills', 'README.md'

# Shared file copies must match their sources. Run the check in its own process so a stale
# $LASTEXITCODE from an earlier command in this session can't fake a result.
pwsh -NoProfile -NonInteractive -File (Join-Path $PSScriptRoot 'Sync-SharedLib.ps1') -Check | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Shared file copies are stale or misdeclared. Run tools/Sync-SharedLib.ps1 and fix what it reports.' }

# OpenAI rejects symlinks, and Copy-Item would follow them, so check the source tree before copying
$links = foreach ($item in $packaged) {
    $path = Join-Path $plugin $item
    Get-Item -LiteralPath $path -Force | Where-Object LinkType
    if (Test-Path -LiteralPath $path -PathType Container) {
        Get-ChildItem -LiteralPath $path -Recurse -Force | Where-Object LinkType
    }
}
if ($links) { throw "Symlinks found, which OpenAI rejects: $(($links.FullName) -join ', ')" }

$claude = Get-Content -LiteralPath (Join-Path $plugin '.claude-plugin' 'plugin.json') -Raw | ConvertFrom-Json -AsHashtable

# The Claude listing copy says "asking Claude"; OpenAI's guide asks for provider neutral text
$description = $claude['description'] -replace '\basking Claude\b', 'asking'
if ($description -match '\bClaude\b') { throw 'plugin.json description still names Claude; update the neutral rewrite above.' }

$manifest = [ordered]@{
    '$schema'   = 'https://agent-plugins.org/schemas/1.0.0/plugin.schema.json'
    name        = $claude['name']
    version     = $claude['version']
    description = $description
    author      = $claude['author']
    homepage    = $claude['homepage']
    repository  = $claude['repository']
    license     = $claude['license']
    keywords    = $claude['keywords']
    extensions  = [ordered]@{
        'com.openai' = [ordered]@{
            requires_local_executor = $true
            interface               = [ordered]@{
                displayName = $claude['displayName']
                logo        = './' + $claude['icon']
            }
        }
    }
}
$manifestJson = $manifest | ConvertTo-Json -Depth 6
if (-not (Test-Json -Json $manifestJson -SchemaFile (Join-Path $PSScriptRoot 'agent-plugins.schema.json') -ErrorAction SilentlyContinue)) {
    Test-Json -Json $manifestJson -SchemaFile (Join-Path $PSScriptRoot 'agent-plugins.schema.json') -ErrorAction Continue | Out-Null
    throw 'Generated plugin.json does not match the Agent Plugins 1.0.0 schema.'
}

$stage = Join-Path ([System.IO.Path]::GetTempPath()) "m365-admin-assistant-openai-$([guid]::NewGuid().ToString('N'))"
$tempZip = "$stage.zip"
try {
    New-Item -ItemType Directory -Path $stage | Out-Null
    foreach ($item in $packaged) {
        Copy-Item -LiteralPath (Join-Path $plugin $item) -Destination $stage -Recurse
    }
    # No eval suites, test folders or Finder files anywhere in the package
    Get-ChildItem -LiteralPath $stage -Recurse -Force -Directory |
        Where-Object Name -in 'evals', 'tests' | Remove-Item -Recurse -Force
    Get-ChildItem -LiteralPath $stage -Recurse -Force -Filter '.DS_Store' | Remove-Item -Force
    Set-Content -LiteralPath (Join-Path $stage 'plugin.json') -Value $manifestJson -Encoding utf8NoBOM

    # Same inputs give the same ZIP: stamp every file with the last commit time
    $stamp = [datetime]::Parse((git -C $repo log -1 --format=%cI)).ToUniversalTime()
    Get-ChildItem -LiteralPath $stage -Recurse -Force -File | ForEach-Object { $_.LastWriteTimeUtc = $stamp }

    [System.IO.Compression.ZipFile]::CreateFromDirectory($stage, $tempZip, [System.IO.Compression.CompressionLevel]::Optimal, $false)

    # OpenAI's archive rules, checked before the ZIP goes anywhere near the output folder
    $archive = [System.IO.Compression.ZipFile]::OpenRead($tempZip)
    try {
        $names = @($archive.Entries.FullName)
        if ($names | Where-Object { $_ -match '\\|(^|/)\.\.(/|$)' }) { throw 'ZIP has backslash or .. paths.' }
        if ($names.Count -gt 5000) { throw "ZIP has $($names.Count) entries; OpenAI allows 5,000." }
        if ($names -notcontains 'plugin.json') { throw 'ZIP is missing the root plugin.json.' }
        $skills = @($names | Where-Object { $_ -match '^skills/[^/]+/SKILL\.md$' }).Count
        if ($skills -lt 1) { throw 'ZIP has no skills; OpenAI requires at least one.' }
    }
    finally { $archive.Dispose() }
    if ((Get-Item -LiteralPath $tempZip).Length -gt 100MB) { throw 'ZIP is over 100 MB.' }

    New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
    $zip = Join-Path (Resolve-Path -LiteralPath $OutputDirectory) "$($manifest.name)-$($manifest.version)-openai.zip"
    Move-Item -LiteralPath $tempZip -Destination $zip -Force

    Write-Output ("{0} ({1:N0} KB, {2} entries, {3} skills)" -f $zip, ((Get-Item -LiteralPath $zip).Length / 1KB), $names.Count, $skills)
}
finally {
    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $tempZip -Force -ErrorAction SilentlyContinue
}
