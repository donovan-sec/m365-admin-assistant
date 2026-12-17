#Requires -Version 7.6
# Pure functions for the block-sender skill. No tenant calls here, so they can be unit tested offline.
. (Join-Path $PSScriptRoot '..' '..' '..' 'lib' 'M365Admin.Common.ps1')

# The Defender portal takes 20 entries at a time; the same cap here limits a bad paste
$script:MaxEntriesPerRun = 20
$script:MaxDays = 90
$script:LabelPattern = '[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
# Blocking one of these blocks mail from (and to) a large share of the internet
$script:SharedMailDomains = @(
    'gmail.com', 'googlemail.com', 'outlook.com', 'hotmail.com', 'live.com', 'msn.com', 'yahoo.com',
    'icloud.com', 'me.com', 'aol.com', 'proton.me', 'protonmail.com', 'gmx.com', 'gmx.net', 'zoho.com', 'yandex.com', 'mail.com'
)

function Get-SenderEntryKind {
    <#
    .SYNOPSIS
      Address (one sender), Domain (that domain only), Wildcard (*.domain: its subdomains only)
      or Invalid.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][AllowEmptyString()][string]$Entry)
    $domain = "$script:LabelPattern(?:\.$script:LabelPattern)+"
    if ($Entry -match "^[A-Za-z0-9.!#$%&'*+/=?^_``{|}~-]+@$domain$") { return 'Address' }
    if ($Entry -match "^\*\.$domain$") { return 'Wildcard' }
    if ($Entry -match "^$domain$") { return 'Domain' }
    return 'Invalid'
}

function Get-EntryDomain {
    <#
    .SYNOPSIS
      The domain an entry is about: the part after @, or the domain behind a wildcard.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Entry)
    return (($Entry -split '@')[-1] -replace '^\*\.', '').ToLowerInvariant()
}

function Test-CoversAcceptedDomain {
    <#
    .SYNOPSIS
      True if blocking this entry would block one of the tenant's own domains (or its users).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][string]$Entry,
        [string[]]$AcceptedDomains = @()
    )
    $kind = Get-SenderEntryKind -Entry $Entry
    $d = Get-EntryDomain -Entry $Entry
    foreach ($a in @($AcceptedDomains | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() })) {
        if ($kind -eq 'Wildcard') {
            if ($a.EndsWith(".$d")) { return $true }
        }
        elseif ($a -eq $d) { return $true }
    }
    return $false
}

function Get-BlockPlan {
    <#
    .SYNOPSIS
      What a run will do for one entry: Block, or Skip with the reason. Notes add the warnings
      the admin should hear before saying yes.
    .PARAMETER Existing
      The tenant's current sender entries (Get-TenantAllowBlockListItems -ListType Sender).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Entry,
        [string[]]$AcceptedDomains = @(),
        [AllowEmptyCollection()][object[]]$Existing = @()
    )
    $e = $Entry.Trim().ToLowerInvariant()
    $kind = Get-SenderEntryKind -Entry $e
    $plan = 'Block'
    $notes = [System.Collections.Generic.List[string]]::new()

    $match = @($Existing | Where-Object { "$($_.Value)".ToLowerInvariant() -eq $e })
    $blocked = $match | Where-Object { "$($_.Action)" -eq 'Block' } | Select-Object -First 1
    $allowed = $match | Where-Object { "$($_.Action)" -eq 'Allow' } | Select-Object -First 1

    if ($e -match "^\*\.$script:LabelPattern$") {
        $plan = 'Skip'; $notes.Add('Too broad: this would block a whole top level domain. Use the Defender portal if you really mean it.')
    }
    elseif ($kind -eq 'Invalid') {
        $plan = 'Skip'; $notes.Add('Not an email address, a domain or *.domain.')
    }
    elseif (Test-CoversAcceptedDomain -Entry $e -AcceptedDomains $AcceptedDomains) {
        $plan = 'Skip'; $notes.Add("That's your own domain or one of your own users. For a compromised user, use the compromised-account skill instead.")
    }
    elseif ($blocked) {
        $until = if ($blocked.ExpirationDate) { (ConvertTo-UtcDateTime -Value $blocked.ExpirationDate).ToString('yyyy-MM-dd HH:mm') + ' UTC' } else { 'it is removed (no expiry)' }
        $plan = 'Skip'; $notes.Add("Already blocked until $until.")
    }
    elseif ($allowed) {
        $plan = 'Skip'; $notes.Add('There is an allow entry for this sender. Someone allowed it on purpose, so review and remove that entry in the Defender portal first.')
    }

    if ($plan -eq 'Block') {
        $notes.Add('Your users also cannot send mail to it while the block is in place (bounce 550 5.7.703).')
        if ($kind -eq 'Domain') { $notes.Add("Doesn't cover subdomains. Add *.$e as well to block them.") }
        if ($kind -eq 'Wildcard') { $notes.Add("Covers subdomains only, not $(Get-EntryDomain -Entry $e) itself. Add that as well to block it.") }
        if ($script:SharedMailDomains -contains (Get-EntryDomain -Entry $e) -and $kind -ne 'Address') {
            $notes.Add('This is a shared consumer mail service. Blocking the whole domain blocks every customer or contact who uses it. Block the one address instead.')
        }
    }

    [pscustomobject]@{
        Entry = $e
        Kind  = $kind
        Plan  = $plan
        Notes = $notes.ToArray()
    }
}

function Get-BlockExpiration {
    <#
    .SYNOPSIS
      The UTC expiry for -Days, or $null for -NoExpiration. Days must be 1 to 90.
    #>
    [CmdletBinding()]
    param(
        [int]$Days = 30,
        [switch]$NoExpiration,
        [datetime]$Now = [datetime]::UtcNow
    )
    if ($NoExpiration) { return $null }
    if ($Days -lt 1 -or $Days -gt $script:MaxDays) { throw "Days must be between 1 and $($script:MaxDays), or use -NoExpiration." }
    return $Now.ToUniversalTime().AddDays($Days)
}

function Get-BlockNote {
    <#
    .SYNOPSIS
      The note stored on each entry, so anyone looking at the list later knows where it came from.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()][AllowEmptyString()][string]$Reason,
        [AllowNull()][AllowEmptyString()][string]$Actor
    )
    $note = 'Blocked with M365 Admin Assistant'
    if ($Actor) { $note += " by $Actor" }
    $r = Format-UntrustedText -Value $Reason -MaxLength 200
    if ($r) { $note += ": $r" }
    return $note
}

function Get-BlockChangeList {
    <#
    .SYNOPSIS
      The plain English list of changes for the warning.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [AllowEmptyCollection()][object[]]$Plans = @(),
        [AllowNull()][object]$Expiration
    )
    $until = if ($Expiration) { 'until ' + ([datetime]$Expiration).ToString('yyyy-MM-dd HH:mm') + ' UTC' } else { 'with no expiry, until someone removes it' }
    $targets = @($Plans | Where-Object Plan -eq 'Block')
    if (-not $targets) { return , @('Nothing. No entry in this request can be blocked.') }
    $lines = foreach ($p in $targets) {
        $what = switch ($p.Kind) {
            'Address' { "mail from and to $($p.Entry)" }
            'Domain' { "mail from and to the domain $($p.Entry)" }
            'Wildcard' { "mail from and to every subdomain of $(Get-EntryDomain -Entry $p.Entry)" }
        }
        "Block $what $until (incoming mail is quarantined as high confidence phishing)"
    }
    return , @($lines)
}
