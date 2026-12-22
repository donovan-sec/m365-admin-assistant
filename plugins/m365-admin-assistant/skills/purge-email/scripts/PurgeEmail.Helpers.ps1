#Requires -Version 7.6
# Pure functions for the purge-email skill. No tenant calls here, so they can be unit tested offline.
. (Join-Path $PSScriptRoot 'M365Admin.Common.ps1')

$script:SearchNamePrefix = 'M365AA-Purge-'
$script:SearchNamePattern = '^M365AA-Purge-\d{8}T\d{6}Z$'
# Microsoft removes at most 10 items per mailbox per purge action
$script:PurgeLimitPerMailbox = 10
$script:MaxSearchAgeHours = 24
$script:MaxWindowDays = 90

function ConvertTo-SearchDate {
    <#
    .SYNOPSIS
      Parses a yyyy-MM-dd date, or throws.
    #>
    [CmdletBinding()]
    [OutputType([datetime])]
    param([Parameter(Mandatory)][string]$Value, [Parameter(Mandatory)][string]$Name)
    $d = [datetime]::MinValue
    if (-not [datetime]::TryParseExact($Value, 'yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture, 'None', [ref]$d)) {
        throw "$Name must be a date in yyyy-MM-dd form, for example 2026-12-01."
    }
    return $d
}

function Get-PurgeQuery {
    <#
    .SYNOPSIS
      Builds the content search query (KQL) from a sender address, an exact subject phrase and a
      received date range. Throws on anything that could widen the search by accident.
    .DESCRIPTION
      At least a sender or a subject is required, so a purge can never match on dates alone.
      The sender must be one full address. The subject can't contain double quotes, which would
      end the quoted phrase and let the rest run as query syntax.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [string]$From,
        [string]$Subject,
        [Parameter(Mandatory)][string]$StartDate,
        [Parameter(Mandatory)][string]$EndDate,
        [datetime]$Today = [datetime]::UtcNow.Date
    )
    if ([string]::IsNullOrWhiteSpace($From) -and [string]::IsNullOrWhiteSpace($Subject)) {
        throw 'Give a sender (-From), a subject (-Subject) or both. A purge never runs on dates alone.'
    }
    $parts = [System.Collections.Generic.List[string]]::new()
    if (-not [string]::IsNullOrWhiteSpace($From)) {
        $f = $From.Trim()
        # Letters, digits and . _ % + ' - only: a * or other query character could widen the search
        if ($f -notmatch "^[A-Za-z0-9._%+'-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$") {
            throw "-From must be one full sender address, for example billing@evil.example: $f"
        }
        $parts.Add("(From:$f)")
    }
    if (-not [string]::IsNullOrWhiteSpace($Subject)) {
        $s = $Subject.Trim()
        if ($s -match '["*?\p{Cc}]') { throw '-Subject cannot contain double quotes, wildcards (* or ?) or control characters.' }
        if (([regex]::Matches($s, '\w')).Count -lt 3) { throw '-Subject needs at least three letters or digits, so it matches one email, not everything.' }
        if ($s.Length -gt 200) { throw '-Subject is longer than 200 characters. Use a distinctive part of it.' }
        $parts.Add("(Subject:`"$s`")")
    }
    $start = ConvertTo-SearchDate -Value $StartDate -Name '-StartDate'
    $end = ConvertTo-SearchDate -Value $EndDate -Name '-EndDate'
    if ($end -lt $start) { throw '-EndDate is before -StartDate.' }
    if ($end -gt $Today.AddDays(1)) { throw '-EndDate is in the future.' }
    if (($end - $start).TotalDays -gt $script:MaxWindowDays) { throw "The date range is longer than $($script:MaxWindowDays) days. Narrow it." }
    $parts.Add(('(Received:{0}..{1})' -f $start.ToString('yyyy-MM-dd'), $end.ToString('yyyy-MM-dd')))
    return ($parts -join ' AND ')
}

function Get-PurgeSearchName {
    <#
    .SYNOPSIS
      A unique search name this skill recognises later, such as M365AA-Purge-20261216T170000Z.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([datetime]$Now = [datetime]::UtcNow)
    return $script:SearchNamePrefix + $Now.ToUniversalTime().ToString('yyyyMMddTHHmmssZ', [System.Globalization.CultureInfo]::InvariantCulture)
}

function Test-PurgeSearchName {
    <#
    .SYNOPSIS
      True only for a name this skill made, so Execute never purges someone else's search.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()][AllowEmptyString()][string]$Name)
    return [bool]("$Name" -match $script:SearchNamePattern)
}

function ConvertFrom-SearchSuccessResult {
    <#
    .SYNOPSIS
      Turns Get-ComplianceSearch's SuccessResults text into one row per mailbox with hits.
    #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return }
    foreach ($m in [regex]::Matches($Text, 'Location:\s*([^,}]+?),\s*Item count:\s*(\d+)(?:,\s*Total size:\s*(\d+))?')) {
        $count = [int]$m.Groups[2].Value
        if ($count -le 0) { continue }
        [pscustomobject]@{
            Mailbox        = $m.Groups[1].Value.Trim()
            ItemCount      = $count
            TotalSizeBytes = if ($m.Groups[3].Success) { [long]$m.Groups[3].Value } else { $null }
            OverPurgeLimit = $count -gt $script:PurgeLimitPerMailbox
        }
    }
}

function Test-SearchReadyToPurge {
    <#
    .SYNOPSIS
      Why a search can't be purged yet, or $null when it can.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()][object]$Search,
        [datetime]$Now = [datetime]::UtcNow
    )
    if ($null -eq $Search) { return 'Search not found. Run a new preview.' }
    if ("$($Search.Status)" -ne 'Completed') { return "The search isn't finished (status: $($Search.Status)). Run the preview again with -SearchName to check on it." }
    if ([int]$Search.Items -le 0) { return 'The search found no messages, so there is nothing to purge.' }
    if ($Search.JobEndTime) {
        $ended = ConvertTo-UtcDateTime -Value $Search.JobEndTime
        if (($Now.ToUniversalTime() - $ended).TotalHours -gt $script:MaxSearchAgeHours) {
            return "The search finished more than $($script:MaxSearchAgeHours) hours ago and mailboxes may have changed. Run a new preview."
        }
    }
    return $null
}

function Test-JobFailed {
    <#
    .SYNOPSIS
      True for a search or purge status that is final but isn't Completed, so waiting won't help.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()][AllowEmptyString()][string]$Status)
    return [bool]("$Status" -match 'Fail|Partial|Stopped|Error')
}

function Get-MailboxCountText {
    <#
    .SYNOPSIS
      How many mailboxes a purge touches, hedged when the breakdown doesn't account for every item.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([int]$Items, [AllowEmptyCollection()][object[]]$Mailboxes = @())
    $mb = @($Mailboxes)
    if ($mb.Count -eq 0) { return 'an unknown number of mailboxes' }
    $known = ($mb | Measure-Object -Property ItemCount -Sum).Sum
    if ($known -lt $Items) { return "at least $($mb.Count) mailboxes" }
    return "$($mb.Count) mailboxes"
}

function Get-PurgeChangeList {
    <#
    .SYNOPSIS
      The plain English list of changes for the warning. Holds counts only, never the query,
      because the query can contain a subject line an attacker wrote.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [int]$Items,
        [AllowEmptyCollection()][object[]]$Mailboxes = @(),
        [Parameter(Mandatory)][ValidateSet('SoftDelete', 'HardDelete')][string]$PurgeType
    )
    if ($Items -le 0) { return , @('Nothing. The search found no messages.') }
    $mb = @($Mailboxes)
    $over = @($mb | Where-Object OverPurgeLimit).Count
    $upTo = 0
    foreach ($m in $mb) { $upTo += [math]::Min([int]$m.ItemCount, $script:PurgeLimitPerMailbox) }
    # Items the breakdown doesn't account for could all go: never understate
    $known = ($mb | Measure-Object -Property ItemCount -Sum).Sum
    if ($known -lt $Items) { $upTo += $Items - $known }
    $where = Get-MailboxCountText -Items $Items -Mailboxes $mb
    $lines = [System.Collections.Generic.List[string]]::new()
    if ($mb.Count -eq 0) {
        # No per mailbox breakdown: never understate, say the whole count could go
        $kind = if ($PurgeType -eq 'SoftDelete') { 'Delete' } else { 'Hard delete' }
        $lines.Add("$kind up to $Items messages the search found ($PurgeType). The per mailbox breakdown wasn't available, so how many mailboxes are affected is unknown")
        return , $lines.ToArray()
    }
    if ($PurgeType -eq 'SoftDelete') {
        $lines.Add("Delete up to $upTo of the $Items messages the search found, from $where (soft delete: they move to Recoverable Items, where the users can still restore them until the retention period ends)")
    }
    else {
        $lines.Add("Hard delete up to $upTo of the $Items messages the search found, from $where (users can't restore them; they're removed for good once the mailbox's deleted item retention period ends)")
    }
    if ($over) { $lines.Add("$over mailboxes have more than $($script:PurgeLimitPerMailbox) matches. Microsoft removes $($script:PurgeLimitPerMailbox) per mailbox per purge. For the rest, run a new preview after this purge finishes") }
    return , $lines.ToArray()
}
