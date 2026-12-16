#Requires -Version 7.6
# Pure functions for the compromised-account skill. No tenant calls here, so they can be unit tested offline.
# Reuses the mail-forwarding skill's helpers (they dot-source the shared lib), so both skills judge
# forwarding and inbox rules the same way.
. (Join-Path $PSScriptRoot '..' '..' 'mail-forwarding' 'scripts' 'MailForwarding.Helpers.ps1')

$script:UserSelect = 'id,displayName,userPrincipalName,userType,accountEnabled,createdDateTime,lastPasswordChangeDateTime'
$script:ModernClientApps = @('Browser', 'Mobile Apps and Desktop clients')
$script:MaxSignIns = 500

function Get-CompromisePlan {
    <#
    .SYNOPSIS
      The containment steps a real run takes for this user: disable the account, then revoke its
      sessions. Each is Do or Skip with the reason. Throws for the signed in admin's own account.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$User,
        [AllowNull()][AllowEmptyString()][string]$SignedInAccount
    )
    if ($SignedInAccount -and "$($User.userPrincipalName)" -eq $SignedInAccount) {
        throw "That's the account you're signed in with. Disabling it would lock you out. Sign in as a different admin."
    }
    $guest = "$($User.userType)" -eq 'Guest'
    @(
        [pscustomobject]@{
            Step = 'DisableAccount'
            Plan = if ($User.accountEnabled -eq $false) { 'Skip' } else { 'Do' }
            Note = if ($User.accountEnabled -eq $false) { 'Already disabled.' } else { 'Blocks every new sign in until an admin turns the account back on.' }
        },
        [pscustomobject]@{
            Step = 'RevokeSessions'
            Plan = if ($guest) { 'Skip' } else { 'Do' }
            Note = if ($guest) { "Guest account. Microsoft doesn't revoke sessions for external users." } else { 'Signs the user out of every app and device within a few minutes.' }
        }
    )
}

function Get-CompromiseChangeList {
    <#
    .SYNOPSIS
      The plain English list of changes for the warning.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [AllowEmptyCollection()][object[]]$Plan = @(),
        [Parameter(Mandatory)][string]$UserPrincipalName
    )
    $lines = foreach ($p in @($Plan | Where-Object Plan -eq 'Do')) {
        switch ($p.Step) {
            'DisableAccount' { "Disable $UserPrincipalName so nobody can sign in with it (you turn it back on after the cleanup)" }
            'RevokeSessions' { "Sign $UserPrincipalName out of every app and device" }
        }
    }
    if (-not $lines) { return , @("Nothing. $UserPrincipalName is already disabled and has no sessions this skill can revoke.") }
    return , @($lines)
}

function ConvertTo-SignInEvidence {
    <#
    .SYNOPSIS
      One sign in, flattened for the evidence CSV.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory, ValueFromPipeline)][object]$SignIn)
    process {
        $code = $SignIn.status.errorCode
        $client = "$($SignIn.clientAppUsed)"
        [pscustomobject]@{
            Category  = 'SignIn'
            TimeUtc   = ConvertTo-UtcDateTime -Value $SignIn.createdDateTime
            Item      = "$($SignIn.appDisplayName)"
            Detail    = ('{0} {1}, {2}, {3}' -f $SignIn.ipAddress, $SignIn.location.city, $SignIn.location.countryOrRegion, $client).Trim()
            Flag      = @(
                if ($null -ne $code -and [int]$code -ne 0) { 'Failed' }
                if ("$($SignIn.riskLevelDuringSignIn)" -in 'low', 'medium', 'high') { "Risk:$($SignIn.riskLevelDuringSignIn)" }
                if ($client -and $script:ModernClientApps -notcontains $client) { 'LegacyAuth' }
            ) -join ' '
            Country   = "$($SignIn.location.countryOrRegion)"
            IpAddress = "$($SignIn.ipAddress)"
        }
    }
}

function Get-SignInSummary {
    <#
    .SYNOPSIS
      Counts that matter for a compromise: where from, how many failed, risky or legacy sign ins.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][object[]]$Evidence = @(),
        [bool]$Truncated = $false
    )
    $rows = @($Evidence)
    [pscustomobject]@{
        Count        = $rows.Count
        Truncated    = $Truncated
        Countries    = @($rows | Where-Object Country | Group-Object Country | Sort-Object Count -Descending | ForEach-Object { '{0} ({1})' -f $_.Name, $_.Count })
        DistinctIps  = @($rows | Where-Object IpAddress | Select-Object -ExpandProperty IpAddress -Unique).Count
        Failed       = @($rows | Where-Object { $_.Flag -match 'Failed' }).Count
        Risky        = @($rows | Where-Object { $_.Flag -match 'Risk:' }).Count
        LegacyAuth   = @($rows | Where-Object { $_.Flag -match 'LegacyAuth' }).Count
    }
}

function ConvertTo-AuthMethodEvidence {
    <#
    .SYNOPSIS
      One registered authentication method. RecentlyAdded flags a method registered inside the
      look back window, a common sign that an attacker added their own MFA.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline)][object]$Method,
        [Parameter(Mandatory)][datetime]$Since
    )
    process {
        $typeProp = $Method.PSObject.Properties['@odata.type']
        $type = if ($typeProp) { "$($typeProp.Value)" -replace '^#microsoft\.graph\.', '' -replace 'AuthenticationMethod$', '' } else { 'unknown' }
        $created = if ($Method.PSObject.Properties['createdDateTime'] -and $Method.createdDateTime) { ConvertTo-UtcDateTime -Value $Method.createdDateTime } else { $null }
        $label = @($Method.displayName, $Method.phoneNumber, $Method.emailAddress, $Method.model) | Where-Object { $_ } | Select-Object -First 1
        [pscustomobject]@{
            Category = 'AuthMethod'
            TimeUtc  = $created
            Item     = $type
            Detail   = "$label"
            Flag     = if ($created -and $created -ge $Since.ToUniversalTime()) { 'RecentlyAdded' } else { '' }
        }
    }
}

function Get-InboxRuleRisk {
    <#
    .SYNOPSIS
      Why an inbox rule looks like an attacker's: it forwards, deletes, hides mail in a folder
      the owner never opens, marks mail read, or has a throwaway name.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)][object]$Rule)
    $reasons = [System.Collections.Generic.List[string]]::new()
    if (@($Rule.ForwardTo) + @($Rule.ForwardAsAttachmentTo) + @($Rule.RedirectTo) | Where-Object { $_ }) { $reasons.Add('Forwards') }
    if ($Rule.DeleteMessage) { $reasons.Add('Deletes') }
    if ($Rule.MoveToFolder) {
        $folder = ("$($Rule.MoveToFolder)" -split '\\')[-1].Trim()
        if ($folder -match $script:StealthFolderPattern) { $reasons.Add("MovesTo:$folder") }
    }
    if ($Rule.MarkAsRead) { $reasons.Add('MarksRead') }
    if ("$($Rule.Name)".Trim() -match '^[\W_]{0,3}$|^.$') { $reasons.Add('ThrowawayName') }
    return $reasons.ToArray()
}
