#Requires -Version 7.4
# Pure functions for the stale-accounts skill. No tenant calls here, so they can be unit tested offline.
. (Join-Path $PSScriptRoot '..' '..' '..' 'lib' 'M365Admin.Common.ps1')

# Microsoft documents interactive sign in activity going back to April 2020, and the last
# successful sign in from December 1, 2023 (not backfilled)
$script:SignInTrackingStart = [datetime]::SpecifyKind([datetime]'2020-04-01', 'Utc')
$script:SuccessTrackingStart = [datetime]::SpecifyKind([datetime]'2023-12-01', 'Utc')

function ConvertTo-StaleAccountRow {
    <#
    .SYNOPSIS
      Classifies one user from its signInActivity: Active, Stale, NeverSignedIn or NewNeverUsed.
    .DESCRIPTION
      lastSignInDateTime and lastNonInteractiveSignInDateTime record attempts, successful or
      not, so an unused account under password spray would look active. The last successful
      sign in (recorded since December 2023, not backfilled) decides the category. When the
      window starts after December 2023, a missing success is conclusive: attempts alone never
      make an account Active. Only windows reaching back before that fall back to attempts.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$User,
        [Parameter(Mandatory)][datetime]$Now,
        [Parameter(Mandatory)][datetime]$Cutoff
    )
    $sa = $User.signInActivity
    $success        = ConvertTo-UtcDateTime -Value $sa.lastSuccessfulSignInDateTime
    $interactive    = ConvertTo-UtcDateTime -Value $sa.lastSignInDateTime
    $nonInteractive = ConvertTo-UtcDateTime -Value $sa.lastNonInteractiveSignInDateTime
    $created        = ConvertTo-UtcDateTime -Value $User.createdDateTime

    $attempt = @($interactive, $nonInteractive) | Where-Object { $_ } | Sort-Object -Descending | Select-Object -First 1
    $last  = if ($success) { $success } else { $attempt }
    $basis = if ($success) { 'Successful' } elseif ($attempt) { 'Attempt' } else { $null }

    $successTracked = $Cutoff -ge $script:SuccessTrackingStart
    $category =
        if ($success -and $success -ge $Cutoff) { 'Active' }
        elseif (-not $success -and -not $successTracked -and $attempt -and $attempt -ge $Cutoff) { 'Active' }
        elseif (-not $success -and $created -and $created -ge $Cutoff) { 'NewNeverUsed' }
        elseif ($success -or $attempt) { 'Stale' }
        else { 'NeverSignedIn' }

    [pscustomobject]@{
        UserPrincipalName        = "$($User.userPrincipalName)"
        DisplayName              = "$($User.displayName)"
        UserType                 = "$($User.userType)"
        AccountEnabled           = [bool]$User.accountEnabled
        Category                 = $category
        LastSeen                 = $last
        LastSeenBasis            = $basis
        DaysSince                = if ($last) { [int][math]::Floor(($Now - $last).TotalDays) } else { $null }
        AttemptsAfterLastSuccess = [bool]($success -and $attempt -and $attempt -gt $success.AddDays(1))
        AttemptsWithNoSuccess    = [bool](-not $success -and $attempt)
        RecentAttemptsWhileInactive = [bool]($category -ne 'Active' -and $attempt -and $attempt -ge $Cutoff)
        LastSuccessful           = $success
        LastInteractiveAttempt   = $interactive
        LastNonInteractive       = $nonInteractive
        Created                  = $created
        CreatedBeforeTracking    = [bool]($created -and $created -lt $script:SignInTrackingStart)
        Licensed                 = @($User.assignedLicenses).Count -gt 0
        OnPremisesSynced         = [bool]$User.onPremisesSyncEnabled
    }
}

function Get-StaleAccountSummary {
    <#
    .SYNOPSIS
      Builds the JSON summary Claude reads. Findings cover enabled accounts only.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][object[]]$Rows = @(),
        [Parameter(Mandatory)][int]$Days,
        [int]$ListLimit = 25
    )
    $enabled = @($Rows | Where-Object AccountEnabled)
    $flagged = @($enabled | Where-Object Category -in 'Stale', 'NeverSignedIn', 'NewNeverUsed')

    $bucket = {
        param($set)
        [pscustomobject]@{
            Total         = @($set).Count
            Active        = @($set | Where-Object Category -eq 'Active').Count
            Stale         = @($set | Where-Object Category -eq 'Stale').Count
            NeverSignedIn = @($set | Where-Object Category -eq 'NeverSignedIn').Count
            NewNeverUsed  = @($set | Where-Object Category -eq 'NewNeverUsed').Count
        }
    }

    # Never used first, then the longest gap
    $oldest = $flagged |
        Sort-Object @{ e = { if ($_.LastSeen) { 1 } else { 0 } } }, LastSeen, UserPrincipalName |
        Select-Object -First $ListLimit |
        ForEach-Object {
            [pscustomobject]@{
                UserPrincipalName = $_.UserPrincipalName
                UserType          = $_.UserType
                Category          = $_.Category
                LastSeen          = $_.LastSeen
                DaysSince         = $_.DaysSince
                Licensed          = $_.Licensed
                OnPremisesSynced  = $_.OnPremisesSynced
            }
        }

    [pscustomobject]@{
        WindowDays               = $Days
        EnabledAccounts          = $enabled.Count
        DisabledAccounts         = @($Rows).Count - $enabled.Count
        Members                  = & $bucket @($enabled | Where-Object UserType -eq 'Member')
        Guests                   = & $bucket @($enabled | Where-Object UserType -eq 'Guest')
        StaleOrUnusedLicensed    = @($flagged | Where-Object Licensed).Count
        StaleOrUnusedSynced      = @($flagged | Where-Object OnPremisesSynced).Count
        SprayedWhileDormant      = @($flagged | Where-Object RecentAttemptsWhileInactive).Count
        Oldest                   = @($oldest)
        Complete                 = $true
        DataNotes                = 'Last sign in can lag by up to 24 hours. Interactive activity goes back to April 2020; last successful sign in is recorded from December 2023 and not backfilled.'
    }
}
