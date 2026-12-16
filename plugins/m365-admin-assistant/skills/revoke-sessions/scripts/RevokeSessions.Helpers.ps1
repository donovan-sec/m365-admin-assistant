#Requires -Version 7.6
# Pure functions for the revoke-sessions skill. No tenant calls here, so they can be unit tested offline.
. (Join-Path $PSScriptRoot '..' '..' '..' 'lib' 'M365Admin.Common.ps1')

$script:MaxUsersPerRun = 20
$script:UserSelect = 'id,displayName,userPrincipalName,userType,accountEnabled'

function Get-RevokePlan {
    <#
    .SYNOPSIS
      What a run will do for one user: Revoke, or Skip with the reason.
    .DESCRIPTION
      Guests are skipped: revokeSignInSessions doesn't revoke sessions for external users,
      because their sign in belongs to their home tenant.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Requested,
        [AllowNull()][object]$User,
        [AllowNull()][AllowEmptyString()][string]$SignedInAccount
    )
    $plan = 'Revoke'
    $reason = $null
    if ($null -eq $User) {
        $plan = 'Skip'; $reason = 'User not found.'
    }
    elseif ("$($User.userType)" -eq 'Guest') {
        $plan = 'Skip'; $reason = "Guest account. Microsoft doesn't revoke sessions for external users; block or remove the guest instead."
    }
    elseif ($SignedInAccount -and "$($User.userPrincipalName)" -eq $SignedInAccount) {
        $reason = 'This is your own account. You will have to sign in again everywhere except this session.'
    }
    [pscustomobject]@{
        Requested         = $Requested
        UserPrincipalName = if ($User) { "$($User.userPrincipalName)" } else { $null }
        Id                = if ($User) { "$($User.id)" } else { $null }
        UserType          = if ($User) { "$($User.userType)" } else { $null }
        AccountEnabled    = if ($User) { $User.accountEnabled } else { $null }
        Plan              = $plan
        Note              = $reason
    }
}

function Get-RevokeChangeList {
    <#
    .SYNOPSIS
      The plain English list of changes for the warning, one line per user that will be revoked.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([AllowEmptyCollection()][object[]]$Plans = @())
    $targets = @($Plans | Where-Object Plan -eq 'Revoke')
    if (-not $targets) { return , @('Nothing. No user in this request can be revoked.') }
    $lines = foreach ($p in $targets) {
        "Sign $($p.UserPrincipalName) out of every app and device (refresh tokens and browser sessions are revoked; it can take a few minutes)"
    }
    return , @($lines)
}
