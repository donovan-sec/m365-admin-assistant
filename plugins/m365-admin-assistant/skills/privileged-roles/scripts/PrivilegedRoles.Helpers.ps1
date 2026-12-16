#Requires -Version 7.6
# Pure functions for the privileged-roles skill. No tenant calls here, so they can be unit tested offline.
. (Join-Path $PSScriptRoot '..' '..' '..' 'lib' 'M365Admin.Common.ps1')

# Used only when Graph doesn't return a role's isPrivileged flag. Microsoft labels these roles
# PRIVILEGED in the Entra admin center; the flag from Graph wins whenever it's present.
$script:FallbackPrivilegedRoles = @(
    'Global Administrator', 'Privileged Role Administrator', 'Privileged Authentication Administrator',
    'Security Administrator', 'Exchange Administrator', 'SharePoint Administrator', 'User Administrator',
    'Application Administrator', 'Cloud Application Administrator', 'Authentication Administrator',
    'Conditional Access Administrator', 'Hybrid Identity Administrator', 'Intune Administrator',
    'Helpdesk Administrator', 'Password Administrator', 'Domain Name Administrator',
    'External Identity Provider Administrator', 'Partner Tier2 Support', 'Authentication Extensibility Administrator'
)

function Test-PrivilegedRoleDefinition {
    <#
    .SYNOPSIS
      True when a role definition is privileged: Graph's isPrivileged flag if present,
      otherwise the fallback list above.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][object]$Definition)
    $flag = $Definition.PSObject.Properties['isPrivileged']
    if ($flag -and $null -ne $flag.Value) { return [bool]$flag.Value }
    return ($script:FallbackPrivilegedRoles -contains "$($Definition.displayName)")
}

function ConvertTo-RoleAssignmentRow {
    <#
    .SYNOPSIS
      One flat row per (role, principal), whether the principal holds it directly or through a group.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$RoleName,
        [Parameter(Mandatory)][bool]$RoleIsPrivileged,
        [Parameter(Mandatory)][ValidateSet('Active', 'Eligible')][string]$AssignmentType,
        [AllowNull()][string]$DirectoryScopeId = '/',
        [Parameter(Mandatory)][object]$Principal,
        [string]$Via = 'Direct',
        # Active only because someone activated a PIM eligible assignment: just in time, not standing
        [switch]$ActivatedViaPim
    )
    $type = "$($Principal.'@odata.type')" -replace '^#microsoft\.graph\.', ''
    $isUser = $type -eq 'user'
    [pscustomobject]@{
        Role              = $RoleName
        RoleIsPrivileged  = $RoleIsPrivileged
        AssignmentType    = $AssignmentType
        ActivatedViaPim   = [bool]$ActivatedViaPim
        Scope             = if ([string]::IsNullOrEmpty($DirectoryScopeId) -or $DirectoryScopeId -eq '/') { 'Tenant' } else { $DirectoryScopeId }
        PrincipalType     = $type
        PrincipalId       = "$($Principal.id)"
        DisplayName       = "$($Principal.displayName)"
        UserPrincipalName = if ($isUser) { "$($Principal.userPrincipalName)" } else { $null }
        AppId             = if ($type -eq 'servicePrincipal') { "$($Principal.appId)" } else { $null }
        Via               = $Via
        AccountEnabled    = if ($null -ne $Principal.accountEnabled) { [bool]$Principal.accountEnabled } else { $null }
        UserType          = if ($isUser) { "$($Principal.userType)" } else { $null }
        OnPremisesSynced  = if ($isUser) { [bool]$Principal.onPremisesSyncEnabled } else { $null }
    }
}

function Get-PrivilegedRoleSummary {
    <#
    .SYNOPSIS
      Builds the JSON summary Claude reads, checked against Microsoft's published guidance:
      fewer than five Global Administrators, fewer than ten privileged role assignments,
      and no on-premises synced accounts in admin roles.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][object[]]$Rows = @(),
        [Parameter(Mandatory)][bool]$EligibilityReadable,
        [bool]$ActivationReadable = $false,
        [int]$ListLimit = 25
    )
    $key = { if ($_.UserPrincipalName) { $_.UserPrincipalName.ToLowerInvariant() } else { $_.PrincipalId } }
    $describe = {
        [pscustomobject]@{
            Principal = if ($_.UserPrincipalName) { $_.UserPrincipalName } else { Format-UntrustedText -Value $_.DisplayName }
            Role      = Format-UntrustedText -Value $_.Role
            Type      = $_.AssignmentType
            Via       = Format-UntrustedText -Value $_.Via
        }
    }

    $ga = @($Rows | Where-Object { $_.Role -eq 'Global Administrator' -and $_.PrincipalType -eq 'user' })
    $gaActive = @($ga | Where-Object AssignmentType -eq 'Active' | ForEach-Object $key | Sort-Object -Unique).Count
    $gaEligible = @($ga | Where-Object AssignmentType -eq 'Eligible' | ForEach-Object $key | Sort-Object -Unique).Count

    # One per assignment object: a group counts once, not once per member
    $privActive = @($Rows | Where-Object { $_.RoleIsPrivileged -and $_.AssignmentType -eq 'Active' -and $_.Via -eq 'Direct' })

    $users = @($Rows | Where-Object PrincipalType -eq 'user')
    $guests   = @($users | Where-Object { $_.UserType -eq 'Guest' })
    $disabled = @($users | Where-Object { $_.AccountEnabled -eq $false })
    $synced   = @($users | Where-Object { $_.OnPremisesSynced -and $_.RoleIsPrivileged })
    $sps      = @($Rows | Where-Object { $_.PrincipalType -eq 'servicePrincipal' -and $_.RoleIsPrivileged })

    $groups = @($Rows | Where-Object PrincipalType -eq 'group' | ForEach-Object {
        $g = $_
        [pscustomobject]@{
            Group          = Format-UntrustedText -Value $g.DisplayName
            Role           = $g.Role
            AssignmentType = $g.AssignmentType
            MemberCount    = @($Rows | Where-Object { $_.Via -eq "Group: $($g.DisplayName)" -and $_.Role -eq $g.Role -and $_.AssignmentType -eq $g.AssignmentType }).Count
        }
    })

    # Standing access: active privileged roles that weren't just activated through PIM. Only
    # meaningful when the tenant uses PIM and activations could be told apart.
    $usesPim = @($Rows | Where-Object AssignmentType -eq 'Eligible').Count -gt 0
    $standing = if ($usesPim -and $ActivationReadable) {
        @($users | Where-Object { $_.RoleIsPrivileged -and $_.AssignmentType -eq 'Active' -and -not $_.ActivatedViaPim } | ForEach-Object $key | Sort-Object -Unique).Count
    } else { $null }

    $notes = [System.Collections.Generic.List[string]]::new()
    if (-not $EligibilityReadable) {
        $notes.Add('PIM eligible assignments could not be read (no PIM in the tenant, or the role lacks access), so only active assignments are counted. Someone eligible for a role can still activate it.')
    }
    if ($usesPim -and -not $ActivationReadable) {
        $notes.Add('PIM activations could not be told apart from permanent assignments, so standing access is not counted.')
    }
    $warning = if ($notes.Count) { $notes -join ' ' } else { $null }

    [pscustomobject]@{
        RolesWithHolders  = @($Rows | Select-Object -ExpandProperty Role -Unique).Count
        GlobalAdmins      = [pscustomobject]@{
            Active               = $gaActive
            Eligible             = $gaEligible
            OverRecommendedLimit = ($gaActive -ge 5)
            Guidance             = 'Microsoft recommends fewer than five Global Administrators, plus two cloud-only emergency access accounts.'
        }
        PrivilegedActiveAssignments           = $privActive.Count
        PrivilegedAssignmentsOverLimit        = ($privActive.Count -ge 10)
        UsersWithStandingPrivilegedAccess     = $standing
        GuestsWithRoles                       = @($guests | ForEach-Object $describe | Select-Object -First $ListLimit)
        DisabledAccountsWithRoles             = @($disabled | ForEach-Object $describe | Select-Object -First $ListLimit)
        SyncedAccountsWithPrivilegedRoles     = @($synced | ForEach-Object $describe | Select-Object -First $ListLimit)
        ServicePrincipalsWithPrivilegedRoles  = @($sps | ForEach-Object $describe | Select-Object -First $ListLimit)
        GroupsGrantingRoles                   = @($groups | Select-Object -First $ListLimit)
        EligibilityReadable                   = $EligibilityReadable
        Complete                              = $EligibilityReadable
        Warning                               = $warning
    }
}
