#Requires -Version 7.6
# Pure functions for the ediscovery-access skill. No tenant calls here, so they can be unit tested offline.
. (Join-Path $PSScriptRoot '..' '..' '..' 'lib' 'M365Admin.Common.ps1')

# Purview roles that let someone find, read, export, hold or delete other people's content
$script:EDiscoveryRoles = @(
    'Compliance Search', 'Export', 'Preview', 'Review', 'Case Management', 'Hold', 'Search And Purge', 'RMS Decrypt'
)

# Entra roles that map onto Purview role groups, per Microsoft's "Permissions in the Microsoft
# Purview portal" table. Keys are role group names with spaces and punctuation removed.
$script:PurviewGroupToEntraRole = @{
    'organizationmanagement'      = 'Global Administrator'
    'complianceadministrator'     = 'Compliance Administrator'
    'compliancedataadministrator' = 'Compliance Data Administrator'
    'securityadministrator'       = 'Security Administrator'
    'securityoperator'            = 'Security Operator'
    'securityreader'              = 'Security Reader'
    'globalreader'                = 'Global Reader'
}

function Get-RoleGroupCapability {
    <#
    .SYNOPSIS
      What a Purview role group can do with other people's content, read from its actual roles.
      Returns $null when it carries no eDiscovery roles.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$RoleGroup)
    $names = @($RoleGroup.Roles | ForEach-Object { ("$_" -split '[\\/]')[-1].Trim() })
    $hits = @($names | Where-Object { $script:EDiscoveryRoles -contains $_ })
    if (-not $hits) { return $null }
    [pscustomobject]@{
        RoleGroup       = "$($RoleGroup.DisplayName)"
        EDiscoveryRoles = $hits
        CanSearch       = $hits -contains 'Compliance Search'
        CanPreview      = $hits -contains 'Preview'
        CanExport       = $hits -contains 'Export'
        CanReview       = $hits -contains 'Review'
        CanHold         = $hits -contains 'Hold'
        CanManageCases  = $hits -contains 'Case Management'
        CanPurge        = $hits -contains 'Search And Purge'
        CanDecrypt      = $hits -contains 'RMS Decrypt'
    }
}

function Get-EntraRoleForPurviewGroup {
    <#
    .SYNOPSIS
      The Entra role whose holders inherit this Purview role group, or $null.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$RoleGroupName)
    $key = ($RoleGroupName -replace '[^A-Za-z0-9]', '').ToLowerInvariant()
    return $script:PurviewGroupToEntraRole[$key]
}

function New-EDiscoveryAccessRow {
    <#
    .SYNOPSIS
      One row per (person, role group, path) with that role group's capabilities.
    #>
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Builds an in-memory object only.')]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Person,
        [string]$DisplayName,
        [Parameter(Mandatory)][string]$RoleGroup,
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][object]$Capability
    )
    [pscustomobject]@{
        Person      = $Person
        DisplayName = $DisplayName
        RoleGroup   = $RoleGroup
        Path        = $Path
        CanSearch   = $Capability.CanSearch
        CanPreview  = $Capability.CanPreview
        CanExport   = $Capability.CanExport
        CanPurge    = $Capability.CanPurge
        CanDecrypt  = $Capability.CanDecrypt
        Roles       = $Capability.EDiscoveryRoles
    }
}

function Get-EDiscoveryAccessSummary {
    <#
    .SYNOPSIS
      Builds the JSON summary Claude reads. Search names stay out of it: anyone who can run a
      search chooses them, so they only appear in the CSV.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][object[]]$Rows = @(),
        [AllowEmptyCollection()][string[]]$CaseAdmins = @(),
        [int]$CasesVisible = 0,
        [AllowEmptyCollection()][object[]]$SearchActions = @(),
        [AllowEmptyCollection()][string[]]$Gaps = @(),
        [int]$ListLimit = 25
    )
    $people = { param($flag) @($Rows | Where-Object { $_.$flag -and $_.Person } | ForEach-Object { $_.Person.ToLowerInvariant() } | Sort-Object -Unique) }
    $searchers = & $people 'CanSearch'
    $exporters = & $people 'CanExport'
    $purgers   = & $people 'CanPurge'

    $byGroup = @($Rows | Group-Object RoleGroup | Sort-Object Name | ForEach-Object {
        $first = $_.Group[0]
        [pscustomobject]@{
            RoleGroup = Format-UntrustedText -Value $_.Name
            People    = @($_.Group | ForEach-Object { $_.Person } | Where-Object { $_ } | Sort-Object -Unique).Count
            Search    = $first.CanSearch
            Export    = $first.CanExport
            Purge     = $first.CanPurge
            Decrypt   = $first.CanDecrypt
        }
    })

    $risky = @($SearchActions | Where-Object { "$($_.Action)" -match 'Export|Purge' } |
        Sort-Object JobStartTime -Descending |
        Select-Object -First $ListLimit |
        ForEach-Object {
            [pscustomobject]@{
                Action    = "$($_.Action)"
                RunBy     = Format-UntrustedText -Value $_.RunBy
                StartUtc  = ConvertTo-UtcDateTime -Value $_.JobStartTime
                Status    = "$($_.Status)"
            }
        })

    [pscustomobject]@{
        PeopleWhoCanSearch     = $searchers.Count
        PeopleWhoCanExport     = $exporters.Count
        PeopleWhoCanPurge      = $purgers.Count
        WhoCanPurge            = @($purgers | Select-Object -First $ListLimit)
        WhoCanExport           = @($exporters | Select-Object -First $ListLimit)
        RoleGroups             = $byGroup
        EDiscoveryAdmins       = @($CaseAdmins | Select-Object -First $ListLimit)
        CasesVisible           = $CasesVisible
        RecentExportsAndPurges = $risky
        ActionsCoverage        = 'Exports and purges come from Content Search actions (Get-ComplianceSearchAction). Exports and purges run inside eDiscovery (Premium) cases or review sets are not listed here; check the audit log for those.'
        Gaps                   = @($Gaps | ForEach-Object { Format-UntrustedText -Value $_ -MaxLength 400 })
        Complete               = (@($Gaps).Count -eq 0)
    }
}
