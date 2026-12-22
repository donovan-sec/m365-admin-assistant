#Requires -Version 7.6
<#
.SYNOPSIS
  Read-only audit of who can search, export or purge other people's mail and files with
  Microsoft Purview eDiscovery, and how they got that access.

.DESCRIPTION
  1. Purview role groups that carry eDiscovery roles (Compliance Search, Export, Search And
     Purge, RMS Decrypt...), read from the tenant, with their members. Groups are expanded to
     people through Microsoft Graph.
  2. Entra role holders who inherit those role groups (for example Global Administrator ->
     Organization Management), active and PIM eligible.
  3. eDiscovery Administrators, the cases visible to the signed in account, and recent
     export and purge actions as evidence of use.

  Anything that can't be read is listed in Gaps, and the summary is marked incomplete.
  Writes one row per (person, role group, path) to a CSV and prints a JSON summary to stdout.
  Only Get-* cmdlets and GET requests touch tenant data. This script makes no changes to the tenant.

.PARAMETER SkipGraph
  Purview only: no group expansion and no Entra role holders. The summary is marked incomplete.

.PARAMETER OutputDirectory
  Where the CSV is written. Default ~/.m365-admin-skills/reports (owner only on macOS and Linux).

.PARAMETER AdminUPN
  Optional admin account for the sign ins.

.PARAMETER UseDeviceCode
  Sign in to Graph with a device code instead of a browser window.

.NOTES
  Roles: https://github.com/donovan-sec/m365-admin-assistant/blob/main/docs/permissions.md
  Microsoft documents that viewing Purview role groups needs the
  Role Management role (Organization Management role group) or Global Administrator.
  Graph delegated scopes: RoleManagement.Read.Directory, GroupMember.Read.All
  Modules: ExchangeOnlineManagement 3.x, Microsoft.Graph.Authentication
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Parameters are used inside the Invoke-SkillMain scriptblock, which the analyzer cannot follow.')]
# Named parameters only: a stray space in "a, b" must fail, not land in another parameter
[CmdletBinding(PositionalBinding = $false)]
param(
    [switch]$SkipGraph,
    [string]$OutputDirectory,
    [string]$AdminUPN,
    [switch]$UseDeviceCode
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'EDiscoveryAccess.Helpers.ps1')

# Only the JSON summary reaches stdout; warnings and host output go to stderr
Invoke-SkillMain -ScriptBlock {
    $graph = 'https://graph.microsoft.com/v1.0'
    $gaps = [System.Collections.Generic.List[string]]::new()

    # 1. Sign in. Graph first: loading it after the Exchange module can clash over MSAL
    $graphOk = $false
    $graphAccount = $null
    if ($SkipGraph) {
        $gaps.Add('Graph skipped (-SkipGraph): groups were not expanded to people and Entra role holders were not listed.')
    }
    else {
        try {
            $ctx = Connect-GraphSession -Scopes 'RoleManagement.Read.Directory', 'GroupMember.Read.All' -AdminUPN $AdminUPN -UseDeviceCode:$UseDeviceCode
            $graphOk = $true
            $graphAccount = "$($ctx.Account)"
        }
        catch {
            $gaps.Add("Microsoft Graph sign in failed ($($_.Exception.Message)): groups were not expanded and Entra role holders were not listed.")
        }
    }
    $purview = Connect-ExoSession -Compliance -AdminUPN $AdminUPN

    # One report must never mix two tenants
    if ($graphOk) { Test-SameTenant -ExchangeTenantId $purview.TenantId -GraphTenantId "$($ctx.TenantId)" }

    # Group -> people, through Graph. Never throws: says whether it expanded the group and, if not, why
    $groupCache = @{}
    function Get-GroupMemberUser {
        param([string]$ObjectId, [string]$Name)
        $result = [pscustomobject]@{ Expanded = $false; Users = @(); Reason = $null }
        if (-not $graphOk) { $result.Reason = 'no Graph session'; return $result }
        try {
            $id = $ObjectId
            if (-not $id -and $Name) {
                $escaped = [uri]::EscapeDataString($Name.Replace("'", "''"))
                $hits = @(Invoke-GraphPagedRequest -Uri "$graph/groups?`$filter=displayName eq '$escaped'&`$select=id")
                if ($hits.Count -gt 1) { $result.Reason = "$($hits.Count) groups share this name, so it can't be matched safely"; return $result }
                if ($hits.Count -eq 1) { $id = "$($hits[0].id)" }
            }
            if (-not $id) { $result.Reason = 'group not found in Microsoft Graph'; return $result }
            if (-not $groupCache.ContainsKey($id)) {
                $groupCache[$id] = @(Invoke-GraphPagedRequest -Headers @{ ConsistencyLevel = 'eventual' } `
                    -Uri "$graph/groups/$id/transitiveMembers/microsoft.graph.user?`$select=id,displayName,userPrincipalName&`$count=true")
            }
            $result.Users = @($groupCache[$id])
            $result.Expanded = $true
        }
        catch { $result.Reason = "Graph error: $($_.Exception.Message)" }
        return $result
    }

    $rows = [System.Collections.Generic.List[object]]::new()
    function Add-PersonRow {
        param($Upn, $Name, $RoleGroup, $Path, $Capability)
        $rows.Add((New-EDiscoveryAccessRow -Person "$Upn" -DisplayName "$Name" -RoleGroup $RoleGroup -Path $Path -Capability $Capability))
    }

    # 2. Purview role groups with eDiscovery roles, and their members
    $roleGroups = @()
    try {
        $roleGroups = @(Invoke-WithRetry -What 'Get-RoleGroup' -ScriptBlock { Get-RoleGroup -ResultSize Unlimited -ErrorAction Stop })
    }
    catch {
        $gaps.Add("Purview role groups could not be read ($($_.Exception.Message)). Microsoft documents that this needs the Role Management role (Organization Management role group) or Global Administrator.")
    }

    $eligibilityGap = $false
    foreach ($rg in $roleGroups) {
        $cap = Get-RoleGroupCapability -RoleGroup $rg
        if (-not $cap) { continue }
        $rgName = "$($rg.DisplayName)"

        # Names can repeat across objects; the GUID is unique
        $rgId = if ($rg.Guid) { "$($rg.Guid)" } elseif ($rg.ExchangeObjectId) { "$($rg.ExchangeObjectId)" } else { "$($rg.Identity)" }
        $members = @()
        try {
            $members = @(Invoke-WithRetry -What 'Get-RoleGroupMember' -ScriptBlock { Get-RoleGroupMember -Identity $rgId -ResultSize Unlimited -ErrorAction Stop })
        }
        catch { $gaps.Add("Members of role group '$(Format-UntrustedText -Value $rgName)' could not be read: $($_.Exception.Message)") }

        foreach ($m in $members) {
            $address = if ($m.WindowsLiveID) { "$($m.WindowsLiveID)" } elseif ($m.PrimarySmtpAddress) { "$($m.PrimarySmtpAddress)" } else { '' }
            if ("$($m.RecipientType)" -match 'Group') {
                $g = Get-GroupMemberUser -ObjectId "$($m.ExternalDirectoryObjectId)" -Name "$($m.DisplayName)"
                if (-not $g.Expanded) {
                    Add-PersonRow -Upn '' -Name $m.DisplayName -RoleGroup $rgName -Path 'Group (not expanded)' -Capability $cap
                    if ($graphOk) { $gaps.Add("Group '$(Format-UntrustedText -Value $m.DisplayName)' in role group '$(Format-UntrustedText -Value $rgName)' was not expanded: $($g.Reason)") }
                    continue
                }
                if (@($g.Users).Count -eq 0) {
                    Add-PersonRow -Upn '' -Name $m.DisplayName -RoleGroup $rgName -Path 'Group (empty)' -Capability $cap
                    continue
                }
                foreach ($p in $g.Users) { Add-PersonRow -Upn $p.userPrincipalName -Name $p.displayName -RoleGroup $rgName -Path "Group: $($m.DisplayName)" -Capability $cap }
            }
            else {
                if (-not $address) {
                    $gaps.Add("A member of role group '$(Format-UntrustedText -Value $rgName)' has no sign in address, so it isn't counted: '$(Format-UntrustedText -Value $m.DisplayName)'")
                }
                Add-PersonRow -Upn $address -Name $m.DisplayName -RoleGroup $rgName -Path 'Direct' -Capability $cap
            }
        }

        # 3. Entra role holders who inherit this role group
        $entraRole = Get-EntraRoleForPurviewGroup -RoleGroupName $rgName
        if (-not $entraRole -and $rg.Name) { $entraRole = Get-EntraRoleForPurviewGroup -RoleGroupName "$($rg.Name)" }
        if (-not $entraRole -or -not $graphOk) { continue }

        try {
            $def = @(Invoke-GraphPagedRequest -Uri "$graph/roleManagement/directory/roleDefinitions?`$filter=displayName eq '$([uri]::EscapeDataString($entraRole))'&`$select=id") | Select-Object -First 1
        }
        catch {
            $gaps.Add("Entra role '$entraRole' could not be looked up: $($_.Exception.Message)")
            continue
        }
        if (-not $def) { continue }
        $sets = @(@{ Kind = 'Active'; Uri = "$graph/roleManagement/directory/roleAssignments?`$filter=roleDefinitionId eq '$($def.id)'&`$expand=principal" })
        $sets += @{ Kind = 'Eligible'; Uri = "$graph/roleManagement/directory/roleEligibilitySchedules?`$filter=roleDefinitionId eq '$($def.id)'&`$expand=principal" }
        foreach ($set in $sets) {
            $assignments = @()
            try { $assignments = @(Invoke-GraphPagedRequest -Uri $set.Uri) }
            catch {
                if ($set.Kind -eq 'Eligible') { if (-not $eligibilityGap) { $gaps.Add("PIM eligible role holders could not be read: $($_.Exception.Message)"); $eligibilityGap = $true } }
                else { $gaps.Add("Holders of Entra role '$entraRole' could not be read: $($_.Exception.Message)") }
                continue
            }
            foreach ($a in $assignments) {
                $p = $a.principal
                if (-not $p) { continue }
                $path = "Entra role: $entraRole ($($set.Kind))"
                switch ("$($p.'@odata.type')") {
                    '#microsoft.graph.user' { Add-PersonRow -Upn $p.userPrincipalName -Name $p.displayName -RoleGroup $rgName -Path $path -Capability $cap }
                    '#microsoft.graph.group' {
                        $g = Get-GroupMemberUser -ObjectId "$($p.id)"
                        if (-not $g.Expanded) {
                            Add-PersonRow -Upn '' -Name $p.displayName -RoleGroup $rgName -Path "$path via group (not expanded)" -Capability $cap
                            $gaps.Add("Group '$(Format-UntrustedText -Value $p.displayName)' holding $entraRole was not expanded: $($g.Reason)")
                            continue
                        }
                        foreach ($gp in $g.Users) {
                            Add-PersonRow -Upn $gp.userPrincipalName -Name $gp.displayName -RoleGroup $rgName -Path "$path via group $($p.displayName)" -Capability $cap
                        }
                    }
                    default { Add-PersonRow -Upn '' -Name $p.displayName -RoleGroup $rgName -Path "$path (service principal)" -Capability $cap }
                }
            }
        }
    }

    # 4. eDiscovery Administrators, visible cases, and evidence of use
    $caseAdmins = @()
    try {
        $caseAdmins = @(Invoke-WithRetry -What 'Get-eDiscoveryCaseAdmin' -ScriptBlock { Get-eDiscoveryCaseAdmin -ErrorAction Stop } |
            ForEach-Object { if ($_.WindowsLiveID) { "$($_.WindowsLiveID)" } else { "$($_.PrimarySmtpAddress)" } })
    }
    catch { $gaps.Add("eDiscovery Administrators could not be read: $($_.Exception.Message)") }

    $casesVisible = 0
    foreach ($type in 'eDiscovery', 'AdvancedEdiscovery') {
        try { $casesVisible += @(Invoke-WithRetry -What "Get-ComplianceCase $type" -ScriptBlock { Get-ComplianceCase -CaseType $type -ErrorAction Stop }).Count }
        catch { $gaps.Add("$type cases could not be read: $($_.Exception.Message)") }
    }

    $actions = @()
    try {
        $actions = @(Invoke-WithRetry -What 'Get-ComplianceSearchAction' -ScriptBlock { Get-ComplianceSearchAction -ResultSize Unlimited -ErrorAction Stop } |
            Select-Object Name, SearchName, Action, RunBy, JobStartTime, Status)
    }
    catch { $gaps.Add("Search actions (exports, purges) could not be read: $($_.Exception.Message)") }

    # 5. CSV and summary
    $sorted = @($rows | Sort-Object @{ e = 'CanPurge'; Descending = $true }, @{ e = 'CanExport'; Descending = $true }, Person, RoleGroup)
    $csvPath = Initialize-ReportFile -Skill 'ediscovery-access' -Label 'tenant' -OutputDirectory $OutputDirectory
    Export-ReportCsv -Path $csvPath -Records $sorted

    $summary = Get-EDiscoveryAccessSummary -Rows $sorted -CaseAdmins $caseAdmins -CasesVisible $casesVisible -SearchActions $actions -Gaps $gaps.ToArray()
    $summary | Add-Member -NotePropertyName SignedInAs -NotePropertyValue ([pscustomobject]@{ Purview = $purview.Account; Graph = $graphAccount })
    $summary | Add-Member -NotePropertyName TenantId -NotePropertyValue $purview.TenantId
    $summary | Add-Member -NotePropertyName CaseVisibilityNote -NotePropertyValue 'Cases are counted as the signed in account sees them. An account that is not an eDiscovery Administrator may not see every case.'
    $summary | Add-Member -NotePropertyName CsvPath -NotePropertyValue $csvPath

    $summary | ConvertTo-Json -Depth 6
}
