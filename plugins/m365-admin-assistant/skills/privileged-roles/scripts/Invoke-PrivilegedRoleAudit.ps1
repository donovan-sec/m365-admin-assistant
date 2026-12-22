#Requires -Version 7.6
<#
.SYNOPSIS
  Read-only inventory of who holds every Microsoft Entra admin role, and how.

.DESCRIPTION
  Lists active role assignments and PIM eligible assignments, expands role-assignable groups
  to the people in them, and checks the result against Microsoft's published guidance: fewer
  than five Global Administrators, fewer than ten privileged role assignments, cloud-only
  accounts in admin roles. Flags guests, disabled accounts, on-premises synced accounts and
  service principals holding roles.

  Writes one row per (role, principal) to a CSV and prints a JSON summary to stdout.
  Only GET requests touch tenant data. This script makes no changes to the tenant.

.PARAMETER OutputDirectory
  Where the CSV is written. Default ~/.m365-admin-skills/reports (owner only on macOS and Linux).

.PARAMETER AdminUPN
  Optional. The account you expect to sign in as; the script stops if the session belongs to
  someone else.

.PARAMETER UseDeviceCode
  Sign in with a device code instead of a browser window.

.NOTES
  Graph delegated scopes: RoleManagement.Read.Directory, User.Read.All, GroupMember.Read.All
  Least privileged role: Global Reader. Module: Microsoft.Graph.Authentication
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Parameters are used inside the Invoke-SkillMain scriptblock, which the analyzer cannot follow.')]
# Named parameters only: a stray space in "a, b" must fail, not land in another parameter
[CmdletBinding(PositionalBinding = $false)]
param(
    [string]$OutputDirectory,
    [string]$AdminUPN,
    [switch]$UseDeviceCode
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'PrivilegedRoles.Helpers.ps1')

# Only the JSON summary reaches stdout; warnings and host output go to stderr
Invoke-SkillMain -ScriptBlock {
    $graph = 'https://graph.microsoft.com/v1.0'
    $userSelect = 'id,displayName,userPrincipalName,accountEnabled,userType,onPremisesSyncEnabled'

    # 1. Sign in with read scopes only
    $ctx = Connect-GraphSession -Scopes 'RoleManagement.Read.Directory', 'User.Read.All', 'GroupMember.Read.All' -AdminUPN $AdminUPN -UseDeviceCode:$UseDeviceCode

    # 2. Role definitions. isPrivileged drives the "privileged" flag when Graph returns it
    try {
        $definitions = @(Invoke-GraphPagedRequest -Uri "$graph/roleManagement/directory/roleDefinitions?`$select=id,displayName,isBuiltIn,isPrivileged")
    }
    catch {
        Write-Diagnostic "Role definitions without isPrivileged ($($_.Exception.Message)); using the fallback privileged role list."
        $definitions = @(Invoke-GraphPagedRequest -Uri "$graph/roleManagement/directory/roleDefinitions?`$select=id,displayName,isBuiltIn")
    }
    $definitionById = @{}
    foreach ($d in $definitions) { $definitionById["$($d.id)"] = $d }

    # 3. Active and eligible assignments
    $active = @(Invoke-GraphPagedRequest -Uri "$graph/roleManagement/directory/roleAssignments?`$expand=principal")
    $eligible = @()
    $eligibilityReadable = $true
    try {
        $eligible = @(Invoke-GraphPagedRequest -Uri "$graph/roleManagement/directory/roleEligibilitySchedules?`$expand=principal")
    }
    catch {
        $eligibilityReadable = $false
        Write-Diagnostic "PIM eligible assignments not readable: $($_.Exception.Message)"
    }
    Write-Diagnostic "Active assignments: $($active.Count)   eligible: $($eligible.Count)"

    # Which active assignments are PIM activations (just in time) rather than permanent ones
    $activated = @{}
    $activationReadable = $true
    try {
        foreach ($inst in @(Invoke-GraphPagedRequest -Uri "$graph/roleManagement/directory/roleAssignmentScheduleInstances")) {
            if ("$($inst.assignmentType)" -eq 'Activated') { $activated["$($inst.principalId)|$($inst.roleDefinitionId)|$($inst.directoryScopeId)"] = $true }
        }
    }
    catch {
        $activationReadable = $false
        Write-Diagnostic "PIM activations not readable: $($_.Exception.Message)"
    }

    # 4. Resolve principals. Users get a fresh read for sync and enabled state; groups are expanded
    $userCache = @{}
    $groupCache = @{}
    $rows = [System.Collections.Generic.List[object]]::new()
    $orphaned = 0

    foreach ($set in @(@{ Type = 'Active'; Items = $active }, @{ Type = 'Eligible'; Items = $eligible })) {
        foreach ($a in $set.Items) {
            $def = $definitionById["$($a.roleDefinitionId)"]
            $roleName = if ($def) { "$($def.displayName)" } else { "$($a.roleDefinitionId)" }
            $privileged = if ($def) { Test-PrivilegedRoleDefinition -Definition $def } else { $false }
            $principal = $a.principal
            if (-not $principal) { $orphaned++; continue }   # assignment to a deleted object

            $kind = "$($principal.'@odata.type')"
            if ($kind -eq '#microsoft.graph.user') {
                $id = "$($principal.id)"
                if (-not $userCache.ContainsKey($id)) {
                    $u = Invoke-WithRetry -What 'GET user' -ScriptBlock { Invoke-MgGraphRequest -Method GET -Uri "$graph/users/$id`?`$select=$userSelect" -OutputType PSObject }
                    $u | Add-Member -NotePropertyName '@odata.type' -NotePropertyValue '#microsoft.graph.user' -Force
                    $userCache[$id] = $u
                }
                $principal = $userCache[$id]
            }

            $isActivation = $set.Type -eq 'Active' -and $activated.ContainsKey("$($a.principal.id)|$($a.roleDefinitionId)|$($a.directoryScopeId)")
            $rows.Add((ConvertTo-RoleAssignmentRow -RoleName $roleName -RoleIsPrivileged $privileged -AssignmentType $set.Type `
                -DirectoryScopeId "$($a.directoryScopeId)" -Principal $principal -ActivatedViaPim:$isActivation))

            if ($kind -eq '#microsoft.graph.group') {
                $gid = "$($principal.id)"
                if (-not $groupCache.ContainsKey($gid)) {
                    # The OData cast to users is an advanced query, so it needs ConsistencyLevel and $count
                    $groupCache[$gid] = @(Invoke-GraphPagedRequest -Headers @{ ConsistencyLevel = 'eventual' } `
                        -Uri "$graph/groups/$gid/transitiveMembers/microsoft.graph.user?`$select=$userSelect&`$count=true")
                }
                foreach ($m in $groupCache[$gid]) {
                    $m | Add-Member -NotePropertyName '@odata.type' -NotePropertyValue '#microsoft.graph.user' -Force
                    $rows.Add((ConvertTo-RoleAssignmentRow -RoleName $roleName -RoleIsPrivileged $privileged -AssignmentType $set.Type `
                        -DirectoryScopeId "$($a.directoryScopeId)" -Principal $m -Via "Group: $($principal.displayName)" -ActivatedViaPim:$isActivation))
                }
            }
        }
    }

    # 5. CSV and summary
    $sorted = @($rows | Sort-Object @{ e = 'RoleIsPrivileged'; Descending = $true }, Role, AssignmentType, UserPrincipalName, DisplayName)
    $csvPath = Initialize-ReportFile -Skill 'privileged-roles' -Label 'tenant' -OutputDirectory $OutputDirectory
    Export-ReportCsv -Path $csvPath -Records $sorted

    $summary = Get-PrivilegedRoleSummary -Rows $sorted -EligibilityReadable $eligibilityReadable -ActivationReadable $activationReadable
    $summary | Add-Member -NotePropertyName SignedInAs -NotePropertyValue "$($ctx.Account)"
    $summary | Add-Member -NotePropertyName TenantId -NotePropertyValue "$($ctx.TenantId)"
    $summary | Add-Member -NotePropertyName AssignmentsToDeletedObjects -NotePropertyValue $orphaned
    $summary | Add-Member -NotePropertyName CsvPath -NotePropertyValue $csvPath

    $summary | ConvertTo-Json -Depth 6
}
