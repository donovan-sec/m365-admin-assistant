# Test fake: a small Contoso tenant behind the three Graph cmdlets the skills use.
# Logs every request to $env:M365_FAKE_LOG. $env:M365_FAKE_FLAGS switches on failure cases.
$script:Context = $null
$script:Flags = @("$env:M365_FAKE_FLAGS" -split ',' | Where-Object { $_ })
$script:Tenant = if ($script:Flags -contains 'other-tenant') { '99999999-9999-9999-9999-999999999999' } else { '11111111-1111-1111-1111-111111111111' }

function Write-FakeLog($Entry) { Add-Content -LiteralPath $env:M365_FAKE_LOG -Value ($Entry | ConvertTo-Json -Compress -Depth 6) }
function New-HttpError([int]$Code, [string]$Text) {
    [System.Net.Http.HttpRequestException]::new("Response status code does not indicate success: $Code ($Text).", $null, [System.Net.HttpStatusCode]$Code)
}

function Connect-MgGraph {
    [CmdletBinding()]
    param([string[]]$Scopes, [string]$ContextScope, [switch]$NoWelcome, [switch]$UseDeviceCode)
    Write-FakeLog @{ svc = 'graph'; cmd = 'Connect-MgGraph'; scopes = $Scopes; contextScope = $ContextScope; noWelcome = [bool]$NoWelcome }
    # Noise a real sign in can print. None of it may reach the script's stdout
    if ($UseDeviceCode) { 'To sign in, use a web browser to open the page https://microsoft.com/devicelogin and enter the code FAKE1234' }
    Write-Warning 'fake graph warning'
    Write-Host 'fake graph banner'
    $granted = if ($script:Flags -contains 'no-consent') { @('openid') } else { $Scopes }
    $script:Context = [pscustomobject]@{ Account = 'admin@contoso.com'; TenantId = $script:Tenant; Scopes = @($granted) }
}

function Get-MgContext { [CmdletBinding()] param() $script:Context }

$script:People = @{
    'u-admin' = @{ id = '00000000-0000-0000-0000-00000000000a'; displayName = 'Admin One'; userPrincipalName = 'admin@contoso.com'; userType = 'Member'; accountEnabled = $true; onPremisesSyncEnabled = $null; lastPasswordChangeDateTime = '2026-01-05T10:00:00Z' }
    'u-jdoe'  = @{ id = '00000000-0000-0000-0000-00000000000b'; displayName = '=HYPERLINK("http://evil.example")'; userPrincipalName = 'jdoe@contoso.com'; userType = 'Member'; accountEnabled = $true; onPremisesSyncEnabled = $true; lastPasswordChangeDateTime = '2026-02-05T10:00:00Z' }
    'u-guest' = @{ id = '00000000-0000-0000-0000-00000000000c'; displayName = 'Guest'; userPrincipalName = 'guest_x.com#EXT#@contoso.onmicrosoft.com'; userType = 'Guest'; accountEnabled = $true; onPremisesSyncEnabled = $null; lastPasswordChangeDateTime = $null }
}

if ($script:Flags -contains 'jdoe-disabled') { $script:People['u-jdoe'].accountEnabled = $false }
if ($script:Flags -contains 'jdoe-guest') { $script:People['u-jdoe'].userType = 'Guest' }
if ($script:Flags -contains 'jdoe-recreated') { $script:People['u-jdoe'].id = '00000000-0000-0000-0000-0000000000ff' }

function Get-FakeResponse([string]$Method, [string]$Path, [string]$Query, [hashtable]$Headers) {
    $filter = if ($Query -match '[?&]\$filter=([^&]+)') { [uri]::UnescapeDataString($Matches[1]) } else { '' }
    $since = "\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ"
    $iso = { param($days) [datetime]::UtcNow.AddDays($days).ToString('yyyy-MM-ddTHH:mm:ssZ') }
    $user = { param($id, $odata) $h = $script:People[$id].Clone(); if ($odata) { $h['@odata.type'] = '#microsoft.graph.user' }; $h }
    $ga = 'role-ga'; $er = 'role-reader'

    if ($Path -match '^/v1\.0/users/([^/]+)(?:/(.+))?$') {
        $who = [uri]::UnescapeDataString($Matches[1]); $sub = $Matches[2]
        $hit = $script:People.Values | Where-Object { $_.id -eq $who -or $_.userPrincipalName -eq $who } | Select-Object -First 1
        if (-not $hit) { throw (New-HttpError 404 'Not Found') }
        if ($Method -eq 'PATCH' -and -not $sub) { if ($script:Flags -contains 'admin-target') { throw (New-HttpError 403 'Forbidden') }; return $null }
        if ($Method -eq 'POST' -and $sub -eq 'revokeSignInSessions') { return @{ value = $true } }
        if ($Method -eq 'GET' -and $sub -eq 'authentication/methods') {
            return @{ value = @(
                @{ '@odata.type' = '#microsoft.graph.passwordAuthenticationMethod'; id = 'm1'; createdDateTime = $null }   # Graph leaves this empty for passwords
                @{ '@odata.type' = '#microsoft.graph.phoneAuthenticationMethod'; id = 'm3'; phoneNumber = '+1 5555550100' }
                @{ '@odata.type' = '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod'; id = 'm2'; displayName = 'attacker phone'; createdDateTime = (& $iso -1) }) }
        }
        if ($Method -eq 'GET' -and -not $sub) { return $hit }
        throw (New-HttpError 400 "Bad Request: $Method $sub")
    }
    if ($Method -ne 'GET') { throw (New-HttpError 405 'Method Not Allowed') }

    switch -Regex ($Path) {
        '^/v1\.0/users$' {
            if ($script:Flags -contains 'no-p1') { throw (New-HttpError 403 'Forbidden') }
            if ($Query -match 'skiptoken') {
                $g = & $user 'u-guest'; $g.createdDateTime = '2022-01-01T00:00:00Z'; $g.assignedLicenses = @(); $g.signInActivity = $null
                return @{ value = @($g) }
            }
            $a = & $user 'u-admin'; $a.createdDateTime = '2020-01-01T00:00:00Z'; $a.assignedLicenses = @(@{ skuId = 'x' }); $a.signInActivity = @{ lastSuccessfulSignInDateTime = (& $iso -1); lastSignInDateTime = (& $iso -1) }
            $j = & $user 'u-jdoe'; $j.createdDateTime = '2020-01-01T00:00:00Z'; $j.assignedLicenses = @(@{ skuId = 'x' }); $j.signInActivity = @{ lastSuccessfulSignInDateTime = (& $iso -400); lastSignInDateTime = (& $iso -2) }
            return @{ '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/users?$skiptoken=abc'; value = @($a, $j) }
        }
        '^/v1\.0/reports/authenticationMethods/userRegistrationDetails$' {
            if ($script:Flags -contains 'no-p1') { throw (New-HttpError 403 'Forbidden') }
            return @{ value = @(
                @{ id = 'a'; userPrincipalName = 'admin@contoso.com'; userDisplayName = 'Admin One'; userType = 'member'; isAdmin = $true; isMfaRegistered = $true; isMfaCapable = $true; methodsRegistered = @('mobilePhone') }
                @{ id = 'b'; userPrincipalName = 'jdoe@contoso.com'; userDisplayName = 'J'; userType = 'member'; isAdmin = $false; isMfaRegistered = $false; isMfaCapable = $false; methodsRegistered = @() }
                @{ id = 'd'; userPrincipalName = 'key@contoso.com'; userDisplayName = 'K'; userType = 'member'; isAdmin = $true; isMfaRegistered = $true; isMfaCapable = $true; methodsRegistered = @('fido2SecurityKey') }) }
        }
        '^/v1\.0/identityProtection/riskyUsers$' {
            if ($script:Flags -contains 'no-p2') { throw (New-HttpError 403 'Forbidden') }
            return @{ value = @(
                @{ id = 'b'; userPrincipalName = 'jdoe@contoso.com'; userDisplayName = 'J'; riskLevel = 'high'; riskState = 'atRisk'; riskDetail = 'none'; riskLastUpdatedDateTime = (& $iso -1); isDeleted = $false }
                @{ id = 'z'; userPrincipalName = 'old@contoso.com'; userDisplayName = 'Z'; riskLevel = 'none'; riskState = 'remediated'; riskDetail = 'userPerformedSecuredPasswordReset'; riskLastUpdatedDateTime = (& $iso -20); isDeleted = $false }) }
        }
        '^/v1\.0/identityProtection/riskDetections$' {
            if ($filter -notmatch "^detectedDateTime ge $since$") { throw (New-HttpError 400 "Bad Request: filter $filter") }
            return @{ value = @(@{ id = 'd1'; userId = 'b'; userPrincipalName = 'jdoe@contoso.com'; riskEventType = 'unfamiliarFeatures'; riskLevel = 'high'; ipAddress = '203.0.113.9'; detectedDateTime = (& $iso -1); location = @{ city = 'X'; countryOrRegion = 'NL' } }) }
        }
        '^/v1\.0/auditLogs/signIns$' {
            if ($filter -notmatch "^userId eq '[0-9a-f-]{36}' and createdDateTime ge $since$") { throw (New-HttpError 400 "Bad Request: filter $filter") }
            if ($script:Flags -contains 'no-p1') { throw (New-HttpError 403 'Forbidden') }
            $page = @{ value = @(@{ id = 's1'; createdDateTime = (& $iso -1); appDisplayName = 'Exchange'; clientAppUsed = 'IMAP4'; ipAddress = '203.0.113.9'; location = @{ city = 'X'; countryOrRegion = 'NL' }; status = @{ errorCode = 0; failureReason = 'Other.' }; riskLevelDuringSignIn = 'high'; riskState = 'atRisk'; conditionalAccessStatus = 'notApplied' }) }
            if ($script:Flags -contains 'many-signins') { $page.'@odata.nextLink' = 'https://graph.microsoft.com/v1.0/auditLogs/signIns?$skiptoken=x' }
            return $page
        }
        '^/v1\.0/roleManagement/directory/roleDefinitions$' {
            $defs = @(
                @{ id = $ga; displayName = 'Global Administrator'; isBuiltIn = $true; isPrivileged = $true }
                @{ id = $er; displayName = 'Message Center Reader'; isBuiltIn = $true; isPrivileged = $false })
            if ($Query -match "displayName eq '([^']+)'") { $n = [uri]::UnescapeDataString($Matches[1]); $defs = @($defs | Where-Object { $_.displayName -eq $n }) }
            return @{ value = $defs }
        }
        '^/v1\.0/roleManagement/directory/roleAssignments$' {
            return @{ value = @(
                @{ id = '1'; roleDefinitionId = $ga; principalId = 'x'; directoryScopeId = '/'; principal = (& $user 'u-admin' $true) }
                @{ id = '2'; roleDefinitionId = $ga; principalId = 'g1'; directoryScopeId = '/'; principal = @{ '@odata.type' = '#microsoft.graph.group'; id = 'g1'; displayName = 'Admins Group' } }
                @{ id = '3'; roleDefinitionId = $er; principalId = 'gone'; directoryScopeId = '/'; principal = $null }) }
        }
        '^/v1\.0/roleManagement/directory/roleEligibilitySchedules$' {
            if ($script:Flags -contains 'no-p2') { throw (New-HttpError 403 'Forbidden') }
            return @{ value = @(@{ id = 'e1'; roleDefinitionId = $ga; principalId = 'y'; directoryScopeId = '/'; principal = (& $user 'u-jdoe' $true) }) }
        }
        '^/v1\.0/roleManagement/directory/roleAssignmentScheduleInstances$' { return @{ value = @() } }
        '^/v1\.0/groups/g1/transitiveMembers/microsoft\.graph\.user$' {
            # The cast to users is an advanced query
            if (-not $Headers -or $Headers['ConsistencyLevel'] -ne 'eventual' -or $Query -notmatch '\$count=true') { throw (New-HttpError 400 'Bad Request: advanced query') }
            return @{ value = @((& $user 'u-jdoe')) } }
        '^/v1\.0/groups$' { return @{ value = @(@{ id = 'g1' }) } }
    }
    throw (New-HttpError 404 "Not Found: $Path")
}

function Invoke-MgGraphRequest {
    [CmdletBinding()]
    param([string]$Method, [string]$Uri, [hashtable]$Headers, [object]$Body, [string]$ContentType, [string]$OutputType)
    if (-not $script:Context) { throw 'Authentication needed. Please call Connect-MgGraph.' }
    Write-FakeLog @{ svc = 'graph'; cmd = 'Invoke-MgGraphRequest'; method = $Method; uri = $Uri; body = $Body }
    $u = [uri]$Uri
    $response = Get-FakeResponse -Method $Method -Path $u.AbsolutePath -Query $u.Query -Headers $Headers
    # Same trip through JSON as the real cmdlet, so dates and nulls arrive in the real types
    if ($null -ne $response) { $response | ConvertTo-Json -Depth 10 | ConvertFrom-Json }
}
Export-ModuleMember -Function Connect-MgGraph, Get-MgContext, Invoke-MgGraphRequest
