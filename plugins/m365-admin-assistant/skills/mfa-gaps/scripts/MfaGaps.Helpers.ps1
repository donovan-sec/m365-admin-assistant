#Requires -Version 7.6
# Pure functions for the mfa-gaps skill. No tenant calls here, so they can be unit tested offline.
. (Join-Path $PSScriptRoot '..' '..' '..' 'lib' 'M365Admin.Common.ps1')

# methodsRegistered values. Microsoft's docs give examples, not a closed list, so anything that
# matches none of these is reported as unclassified instead of guessed at.
# Certificates are left out on purpose: certificate-based authentication can be configured as
# single factor, which isn't phishing resistant, and the registration report doesn't say which.
$script:PhishingResistantPattern = '^(fido2|passKey|windowsHelloForBusiness|macOsSecureEnclaveKey|platformCredential)'
$script:AppOrTokenPattern        = '^(microsoftAuthenticator|softwareOneTimePasscode|hardwareOneTimePasscode|softwareOath|hardwareOath)'
$script:PhoneOrEmailPattern      = '^(mobilePhone|alternateMobilePhone|officePhone|email|securityQuestion)$'
$script:IgnoredPattern           = '^(temporaryAccessPass)$'

function Get-AuthMethodStrength {
    <#
    .SYNOPSIS
      The strongest class of method a user has registered:
      PhishingResistant > AppOrToken > PhoneOrEmail > None. Unknown values are listed, not guessed.
    #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyCollection()][string[]]$Methods = @())

    $classes = [System.Collections.Generic.List[string]]::new()
    $unclassified = [System.Collections.Generic.List[string]]::new()
    foreach ($m in @($Methods | Where-Object { $_ })) {
        if ($m -match $script:PhishingResistantPattern) { $classes.Add('PhishingResistant') }
        elseif ($m -match $script:AppOrTokenPattern) { $classes.Add('AppOrToken') }
        elseif ($m -match $script:PhoneOrEmailPattern) { $classes.Add('PhoneOrEmail') }
        elseif ($m -match $script:IgnoredPattern) { continue }
        else { $unclassified.Add($m) }
    }
    $strongest = foreach ($c in 'PhishingResistant', 'AppOrToken', 'PhoneOrEmail') { if ($classes -contains $c) { $c; break } }
    [pscustomobject]@{
        Strongest    = if ($strongest) { $strongest } else { 'None' }
        Unclassified = $unclassified.ToArray()
    }
}

function ConvertTo-MfaGapRow {
    <#
    .SYNOPSIS
      One row per user from userRegistrationDetails, with the gap that matters most:
      NoMfa, PhoneOnly, AdminNotPhishingResistant, or None.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Detail)

    $methods = @($Detail.methodsRegistered | Where-Object { $_ })
    $strength = Get-AuthMethodStrength -Methods $methods
    $isAdmin = [bool]$Detail.isAdmin
    $registered = [bool]$Detail.isMfaRegistered

    $gap =
        if (-not $registered) { 'NoMfa' }
        elseif ($strength.Strongest -eq 'PhoneOrEmail') { 'PhoneOnly' }
        elseif ($isAdmin -and $strength.Strongest -ne 'PhishingResistant') { 'AdminNotPhishingResistant' }
        else { 'None' }

    $type = "$($Detail.userType)"
    [pscustomobject]@{
        UserPrincipalName       = "$($Detail.userPrincipalName)"
        DisplayName             = "$($Detail.userDisplayName)"
        UserType                = if ($type) { $type.Substring(0, 1).ToUpperInvariant() + $type.Substring(1) } else { $null }
        IsAdmin                 = $isAdmin
        Gap                     = $gap
        StrongestMethod         = $strength.Strongest
        IsMfaRegistered         = $registered
        IsMfaCapable            = [bool]$Detail.isMfaCapable
        RegisteredButNotAllowed = ($registered -and -not [bool]$Detail.isMfaCapable)
        IsPasswordlessCapable   = [bool]$Detail.isPasswordlessCapable
        MethodsRegistered       = $methods
        UnclassifiedMethods     = $strength.Unclassified
        ReportUpdatedUtc        = ConvertTo-UtcDateTime -Value $Detail.lastUpdatedDateTime
    }
}

function Get-MfaGapSummary {
    <#
    .SYNOPSIS
      Builds the JSON summary Claude reads: admins first, then members, then guests.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][object[]]$Rows = @(),
        [int]$ListLimit = 25
    )
    $count = {
        param($set)
        [pscustomobject]@{
            Total                   = @($set).Count
            NoMfa                   = @($set | Where-Object Gap -eq 'NoMfa').Count
            PhoneOnly               = @($set | Where-Object Gap -eq 'PhoneOnly').Count
            PhishingResistant       = @($set | Where-Object StrongestMethod -eq 'PhishingResistant').Count
            RegisteredButNotAllowed = @($set | Where-Object RegisteredButNotAllowed).Count
        }
    }
    $admins  = @($Rows | Where-Object IsAdmin)
    $members = @($Rows | Where-Object UserType -eq 'Member')
    $guests  = @($Rows | Where-Object UserType -eq 'Guest')

    [pscustomobject]@{
        UsersInReport                  = @($Rows).Count
        Admins                         = & $count $admins
        Members                        = & $count $members
        Guests                         = & $count $guests
        AdminsWithoutMfa               = @($admins | Where-Object Gap -eq 'NoMfa' | Select-Object -ExpandProperty UserPrincipalName -First $ListLimit)
        AdminsWithoutPhishingResistant = @($admins | Where-Object Gap -in 'PhoneOnly', 'AdminNotPhishingResistant' | Select-Object -ExpandProperty UserPrincipalName -First $ListLimit)
        MembersWithoutMfa              = @($members | Where-Object { $_.Gap -eq 'NoMfa' -and -not $_.IsAdmin } | Select-Object -ExpandProperty UserPrincipalName -First $ListLimit)
        UnclassifiedMethods            = @($Rows | ForEach-Object { $_.UnclassifiedMethods } | Where-Object { $_ } | Sort-Object -Unique)
        Complete                       = $true
        Notes                          = 'Registration is not enforcement: a registered user can still sign in without MFA unless Conditional Access or security defaults require it. Disabled users are not in this report. Guests may complete MFA in their home tenant, which this report does not see. The report can lag by up to 36 hours.'
    }
}
