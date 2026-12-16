BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'plugins' 'm365-admin-assistant' 'skills' 'mfa-gaps' 'scripts' 'MfaGaps.Helpers.ps1')

    function New-Detail {
        param([string]$Upn = 'a@contoso.com', [string]$Type = 'member', [bool]$Admin = $false, [bool]$Registered = $true,
              [bool]$Capable = $true, [string[]]$Methods = @())
        [pscustomobject]@{
            userPrincipalName = $Upn; userDisplayName = $Upn; userType = $Type; isAdmin = $Admin
            isMfaRegistered = $Registered; isMfaCapable = $Capable; isPasswordlessCapable = $false; methodsRegistered = $Methods
            lastUpdatedDateTime = '2026-12-14T08:00:00Z'
        }
    }
}

Describe 'Get-AuthMethodStrength' {
    It 'ranks phishing-resistant methods highest' -ForEach @(
        @{ M = 'fido2SecurityKey' }, @{ M = 'windowsHelloForBusiness' }, @{ M = 'passKeyDeviceBound' }, @{ M = 'passKeyDeviceBoundAuthenticator' }
    ) {
        (Get-AuthMethodStrength -Methods @('mobilePhone', $M)).Strongest | Should -Be 'PhishingResistant'
    }

    It 'puts authenticator apps and OATH tokens in the middle' {
        (Get-AuthMethodStrength -Methods @('mobilePhone', 'microsoftAuthenticatorPush')).Strongest | Should -Be 'AppOrToken'
        (Get-AuthMethodStrength -Methods @('hardwareOneTimePasscode')).Strongest | Should -Be 'AppOrToken'
    }

    It 'treats phone and email as the weakest' {
        (Get-AuthMethodStrength -Methods @('mobilePhone', 'email')).Strongest | Should -Be 'PhoneOrEmail'
    }

    It 'returns None for no methods' {
        (Get-AuthMethodStrength -Methods @()).Strongest | Should -Be 'None'
    }

    It 'reports a method it does not know instead of guessing' {
        $r = Get-AuthMethodStrength -Methods @('mobilePhone', 'someNewMethod2027')
        $r.Strongest    | Should -Be 'PhoneOrEmail'
        $r.Unclassified | Should -Be @('someNewMethod2027')
    }

    It 'does not assume a certificate is phishing resistant, since it may be single factor' {
        $r = Get-AuthMethodStrength -Methods @('mobilePhone', 'x509Certificate')
        $r.Strongest    | Should -Be 'PhoneOrEmail'
        $r.Unclassified | Should -Be @('x509Certificate')
    }

    It 'ignores a temporary access pass' {
        (Get-AuthMethodStrength -Methods @('temporaryAccessPass')).Unclassified | Should -BeNullOrEmpty
    }
}

Describe 'ConvertTo-MfaGapRow' {
    It 'flags no MFA registered' {
        (ConvertTo-MfaGapRow -Detail (New-Detail -Registered $false)).Gap | Should -Be 'NoMfa'
    }

    It 'flags phone only MFA' {
        (ConvertTo-MfaGapRow -Detail (New-Detail -Methods @('mobilePhone'))).Gap | Should -Be 'PhoneOnly'
    }

    It 'flags an admin without a phishing-resistant method' {
        (ConvertTo-MfaGapRow -Detail (New-Detail -Admin $true -Methods @('microsoftAuthenticatorPush'))).Gap | Should -Be 'AdminNotPhishingResistant'
    }

    It 'does not flag a member with an authenticator app' {
        (ConvertTo-MfaGapRow -Detail (New-Detail -Methods @('microsoftAuthenticatorPush'))).Gap | Should -Be 'None'
    }

    It 'flags a method registered but not allowed by policy' {
        (ConvertTo-MfaGapRow -Detail (New-Detail -Capable $false -Methods @('microsoftAuthenticatorPush'))).RegisteredButNotAllowed | Should -BeTrue
    }

    It 'normalizes user type' {
        (ConvertTo-MfaGapRow -Detail (New-Detail -Type 'guest')).UserType | Should -Be 'Guest'
    }
}

Describe 'Get-MfaGapSummary' {
    BeforeAll {
        $rows = @(
            New-Detail -Upn 'admin-none@contoso.com' -Admin $true -Registered $false
            New-Detail -Upn 'admin-app@contoso.com' -Admin $true -Methods @('microsoftAuthenticatorPush')
            New-Detail -Upn 'admin-key@contoso.com' -Admin $true -Methods @('fido2SecurityKey')
            New-Detail -Upn 'm-none@contoso.com' -Registered $false
            New-Detail -Upn 'm-phone@contoso.com' -Methods @('mobilePhone')
            New-Detail -Upn 'm-app@contoso.com' -Methods @('microsoftAuthenticatorPush')
            New-Detail -Upn 'g_x.com#EXT#@contoso.onmicrosoft.com' -Type 'guest' -Registered $false
        ) | ForEach-Object { ConvertTo-MfaGapRow -Detail $_ }
        $script:s = Get-MfaGapSummary -Rows $rows
    }

    It 'puts admins without MFA at the top' {
        $s.Admins.NoMfa                    | Should -Be 1
        $s.AdminsWithoutMfa                | Should -Be @('admin-none@contoso.com')
        $s.AdminsWithoutPhishingResistant  | Should -Be @('admin-app@contoso.com')
    }

    It 'counts members and guests separately' {
        $s.Members.Total     | Should -Be 6
        $s.Members.NoMfa     | Should -Be 2
        $s.Members.PhoneOnly | Should -Be 1
        $s.Guests.NoMfa      | Should -Be 1
    }

    It 'reminds the reader that registration is not enforcement' {
        $s.Notes | Should -Match 'Conditional Access'
    }
}
