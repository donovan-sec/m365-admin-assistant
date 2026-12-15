#Requires -Version 7.0
# Pure functions for the login-audit skill. No tenant calls here, so they can be unit tested offline.

$script:EntraErrorCodes = @{
    0     = 'Success'
    50053 = 'Account locked (smart lockout) or sign-in blocked'
    50055 = 'Password expired'
    50057 = 'Account disabled'
    50074 = 'Strong authentication (MFA) required'
    50076 = 'MFA required due to location or policy'
    50126 = 'Invalid username or password'
    50140 = 'Keep me signed in interrupt'
    50158 = 'External security challenge not satisfied'
    53003 = 'Blocked by Conditional Access'
    530032 = 'Blocked by security defaults or policy'
}

function Get-ExtendedPropertyValue {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()][object[]]$Properties,
        [Parameter(Mandatory)][string]$Name
    )
    if (-not $Properties) { return $null }
    $match = $Properties | Where-Object { $_.Name -eq $Name } | Select-Object -First 1
    if ($match) { return [string]$match.Value }
    return $null
}

function ConvertTo-UtcDateTime {
    <#
    .SYNOPSIS
      Audit CreationTime is UTC but has no 'Z'. Treat unmarked values as UTC, never local time.
    #>
    [CmdletBinding()]
    [OutputType([datetime])]
    param([Parameter(Mandatory)][object]$Value)

    if ($Value -is [datetime]) {
        switch ($Value.Kind) {
            'Utc'   { return $Value }
            'Local' { return $Value.ToUniversalTime() }
            default { return [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc) }
        }
    }
    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    return [datetime]::Parse([string]$Value, [System.Globalization.CultureInfo]::InvariantCulture, $styles)
}

function ConvertFrom-LoginAuditRecord {
    <#
    .SYNOPSIS
      Flattens the AuditData JSON of one UserLoggedIn or UserLoginFailed record.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)][string]$AuditData
    )
    process {
        $d = $AuditData | ConvertFrom-Json -Depth 10
        $userAgent = Get-ExtendedPropertyValue -Properties $d.ExtendedProperties -Name 'UserAgent'
        $errorNumber = if ($null -ne $d.ErrorNumber -and "$($d.ErrorNumber)" -ne '') { [int]$d.ErrorNumber } else { 0 }

        [pscustomobject]@{
            TimeUtc             = ConvertTo-UtcDateTime -Value $d.CreationTime
            Operation           = $d.Operation
            Succeeded           = ($d.Operation -eq 'UserLoggedIn')
            ClientIP            = if ($d.ClientIP) { $d.ClientIP } else { ($d.ActorIpAddress) }
            ErrorNumber         = $errorNumber
            ErrorMeaning        = $script:EntraErrorCodes[$errorNumber]
            ResultStatusDetail  = Get-ExtendedPropertyValue -Properties $d.ExtendedProperties -Name 'ResultStatusDetail'
            RequestType         = Get-ExtendedPropertyValue -Properties $d.ExtendedProperties -Name 'RequestType'
            UserAgent           = $userAgent
            OS                  = Get-ExtendedPropertyValue -Properties $d.DeviceProperties -Name 'OS'
            Browser             = Get-ExtendedPropertyValue -Properties $d.DeviceProperties -Name 'BrowserType'
            ApplicationId       = $d.ApplicationId
            LegacyAuthIndicator = [bool]($userAgent -match 'BAV2ROPC')
        }
    }
}

function ConvertTo-CsvSafeRecord {
    <#
    .SYNOPSIS
      Neutralizes spreadsheet formulas in string fields before a record is written to CSV.
    .DESCRIPTION
      Tenant data such as user agents is attacker controlled. A value starting with
      = + - @ tab or carriage return would run as a formula when the CSV is opened in
      Excel, so it gets a leading apostrophe.

      DateTime values are written as ISO 8601 UTC (2026-12-01T14:00:00Z). The default
      Export-Csv format has no zone marker, so a spreadsheet would read it as local time.
      Other non-string values pass through unchanged.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory, ValueFromPipeline)][object]$InputObject)
    process {
        $safe = [ordered]@{}
        foreach ($p in $InputObject.PSObject.Properties) {
            $v = $p.Value
            if ($v -is [datetime]) {
                $v = (ConvertTo-UtcDateTime -Value $v).ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
            }
            elseif ($v -is [string] -and $v -match '^[=+\-@\t\r]') { $v = "'" + $v }
            $safe[$p.Name] = $v
        }
        [pscustomobject]$safe
    }
}

function Get-AuditRetrievalStatus {
    <#
    .SYNOPSIS
      Says whether paging through Search-UnifiedAuditLog returned every record it promised.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][int]$Retrieved,
        [Parameter(Mandatory)][int]$Expected,
        [int]$Limit = 50000
    )
    $warning = $null
    if ($Retrieved -ge $Limit) {
        $warning = "Hit the $Limit record limit. Narrow -Days for a complete picture."
    }
    elseif ($Retrieved -gt 0 -and $Expected -le 0) {
        $warning = 'The audit service returned records without a total count, which signals a server side error. Results may be incomplete; re-run the audit.'
    }
    elseif ($Retrieved -lt $Expected) {
        $warning = "Retrieved $Retrieved of $Expected records before the audit service stopped returning pages. Results are incomplete; re-run the audit."
    }

    [pscustomobject]@{
        Complete         = ($null -eq $warning)
        ExpectedRecords  = $Expected
        RetrievedRecords = $Retrieved
        Warning          = $warning
    }
}

function Get-LoginAuditSummary {
    <#
    .SYNOPSIS
      Builds the summary object Claude reads to write its findings.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$UserPrincipalName,
        [Parameter(Mandatory)][int]$Days,
        [AllowEmptyCollection()][object[]]$Events = @()
    )
    $failures = @($Events | Where-Object { -not $_.Succeeded })

    $topIps = $Events | Group-Object ClientIP | Sort-Object Count -Descending | Select-Object -First 10 | ForEach-Object {
        [pscustomobject]@{
            IP       = $_.Name
            Events   = $_.Count
            Failures = @($_.Group | Where-Object { -not $_.Succeeded }).Count
        }
    }

    $failureCodes = $failures | Group-Object ErrorNumber | Sort-Object Count -Descending | ForEach-Object {
        [pscustomobject]@{
            ErrorNumber = [int]$_.Name
            Meaning     = $_.Group[0].ErrorMeaning
            Count       = $_.Count
        }
    }

    [pscustomobject]@{
        User               = $UserPrincipalName
        WindowDays         = $Days
        TotalEvents        = @($Events).Count
        Successes          = @($Events).Count - $failures.Count
        Failures           = $failures.Count
        FirstSeenUtc       = ($Events | Sort-Object TimeUtc | Select-Object -First 1).TimeUtc
        LastSeenUtc        = ($Events | Sort-Object TimeUtc | Select-Object -Last 1).TimeUtc
        DistinctIPs        = @($Events | Select-Object -ExpandProperty ClientIP -Unique).Count
        DistinctUserAgents = @($Events | Select-Object -ExpandProperty UserAgent -Unique).Count
        LegacyAuthEvents   = @($Events | Where-Object LegacyAuthIndicator).Count
        FailuresByCode     = @($failureCodes)
        TopIPs             = @($topIps)
    }
}
