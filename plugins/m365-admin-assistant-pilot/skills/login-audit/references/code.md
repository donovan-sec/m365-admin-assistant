# Code for login-audit

Generated from the tested scripts in `plugins/m365-admin-assistant/skills/login-audit/scripts/` at commit 15aee03. Don't edit this file by hand.

Each section below is one file. Save it in the code folder that SKILL.md names, under the file name in the section heading. The file's content is every line between the opening and closing fence lines, each line ending in a newline, with nothing added, removed or changed. After saving, the file's SHA256 must equal the value given for it.

## Invoke-LoginAudit.ps1

SHA256: `8B28F9D297939C45C027DF17A0C2771BB2200BF1437DCFC15D30052FFF2949F7`

````powershell
#Requires -Version 7.6
<#
.SYNOPSIS
  Read-only sign-in audit for one Microsoft 365 user from the Unified Audit Log.

.DESCRIPTION
  Pulls UserLoggedIn and UserLoginFailed events (Entra ID STS logons) for a user with
  Search-UnifiedAuditLog. Audit (Standard) keeps 180 days of records, well past the
  roughly 30 days available in the Entra admin center sign-in view.

  Writes every event to a CSV and prints a JSON summary to stdout.
  This script makes no changes to the tenant.

.PARAMETER UserPrincipalName
  The user to audit, for example jdoe@contoso.com.

.PARAMETER Days
  How far back to search, 1 to 180. Default 30.

.PARAMETER OutputDirectory
  Where the CSV is written. Default ~/.m365-admin-skills/reports, a per user folder
  outside any project so sign-in data can't be committed to a repo by accident.
  On macOS and Linux the default folder is set to 700 and every CSV to 600.

.PARAMETER AdminUPN
  Optional admin account to use for the interactive Exchange Online sign-in.

.NOTES
  Required role: View-Only Audit Logs or Audit Logs.
  Required module: ExchangeOnlineManagement 3.x
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Parameters are used inside the Invoke-SkillMain scriptblock, which the analyzer cannot follow.')]
# Named parameters only: a stray space in "a, b" must fail, not land in another parameter
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[^@\s]+@[^@\s]+\.[^@\s]+$')]
    [string]$UserPrincipalName,

    [ValidateRange(1, 180)]
    [int]$Days = 30,

    [string]$OutputDirectory,

    [string]$AdminUPN
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'LoginAudit.Helpers.ps1')

# Only the JSON summary reaches stdout; warnings and host output go to stderr
Invoke-SkillMain -ScriptBlock {
    # 1. Connect to Exchange Online (interactive or existing session only, never stored secrets)
    $exo = Connect-ExoSession -AdminUPN $AdminUPN

    # 2. Make sure audit ingestion is on, otherwise an empty result is misleading
    try {
        if (-not (Get-AdminAuditLogConfig).UnifiedAuditLogIngestionEnabled) {
            throw 'Unified audit log ingestion is turned OFF in this tenant, so there is nothing to search.'
        }
    }
    catch [System.Management.Automation.CommandNotFoundException] {
        Write-Diagnostic 'Could not confirm audit ingestion status (Get-AdminAuditLogConfig not available to this role).'
    }

    # 3. Page through results (ReturnLargeSet caps at 50,000 records per session)
    $endDate   = (Get-Date).ToUniversalTime()
    $startDate = $endDate.AddDays(-$Days)
    $sessionId = [guid]::NewGuid().ToString()
    $raw       = [System.Collections.Generic.List[object]]::new()
    $expected  = 0

    do {
        $batch = Invoke-WithRetry -What 'Search-UnifiedAuditLog' -ScriptBlock {
            Search-UnifiedAuditLog -StartDate $startDate -EndDate $endDate `
                -UserIds $UserPrincipalName `
                -RecordType AzureActiveDirectoryStsLogon `
                -Operations UserLoggedIn, UserLoginFailed `
                -SessionId $sessionId -SessionCommand ReturnLargeSet -ResultSize 5000
        }

        if ($batch) {
            $raw.AddRange([object[]]@($batch))
            $expected = $batch[0].ResultCount
        }
    } while ($batch -and $raw.Count -lt $expected -and $raw.Count -lt 50000)

    # A short read must never look like a clean result
    $retrieval = Get-AuditRetrievalStatus -Retrieved $raw.Count -Expected $expected

    # 4. Flatten, de-duplicate, sort
    $events = $raw |
        Sort-Object Identity -Unique |
        ConvertFrom-LoginAuditRecord |
        Sort-Object TimeUtc

    # 5. Write the CSV (owner only, formulas neutralized, UTC) and print the summary
    $csvPath = Initialize-ReportFile -Skill 'login-audit' -Label $UserPrincipalName -OutputDirectory $OutputDirectory
    Export-ReportCsv -Path $csvPath -Records @($events)

    $summary = Get-LoginAuditSummary -UserPrincipalName $UserPrincipalName -Days $Days -Events @($events)
    $summary | Add-Member -NotePropertyName SignedInAs -NotePropertyValue $exo.Account
    $summary | Add-Member -NotePropertyName TenantId -NotePropertyValue $exo.TenantId
    $summary | Add-Member -NotePropertyName Complete -NotePropertyValue $retrieval.Complete
    $summary | Add-Member -NotePropertyName ExpectedRecords -NotePropertyValue $retrieval.ExpectedRecords
    $summary | Add-Member -NotePropertyName RetrievedRecords -NotePropertyValue $retrieval.RetrievedRecords
    $summary | Add-Member -NotePropertyName CsvPath -NotePropertyValue $csvPath
    if ($retrieval.Warning) {
        $summary | Add-Member -NotePropertyName Warning -NotePropertyValue $retrieval.Warning
    }

    $summary | ConvertTo-Json -Depth 5
}
````

## LoginAudit.Helpers.ps1

SHA256: `1279900380379C0EACC20AEF7F4A3FF13C90DF9268D438F2F1950F7B34082E4E`

````powershell
#Requires -Version 7.6
# Pure functions for the login-audit skill. No tenant calls here, so they can be unit tested offline.
. (Join-Path $PSScriptRoot 'M365Admin.Common.ps1')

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

function Get-LoginAuditSummary {
    <#
    .SYNOPSIS
      Builds the summary object the model reads to write its findings.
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
````

## M365Admin.Common.ps1

SHA256: `1C3A4479B93D3CEE9C3E661130888B1EE29AFDD0BD7BFC7F9F2DDC3073FB906D`

````powershell
#Requires -Version 7.6
<#
  Shared helpers for every M365 Admin Assistant skill. Each skill's *.Helpers.ps1 dot-sources this file.

  Nothing here changes a tenant. The Connect-* functions only sign in or reuse an open session.
  Skills that change the tenant use Get-ChangeNotice, Write-ChangeBanner and the action log
  helpers below, so every one of them warns, previews and records changes the same way.
  Pure functions (no tenant calls) are unit tested in tests/Common.Tests.ps1.
#>

function Write-Diagnostic {
    <#
    .SYNOPSIS
      Writes progress and warnings to stderr so stdout stays clean JSON for the model to read.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Message)
    [Console]::Error.WriteLine($Message)
}

function Invoke-SkillMain {
    <#
    .SYNOPSIS
      Runs a skill's body so only its real output (the JSON summary) reaches stdout.
    .DESCRIPTION
      Under pwsh -File, warnings, Write-Host, information and verbose messages all print on
      stdout, which would put text in front of the JSON. This routes those streams to stderr
      and silences progress bars. Terminating errors still throw.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][scriptblock]$ScriptBlock)
    $ProgressPreference = 'SilentlyContinue'
    & $ScriptBlock 3>&1 4>&1 5>&1 6>&1 | ForEach-Object {
        if ($_ -is [System.Management.Automation.WarningRecord]) { Write-Diagnostic "WARNING: $($_.Message)" }
        elseif ($_ -is [System.Management.Automation.VerboseRecord] -or $_ -is [System.Management.Automation.DebugRecord]) { Write-Diagnostic "$($_.Message)" }
        elseif ($_ -is [System.Management.Automation.InformationRecord]) { Write-Diagnostic "$($_.MessageData)" }
        else { $_ }
    }
}

function Send-OutputToDiagnostic {
    <#
    .SYNOPSIS
      Pipe target for sign in cmdlets: anything they print (banners, a device code) goes to
      stderr where the user can see it, never to stdout.
    #>
    [CmdletBinding()]
    param([Parameter(ValueFromPipeline)][object]$InputObject)
    process {
        if ($null -eq $InputObject) { return }
        $text = if ($InputObject -is [System.Management.Automation.WarningRecord] -or $InputObject -is [System.Management.Automation.VerboseRecord]) { $InputObject.Message }
                elseif ($InputObject -is [System.Management.Automation.InformationRecord]) { $InputObject.MessageData }
                else { $InputObject }
        Write-Diagnostic "$text"
    }
}

function ConvertTo-UtcDateTime {
    <#
    .SYNOPSIS
      Returns a UTC DateTime. Unmarked values (the Unified Audit Log's CreationTime has no 'Z')
      are treated as UTC, never as local time.
    #>
    [CmdletBinding()]
    [OutputType([datetime])]
    param([AllowNull()][object]$Value)

    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime }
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

function ConvertTo-CsvSafeValue {
    <#
    .SYNOPSIS
      Makes one value safe to write to a CSV cell. See ConvertTo-CsvSafeRecord.
    #>
    [CmdletBinding()]
    param([AllowNull()][object]$Value)

    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime] -or $Value -is [datetimeoffset]) {
        return (ConvertTo-UtcDateTime -Value $Value).ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
    }
    if ($Value -is [string]) {
        # Includes LF and full-width = + - @, which some spreadsheets also treat as formula starts
        if ($Value -match '^[=+\-@\t\r\n\uFF1D\uFF0B\uFF0D\uFF20]') { return "'" + $Value }
        return $Value
    }
    if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [System.Collections.IDictionary]) {
        $joined = @($Value | ForEach-Object { "$(ConvertTo-CsvSafeValue -Value $_)" }) -join '; '
        return (ConvertTo-CsvSafeValue -Value $joined)
    }
    return $Value
}

function ConvertTo-CsvSafeRecord {
    <#
    .SYNOPSIS
      Prepares a record for Export-Csv.
    .DESCRIPTION
      Tenant data such as user agents, rule names and display names can be attacker controlled.
      A value starting with = + - @ tab or carriage return would run as a formula when the CSV
      is opened in Excel, so it gets a leading apostrophe.

      DateTime values are written as ISO 8601 UTC (2026-12-01T14:00:00Z). The default
      Export-Csv format has no zone marker, so a spreadsheet would read it as local time.
      Arrays are joined into one cell with '; '. Column order is kept.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory, ValueFromPipeline)][object]$InputObject)
    process {
        $safe = [ordered]@{}
        foreach ($p in $InputObject.PSObject.Properties) {
            $safe[$p.Name] = ConvertTo-CsvSafeValue -Value $p.Value
        }
        [pscustomobject]$safe
    }
}

function Format-UntrustedText {
    <#
    .SYNOPSIS
      Shortens tenant-controlled text and strips control characters before it goes into a
      JSON summary. The model treats it as data either way; this keeps it short and on one line.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()][object]$Value,
        [int]$MaxLength = 120
    )
    if ($null -eq $Value) { return $null }
    $s = ("$Value" -replace '[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]', ' ').Trim()
    if ($s.Length -gt $MaxLength) { $s = $s.Substring(0, $MaxLength) + '...' }
    return $s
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

function Initialize-ReportFile {
    <#
    .SYNOPSIS
      Creates an empty, owner-only CSV for a skill's report and returns its full path.
    .DESCRIPTION
      Default folder: ~/.m365-admin-skills/reports, outside any project, so tenant data can't
      be committed to whatever repo the agent is working in. On macOS and Linux the default folder
      is set to 700 and every file is created as 600.

      Names end in a UTC timestamp to the second. The file is opened with CreateNew, so a name
      collision gets a numeric suffix and an earlier report is never overwritten.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string]$Skill,
        [Parameter(Mandatory)][string]$Label,
        [string]$OutputDirectory,
        [string]$DefaultDirectory = (Join-Path $HOME '.m365-admin-skills' 'reports'),
        [datetime]$Now = [datetime]::UtcNow
    )

    $useDefault = [string]::IsNullOrWhiteSpace($OutputDirectory)
    $dir = if ($useDefault) { $DefaultDirectory } else { $OutputDirectory }
    New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null
    if ($useDefault -and -not $IsWindows) {
        [System.IO.File]::SetUnixFileMode($dir, [System.IO.UnixFileMode]'UserRead, UserWrite, UserExecute')
    }
    $dir = (Resolve-Path -LiteralPath $dir).Path

    $safeSkill = $Skill -replace '[^A-Za-z0-9._-]', '_'
    $safeLabel = $Label -replace '[^A-Za-z0-9._-]', '_'
    $stamp = $Now.ToUniversalTime().ToString('yyyyMMddTHHmmssZ', [System.Globalization.CultureInfo]::InvariantCulture)
    $base = '{0}_{1}_{2}' -f $safeSkill, $safeLabel, $stamp

    $options = [System.IO.FileStreamOptions]::new()
    $options.Mode = [System.IO.FileMode]::CreateNew
    $options.Access = [System.IO.FileAccess]::Write
    if (-not $IsWindows) { $options.UnixCreateMode = [System.IO.UnixFileMode]'UserRead, UserWrite' }

    for ($n = 1; $n -le 100; $n++) {
        $name = if ($n -eq 1) { "$base.csv" } else { "{0}_{1}.csv" -f $base, $n }
        $path = Join-Path $dir $name
        if (Test-Path -LiteralPath $path) { continue }
        try {
            [System.IO.FileStream]::new($path, $options).Dispose()
            return $path
        }
        catch {
            # Lost a race with another run for this name: try the next suffix
            if (-not (Test-Path -LiteralPath $path)) { throw }
        }
    }
    throw "Could not find a free report file name for $base in $dir"
}

function Export-ReportCsv {
    <#
    .SYNOPSIS
      Writes records to a file made by Initialize-ReportFile, formula-safe and in UTC.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [AllowEmptyCollection()][AllowNull()][object[]]$Records = @()
    )
    $rows = @($Records | Where-Object { $null -ne $_ })
    if ($rows.Count -eq 0) { return }
    $rows | ConvertTo-CsvSafeRecord | Export-Csv -LiteralPath $Path -Encoding utf8
}

function Get-HttpResponseFromException {
    <#
    .SYNOPSIS
      Walks an exception chain and returns the HTTP response object, if one is attached.
    #>
    [CmdletBinding()]
    param([AllowNull()][System.Exception]$Exception)
    $e = $Exception
    while ($null -ne $e) {
        $prop = $e.PSObject.Properties['Response']
        if ($prop -and $null -ne $prop.Value -and $prop.Value.PSObject.Properties['StatusCode']) { return $prop.Value }
        $e = $e.InnerException
    }
    return $null
}

function Get-HttpStatusCode {
    <#
    .SYNOPSIS
      Returns the HTTP status code behind a Graph or Exchange failure, or $null if it wasn't HTTP.
    #>
    [CmdletBinding()]
    param([AllowNull()][System.Exception]$Exception)

    $resp = Get-HttpResponseFromException -Exception $Exception
    if ($resp) { return [int]$resp.StatusCode }

    $e = $Exception
    while ($null -ne $e) {
        if ($e -is [System.Net.Http.HttpRequestException] -and $e.StatusCode) { return [int]$e.StatusCode }
        if ($e.Message -match 'status code does not indicate success: (\d{3})') { return [int]$Matches[1] }
        $e = $e.InnerException
    }
    return $null
}

function Invoke-WithRetry {
    <#
    .SYNOPSIS
      Runs a call and retries throttling and transient failures (HTTP 401, 429, 503, 504).
      Only wrap reads and idempotent writes (PATCH a property, revoke sessions). Never wrap a
      write that would do something twice, such as creating an entry or starting a purge.
    .DESCRIPTION
      401 is retried because Exchange Online sometimes answers 401 right after sign in while
      the token settles. A 403 (missing permission) or any non-HTTP failure fails at once, so
      a real problem is never hidden behind retries. Honors Retry-After when the service sends it.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][scriptblock]$ScriptBlock,
        [Parameter(Mandatory)][string]$What,
        [int]$Attempts = 4,
        [int]$BaseDelaySeconds = 10
    )
    # Locals are prefixed so a caller's scriptblock that uses $i or $code still sees its own
    for ($retryAttempt = 1; $retryAttempt -le $Attempts; $retryAttempt++) {
        # Mark the newest existing record by reference: $Error is capped, so a count can stop moving
        $retryErrorMark = if ($Error.Count) { $Error[0] } else { $null }
        try {
            # Buffer the output: a call that streams some results and then fails must not
            # leave those results in the pipeline before the retry adds them again
            $retryOutput = @(& $ScriptBlock)
            return $retryOutput
        }
        catch {
            $retryFailure = $_
            $retryCode = Get-HttpStatusCode -Exception $retryFailure.Exception
            $retryResponse = Get-HttpResponseFromException -Exception $retryFailure.Exception
            if (-not $retryCode) {
                # Exchange can surface the HTTP failure as a separate record. Only look at records
                # added during this attempt ($Error is newest first), so old errors can't trigger a retry
                $retryNewRecords = foreach ($rec in $Error) { if ([object]::ReferenceEquals($rec, $retryErrorMark)) { break }; $rec }
                foreach ($rec in @($retryNewRecords | Select-Object -First 5)) {
                    $ex = if ($rec -is [System.Management.Automation.ErrorRecord]) { $rec.Exception } else { $rec }
                    $retryCode = Get-HttpStatusCode -Exception $ex
                    if ($retryCode) { $retryResponse = Get-HttpResponseFromException -Exception $ex; break }
                }
            }
            if ($retryCode -notin 401, 429, 503, 504 -or $retryAttempt -eq $Attempts) { throw $retryFailure }

            $retryDelay = $BaseDelaySeconds * $retryAttempt
            if ($retryResponse -and $retryResponse.Headers -and $retryResponse.Headers.RetryAfter -and $retryResponse.Headers.RetryAfter.Delta) {
                $retryDelay = [math]::Min(120, [int][math]::Ceiling($retryResponse.Headers.RetryAfter.Delta.TotalSeconds))
            }
            Write-Diagnostic ("{0}: HTTP {1}, retrying in {2}s (attempt {3} of {4})" -f $What, $retryCode, $retryDelay, $retryAttempt, $Attempts)
            Start-Sleep -Seconds $retryDelay
        }
    }
}

function Invoke-GraphPagedRequest {
    <#
    .SYNOPSIS
      GETs a Microsoft Graph collection and follows every @odata.nextLink.
    .DESCRIPTION
      A page that fails after retries throws, so a partial result is never returned as if it
      were complete. Page links are only followed on the same host as the first request.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Uri,
        [hashtable]$Headers,
        [int]$BaseDelaySeconds = 10
    )
    $allowedHost = ([uri]$Uri).Host
    $items = [System.Collections.Generic.List[object]]::new()
    $next = $Uri
    while ($next) {
        $nextHost = ([uri]$next).Host
        if ($nextHost -ne $allowedHost) { throw "Refusing to follow a Graph page link to an unexpected host: $nextHost" }

        $request = @{ Method = 'GET'; Uri = $next; OutputType = 'PSObject' }
        if ($Headers) { $request.Headers = $Headers }
        $page = Invoke-WithRetry -What ("GET " + ([uri]$next).AbsolutePath) -BaseDelaySeconds $BaseDelaySeconds -ScriptBlock {
            Invoke-MgGraphRequest @request
        }

        foreach ($v in @($page.value)) { if ($null -ne $v) { $items.Add($v) } }
        $link = $page.PSObject.Properties['@odata.nextLink']
        $next = if ($link) { [string]$link.Value } else { $null }
    }
    return $items.ToArray()
}

function Test-ConnectedAccount {
    <#
    .SYNOPSIS
      Throws if an open session belongs to a different account than the one requested.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Service,
        [AllowNull()][AllowEmptyString()][string]$Connected,
        [AllowNull()][AllowEmptyString()][string]$Requested
    )
    if ([string]::IsNullOrWhiteSpace($Requested) -or [string]::IsNullOrWhiteSpace($Connected)) { return }
    if ($Connected -ne $Requested) {
        throw "A $Service session is already open as $Connected, not $Requested. Disconnect it first, or drop -AdminUPN."
    }
}

function Test-SameTenant {
    <#
    .SYNOPSIS
      Throws if Exchange (or Purview) and Graph sessions point at different tenants, so one
      report can never mix two tenants' data.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()][AllowEmptyString()][string]$ExchangeTenantId,
        [AllowNull()][AllowEmptyString()][string]$GraphTenantId
    )
    if ([string]::IsNullOrWhiteSpace($ExchangeTenantId) -or [string]::IsNullOrWhiteSpace($GraphTenantId)) { return }
    if ($ExchangeTenantId -ne $GraphTenantId) {
        throw "The Exchange or Purview session ($ExchangeTenantId) and the Graph session ($GraphTenantId) are signed in to different tenants. Disconnect one and run again."
    }
}

function Connect-ExoSession {
    <#
    .SYNOPSIS
      Reuses or opens an Exchange Online (or, with -Compliance, a Security & Compliance) session.
      Interactive sign in only. Returns the signed in account and tenant id.
    .DESCRIPTION
      -SearchOnlySession opens a new Security & Compliance session with -EnableSearchOnlySession,
      which the compliance search and purge cmdlets need (ExchangeOnlineManagement 3.9.0 or
      later). An open session can't be checked for that, so it isn't reused.
    #>
    [CmdletBinding()]
    param(
        [string]$AdminUPN,
        [switch]$Compliance,
        [switch]$SearchOnlySession
    )
    if ($SearchOnlySession) { $Compliance = [switch]$true }
    if (-not (Get-Module -ListAvailable -Name ExchangeOnlineManagement)) {
        throw 'ExchangeOnlineManagement is not installed. Run: Install-Module ExchangeOnlineManagement -Scope CurrentUser'
    }
    Import-Module ExchangeOnlineManagement -ErrorAction Stop

    $service = if ($Compliance) { 'Security & Compliance' } else { 'Exchange Online' }
    $isWanted = { param($c) $c.State -eq 'Connected' -and ([bool]("$($c.ConnectionUri)" -match 'compliance') -eq [bool]$Compliance) }

    $existing = @(Get-ConnectionInformation -ErrorAction SilentlyContinue) | Where-Object { & $isWanted $_ } | Select-Object -First 1
    if ($existing -and -not $SearchOnlySession) {
        Test-ConnectedAccount -Service $service -Connected $existing.UserPrincipalName -Requested $AdminUPN
        return [pscustomobject]@{ Account = [string]$existing.UserPrincipalName; TenantId = [string]$existing.TenantID }
    }

    $params = @{ ShowBanner = $false }
    if ($AdminUPN) { $params.UserPrincipalName = $AdminUPN }
    if ($SearchOnlySession) {
        $module = Get-Module ExchangeOnlineManagement
        if ($module -and $module.Version -lt [version]'3.9.0') {
            throw "Compliance search and purge need ExchangeOnlineManagement 3.9.0 or later (installed: $($module.Version)). Run: Update-Module ExchangeOnlineManagement"
        }
        $params.EnableSearchOnlySession = $true
    }
    if ($Compliance) { Connect-IPPSSession @params 3>&1 6>&1 | Send-OutputToDiagnostic }
    else { Connect-ExchangeOnline @params 3>&1 6>&1 | Send-OutputToDiagnostic }

    $now = @(Get-ConnectionInformation -ErrorAction SilentlyContinue) | Where-Object { & $isWanted $_ } | Select-Object -Last 1
    if (-not $now) { throw "$service sign in did not complete." }
    Test-ConnectedAccount -Service $service -Connected $now.UserPrincipalName -Requested $AdminUPN
    return [pscustomobject]@{ Account = [string]$now.UserPrincipalName; TenantId = [string]$now.TenantID }
}

function Connect-GraphSession {
    <#
    .SYNOPSIS
      Reuses or opens a Microsoft Graph session with exactly the scopes a skill needs. Skills
      that change the tenant ask for their write scopes only when they run for real.
    .DESCRIPTION
      Uses only Microsoft.Graph.Authentication (Invoke-MgGraphRequest), so mismatched versions
      of the larger Graph SDK modules don't matter. The session is process scoped, so nothing is
      cached to disk and a wrong account from an earlier run can't stick.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string[]]$Scopes,
        [string]$AdminUPN,
        [switch]$UseDeviceCode
    )
    if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
        throw 'Microsoft.Graph.Authentication is not installed. Run: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser'
    }
    Import-Module Microsoft.Graph.Authentication -ErrorAction Stop

    $ctx = Get-MgContext
    if ($ctx) {
        Test-ConnectedAccount -Service 'Microsoft Graph' -Connected $ctx.Account -Requested $AdminUPN
        if (-not @($Scopes | Where-Object { $ctx.Scopes -notcontains $_ })) { return $ctx }
    }

    $params = @{ Scopes = $Scopes; ContextScope = 'Process'; NoWelcome = $true }
    if ($UseDeviceCode) { $params.UseDeviceCode = $true }
    # The SDK writes the device code to the output stream, so send it to stderr, not Out-Null
    Connect-MgGraph @params 3>&1 6>&1 | Send-OutputToDiagnostic

    $ctx = Get-MgContext
    if (-not $ctx) { throw 'Microsoft Graph sign in did not complete.' }
    # Interactive sign in can't be pinned to an account, so check it afterwards
    Test-ConnectedAccount -Service 'Microsoft Graph' -Connected $ctx.Account -Requested $AdminUPN
    $missing = @($Scopes | Where-Object { $ctx.Scopes -notcontains $_ })
    if ($missing) {
        throw "Signed in, but Microsoft Graph didn't grant: $($missing -join ', '). An admin may need to consent to these scopes for Microsoft Graph Command Line Tools."
    }
    return $ctx
}


function Get-ChangeNotice {
    <#
    .SYNOPSIS
      The warning every tenant changing skill puts at the top of its JSON summary.
    .DESCRIPTION
      Preview mode changes nothing and says what a real run would do. Execute mode says that
      changes were made. The model shows this text to the admin word for word.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('Preview', 'Execute')][string]$Mode,
        [Parameter(Mandatory)][string[]]$Changes
    )
    $list = ($Changes | ForEach-Object { "- $_" }) -join "`n"
    $text = if ($Mode -eq 'Preview') {
        "THIS SKILL CHANGES YOUR TENANT. This was a preview, so nothing has been changed yet. Running it for real will:`n$list`nIt only runs for real after you say yes."
    }
    else {
        "THIS SKILL CHANGED YOUR TENANT. It made these changes:`n$list`nEvery change is recorded in the action log."
    }
    [pscustomobject]@{
        ChangesTenant = $true
        Mode          = $Mode
        Warning       = $text
    }
}

function Write-ChangeBanner {
    <#
    .SYNOPSIS
      Prints the change warning to stderr when a tenant changing skill starts, so a person
      watching the terminal sees it too.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Skill,
        [Parameter(Mandatory)][ValidateSet('Preview', 'Execute')][string]$Mode
    )
    $line = '=' * 72
    $state = if ($Mode -eq 'Preview') { 'PREVIEW: nothing will be changed.' } else { 'EXECUTE: this run WILL change your tenant.' }
    Write-Diagnostic $line
    Write-Diagnostic "WARNING: $Skill changes your Microsoft 365 tenant."
    Write-Diagnostic $state
    Write-Diagnostic $line
}

function New-ActionLogEntry {
    <#
    .SYNOPSIS
      One row of a tenant changing skill's action log: when, who, what, to whom, and how it went.
    #>
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Builds an in-memory object only.')]
    param(
        [Parameter(Mandatory)][string]$Action,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Target,
        [Parameter(Mandatory)][ValidateSet('Done', 'Started', 'Failed', 'Skipped')][string]$Result,
        [AllowNull()][AllowEmptyString()][string]$Actor,
        [AllowNull()][AllowEmptyString()][string]$Detail,
        [datetime]$Now = [datetime]::UtcNow
    )
    [pscustomobject]@{
        TimeUtc = $Now.ToUniversalTime()
        Actor   = $Actor
        Action  = $Action
        Target  = $Target
        Result  = $Result
        Detail  = $Detail
    }
}

function Add-ActionLogEntry {
    <#
    .SYNOPSIS
      Records one attempt in the run's log list and, straight away, in its CSV.
    .DESCRIPTION
      Create the CSV with Initialize-ReportFile before the first change, so a run that can't log
      stops while nothing has changed. A row that can't be written goes to stderr and never
      throws: by then the change has happened, and the caller must not report it as failed.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Log,
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][object]$Entry
    )
    $Log.Add($Entry)
    try { $Entry | ConvertTo-CsvSafeRecord | Export-Csv -LiteralPath $Path -Encoding utf8 -Append -ErrorAction Stop }
    catch { Write-Diagnostic "WARNING: couldn't write to the action log ($($_.Exception.Message)). Keep this: $($Entry.Action) $($Entry.Target) $($Entry.Result) $($Entry.Detail)" }
}

function ConvertTo-InputList {
    <#
    .SYNOPSIS
      Splits values that arrive as one string (pwsh -File passes "a@x.com,b@x.com" as a single
      argument) into a clean, de-duplicated list.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([AllowNull()][AllowEmptyCollection()][string[]]$Value = @())
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $out = [System.Collections.Generic.List[string]]::new()
    foreach ($v in @($Value)) {
        foreach ($part in ("$v" -split '[,;\s]+')) {
            $p = $part.Trim()
            if ($p -and $seen.Add($p)) { $out.Add($p) }
        }
    }
    return , $out.ToArray()
}

function Test-UserIdentifier {
    <#
    .SYNOPSIS
      True for a user principal name or an object id, the only forms a skill puts in a Graph URL.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()][AllowEmptyString()][string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    if ($Value -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { return $true }
    return [bool]($Value -match "^[A-Za-z0-9._%+'#-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")
}

function Get-GraphUserUri {
    <#
    .SYNOPSIS
      The Graph v1.0 URL for one user, escaped. Throws on anything that isn't a UPN or object id.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string]$Identity,
        [string]$Path,
        [string]$Query
    )
    if (-not (Test-UserIdentifier -Value $Identity)) { throw "Not a user principal name or object id: $Identity" }
    $uri = 'https://graph.microsoft.com/v1.0/users/' + [uri]::EscapeDataString($Identity)
    if ($Path) { $uri += '/' + $Path.TrimStart('/') }
    if ($Query) { $uri += '?' + $Query.TrimStart('?') }
    return $uri
}

function Get-ConfirmToken {
    <#
    .SYNOPSIS
      A short code that ties a real run to the preview the admin saw: the same tenant, the same
      targets and the same options. Execute recomputes it and refuses on any difference.
    .DESCRIPTION
      Not a secret. It's a fingerprint, so a real run can't quietly do more than the preview
      warned about (a different tenant, a permanent delete instead of a soft one, a search
      that someone widened after the preview).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string]$Skill,
        [Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Parts
    )
    $text = (@($Skill) + @($Parts | ForEach-Object { "$_" })) -join "`n"
    $hash = [System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($text))
    return [System.Convert]::ToHexString($hash).Substring(0, 12).ToLowerInvariant()
}

function Assert-ConfirmToken {
    <#
    .SYNOPSIS
      Throws unless the code passed to a real run matches the one recomputed for it now.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Expected,
        [AllowNull()][AllowEmptyString()][string]$Given
    )
    if ([string]::IsNullOrWhiteSpace($Given)) { throw 'A real run needs -ConfirmToken, the code the preview returned.' }
    if ($Given.Trim().ToLowerInvariant() -ne $Expected) {
        throw 'Nothing was changed: -ConfirmToken does not match. The tenant, the targets, the options or the search changed since the preview. Run a new preview and show it to the admin.'
    }
}
````
