#Requires -Version 7.4
<#
  Shared helpers for every M365 Admin Assistant skill. Each skill's *.Helpers.ps1 dot-sources this file.

  Nothing here changes a tenant. The Connect-* functions only sign in or reuse an open session.
  Pure functions (no tenant calls) are unit tested in tests/Common.Tests.ps1.
#>

function Write-Diagnostic {
    <#
    .SYNOPSIS
      Writes progress and warnings to stderr so stdout stays clean JSON for Claude to read.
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
      JSON summary. Claude treats it as data either way; this keeps it short and on one line.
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
      be committed to whatever repo Claude is working in. On macOS and Linux the default folder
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
      Runs a read call and retries throttling and transient failures (HTTP 401, 429, 503, 504).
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
    #>
    [CmdletBinding()]
    param(
        [string]$AdminUPN,
        [switch]$Compliance
    )
    if (-not (Get-Module -ListAvailable -Name ExchangeOnlineManagement)) {
        throw 'ExchangeOnlineManagement is not installed. Run: Install-Module ExchangeOnlineManagement -Scope CurrentUser'
    }
    Import-Module ExchangeOnlineManagement -ErrorAction Stop

    $service = if ($Compliance) { 'Security & Compliance' } else { 'Exchange Online' }
    $isWanted = { param($c) $c.State -eq 'Connected' -and ([bool]("$($c.ConnectionUri)" -match 'compliance') -eq [bool]$Compliance) }

    $existing = @(Get-ConnectionInformation -ErrorAction SilentlyContinue) | Where-Object { & $isWanted $_ } | Select-Object -First 1
    if ($existing) {
        Test-ConnectedAccount -Service $service -Connected $existing.UserPrincipalName -Requested $AdminUPN
        return [pscustomobject]@{ Account = [string]$existing.UserPrincipalName; TenantId = [string]$existing.TenantID }
    }

    $params = @{ ShowBanner = $false }
    if ($AdminUPN) { $params.UserPrincipalName = $AdminUPN }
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
      Reuses or opens a Microsoft Graph session with exactly the read scopes a skill needs.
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
        throw "Signed in, but Microsoft Graph didn't grant: $($missing -join ', '). An admin may need to consent to these read scopes for Microsoft Graph Command Line Tools."
    }
    return $ctx
}
