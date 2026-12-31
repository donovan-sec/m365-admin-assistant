# Code for revoke-sessions

Generated from the tested scripts in `plugins/m365-admin-assistant/skills/revoke-sessions/scripts/` at commit 15aee03. Don't edit this file by hand.

Each section below is one file. Save it in the code folder that SKILL.md names, under the file name in the section heading. The file's content is every line between the opening and closing fence lines, each line ending in a newline, with nothing added, removed or changed. After saving, the file's SHA256 must equal the value given for it.

## Invoke-RevokeSessions.ps1

SHA256: `5896AB0CBC84798F90A509C0FFA24056211D2EB65A1F6FFCD27060D7F52AFE92`

````powershell
#Requires -Version 7.6
<#
.SYNOPSIS
  CHANGES THE TENANT. Signs one or more users out of every app and device by revoking their
  refresh tokens and browser session cookies.

.DESCRIPTION
  -Mode Preview (the first run) looks each user up and says what a real run would do. It
  changes nothing and asks Graph for read scopes only.

  -Mode Execute calls POST /users/{id}/revokeSignInSessions for each user the preview cleared,
  and writes every attempt to an action log CSV. Run it only after the admin has seen the
  preview and said yes.

  Revocation can take a few minutes to reach every app. Access tokens already issued stay
  valid until they expire (usually an hour or less), so pair this with a password reset or
  disabling the account when the account is compromised.

.PARAMETER Mode
  Preview or Execute. Required, so every command says which one it is.

.PARAMETER User
  One or more user principal names or object ids, comma separated. At most 20 per run.

.PARAMETER ConfirmToken
  Execute only: the ConfirmToken the preview returned. The run refuses if the tenant, the
  users or what would happen to each one differ from the preview.

.PARAMETER OutputDirectory
  Where the action log is written. Default ~/.m365-admin-skills/reports (owner only on macOS and Linux).

.PARAMETER AdminUPN
  Optional. The account you expect to sign in as; the script stops if the session belongs to
  someone else.

.PARAMETER UseDeviceCode
  Sign in with a device code instead of a browser window.

.NOTES
  Graph delegated scopes: User.Read.All (preview), plus User.RevokeSessions.All (execute).
  Roles: Helpdesk Administrator, User Administrator, Authentication Administrator or
  Privileged Authentication Administrator. Revoking an admin needs a higher role.
  Module: Microsoft.Graph.Authentication
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Parameters are used inside the Invoke-SkillMain scriptblock, which the analyzer cannot follow.')]
# Named parameters only: a stray space in "a, b" must fail, not land in another parameter
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory)][ValidateSet('Preview', 'Execute')][string]$Mode,
    [Parameter(Mandatory)][string[]]$User,
    [string]$ConfirmToken,
    [string]$OutputDirectory,
    [string]$AdminUPN,
    [switch]$UseDeviceCode
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'RevokeSessions.Helpers.ps1')

Invoke-SkillMain -ScriptBlock {
    Write-ChangeBanner -Skill 'revoke-sessions' -Mode $Mode

    $requested = ConvertTo-InputList -Value $User
    if ($requested.Count -eq 0) { throw 'Name at least one user.' }
    if ($requested.Count -gt $script:MaxUsersPerRun) { throw "At most $($script:MaxUsersPerRun) users per run, as a guard against mistakes. Split the list." }
    $bad = @($requested | Where-Object { -not (Test-UserIdentifier -Value $_) })
    if ($bad) { throw "Not a user principal name or object id: $($bad -join ', ')" }
    if ($Mode -eq 'Execute' -and [string]::IsNullOrWhiteSpace($ConfirmToken)) { throw 'A real run needs -ConfirmToken, the code the preview returned.' }

    # 1. Sign in. Write scope only when running for real
    $scopes = @('User.Read.All')
    if ($Mode -eq 'Execute') { $scopes += 'User.RevokeSessions.All' }
    $ctx = Connect-GraphSession -Scopes $scopes -AdminUPN $AdminUPN -UseDeviceCode:$UseDeviceCode

    # 2. Look up every user and decide what to do
    $plans = foreach ($r in $requested) {
        $u = $null
        try {
            $u = Invoke-WithRetry -What "GET user $r" -ScriptBlock {
                Invoke-MgGraphRequest -Method GET -Uri (Get-GraphUserUri -Identity $r -Query "`$select=$($script:UserSelect)") -OutputType PSObject
            } | Select-Object -First 1
        }
        catch {
            if ((Get-HttpStatusCode -Exception $_.Exception) -ne 404) { throw }
        }
        Get-RevokePlan -Requested $r -User $u -SignedInAccount "$($ctx.Account)"
    }
    $plans = @($plans)
    # The token covers what happens to each account, so a change since the preview needs a new one
    $token = Get-ConfirmToken -Skill 'revoke-sessions' -Parts (@("$($ctx.TenantId)") + @($plans | ForEach-Object { "$($_.Requested)|$($_.Id)|$($_.Plan)".ToLowerInvariant() } | Sort-Object))
    if ($Mode -eq 'Execute') { Assert-ConfirmToken -Expected $token -Given $ConfirmToken }

    # 3. Revoke, only in Execute mode
    $log = [System.Collections.Generic.List[object]]::new()
    $actionLogPath = $null
    if ($Mode -eq 'Execute') {
        # Made before the first change, so a run that can't log stops here
        $actionLogPath = Initialize-ReportFile -Skill 'revoke-sessions' -Label 'actions' -OutputDirectory $OutputDirectory
        foreach ($p in $plans) {
            if ($p.Plan -ne 'Revoke') {
                Add-ActionLogEntry -Log $log -Path $actionLogPath -Entry (New-ActionLogEntry -Action 'RevokeSignInSessions' -Target $p.Requested -Result Skipped -Actor "$($ctx.Account)" -Detail $p.Note)
                continue
            }
            try {
                Invoke-WithRetry -What "Revoke $($p.UserPrincipalName)" -ScriptBlock {
                    Invoke-MgGraphRequest -Method POST -Uri (Get-GraphUserUri -Identity $p.Id -Path 'revokeSignInSessions') -OutputType PSObject
                } | Out-Null
                Add-ActionLogEntry -Log $log -Path $actionLogPath -Entry (New-ActionLogEntry -Action 'RevokeSignInSessions' -Target $p.UserPrincipalName -Result Done -Actor "$($ctx.Account)")
                Write-Diagnostic "Revoked sessions for $($p.UserPrincipalName)"
            }
            catch {
                Add-ActionLogEntry -Log $log -Path $actionLogPath -Entry (New-ActionLogEntry -Action 'RevokeSignInSessions' -Target $p.UserPrincipalName -Result Failed -Actor "$($ctx.Account)" -Detail $_.Exception.Message)
                Write-Diagnostic "Failed for $($p.UserPrincipalName): $($_.Exception.Message)"
            }
        }
    }

    # 4. Summary
    $done = @($log | Where-Object Result -eq 'Done' | ForEach-Object Target)
    $failed = @($log | Where-Object Result -eq 'Failed' | ForEach-Object Target)
    $changes = if ($Mode -eq 'Preview') { Get-RevokeChangeList -Plans $plans }
               elseif ($done) { @($done | ForEach-Object { "Signed $_ out of every app and device" }) }
               else { @('Nothing. No sessions were revoked.') }
    $notice = Get-ChangeNotice -Mode $Mode -Changes $changes

    [pscustomobject]@{
        ChangesTenant = $notice.ChangesTenant
        Mode          = $notice.Mode
        Warning       = $notice.Warning
        SignedInAs    = "$($ctx.Account)"
        TenantId      = "$($ctx.TenantId)"
        ConfirmToken  = $token
        Users         = @($plans | Select-Object Requested, UserPrincipalName, UserType, AccountEnabled, Plan, Note)
        Revoked       = $done
        Failed        = $failed
        ActionLogPath = $actionLogPath
        Notes         = 'Revocation can take a few minutes to reach every app. Access tokens already issued stay valid until they expire, usually within an hour. For a compromised account, also reset the password, and use the compromised-account skill to disable it and check its MFA methods and inbox rules.'
    } | ConvertTo-Json -Depth 6
}
````

## RevokeSessions.Helpers.ps1

SHA256: `B5F2A957DFE8158EED3866D9FDD238156051F76FB0867C5D09A782EF12BD08FC`

````powershell
#Requires -Version 7.6
# Pure functions for the revoke-sessions skill. No tenant calls here, so they can be unit tested offline.
. (Join-Path $PSScriptRoot 'M365Admin.Common.ps1')

$script:MaxUsersPerRun = 20
$script:UserSelect = 'id,displayName,userPrincipalName,userType,accountEnabled'

function Get-RevokePlan {
    <#
    .SYNOPSIS
      What a run will do for one user: Revoke, or Skip with the reason.
    .DESCRIPTION
      Guests are skipped: revokeSignInSessions doesn't revoke sessions for external users,
      because their sign in belongs to their home tenant.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Requested,
        [AllowNull()][object]$User,
        [AllowNull()][AllowEmptyString()][string]$SignedInAccount
    )
    $plan = 'Revoke'
    $reason = $null
    if ($null -eq $User) {
        $plan = 'Skip'; $reason = 'User not found.'
    }
    elseif ("$($User.userType)" -eq 'Guest') {
        $plan = 'Skip'; $reason = "Guest account. Microsoft doesn't revoke sessions for external users; block or remove the guest instead."
    }
    elseif ($SignedInAccount -and "$($User.userPrincipalName)" -eq $SignedInAccount) {
        $reason = 'This is your own account. You will have to sign in again everywhere except this session.'
    }
    [pscustomobject]@{
        Requested         = $Requested
        UserPrincipalName = if ($User) { "$($User.userPrincipalName)" } else { $null }
        Id                = if ($User) { "$($User.id)" } else { $null }
        UserType          = if ($User) { "$($User.userType)" } else { $null }
        AccountEnabled    = if ($User) { $User.accountEnabled } else { $null }
        Plan              = $plan
        Note              = $reason
    }
}

function Get-RevokeChangeList {
    <#
    .SYNOPSIS
      The plain English list of changes for the warning, one line per user that will be revoked.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([AllowEmptyCollection()][object[]]$Plans = @())
    $targets = @($Plans | Where-Object Plan -eq 'Revoke')
    if (-not $targets) { return , @('Nothing. No user in this request can be revoked.') }
    $lines = foreach ($p in $targets) {
        "Sign $($p.UserPrincipalName) out of every app and device (refresh tokens and browser sessions are revoked; it can take a few minutes)"
    }
    return , @($lines)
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
