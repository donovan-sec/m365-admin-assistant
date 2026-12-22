#Requires -Version 7.6
<#
.SYNOPSIS
  CHANGES THE TENANT. Investigates a possibly compromised user, then contains it: disables the
  account and signs it out everywhere.

.DESCRIPTION
  Both modes first gather the evidence (all reads): the account, its recent sign ins, its MFA
  methods (flagging any added recently), and its mailbox forwarding and inbox rules.

  -Mode Preview stops there and says what a real run would do. It changes nothing and asks
  Graph for read scopes only.

  -Mode Execute then disables the account (accountEnabled = false) and revokes its sessions,
  in that order, and writes both attempts to an action log CSV. Run it only after the admin
  has seen the preview and said yes.

  It doesn't reset the password, remove MFA methods, or delete inbox rules or forwarding:
  those are reported for the admin to clean up, because the evidence matters for the
  investigation and a password should never pass through chat.

.PARAMETER Mode
  Preview or Execute. Required, so every command says which one it is.

.PARAMETER User
  The user principal name or object id of the account.

.PARAMETER Days
  How far back to look at sign ins and new MFA methods, 1 to 30. Default 7.

.PARAMETER SkipMailbox
  Don't connect to Exchange Online (no forwarding or inbox rule checks).

.PARAMETER ConfirmToken
  Execute only: the ConfirmToken the preview returned. The run refuses if the tenant, the
  user or the steps it would take differ from the preview.

.PARAMETER OutputDirectory
  Where the evidence CSV and action log go. Default ~/.m365-admin-skills/reports (owner only on macOS and Linux).

.PARAMETER AdminUPN
  Optional. The account you expect to sign in as; the script stops if the session belongs to
  someone else.

.PARAMETER UseDeviceCode
  Sign in to Graph with a device code instead of a browser window.

.NOTES
  Graph delegated scopes: User.Read.All, UserAuthenticationMethod.Read.All, AuditLog.Read.All
  (preview), plus User.EnableDisableAccount.All and User.RevokeSessions.All (execute).
  Roles: User Administrator or Authentication Administrator for users without an admin role
  (Privileged Authentication Administrator for most admins), and an Exchange role that can run
  Get-InboxRule. Sign in logs need Microsoft Entra ID P1 or P2.
  Modules: Microsoft.Graph.Authentication, ExchangeOnlineManagement
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Parameters are used inside the Invoke-SkillMain scriptblock, which the analyzer cannot follow.')]
# Named parameters only: a stray space in "a, b" must fail, not land in another parameter
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory)][ValidateSet('Preview', 'Execute')][string]$Mode,
    [Parameter(Mandatory)][string]$User,
    [ValidateRange(1, 30)][int]$Days = 7,
    [switch]$SkipMailbox,
    [string]$ConfirmToken,
    [string]$OutputDirectory,
    [string]$AdminUPN,
    [switch]$UseDeviceCode
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'CompromisedAccount.Helpers.ps1')

Invoke-SkillMain -ScriptBlock {
    Write-ChangeBanner -Skill 'compromised-account' -Mode $Mode
    $User = $User.Trim()
    if (-not (Test-UserIdentifier -Value $User)) { throw "Not a user principal name or object id: $User" }
    if ($Mode -eq 'Execute' -and [string]::IsNullOrWhiteSpace($ConfirmToken)) { throw 'A real run needs -ConfirmToken, the code the preview returned.' }
    $since = [datetime]::UtcNow.AddDays(-$Days)
    $gaps = [System.Collections.Generic.List[string]]::new()
    $evidence = [System.Collections.Generic.List[object]]::new()

    # 1. Sign in. Write scopes only when running for real
    $scopes = @('User.Read.All', 'UserAuthenticationMethod.Read.All', 'AuditLog.Read.All')
    if ($Mode -eq 'Execute') { $scopes += 'User.EnableDisableAccount.All', 'User.RevokeSessions.All' }
    $ctx = Connect-GraphSession -Scopes $scopes -AdminUPN $AdminUPN -UseDeviceCode:$UseDeviceCode

    # 2. The account
    try {
        $u = Invoke-WithRetry -What 'GET user' -ScriptBlock {
            Invoke-MgGraphRequest -Method GET -Uri (Get-GraphUserUri -Identity $User -Query "`$select=$($script:UserSelect)") -OutputType PSObject
        } | Select-Object -First 1
    }
    catch {
        if ((Get-HttpStatusCode -Exception $_.Exception) -eq 404) { throw "No user $User in this tenant." }
        throw
    }
    $plan = @(Get-CompromisePlan -User $u -SignedInAccount "$($ctx.Account)")
    $upn = "$($u.userPrincipalName)"
    $token = Get-ConfirmToken -Skill 'compromised-account' -Parts (@("$($ctx.TenantId)", "$($u.id)") + @($plan | ForEach-Object { "$($_.Step)=$($_.Plan)" }))
    # Check before the evidence reads, so a mismatch fails fast
    if ($Mode -eq 'Execute') { Assert-ConfirmToken -Expected $token -Given $ConfirmToken }

    # 3. Recent sign ins (one page, newest first)
    $signInSummary = $null
    try {
        $filter = "userId eq '$($u.id)' and createdDateTime ge $($since.ToString('yyyy-MM-ddTHH:mm:ssZ'))"
        $uri = 'https://graph.microsoft.com/v1.0/auditLogs/signIns?$filter=' + [uri]::EscapeDataString($filter) + "&`$top=$($script:MaxSignIns)"
        $page = Invoke-WithRetry -What 'GET signIns' -ScriptBlock { Invoke-MgGraphRequest -Method GET -Uri $uri -OutputType PSObject } | Select-Object -First 1
        $rows = @(@($page.value) | Where-Object { $_ } | ConvertTo-SignInEvidence)
        foreach ($r in $rows) { $evidence.Add($r) }
        $signInSummary = Get-SignInSummary -Evidence $rows -Truncated ([bool]$page.PSObject.Properties['@odata.nextLink'])
        if ($signInSummary.Truncated) { $gaps.Add("Only the newest $($script:MaxSignIns) sign ins were read. Use a smaller -Days to focus on the most recent ones, or check the rest in the Microsoft Entra admin center.") }
    }
    catch {
        $gaps.Add("Sign ins not read (needs Microsoft Entra ID P1 or P2 and AuditLog.Read.All): $($_.Exception.Message)")
    }

    # 4. Authentication methods
    $methods = @()
    try {
        $raw = @(Invoke-GraphPagedRequest -Uri (Get-GraphUserUri -Identity $u.id -Path 'authentication/methods'))
        $methods = @($raw | ConvertTo-AuthMethodEvidence -Since $since)
        foreach ($m in $methods) { $evidence.Add($m) }
    }
    catch {
        $gaps.Add("MFA methods not read (needs UserAuthenticationMethod.Read.All and Global Reader or an authentication admin role): $($_.Exception.Message)")
    }

    # 5. Mailbox forwarding and inbox rules
    $mailboxSummary = $null
    if (-not $SkipMailbox) {
        try {
            $exo = Connect-ExoSession -AdminUPN $AdminUPN
            Test-SameTenant -ExchangeTenantId $exo.TenantId -GraphTenantId "$($ctx.TenantId)"
            $accepted = @(Invoke-WithRetry -What 'Get-AcceptedDomain' -ScriptBlock { Get-AcceptedDomain -ErrorAction Stop } | ForEach-Object { "$($_.DomainName)" })
            $mbx = Invoke-WithRetry -What 'Get-Mailbox' -ScriptBlock { Get-Mailbox -Identity $upn -ErrorAction Stop } | Select-Object -First 1
            $forwards = @(Get-MailboxForwardingFinding -Mailbox $mbx -AcceptedDomains $accepted)
            $rules = @(Invoke-WithRetry -What 'Get-InboxRule' -ScriptBlock { Get-InboxRule -Mailbox $upn -IncludeHidden -WarningAction SilentlyContinue -ErrorAction Stop })
            foreach ($r in $rules) { $forwards += @(Get-InboxRuleForwardingFinding -Rule $r -Mailbox $mbx -AcceptedDomains $accepted) }
            foreach ($f in $forwards) {
                $evidence.Add([pscustomobject]@{ Category = 'Forwarding'; TimeUtc = $null; Item = "$($f.Source) $($f.RuleName)".Trim(); Detail = "$($f.Target) ($($f.TargetScope))"; Flag = if ($f.Active) { 'Active' } else { 'Disabled' } })
            }
            $suspicious = 0
            foreach ($r in $rules) {
                $why = @(Get-InboxRuleRisk -Rule $r)
                if ($why.Count) { $suspicious++ }
                $evidence.Add([pscustomobject]@{ Category = 'InboxRule'; TimeUtc = $null; Item = "$($r.Name)"; Detail = "Enabled: $([bool]$r.Enabled)"; Flag = ($why -join ' ') })
            }
            $mailboxSummary = [pscustomobject]@{
                ForwardingFound   = $forwards.Count
                ExternalForwards  = @($forwards | Where-Object { $_.TargetScope -eq 'External' -and $_.Active }).Count
                InboxRules        = $rules.Count
                SuspiciousRules   = $suspicious
            }
        }
        catch {
            $gaps.Add("Mailbox not checked: $($_.Exception.Message)")
        }
    }

    # 6. Evidence CSV (newest first; rule names and app names stay in the CSV only)
    $csvPath = Initialize-ReportFile -Skill 'compromised-account' -Label 'evidence' -OutputDirectory $OutputDirectory
    Export-ReportCsv -Path $csvPath -Records @($evidence | Sort-Object Category, @{ e = 'TimeUtc'; Descending = $true } | Select-Object Category, TimeUtc, Item, Detail, Flag)

    # 7. Contain, only in Execute mode: disable first, so a revoked session can't sign straight back in
    $log = [System.Collections.Generic.List[object]]::new()
    $actionLogPath = $null
    if ($Mode -eq 'Execute') {
        # Made before the first change, so a run that can't log stops here
        $actionLogPath = Initialize-ReportFile -Skill 'compromised-account' -Label 'actions' -OutputDirectory $OutputDirectory
        foreach ($p in $plan) {
            if ($p.Plan -ne 'Do') {
                Add-ActionLogEntry -Log $log -Path $actionLogPath -Entry (New-ActionLogEntry -Action $p.Step -Target $upn -Result Skipped -Actor "$($ctx.Account)" -Detail $p.Note)
                continue
            }
            try {
                if ($p.Step -eq 'DisableAccount') {
                    Invoke-WithRetry -What 'Disable account' -ScriptBlock {
                        Invoke-MgGraphRequest -Method PATCH -Uri (Get-GraphUserUri -Identity $u.id) -Body '{"accountEnabled":false}' -ContentType 'application/json' -OutputType PSObject
                    } | Out-Null
                }
                else {
                    Invoke-WithRetry -What 'Revoke sessions' -ScriptBlock {
                        Invoke-MgGraphRequest -Method POST -Uri (Get-GraphUserUri -Identity $u.id -Path 'revokeSignInSessions') -OutputType PSObject
                    } | Out-Null
                }
                Add-ActionLogEntry -Log $log -Path $actionLogPath -Entry (New-ActionLogEntry -Action $p.Step -Target $upn -Result Done -Actor "$($ctx.Account)")
                Write-Diagnostic "$($p.Step): done"
            }
            catch {
                $msg = $_.Exception.Message
                if ((Get-HttpStatusCode -Exception $_.Exception) -eq 403) { $msg = "Permission denied. If $upn holds an admin role, this needs Privileged Authentication Administrator. Raw error: $msg" }
                Add-ActionLogEntry -Log $log -Path $actionLogPath -Entry (New-ActionLogEntry -Action $p.Step -Target $upn -Result Failed -Actor "$($ctx.Account)" -Detail $msg)
                Write-Diagnostic "$($p.Step) failed: $msg"
            }
        }
    }

    # 8. Summary
    $done = @($log | Where-Object Result -eq 'Done' | ForEach-Object Action)
    $changes = if ($Mode -eq 'Preview') { Get-CompromiseChangeList -Plan $plan -UserPrincipalName $upn }
               elseif ($done) { Get-CompromiseChangeList -Plan @($plan | Where-Object { $done -contains $_.Step }) -UserPrincipalName $upn | ForEach-Object { $_ -replace '^Disable ', 'Disabled ' -replace '^Sign ', 'Signed ' } }
               else { @('Nothing. No containment step succeeded.') }
    $notice = Get-ChangeNotice -Mode $Mode -Changes $changes

    [pscustomobject]@{
        ChangesTenant  = $notice.ChangesTenant
        Mode           = $notice.Mode
        Warning        = $notice.Warning
        SignedInAs     = "$($ctx.Account)"
        TenantId       = "$($ctx.TenantId)"
        ConfirmToken   = $token
        User           = [pscustomobject]@{
            UserPrincipalName  = $upn
            UserType           = "$($u.userType)"
            AccountEnabled     = if ($done -contains 'DisableAccount') { $false } else { $u.accountEnabled }
            LastPasswordChange = if ($u.lastPasswordChangeDateTime) { (ConvertTo-UtcDateTime -Value $u.lastPasswordChangeDateTime).ToString('yyyy-MM-ddTHH:mm:ssZ') } else { $null }
        }
        LookbackDays   = $Days
        Steps          = $plan
        StepResults    = @($log | Select-Object Action, Result, Detail)
        SignIns        = $signInSummary
        MfaMethods     = @($methods | ForEach-Object { [pscustomobject]@{ Type = $_.Item; AddedUtc = if ($_.TimeUtc) { $_.TimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ') } else { $null }; RecentlyAdded = $_.Flag -eq 'RecentlyAdded' } })
        Mailbox        = $mailboxSummary
        Complete       = $gaps.Count -eq 0
        Gaps           = $gaps.ToArray()
        CsvPath        = $csvPath
        ActionLogPath  = $actionLogPath
        NextSteps      = @(
            'Reset the password in the Microsoft Entra admin center (never share it in chat).',
            'Remove any MFA method the user does not recognise, especially ones marked RecentlyAdded.',
            'Remove suspicious inbox rules and any forwarding the user did not set up.',
            'Check what the account sent while it was compromised, and warn recipients if needed.',
            'Turn the account back on in the Microsoft Entra admin center when the cleanup is done.'
        )
    } | ConvertTo-Json -Depth 6
}
