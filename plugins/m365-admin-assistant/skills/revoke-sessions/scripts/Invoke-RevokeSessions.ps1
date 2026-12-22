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
