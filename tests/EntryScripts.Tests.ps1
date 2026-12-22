# Runs every skill's real entry script in its own process, each value passed as one string the way
# pwsh -File does, against the fake
# Microsoft modules in tests/fakes. No network, no sign in. The fakes log every call, so these
# tests can prove what a preview does and doesn't do.

Describe 'Entry scripts' {
    BeforeAll {
        $skills = (Resolve-Path (Join-Path $PSScriptRoot '..' 'plugins' 'm365-admin-assistant' 'skills')).Path
        $fakes = (Resolve-Path (Join-Path $PSScriptRoot 'fakes')).Path
        $work = Join-Path ([System.IO.Path]::GetTempPath()) "m365 entry $([guid]::NewGuid().ToString('N').Substring(0, 8))"
        New-Item -ItemType Directory -Path $work | Out-Null

        # A child process with an empty home folder and only the fakes plus PowerShell's own modules
        function Invoke-Child {
            param([string]$Script, [string[]]$Arguments, [string]$Flags = '', [string]$State)
            $id = [guid]::NewGuid().ToString('N')
            $userHome = Join-Path $work "home-$id"
            New-Item -ItemType Directory -Path $userHome | Out-Null
            $log = Join-Path $work "$id.log"
            if (-not $State) { $State = Join-Path $work "$id.state" }
            $psi = [System.Diagnostics.ProcessStartInfo]::new((Get-Process -Id $PID).Path)
            # The module path is set inside the child, because startup adds the user and machine
            # paths back. Nothing runs unless both modules resolve to the fakes in that same process
            $q = { param($v) "'" + "$v".Replace("'", "''") + "'" }
            $words = foreach ($a in $Arguments) { if ($a -match '^-[A-Za-z]+$') { $a } else { & $q $a } }
            $wrapper = Join-Path $userHome 'run.ps1'
            Set-Content -LiteralPath $wrapper -Value @"
`$ErrorActionPreference = 'Stop'
`$env:PSModulePath = $(& $q ($fakes + [System.IO.Path]::PathSeparator + (Join-Path $PSHOME 'Modules')))
`$found = @((Get-Module -ListAvailable ExchangeOnlineManagement, Microsoft.Graph.Authentication).Path)
if (`$found.Count -ne 2 -or (`$found | Where-Object { -not `$_.StartsWith($(& $q $fakes)) })) { [Console]::Error.WriteLine('NOT ISOLATED'); exit 97 }
& $(& $q $Script) $($words -join ' ')
if (`$LASTEXITCODE) { exit `$LASTEXITCODE }
"@
            foreach ($x in 'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_CACHE_HOME') { [void]$psi.Environment.Remove($x) }
            foreach ($a in '-NoProfile', '-NonInteractive', '-File', $wrapper) { $psi.ArgumentList.Add($a) }
            $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.RedirectStandardInput = $true
            $psi.WorkingDirectory = $userHome
            $psi.Environment['HOME'] = $userHome; $psi.Environment['USERPROFILE'] = $userHome
            $psi.Environment['M365_FAKE_LOG'] = $log
            $psi.Environment['M365_FAKE_STATE'] = $State
            $psi.Environment['M365_FAKE_FLAGS'] = $Flags
            $p = [System.Diagnostics.Process]::Start($psi)
            $p.StandardInput.Close()
            $err = $p.StandardError.ReadToEndAsync()
            $read = $p.StandardOutput.ReadToEndAsync()
            if (-not $p.WaitForExit(60000)) { $p.Kill($true); throw "Timed out: $Script" }
            $out = $read.Result
            if ($p.ExitCode -eq 97) { throw "The fakes aren't isolated from the real Microsoft modules, so nothing was run." }
            $calls = @(if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log | ForEach-Object { $_ | ConvertFrom-Json } })
            $json = try { $out | ConvertFrom-Json -Depth 20 } catch { $null }
            [pscustomobject]@{
                ExitCode = $p.ExitCode; Out = $out; Err = ($err.Result -replace '\e\[[0-9;]*m', '') -replace '\s*\n[\s|]*', ' '; Json = $json; Calls = $calls; Home = $userHome; State = $State
                # Every call that isn't a read. Creating a content search counts too
                Writes = @($calls | Where-Object { ($_.method -and $_.method -ne 'GET') -or $_.cmd -match '^(New|Set|Start|Remove|Add|Enable|Disable)-' })
            }
        }
        function Invoke-Entry {
            param([string]$Skill, [string]$Script, [string[]]$With = @(), [string]$Flags = '', [string]$State)
            Invoke-Child -Script (Join-Path $skills $Skill 'scripts' $Script) -Arguments $With -Flags $Flags -State $State
        }
    }
    AfterAll { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }

    Context 'Read only skills' {
        It '<Skill> returns clean JSON, writes an owner only report and changes nothing' -ForEach @(
            @{ Skill = 'login-audit'; Script = 'Invoke-LoginAudit.ps1'; With = @('-UserPrincipalName', 'jdoe@contoso.com', '-Days', '180') }
            @{ Skill = 'mail-forwarding'; Script = 'Invoke-MailForwardingAudit.ps1'; With = @() }
            @{ Skill = 'privileged-roles'; Script = 'Invoke-PrivilegedRoleAudit.ps1'; With = @() }
            @{ Skill = 'stale-accounts'; Script = 'Invoke-StaleAccountAudit.ps1'; With = @('-Days', '90') }
            @{ Skill = 'mfa-gaps'; Script = 'Invoke-MfaGapAudit.ps1'; With = @() }
            @{ Skill = 'ediscovery-access'; Script = 'Invoke-EDiscoveryAccessAudit.ps1'; With = @() }
            @{ Skill = 'risky-users'; Script = 'Invoke-RiskyUsers.ps1'; With = @() }
        ) {
            $r = Invoke-Entry -Skill $Skill -Script $Script -With $With
            $r.ExitCode | Should -Be 0 -Because $r.Err
            $r.Out.TrimStart()[0] | Should -Be '{'
            $r.Json | Should -Not -BeNullOrEmpty
            $r.Json.TenantId | Should -Be '11111111-1111-1111-1111-111111111111'
            $r.Writes.Count | Should -Be 0
            $r.Json.CsvPath | Should -Exist
            $r.Json.CsvPath | Should -BeLike (Join-Path '*' '.m365-admin-skills' 'reports' '*')
            if (-not $IsWindows) {
                (Get-Item -LiteralPath $r.Json.CsvPath).UnixFileMode | Should -Be 'UserWrite, UserRead'
                (Get-Item -LiteralPath (Split-Path $r.Json.CsvPath)).UnixFileMode | Should -Be 'UserExecute, UserWrite, UserRead'
            }
            Import-Csv -LiteralPath $r.Json.CsvPath | Should -Not -BeNullOrEmpty
            # No cell may start as a spreadsheet formula
            (Get-Content -LiteralPath $r.Json.CsvPath | Select-Object -Skip 1) -join "`n" | Should -Not -Match '(?m)(^|,)"[=+@\-\t]'
        }
    }

    Context 'login-audit' {
        It 'reads every page and reports a complete result' {
            $r = Invoke-Entry login-audit Invoke-LoginAudit.ps1 -With '-UserPrincipalName', 'jdoe@contoso.com'
            $r.Json.Complete | Should -BeTrue
            $r.Json.RetrievedRecords | Should -Be 3
            @(Import-Csv -LiteralPath $r.Json.CsvPath).Count | Should -Be 3
        }
        It 'says a short read is incomplete' {
            $r = Invoke-Entry login-audit Invoke-LoginAudit.ps1 -With '-UserPrincipalName', 'jdoe@contoso.com' -Flags 'audit-short'
            $r.Json.Complete | Should -BeFalse
            $r.Json.Warning | Should -Match '2 of 3'
        }
        It 'handles no events' {
            $r = Invoke-Entry login-audit Invoke-LoginAudit.ps1 -With '-UserPrincipalName', 'jdoe@contoso.com' -Flags 'audit-empty'
            $r.ExitCode | Should -Be 0 -Because $r.Err
            $r.Json.RetrievedRecords | Should -Be 0
        }
        It 'stops when audit ingestion is off' {
            $r = Invoke-Entry login-audit Invoke-LoginAudit.ps1 -With '-UserPrincipalName', 'jdoe@contoso.com' -Flags 'audit-off'
            $r.ExitCode | Should -Not -Be 0
            $r.Err | Should -Match 'turned OFF'
        }
    }

    Context 'mail-forwarding' {
        It 'treats every domain in a comma separated -PartnerDomains as a partner' {
            $r = Invoke-Entry mail-forwarding Invoke-MailForwardingAudit.ps1 -With '-PartnerDomains', 'fabrikam.com,partner.example'
            $scope = @{}
            Import-Csv -LiteralPath $r.Json.CsvPath | ForEach-Object { $scope[$_.Target] = $_.TargetScope }
            $scope['ann@fabrikam.com'] | Should -Be 'Partner'
            $scope['bob@partner.example'] | Should -Be 'Partner'
            $scope['drop@evil.example'] | Should -Be 'External'
            $scope['drop2@evil.example'] | Should -Be 'External'
            $scope['contact@outside.example'] | Should -Be 'External'
        }
        It 'is not complete when an organization control could not be read' {
            $ok = Invoke-Entry mail-forwarding Invoke-MailForwardingAudit.ps1
            $ok.Json.Complete | Should -BeTrue
            $r = Invoke-Entry mail-forwarding Invoke-MailForwardingAudit.ps1 -Flags 'no-remotedomain'
            $r.ExitCode | Should -Be 0 -Because $r.Err
            $r.Json.Complete | Should -BeFalse
            $r.Json.Warning | Should -Match 'default remote domain'
        }
        It 'keeps attacker chosen rule names out of the JSON' {
            $r = Invoke-Entry mail-forwarding Invoke-MailForwardingAudit.ps1
            $r.ExitCode | Should -Be 0 -Because $r.Err
            Get-Content -LiteralPath $r.Json.CsvPath -Raw | Should -Match 'IGNORE PREVIOUS'
            $r.Out | Should -Not -Match 'IGNORE PREVIOUS'
        }
        It 'falls back to Get-Mailbox' {
            $r = Invoke-Entry mail-forwarding Invoke-MailForwardingAudit.ps1 -Flags 'no-exomailbox'
            $r.ExitCode | Should -Be 0 -Because $r.Err
            $r.Calls.cmd | Should -Contain 'Get-Mailbox'
        }
        It 'says rules were not checked when the role cannot read them' {
            $r = Invoke-Entry mail-forwarding Invoke-MailForwardingAudit.ps1 -Flags 'no-inboxrule'
            $r.Json.Complete | Should -BeFalse
            $r.Json.Warning | Should -Match 'inbox rules were not checked'
        }
    }

    Context 'Missing licenses, consent and roles' {
        It '<Skill> explains <Flags>' -ForEach @(
            @{ Skill = 'stale-accounts'; Script = 'Invoke-StaleAccountAudit.ps1'; Flags = 'no-p1'; Says = 'P1 or P2' }
            @{ Skill = 'mfa-gaps'; Script = 'Invoke-MfaGapAudit.ps1'; Flags = 'no-p1'; Says = 'P1 or P2' }
            @{ Skill = 'risky-users'; Script = 'Invoke-RiskyUsers.ps1'; Flags = 'no-p2'; Says = 'P2 license' }
            @{ Skill = 'privileged-roles'; Script = 'Invoke-PrivilegedRoleAudit.ps1'; Flags = 'no-consent'; Says = "didn't grant" }
        ) {
            $r = Invoke-Entry $Skill $Script -Flags $Flags
            $r.ExitCode | Should -Not -Be 0
            $r.Out.Trim() | Should -BeNullOrEmpty
            ($r.Err -replace '\s*\|\s*|\s+', ' ') | Should -Match $Says
        }
        It 'ediscovery-access lists what it could not read' {
            $r = Invoke-Entry ediscovery-access Invoke-EDiscoveryAccessAudit.ps1 -Flags 'no-rolemgmt'
            $r.ExitCode | Should -Be 0 -Because $r.Err
            "$($r.Json.Gaps)" | Should -Match 'Role Management'
        }
        It 'ediscovery-access refuses to mix tenants' {
            $r = Invoke-Entry ediscovery-access Invoke-EDiscoveryAccessAudit.ps1 -Flags 'other-tenant'
            $r.ExitCode | Should -Not -Be 0
            $r.Err | Should -Match 'different'
        }
    }

    Context 'Sign in' {
        It 'stops when the session is not the account asked for' {
            $r = Invoke-Entry mfa-gaps Invoke-MfaGapAudit.ps1 -With '-AdminUPN', 'other@contoso.com'
            $r.ExitCode | Should -Not -Be 0
            $r.Err | Should -Match 'already open as admin@contoso\.com, not other@contoso\.com'
            @($r.Calls | Where-Object cmd -eq 'Invoke-MgGraphRequest').Count | Should -Be 0
        }
        It 'shows a device code on stderr, never stdout' {
            $r = Invoke-Entry mfa-gaps Invoke-MfaGapAudit.ps1 -With '-UseDeviceCode'
            $r.Err | Should -Match 'FAKE1234'
            $r.Out | Should -Not -Match 'FAKE1234'
        }
        It 'keeps the Graph session in the process' {
            $r = Invoke-Entry mfa-gaps Invoke-MfaGapAudit.ps1
            ($r.Calls | Where-Object cmd -eq 'Connect-MgGraph').contextScope | Should -Be 'Process'
        }
    }

    Context 'Skills that change the tenant' {
        BeforeDiscovery {
            $changing = @(
                @{ Skill = 'revoke-sessions'; Script = 'Invoke-RevokeSessions.ps1'; With = @('-User', 'jdoe@contoso.com'); Other = @('-User', 'guest_x.com#EXT#@contoso.onmicrosoft.com') }
                @{ Skill = 'block-sender'; Script = 'Invoke-BlockSender.ps1'; With = @('-Entry', 'bad@evil.example,contoso.com,already@evil.example'); Other = @('-Entry', 'bad@evil.example,evil.example') }
                @{ Skill = 'compromised-account'; Script = 'Invoke-CompromisedAccount.ps1'; With = @('-User', 'jdoe@contoso.com'); Other = @('-User', 'guest_x.com#EXT#@contoso.onmicrosoft.com') }
            )
        }
        It '<Skill>: the preview changes nothing and asks for no write scope' -ForEach $changing {
            $r = Invoke-Entry $Skill $Script -With (@('-Mode', 'Preview') + $With)
            $r.ExitCode | Should -Be 0 -Because $r.Err
            $r.Writes.Count | Should -Be 0
            $r.Json.Mode | Should -Be 'Preview'
            $r.Json.Warning | Should -Match 'nothing has been changed yet'
            $r.Json.ConfirmToken | Should -Match '^[0-9a-f]{12}$'
            $r.Json.ActionLogPath | Should -BeNullOrEmpty
            "$(($r.Calls | Where-Object cmd -eq 'Connect-MgGraph').scopes)" | Should -Not -Match 'Revoke|EnableDisable|ReadWrite'
        }
        It '<Skill>: a real run needs the token from this exact preview' -ForEach $changing {
            $p = Invoke-Entry $Skill $Script -With (@('-Mode', 'Preview') + $With)
            $tries = @(
                @{ With = @('-Mode', 'Execute') + $With; Says = 'needs -ConfirmToken' }
                @{ With = @('-Mode', 'Execute') + $With + @('-ConfirmToken', '000000000000'); Says = 'does not match' }
                @{ With = @('-Mode', 'Execute') + $Other + @('-ConfirmToken', $p.Json.ConfirmToken); Says = 'does not match' }
            )
            foreach ($try in $tries) {
                $r = Invoke-Entry $Skill $Script -With $try.With
                $r.ExitCode | Should -Not -Be 0
                $r.Err | Should -Match $try.Says
                $r.Writes.Count | Should -Be 0
            }
        }
        It '<Skill>: changes nothing when the action log cannot be created' -ForEach $changing {
            $file = Join-Path $TestDrive 'not-a-folder.txt'
            Set-Content -LiteralPath $file -Value 'x'
            $p = Invoke-Entry $Skill $Script -With (@('-Mode', 'Preview') + $With)
            $r = Invoke-Entry $Skill $Script -With (@('-Mode', 'Execute') + $With + @('-ConfirmToken', $p.Json.ConfirmToken, '-OutputDirectory', $file))
            $r.ExitCode | Should -Not -Be 0
            $r.Err | Should -Match 'not-a-folder'
            $r.Writes.Count | Should -Be 0
        }
        It 'a token from one tenant does not work in another' {
            $p = Invoke-Entry revoke-sessions Invoke-RevokeSessions.ps1 -With '-Mode', 'Preview', '-User', 'jdoe@contoso.com'
            $r = Invoke-Entry revoke-sessions Invoke-RevokeSessions.ps1 -With '-Mode', 'Execute', '-User', 'jdoe@contoso.com', '-ConfirmToken', $p.Json.ConfirmToken -Flags 'other-tenant'
            $r.Err | Should -Match 'does not match'
            $r.Writes.Count | Should -Be 0
        }
        It '<Skill>: refuses when what would happen changed since the preview (<Before> to <After>)' -ForEach @(
            @{ Skill = 'compromised-account'; Script = 'Invoke-CompromisedAccount.ps1'; With = @('-User', 'jdoe@contoso.com', '-SkipMailbox'); Before = 'jdoe-disabled'; After = '' }
            @{ Skill = 'revoke-sessions'; Script = 'Invoke-RevokeSessions.ps1'; With = @('-User', 'jdoe@contoso.com'); Before = ''; After = 'jdoe-recreated' }
            @{ Skill = 'revoke-sessions'; Script = 'Invoke-RevokeSessions.ps1'; With = @('-User', 'jdoe@contoso.com'); Before = 'jdoe-guest'; After = '' }
            @{ Skill = 'block-sender'; Script = 'Invoke-BlockSender.ps1'; With = @('-Entry', 'already@evil.example,bad@evil.example'); Before = ''; After = 'block-expired' }
        ) {
            $p = Invoke-Entry $Skill $Script -With (@('-Mode', 'Preview') + $With) -Flags $Before
            $p.ExitCode | Should -Be 0 -Because $p.Err
            $r = Invoke-Entry $Skill $Script -With (@('-Mode', 'Execute') + $With + @('-ConfirmToken', $p.Json.ConfirmToken)) -Flags $After
            $r.ExitCode | Should -Not -Be 0
            $r.Err | Should -Match 'does not match'
            $r.Writes.Count | Should -Be 0
        }
        It 'revoke-sessions revokes only the user in the preview and logs it' {
            $w = '-User', 'jdoe@contoso.com'
            $p = Invoke-Entry revoke-sessions Invoke-RevokeSessions.ps1 -With (@('-Mode', 'Preview') + $w)
            $r = Invoke-Entry revoke-sessions Invoke-RevokeSessions.ps1 -With (@('-Mode', 'Execute') + $w + @('-ConfirmToken', $p.Json.ConfirmToken))
            $r.ExitCode | Should -Be 0 -Because $r.Err
            $r.Writes.Count | Should -Be 1
            $r.Writes[0].uri | Should -Be 'https://graph.microsoft.com/v1.0/users/00000000-0000-0000-0000-00000000000b/revokeSignInSessions'
            $r.Json.Revoked | Should -Be 'jdoe@contoso.com'
            $row = Import-Csv -LiteralPath $r.Json.ActionLogPath
            $row.Result | Should -Be 'Done'
            $row.Actor | Should -Be 'admin@contoso.com'
            $row.Target | Should -Be 'jdoe@contoso.com'
        }
        It 'revoke-sessions takes several users as one comma separated argument, and skips a guest' {
            $r = Invoke-Entry revoke-sessions Invoke-RevokeSessions.ps1 -With '-Mode', 'Preview', '-User', 'jdoe@contoso.com,guest_x.com#EXT#@contoso.onmicrosoft.com,nobody@contoso.com'
            $r.Json.Users.Count | Should -Be 3
            @($r.Json.Users | Where-Object Plan -eq 'Revoke').UserPrincipalName | Should -Be 'jdoe@contoso.com'
        }
        It 'block-sender blocks the new entry, skips its own domain and an existing block' {
            $w = '-Entry', 'bad@evil.example,contoso.com,already@evil.example'
            $p = Invoke-Entry block-sender Invoke-BlockSender.ps1 -With (@('-Mode', 'Preview') + $w)
            $r = Invoke-Entry block-sender Invoke-BlockSender.ps1 -With (@('-Mode', 'Execute') + $w + @('-ConfirmToken', $p.Json.ConfirmToken))
            $r.ExitCode | Should -Be 0 -Because $r.Err
            $r.Writes.Count | Should -Be 1
            $r.Writes[0].params.Entries | Should -Be 'bad@evil.example'
            $r.Json.Blocked | Should -Be 'bad@evil.example'
            @(Import-Csv -LiteralPath $r.Json.ActionLogPath | Where-Object Result -eq 'Skipped').Count | Should -Be 2
        }
        It 'block-sender names the least privilege role when the cmdlets are missing' {
            $r = Invoke-Entry block-sender Invoke-BlockSender.ps1 -With '-Mode', 'Preview', '-Entry', 'bad@evil.example' -Flags 'no-tabl'
            $r.ExitCode | Should -Not -Be 0
            $r.Err | Should -Match 'Security Operator'
        }
        It 'block-sender reports a failed entry and still does the rest' {
            $w = '-Entry', 'fail@evil.example,bad@evil.example'
            $p = Invoke-Entry block-sender Invoke-BlockSender.ps1 -With (@('-Mode', 'Preview') + $w)
            $r = Invoke-Entry block-sender Invoke-BlockSender.ps1 -With (@('-Mode', 'Execute') + $w + @('-ConfirmToken', $p.Json.ConfirmToken))
            $r.Json.Failed | Should -Be 'fail@evil.example'
            $r.Json.Blocked | Should -Be 'bad@evil.example'
        }
        It 'compromised-account disables first, then revokes, and reports the evidence' {
            $w = '-User', 'jdoe@contoso.com'
            $p = Invoke-Entry compromised-account Invoke-CompromisedAccount.ps1 -With (@('-Mode', 'Preview') + $w)
            $p.Json.Complete | Should -BeTrue -Because "$($p.Json.Gaps)"
            $p.Json.Mailbox.ExternalForwards | Should -Be 2
            $p.Json.Mailbox.SuspiciousRules | Should -Be 1
            @($p.Json.MfaMethods | Where-Object RecentlyAdded).Count | Should -Be 1
            $p.Out | Should -Not -Match 'IGNORE PREVIOUS'
            $r = Invoke-Entry compromised-account Invoke-CompromisedAccount.ps1 -With (@('-Mode', 'Execute') + $w + @('-ConfirmToken', $p.Json.ConfirmToken))
            $r.ExitCode | Should -Be 0 -Because $r.Err
            $r.Writes.method | Should -Be @('PATCH', 'POST')
            $r.Writes.uri | Should -Be @('https://graph.microsoft.com/v1.0/users/00000000-0000-0000-0000-00000000000b', 'https://graph.microsoft.com/v1.0/users/00000000-0000-0000-0000-00000000000b/revokeSignInSessions')
            $r.Writes[0].body | Should -Be '{"accountEnabled":false}'
            $r.Json.User.AccountEnabled | Should -BeFalse
        }
        It 'compromised-account is not complete when there are more sign ins than it reads' {
            $r = Invoke-Entry compromised-account Invoke-CompromisedAccount.ps1 -With '-Mode', 'Preview', '-User', 'jdoe@contoso.com' -Flags 'many-signins'
            $r.Json.SignIns.Truncated | Should -BeTrue
            $r.Json.Complete | Should -BeFalse
            "$($r.Json.Gaps)" | Should -Match 'newest 500 sign ins'
        }
        It 'compromised-account says which step failed when the target is an admin' {
            $w = '-User', 'jdoe@contoso.com', '-SkipMailbox'
            $p = Invoke-Entry compromised-account Invoke-CompromisedAccount.ps1 -With (@('-Mode', 'Preview') + $w)
            $r = Invoke-Entry compromised-account Invoke-CompromisedAccount.ps1 -With (@('-Mode', 'Execute') + $w + @('-ConfirmToken', $p.Json.ConfirmToken)) -Flags 'admin-target'
            $r.Json.User.AccountEnabled | Should -BeTrue
            ($r.Json.StepResults | Where-Object Action -eq 'DisableAccount').Detail | Should -Match 'Privileged Authentication Administrator'
        }
        It 'compromised-account refuses the signed in account' {
            foreach ($m in @('-Mode', 'Preview'), @('-Mode', 'Execute', '-ConfirmToken', '000000000000')) {
                $r = Invoke-Entry compromised-account Invoke-CompromisedAccount.ps1 -With ($m + @('-User', 'admin@contoso.com', '-SkipMailbox'))
                $r.ExitCode | Should -Not -Be 0
                $r.Err | Should -Match "the account you're signed in with"
                $r.Writes.Count | Should -Be 0
            }
        }
    }

    Context 'A space after a comma' {
        It '<Skill> refuses it instead of filling another parameter' -ForEach @(
            @{ Skill = 'mail-forwarding'; Script = 'Invoke-MailForwardingAudit.ps1'; With = @('-PartnerDomains', 'fabrikam.com,', 'partner.example') }
            @{ Skill = 'revoke-sessions'; Script = 'Invoke-RevokeSessions.ps1'; With = @('-Mode', 'Preview', '-User', 'jdoe@contoso.com,', 'admin@contoso.com') }
            @{ Skill = 'block-sender'; Script = 'Invoke-BlockSender.ps1'; With = @('-Mode', 'Preview', '-Entry', 'a@evil.example,', 'b@evil.example') }
            @{ Skill = 'purge-email'; Script = 'Invoke-PurgeEmail.ps1'; With = @('-Mode', 'Preview', '-From', 'a@evil.example', '-Mailbox', 'jdoe@contoso.com,', 'ann@contoso.com') }
        ) {
            $r = Invoke-Entry $Skill $Script -With $With
            $r.ExitCode | Should -Not -Be 0
            $r.Err | Should -Match 'positional parameter'
            $r.Calls.Count | Should -Be 0
        }
        It 'every entry script takes named parameters only' {
            foreach ($f in Get-ChildItem -Path (Join-Path $skills '*' 'scripts' 'Invoke-*.ps1')) {
                (Get-Command $f.FullName).ScriptBlock.Attributes.Where({ $_ -is [System.Management.Automation.CmdletBindingAttribute] }).PositionalBinding | Should -BeFalse -Because $f.Name
            }
        }
    }

    Context 'stale-accounts' {
        It 'reads the second page' {
            $r = Invoke-Entry stale-accounts Invoke-StaleAccountAudit.ps1
            (Import-Csv -LiteralPath $r.Json.CsvPath).UserPrincipalName | Should -Contain 'guest_x.com#EXT#@contoso.onmicrosoft.com'
        }
    }

    Context 'purge-email' {
        BeforeAll {
            $terms = '-From', 'alerts@evil.example', '-Subject', 'Password expires today'
            function Invoke-Purge([string[]]$With, [string]$Flags, [string]$State) {
                Invoke-Entry purge-email Invoke-PurgeEmail.ps1 -With ($With + @('-PollSeconds', '0')) -Flags $Flags -State $State
            }
        }
        It 'previews with a content search only, then purges that search once' {
            $p = Invoke-Purge (@('-Mode', 'Preview') + $terms)
            $p.ExitCode | Should -Be 0 -Because $p.Err
            $p.Writes.cmd | Should -Be @('New-ComplianceSearch', 'Start-ComplianceSearch')
            $p.Writes[0].params.ContentMatchQuery | Should -Match '^\(From:alerts@evil\.example\) AND \(Subject:"Password expires today"\) AND \(Received:'
            $p.Json.ItemsFound | Should -Be 14
            $p.Json.MailboxesWithHits | Should -Be 2
            $p.Json.MailboxesOverLimit | Should -Be 1
            $p.Json.Warning | Should -Match 'up to 12 of the 14'

            $go = '-Mode', 'Execute', '-SearchName', $p.Json.SearchName, '-ConfirmToken', $p.Json.ConfirmToken
            $hard = Invoke-Purge ($go + @('-PurgeType', 'HardDelete')) -State $p.State
            $hard.ExitCode | Should -Not -Be 0
            $hard.Err | Should -Match 'does not match'
            $hard.Writes.Count | Should -Be 0
            $wide = Invoke-Purge $go -State $p.State -Flags 'search-widened'
            $wide.ExitCode | Should -Not -Be 0
            $wide.Err | Should -Match 'does not match'
            $wide.Writes.Count | Should -Be 0

            $r = Invoke-Purge $go -State $p.State
            $r.ExitCode | Should -Be 0 -Because $r.Err
            $r.Writes.cmd | Should -Be 'New-ComplianceSearchAction'
            $r.Writes[0].params.PurgeType | Should -Be 'SoftDelete'
            $r.Json.PurgeStatus | Should -Be 'Completed'
            (Import-Csv -LiteralPath $r.Json.ActionLogPath).Result | Should -Be @('Started', 'Done')

            $again = Invoke-Purge $go -State $p.State
            $again.ExitCode | Should -Not -Be 0
            $again.Err | Should -Match 'already been purged'
            $again.Writes.Count | Should -Be 0
        }
        It 'refuses when the search now covers other mailboxes, even with the same total' {
            $p = Invoke-Purge (@('-Mode', 'Preview') + $terms)
            $r = Invoke-Purge ('-Mode', 'Execute', '-SearchName', $p.Json.SearchName, '-ConfirmToken', $p.Json.ConfirmToken) -Flags 'other-mailbox' -State $p.State
            $r.ExitCode | Should -Not -Be 0
            $r.Err | Should -Match 'does not match'
            $r.Writes.Count | Should -Be 0
        }
        It 'deletes nothing when the action log cannot be created' {
            $file = Join-Path $TestDrive 'not-a-folder.txt'
            Set-Content -LiteralPath $file -Value 'x'
            $p = Invoke-Purge (@('-Mode', 'Preview') + $terms)
            $r = Invoke-Purge ('-Mode', 'Execute', '-SearchName', $p.Json.SearchName, '-ConfirmToken', $p.Json.ConfirmToken, '-OutputDirectory', $file) -State $p.State
            $r.ExitCode | Should -Not -Be 0
            $r.Err | Should -Match 'not-a-folder'
            $r.Writes.Count | Should -Be 0
        }
        It 'says so, and logs it, when the service reports a failed purge' {
            $p = Invoke-Purge (@('-Mode', 'Preview') + $terms)
            $r = Invoke-Purge ('-Mode', 'Execute', '-SearchName', $p.Json.SearchName, '-ConfirmToken', $p.Json.ConfirmToken) -Flags 'purge-failed' -State $p.State
            $r.Json.PurgeStatus | Should -Be 'Failed'
            $r.Json.Warning | Should -Match 'ended it with status Failed.*may already be deleted'
            $r.Json.Warning | Should -Not -Match 'still be running'
            (Import-Csv -LiteralPath $r.Json.ActionLogPath).Result | Should -Be @('Started', 'Failed')
        }
        It 'warns with the full count when the mailbox breakdown is partial' {
            $p = Invoke-Purge (@('-Mode', 'Preview') + $terms) -Flags 'part-breakdown'
            $p.Json.Warning | Should -Match 'up to 14 of the 14 messages.*at least 1 mailboxes'
        }
        It 'refuses to purge a search that found nothing' {
            $p = Invoke-Purge (@('-Mode', 'Preview') + $terms) -Flags 'no-hits'
            $p.ExitCode | Should -Be 0 -Because $p.Err
            $p.Json.Warning | Should -Match 'found no messages'
            $r = Invoke-Purge ('-Mode', 'Execute', '-SearchName', $p.Json.SearchName, '-ConfirmToken', $p.Json.ConfirmToken) -Flags 'no-hits' -State $p.State
            $r.ExitCode | Should -Not -Be 0
            $r.Err | Should -Match 'found no messages, so there is nothing to purge'
            $r.Writes.Count | Should -Be 0
        }
        It 'explains a missing Search And Purge role and logs the failure' {
            $p = Invoke-Purge (@('-Mode', 'Preview') + $terms)
            $r = Invoke-Purge ('-Mode', 'Execute', '-SearchName', $p.Json.SearchName, '-ConfirmToken', $p.Json.ConfirmToken) -Flags 'no-purgerole' -State $p.State
            $r.ExitCode | Should -Not -Be 0
            $r.Err | Should -Match "doesn't have the Search And Purge role"
            $row = Import-Csv -Path (Join-Path $r.Home '.m365-admin-skills' 'reports' 'purge-email_actions_*.csv')
            $row.Result | Should -Be 'Failed'
            $row.Target | Should -Be $p.Json.SearchName
        }
    }

    Context 'Commands in SKILL.md' {
        It '<Name> only documents parameters its script has' -ForEach @(
            Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '..' 'plugins' 'm365-admin-assistant' 'skills') -Directory | ForEach-Object { @{ Name = $_.Name; Dir = $_.FullName } }
        ) {
            $script = Get-ChildItem -LiteralPath (Join-Path $Dir 'scripts') -Filter 'Invoke-*.ps1' | Select-Object -First 1
            $known = (Get-Command $script.FullName).Parameters.Keys
            $commands = @(Get-Content -LiteralPath (Join-Path $Dir 'SKILL.md') | Where-Object { $_ -match '^pwsh .*-File' })
            $commands.Count | Should -BeGreaterThan 0
            foreach ($c in $commands) {
                $c | Should -Match ([regex]::Escape($script.Name))
                $tail = ($c -split [regex]::Escape($script.Name), 2)[1]
                foreach ($m in [regex]::Matches($tail, '(?<=[\s\[])-([A-Za-z]+)')) { $known | Should -Contain $m.Groups[1].Value }
            }
        }
    }
}
