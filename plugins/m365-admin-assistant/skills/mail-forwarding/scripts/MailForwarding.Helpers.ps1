#Requires -Version 7.6
# Pure functions for the mail-forwarding skill. No tenant calls here, so they can be unit tested offline.
. (Join-Path $PSScriptRoot 'M365Admin.Common.ps1')

# Inbox rule folders an attacker moves mail into so the owner never sees it
$script:StealthFolderPattern = '^(RSS Feeds|RSS Subscriptions|Deleted Items|Archive|Conversation History|Junk Email|Junk E-mail)$'

function Get-AddressScope {
    <#
    .SYNOPSIS
      Internal (an accepted domain), Partner (a domain the operator named), or External.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()][AllowEmptyString()][string]$Address,
        [string[]]$AcceptedDomains = @(),
        [string[]]$PartnerDomains = @()
    )
    # No SMTP address (an EX: legacy DN or a bare recipient object) means an internal object
    if ([string]::IsNullOrWhiteSpace($Address)) { return 'Internal' }
    $domain = ($Address -split '@')[-1].Trim().ToLowerInvariant()
    if ($AcceptedDomains.ToLowerInvariant() -contains $domain) { return 'Internal' }
    foreach ($p in $PartnerDomains) {
        $p = $p.Trim().ToLowerInvariant()
        if ($p -and ($domain -eq $p -or $domain.EndsWith(".$p"))) { return 'Partner' }
    }
    return 'External'
}

function ConvertFrom-RuleRecipient {
    <#
    .SYNOPSIS
      Pulls the SMTP address out of an inbox rule recipient such as "Bob" [SMTP:bob@x.com].
      Returns $null for an internal EX: address.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][object]$Value)
    $s = "$Value"
    if ($s -match '(?i)smtp:([^\]\s"]+@[^\]\s"]+)') { return $Matches[1] }
    if ($s -match '^\s*([^\s@"\[\]]+@[^\s@"\[\]]+)\s*$') { return $Matches[1] }
    return $null
}

function Get-MailboxAccountState {
    <#
    .SYNOPSIS
      ActiveUser or DisabledUser for user mailboxes. Other types (SharedMailbox, RoomMailbox...)
      keep their own name, because their sign in is disabled by design.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][object]$Mailbox)
    $type = "$($Mailbox.RecipientTypeDetails)"
    if ($type -ne 'UserMailbox') { return $type }
    if ($Mailbox.AccountDisabled) { return 'DisabledUser' }
    return 'ActiveUser'
}

function New-ForwardingFinding {
    # Internal constructor so every finding has the same columns in the same order
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Builds an in-memory object only.')]
    param($Mailbox, $Source, $RuleName, $RuleAction, $Active, $Target, $Scope, $KeepsCopy, $StealthActions)
    [pscustomobject]@{
        Mailbox        = "$($Mailbox.PrimarySmtpAddress)"
        MailboxType    = "$($Mailbox.RecipientTypeDetails)"
        AccountState   = Get-MailboxAccountState -Mailbox $Mailbox
        Source         = $Source
        RuleName       = $RuleName
        RuleAction     = $RuleAction
        Active    = $Active
        Target         = $Target
        TargetScope    = $Scope
        TargetState    = $null
        KeepsCopy      = $KeepsCopy
        StealthActions = @($StealthActions | Where-Object { $_ })
    }
}

function Get-MailboxForwardingFinding {
    <#
    .SYNOPSIS
      Findings for mailbox level forwarding: ForwardingSmtpAddress (user or OWA set, any address)
      and ForwardingAddress (admin set, points at a recipient object).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Mailbox,
        [string[]]$AcceptedDomains = @(),
        [string[]]$PartnerDomains = @(),
        [string]$ResolvedForwardingAddress
    )
    if ($Mailbox.ForwardingSmtpAddress) {
        $addr = "$($Mailbox.ForwardingSmtpAddress)" -replace '^(?i)smtp:', ''
        # Exchange ignores ForwardingSmtpAddress when ForwardingAddress is also set (Set-Mailbox docs)
        $smtpActive = -not [bool]$Mailbox.ForwardingAddress
        New-ForwardingFinding -Mailbox $Mailbox -Source 'MailboxForwardingSmtpAddress' -Active $smtpActive -Target $addr `
            -Scope (Get-AddressScope -Address $addr -AcceptedDomains $AcceptedDomains -PartnerDomains $PartnerDomains) `
            -KeepsCopy ([bool]$Mailbox.DeliverToMailboxAndForward)
    }
    if ($Mailbox.ForwardingAddress) {
        # A mail contact or mail user behind ForwardingAddress can still route outside
        $addr = if ($ResolvedForwardingAddress) { $ResolvedForwardingAddress } else { $null }
        $target = if ($addr) { $addr } else { "$($Mailbox.ForwardingAddress) (unresolved)" }
        New-ForwardingFinding -Mailbox $Mailbox -Source 'MailboxForwardingAddress' -Active $true -Target $target `
            -Scope (Get-AddressScope -Address $addr -AcceptedDomains $AcceptedDomains -PartnerDomains $PartnerDomains) `
            -KeepsCopy ([bool]$Mailbox.DeliverToMailboxAndForward)
    }
}

function Get-InboxRuleForwardingFinding {
    <#
    .SYNOPSIS
      One finding per address an inbox rule forwards or redirects to, with any actions that
      hide the forward from the mailbox owner.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Rule,
        [Parameter(Mandatory)][object]$Mailbox,
        [string[]]$AcceptedDomains = @(),
        [string[]]$PartnerDomains = @(),
        # LegacyExchangeDN (lower case) -> primary SMTP address, to resolve internal EX: recipients
        [hashtable]$AddressByLegacyDn = @{}
    )
    $stealth = [System.Collections.Generic.List[string]]::new()
    if ($Rule.DeleteMessage) { $stealth.Add('DeleteMessage') }
    if ($Rule.MarkAsRead) { $stealth.Add('MarkAsRead') }
    if ($Rule.MoveToFolder) {
        $folder = ("$($Rule.MoveToFolder)" -split '\\')[-1].Trim()
        if ($folder -match $script:StealthFolderPattern) { $stealth.Add("MoveTo:$folder") }
    }

    foreach ($action in 'ForwardTo', 'ForwardAsAttachmentTo', 'RedirectTo') {
        foreach ($t in @($Rule.$action)) {
            if (-not $t) { continue }
            $addr = ConvertFrom-RuleRecipient -Value $t
            if (-not $addr -and "$t" -match '(?i)\[EX:([^\]]+)\]') {
                $dn = $Matches[1].Trim().ToLowerInvariant()
                if ($AddressByLegacyDn.ContainsKey($dn)) { $addr = $AddressByLegacyDn[$dn] }
            }
            $target = if ($addr) { $addr } else { "$t" }
            New-ForwardingFinding -Mailbox $Mailbox -Source 'InboxRule' -RuleName "$($Rule.Name)" -RuleAction $action `
                -Active ([bool]$Rule.Enabled) -Target $target `
                -Scope (Get-AddressScope -Address $addr -AcceptedDomains $AcceptedDomains -PartnerDomains $PartnerDomains) `
                -KeepsCopy ($action -ne 'RedirectTo') -StealthActions $stealth.ToArray()
        }
    }
}

function Add-ForwardingTargetState {
    <#
    .SYNOPSIS
      Fills TargetState: is the person the mail goes to still here?
      External, Partner, ActiveUser, DisabledUser, a mailbox type, NotAMailbox (group, contact
      or alias) or Unknown.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline)][object]$Finding,
        [Parameter(Mandatory)][hashtable]$StateByAddress
    )
    process {
        $state =
            if ($Finding.TargetScope -in 'External', 'Partner') { $Finding.TargetScope }
            elseif ($Finding.Target -notmatch '^[^\s@]+@[^\s@]+$') { 'Unknown' }
            elseif ($StateByAddress.ContainsKey($Finding.Target.ToLowerInvariant())) { $StateByAddress[$Finding.Target.ToLowerInvariant()] }
            else { 'NotAMailbox' }
        $Finding.TargetState = $state
        $Finding
    }
}

function Get-ExternalForwardingControl {
    <#
    .SYNOPSIS
      Reads the outbound spam policies' AutoForwardingMode, which decides whether automatic
      external forwarding actually leaves the tenant.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]]$Policies = @())

    $default = @($Policies | Where-Object { $_.IsDefault }) | Select-Object -First 1
    $mode = if ($default) { "$($default.AutoForwardingMode)" } else { $null }
    $interpretation = switch ($mode) {
        'Off'       { 'Automatic external forwarding is blocked by the default policy (senders get an NDR).' }
        'On'        { 'Automatic external forwarding is allowed by the default policy.' }
        'Automatic' { 'Automatic: Microsoft says its behavior can differ by organization, so it may act as On or Off. Set it to On or Off explicitly.' }
        default     { 'Outbound spam policies were not read, so whether external forwarding leaves the tenant is unknown.' }
    }
    [pscustomobject]@{
        DefaultPolicyMode      = $mode
        Interpretation         = $interpretation
        CustomPoliciesAllowing = @($Policies | Where-Object { -not $_.IsDefault -and "$($_.AutoForwardingMode)" -eq 'On' } | ForEach-Object { Format-UntrustedText -Value $_.Name })
        CustomPoliciesBlocking = @($Policies | Where-Object { -not $_.IsDefault -and "$($_.AutoForwardingMode)" -eq 'Off' } | ForEach-Object { Format-UntrustedText -Value $_.Name })
    }
}

function Get-MailForwardingSummary {
    <#
    .SYNOPSIS
      Builds the JSON summary the model reads. Rule names stay out of it: users and attackers
      choose them, so they only appear in the CSV.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][object[]]$Mailboxes = @(),
        [AllowEmptyCollection()][object[]]$Findings = @(),
        [Parameter(Mandatory)][bool]$InboxRulesChecked,
        [int]$InboxRuleErrors = 0,
        [int]$TopLimit = 25
    )
    $active    = @($Findings | Where-Object Active)
    $external  = @($active | Where-Object TargetScope -eq 'External')
    $mbxLevel  = @($Findings | Where-Object { $_.Source -like 'Mailbox*' })
    $disabled  = @($mbxLevel | Where-Object AccountState -eq 'DisabledUser')
    # Only a forward to someone who has left is a dead end; groups and unresolvable internal objects are normal
    $deadEnds  = @($active | Where-Object { $_.TargetState -eq 'DisabledUser' -and $_.TargetScope -eq 'Internal' })
    $stealthy  = @($Findings | Where-Object { $_.Source -eq 'InboxRule' -and @($_.StealthActions).Count -gt 0 })

    $stateCounts = [ordered]@{}
    foreach ($g in ($Mailboxes | Group-Object { Get-MailboxAccountState -Mailbox $_ } | Sort-Object Name)) { $stateCounts[$g.Name] = $g.Count }

    $warning = $null
    if (-not $InboxRulesChecked) { $warning = 'Inbox rules were not checked, so forwarding set through rules (the usual business email compromise method) is not covered.' }
    elseif ($InboxRuleErrors -gt 0) { $warning = "Inbox rules could not be read for $InboxRuleErrors mailbox(es), so those mailboxes aren't covered. Re-run, or check the role setup in https://github.com/donovan-sec/m365-admin-assistant/blob/main/docs/permissions.md" }

    # Worst first: hidden, then disabled owners, then forwards that drop the original
    $top = $external |
        Sort-Object @{ e = { @($_.StealthActions).Count -gt 0 }; Descending = $true },
                    @{ e = { $_.AccountState -eq 'DisabledUser' }; Descending = $true },
                    @{ e = { -not $_.KeepsCopy }; Descending = $true },
                    Mailbox |
        Select-Object -First $TopLimit |
        ForEach-Object {
            [pscustomobject]@{
                Mailbox        = $_.Mailbox
                AccountState   = $_.AccountState
                Source         = if ($_.RuleAction) { "InboxRule:$($_.RuleAction)" } else { $_.Source }
                Target         = Format-UntrustedText -Value $_.Target
                KeepsCopy      = $_.KeepsCopy
                StealthActions = @($_.StealthActions)
            }
        }

    [pscustomobject]@{
        MailboxesScanned               = @($Mailboxes).Count
        AccountStateCounts             = $stateCounts
        InboxRulesChecked              = $InboxRulesChecked
        InboxRuleErrors                = $InboxRuleErrors
        Complete                       = ($InboxRulesChecked -and $InboxRuleErrors -eq 0)
        MailboxesForwarding            = @($active | Select-Object -ExpandProperty Mailbox -Unique).Count
        MailboxesForwardingExternally  = @($external | Select-Object -ExpandProperty Mailbox -Unique).Count
        MailboxesForwardingToPartners  = @($active | Where-Object TargetScope -eq 'Partner' | Select-Object -ExpandProperty Mailbox -Unique).Count
        DisabledUsersForwarding        = @($disabled | Select-Object -ExpandProperty Mailbox -Unique).Count
        ForwardsToDisabledUsers        = @($deadEnds | Select-Object -ExpandProperty Mailbox -Unique).Count
        RulesWithStealthActions        = $stealthy.Count
        DisabledForwardingRules        = @($Findings | Where-Object { $_.Source -eq 'InboxRule' -and -not $_.Active }).Count
        TopExternalForwards            = @($top)
        Warning                        = $warning
    }
}
