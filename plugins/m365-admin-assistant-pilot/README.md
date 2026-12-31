# M365 Admin Assistant (pilot)

This folder is a pilot of a Markdown-only build of [M365 Admin Assistant](../m365-admin-assistant/README.md). It exists to check the plugin directory's rules before the whole plugin moves to this layout. It isn't listed in this repository's marketplace, and the main plugin in `plugins/m365-admin-assistant` is unchanged.

## What's in it

Two of the eleven skills, converted as they would be in the full build:

- **Login audit** (`login-audit`): "Check jdoe's sign-ins for the last 90 days." A read-only audit of one user's interactive sign-ins from the Unified Audit Log, with failure bursts, legacy authentication and top IPs. Needs the View-Only Audit Logs role.
- **Revoke sessions** (`revoke-sessions`): "Sign this user out of everything." Changes your tenant: it revokes refresh tokens and browser sessions through Microsoft Graph, only after a preview and your explicit yes, and logs every attempt. Needs Helpdesk Administrator or higher.

## How it differs from the main plugin

The PowerShell is the same, byte for byte, as the tested scripts in the main plugin. It ships as text: each skill's `references/code.md` holds its scripts in fenced code blocks, each with a SHA256 hash. When you use a skill, Claude saves the scripts to `~/.m365-admin-skills/code/<version>/<skill>/`, checks every hash, and runs the entry script with `pwsh`. If a hash doesn't match, Claude stops and runs nothing.

The plugin pre-approves no commands, so Claude asks your permission for each check and each run, including previews.

## Requirements

PowerShell 7.6 or later plus the `ExchangeOnlineManagement` and `Microsoft.Graph.Authentication` modules, on the computer where Claude runs commands. Sign in is interactive with your own Microsoft account, and no password, token or secret is ever asked for in chat.

## What this plugin runs, sends and stores

- **Runs:** the PowerShell from each skill's `references/code.md`, after Claude saves it on your machine and checks its hash, through `pwsh`. There are no hooks, no MCP servers and no background processes. The scripts don't install software.
- **Connects to:** Microsoft only, as you: Exchange Online for the login audit and Microsoft Graph for revoke sessions, through Microsoft's own PowerShell modules.
- **Changes:** nothing in the login audit. Revoke sessions signs users out only after a preview and your explicit yes.
- **Shares with Claude:** each script's summary goes into your Claude conversation so Claude can explain it. That includes names, email addresses, IP addresses, your tenant ID and the account you signed in with.
- **Stores:** the saved scripts in `~/.m365-admin-skills/code/`, and CSV reports and action logs in `~/.m365-admin-skills/reports/` or a folder you choose, until you delete them.
- **Developer telemetry:** none.

[Privacy policy](PRIVACY.md)

## License

MIT
