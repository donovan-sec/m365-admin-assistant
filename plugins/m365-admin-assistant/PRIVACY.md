# Privacy policy

M365 Admin Assistant. Last updated December 22, 2026.

**Short version:** the plugin runs on your computer and talks to Microsoft as you. The developer runs no servers, collects no data and never sees your tenant.

## What the plugin reads

Only what the skill you ask for needs, using your own Microsoft 365 account and permissions:

- **People:** names, sign in addresses, account status, licenses, group membership and admin roles
- **Sign ins:** times, IP addresses, locations, apps, device and browser details, results and risk detections
- **MFA:** which methods are registered and when they were added, never the secrets behind them
- **Mail settings:** mailbox forwarding, inbox rules and organization forwarding controls
- **Mail searches:** for `purge-email`, the sender, subject and dates you search for, and how many matches each mailbox has. It doesn't read message bodies.
- **eDiscovery:** who has access, how many cases are visible, and past search actions

It never asks for or stores passwords. You sign in through Microsoft's own sign in window.

## Where it goes

- **Microsoft:** the scripts call Microsoft Graph, Exchange Online and Microsoft Purview through Microsoft's PowerShell modules. Microsoft's privacy terms cover that.
- **Claude:** each script returns a summary to your conversation, and Claude may open the detailed report to back up a finding. Anthropic handles that content under the terms and privacy policy for your Claude plan. Check that your organization allows it before you use the plugin.
- **Lookup services, only if you ask:** Claude may offer to look up an IP address from a sign in report. If you say yes, that address goes to whatever search or lookup service Claude uses. The scripts never do this themselves.
- **Your computer:** detailed CSV reports and action logs are saved in `~/.m365-admin-skills/reports/`. On macOS and Linux only your user account can read them.
- **The developer:** nothing. There's no telemetry, analytics or tracking in the plugin.

## How long it's kept

Reports and logs stay on your computer until you delete them. A `purge-email` search stays in Purview until you remove it there. Conversation content follows your Claude plan's retention settings.

## Your choices

Don't run a skill if you don't want its data read. You can delete any report at any time, and uninstall the plugin whenever you like. Uninstalling doesn't delete saved reports.

## Children

This is a tool for IT administrators and isn't meant for anyone under 18.

## Changes and contact

Changes to this policy are published in this file, and the history is public in the repository. Questions: https://github.com/donovan-sec/m365-admin-assistant/issues. Report security or privacy problems privately at https://github.com/donovan-sec/m365-admin-assistant/security/advisories/new.
