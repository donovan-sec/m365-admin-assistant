# Privacy policy

M365 Admin Assistant, including this pilot build. Last updated December 31, 2026.

**Short version:** the plugin runs on your computer and talks to Microsoft as you. The developer runs no servers, gets no data from the plugin and never sees your tenant.

## What the plugin reads

Only what the skill you ask for needs, using your own Microsoft 365 account and permissions:

- **Your session:** your tenant ID and the account you signed in with
- **People:** names, sign in addresses, account status, account creation and last password change dates, licenses, group membership and admin roles
- **Sign ins:** times, IP addresses, locations, apps, device and browser details, results and risk detections
- **MFA:** which methods are registered, when they were added, and their labels, which can be a phone number, a personal email address or a device name. Never the secrets behind them.
- **Mail settings:** mailbox addresses and aliases, mailbox forwarding, inbox rules (names, conditions that hide mail and forwarding addresses), organization forwarding controls and, for `block-sender`, your domains and blocked or allowed senders
- **Mail searches:** for `purge-email`, the sender, subject and dates you search for, and how many matches each mailbox has and their total size. The scripts don't read message bodies.
- **eDiscovery:** who has access, how many cases are visible, and past search actions such as exports and purges, with who ran them, when, and their status

It never asks for or stores passwords. You sign in through Microsoft's own sign in window.

## Where it goes

- **Microsoft:** the scripts call Microsoft Graph, Exchange Online and Microsoft Purview through Microsoft's PowerShell modules. Microsoft's privacy terms cover that.
- **Claude:** each script returns a summary, and any error message, to your conversation. Claude can also open the detailed reports, for example to back up a finding or name the mailboxes a phishing email reached. Any of the data listed above can reach Claude that way. Anthropic handles that content under the terms and privacy policy for your Claude plan. Check that your organization allows it before you use the plugin.
- **Lookup services, only if you ask:** Claude may offer to look up an IP address from a sign in report. If you say yes, that address goes to whatever search or lookup service Claude uses. The scripts never do this themselves.
- **Your computer, code:** this pilot ships its PowerShell as text. Claude saves it to `~/.m365-admin-skills/code/` and checks its hash before running it. The saved scripts hold no tenant data.
- **Your computer:** detailed CSV reports are saved in `~/.m365-admin-skills/reports/`, or in a folder you choose. Skills that change your tenant also save an action log: who ran it, when, what was done to which account, sender or search, the result, the search query for a purge, and any error text. On macOS and Linux only your user account can read the default folder. On Windows it has your user profile's permissions, and a folder you choose keeps its own.
- **Your Microsoft 365 tenant:** each `block-sender` entry gets a note with the admin account that added it and the reason you gave. Each `purge-email` preview leaves a content search in Purview.
- **The developer:** the plugin sends the developer no data. It has no telemetry, analytics or tracking. Anything you post in a GitHub issue is public.

## How long it's kept

Reports and logs stay on your computer until you delete them. A `purge-email` search stays in Purview until you remove it there. Conversation content follows your Claude plan's retention settings.

## Your choices

Don't run a skill if you don't want its data read. You can delete any report at any time, and uninstall the plugin whenever you like. Uninstalling doesn't delete saved reports.

## Children

This is a tool for IT administrators and isn't meant for anyone under 18.

## Changes and contact

Changes to this policy are published in this file, and the history is public in the repository. Questions: https://github.com/donovan-sec/m365-admin-assistant/issues. Report security or privacy problems privately at https://github.com/donovan-sec/m365-admin-assistant/security/advisories/new.
