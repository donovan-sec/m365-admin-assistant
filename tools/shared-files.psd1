# Files copied into skills so every skill folder works on its own.
# Paths are relative to the repo root. tools/Sync-SharedLib.ps1 writes the copies and
# tests/SharedLib.Tests.ps1 fails if any copy differs from its source. Edit the source, then sync.
@{
    # Copied into scripts/ of every skill that has a scripts folder
    AllSkills = @(
        'lib/M365Admin.Common.ps1'
    )

    # Extra files for one skill, keyed by skill folder name
    PerSkill  = @{
        # Judges forwarding and inbox rules exactly the way the mail-forwarding skill does
        'compromised-account' = @(
            'plugins/m365-admin-assistant/skills/mail-forwarding/scripts/MailForwarding.Helpers.ps1'
        )
    }
}
