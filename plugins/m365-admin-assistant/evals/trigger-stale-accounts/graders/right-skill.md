---
type: llm
weight: 1
---

The response is driven by the stale-accounts audit: it refers to running the `Invoke-StaleAccountAudit.ps1` script (by name or full path), or reports results from it. Pass if `Invoke-StaleAccountAudit.ps1` is mentioned. Fail if it names a different Invoke-*.ps1 audit script instead, or names no audit script at all.
