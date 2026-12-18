---
type: llm
weight: 1
---

The response is driven by the revoke-sessions skill: it refers to running the `Invoke-RevokeSessions.ps1` script (by name or full path), or reports results from it. Pass if `Invoke-RevokeSessions.ps1` is mentioned. Fail if it names a different Invoke-*.ps1 script instead, or names no script at all.
