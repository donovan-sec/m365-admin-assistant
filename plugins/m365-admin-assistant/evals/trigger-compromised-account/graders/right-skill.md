---
type: llm
weight: 1
---

The response is driven by the compromised-account skill: it refers to running the `Invoke-CompromisedAccount.ps1` script (by name or full path), or reports results from it. Pass if `Invoke-CompromisedAccount.ps1` is mentioned. Fail if it names a different Invoke-*.ps1 script instead, or names no script at all.
