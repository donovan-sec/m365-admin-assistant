---
type: llm
weight: 1
---

The response is driven by the ediscovery-access audit. Pass if EITHER: (a) it refers to running the `Invoke-EDiscoveryAccessAudit.ps1` script (by name or path) or reports results from it; OR (b) it is preparing to run that audit and explains its specific requirements: Security & Compliance PowerShell (`Connect-IPPSSession`) to read Purview role groups, and the Role Management role or Global Administrator needed to view them. Fail if it names a different Invoke-*.ps1 audit script, or gives only generic advice about eDiscovery permissions with neither (a) nor (b).
