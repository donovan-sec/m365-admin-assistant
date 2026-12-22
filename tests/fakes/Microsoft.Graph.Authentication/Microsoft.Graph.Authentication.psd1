@{
    ModuleVersion     = '2.34.0'
    GUID              = '5b0b3a52-0c53-4b0e-9d0f-6f2f5c1c9a01'
    Description       = 'Test fake. Never contacts Microsoft.'
    RootModule        = 'Microsoft.Graph.Authentication.psm1'
    FunctionsToExport = 'Connect-MgGraph', 'Get-MgContext', 'Invoke-MgGraphRequest'
}
