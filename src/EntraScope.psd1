@{
    RootModule        = 'EntraScope.psm1'
    ModuleVersion     = '1.0.0'
    GUID              = 'ab0ca53d-7b3c-4fdc-b6c2-51e519273f8d'
    Author            = 'EntraScope'
    Description       = 'Read-only Microsoft Entra ID governance and security posture audit. Interactive delegated Graph auth only; issues GET requests exclusively.'

    # PowerShell 7 is required: the config loader uses ConvertFrom-Json -AsHashtable,
    # and the console renderer uses $PSStyle, neither of which exist in 5.1.
    PowerShellVersion = '7.0'

    # The only dependency. Microsoft.Graph.Authentication supplies Connect-MgGraph and
    # Invoke-MgGraphRequest, which is all this tool needs - we deliberately do not take a
    # dependency on the hundreds of generated Microsoft.Graph.* cmdlet modules, because
    # every call here goes through one hand-rolled request wrapper instead.
    RequiredModules   = @(
        @{ ModuleName = 'Microsoft.Graph.Authentication'; ModuleVersion = '2.0.0' }
    )

    FunctionsToExport = @(
        'Connect-EntraScopeGraph',
        'Get-EntraScopePrivilegedAccess',
        'Get-EntraScopeRoleAssignableGroup',
        'Get-EntraScopeAdministrativeUnit',
        'Get-EntraScopeGuestLifecycle',
        'Get-EntraScopeWorkloadIdentity',
        'Get-EntraScopeConditionalAccess',
        'Get-EntraScopeCustomSecurityAttribute',
        'Get-EntraScopeDormantAccount',
        'Get-EntraScopeConfig',
        'Show-EntraScopeReport',
        'Export-EntraScopeReport',
        'Export-EntraScopeDashboard'
    )
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()

    PrivateData = @{
        PSData = @{
            Tags       = @('Entra', 'EntraID', 'Graph', 'IAM', 'Security', 'Audit', 'ReadOnly')
            ProjectUri = 'https://github.com/'
        }
    }
}
