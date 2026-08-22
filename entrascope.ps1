#Requires -Version 7.0
#Requires -Modules Microsoft.Graph.Authentication

<#
.SYNOPSIS
    EntraScope - a read-only governance and security posture audit of a
    Microsoft Entra ID tenant.

.DESCRIPTION
    This is the entry point. It loads configuration, signs in to Microsoft Graph interactively,
    runs the selected audit modules, and writes the results to the console and to CSV.

    READ-ONLY GUARANTEE
    Every Graph call this tool makes goes through one wrapper function that hard-codes the GET
    verb and exposes no way to express any other. Nothing here creates, modifies or deletes a
    single object in the tenant. There is consequently no -WhatIf parameter: there is no change
    to preview, and the only rollback ever needed is deleting a CSV.

    FAULT ISOLATION
    Each module runs inside its own try/catch. A missing scope, an unlicensed feature or a
    transient Graph failure costs you that one module's findings and nothing else - the run
    continues, the other modules report, and the failure is recorded in the output rather than
    being silently lost.

.PARAMETER ConfigPath
    Explicit path to a config file. When omitted, config.json is used if present, otherwise
    config.example.json.

.PARAMETER Module
    Which audit modules to run. Omit to run all eight. Selecting fewer also requests fewer
    Graph scopes at sign-in.

.PARAMETER TenantId
    Optional tenant to sign in to, for accounts that exist in more than one.

.PARAMETER SkipConsoleOutput
    Suppress the formatted console report. Useful when only the CSVs are wanted.

.PARAMETER SkipCsvExport
    Do not write CSV files. Useful for a quick look without leaving evidence files on disk.

.EXAMPLE
    .\entrascope.ps1

    Runs all eight modules, prints the report and writes both CSVs.

.EXAMPLE
    .\entrascope.ps1 -Module PrivilegedAccess, ConditionalAccess

    Runs only the two named modules, and requests only the three Graph scopes they need.

.EXAMPLE
    .\entrascope.ps1 -SkipCsvExport -Verbose

    Console output only, with per-call diagnostics.
#>
[CmdletBinding()]
param(
    [ValidateScript({
        if (-not (Test-Path -LiteralPath $_ -PathType Leaf)) { throw "Config file not found: $_" }
        $true
    })]
    [string] $ConfigPath,

    [ValidateSet(
        'PrivilegedAccess', 'RoleAssignableGroup', 'AdministrativeUnit', 'GuestLifecycle',
        'WorkloadIdentity', 'ConditionalAccess', 'CustomSecurityAttribute', 'DormantAccount'
    )]
    [string[]] $Module,

    [ValidatePattern('^$|^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$|^[\w.-]+\.[A-Za-z]{2,}$')]
    [string] $TenantId,

    # Sign in with a device code rather than the embedded browser dialog. Use this when Windows'
    # WAM broker routes your work account into the personal-account flow and reports that the
    # account does not exist. See Connect-EntraScopeGraph for the full explanation.
    [switch] $UseDeviceCode,

    # Disable WAM broker sign-in. Use this for a tenant you only access online and are not
    # signed into on this machine. Persists across sessions - see Connect-EntraScopeGraph.
    [switch] $DisableWam,

    [switch] $SkipConsoleOutput,

    [switch] $SkipCsvExport,

    # Do not generate the HTML dashboard.
    [switch] $SkipDashboard,

    # Open the finished dashboard in the default browser. Off by default so a scheduled run
    # never spawns a browser window on somebody's console.
    [switch] $OpenDashboard
)

# Stop on unhandled errors in this script's own logic. Module failures are caught explicitly
# below, so this affects setup problems - a missing module folder, an unreadable config - which
# should stop the run rather than produce a misleading empty report.
$ErrorActionPreference = 'Stop'

# --- Load the module --------------------------------------------------------------------
# -Force reimports if it is already loaded, which matters while developing: without it, edits to
# the .ps1 files under src\ are ignored in an existing session and you debug stale code.
$modulePath = Join-Path -Path $PSScriptRoot -ChildPath 'src\EntraScope.psd1'

try {
    Import-Module -Name $modulePath -Force -ErrorAction Stop
}
catch {
    throw "Could not load the EntraScope module from '$modulePath'. $($_.Exception.Message)"
}

# --- Configuration ----------------------------------------------------------------------
$configParameters = @{}
if ($ConfigPath) { $configParameters['ConfigPath'] = $ConfigPath }

$config = Get-EntraScopeConfig @configParameters
Write-Verbose "Configuration loaded from '$($config.configFileUsed)'."

if (-not $Module) {
    $Module = @(
        'PrivilegedAccess', 'RoleAssignableGroup', 'AdministrativeUnit', 'GuestLifecycle',
        'WorkloadIdentity', 'ConditionalAccess', 'CustomSecurityAttribute', 'DormantAccount'
    )
}

# --- Sign in ------------------------------------------------------------------------------
$connectParameters = @{ Module = $Module }
if ($TenantId)      { $connectParameters['TenantId'] = $TenantId }
if ($UseDeviceCode) { $connectParameters['UseDeviceCode'] = $true }

# The switch OR the config value turns it on. A switch can only ever be present or absent, so
# it can enable this but never disable it - which is the right asymmetry: someone who set
# disableWam in config did so because their machine needs it, and a forgotten flag should not
# silently undo that. To go the other way for one run, edit config.
if ($DisableWam -or $config.disableWam) { $connectParameters['DisableWam'] = $true }

if (-not (Connect-EntraScopeGraph @connectParameters)) {
    throw 'Cannot continue without a Microsoft Graph connection.'
}

# --- Module dispatch table -----------------------------------------------------------------
# A hashtable of script blocks, rather than building a command string and running it. Composing
# a string and calling Invoke-Expression on it would be dynamic code execution: the config values
# in those parameters would become executable code, and a crafted config could run commands.
# Script blocks are compiled at parse time, so the config values below are only ever DATA passed
# as parameters, never anything that can execute.
$moduleRunner = @{
    'PrivilegedAccess' = {
        Get-EntraScopePrivilegedAccess -PrivilegedRoleTemplateId $config.privilegedRoleTemplateId
    }
    'RoleAssignableGroup' = {
        Get-EntraScopeRoleAssignableGroup
    }
    'AdministrativeUnit' = {
        Get-EntraScopeAdministrativeUnit -EmptyAuMemberThreshold $config.emptyAuMemberThreshold
    }
    'GuestLifecycle' = {
        Get-EntraScopeGuestLifecycle -StaleDayThreshold $config.guestStaleDayThreshold `
                                      -PendingAcceptanceDayThreshold $config.guestPendingAcceptanceDayThreshold
    }
    'WorkloadIdentity' = {
        Get-EntraScopeWorkloadIdentity -HighRiskScopePattern $config.highRiskScopePattern `
                                        -CredentialExpiryWarningDay $config.credentialExpiryWarningDay
    }
    'ConditionalAccess' = {
        Get-EntraScopeConditionalAccess
    }
    'CustomSecurityAttribute' = {
        Get-EntraScopeCustomSecurityAttribute
    }
    'DormantAccount' = {
        Get-EntraScopeDormantAccount -DormantDayThreshold $config.dormantDayThreshold `
                                      -PrivilegedDormantDayThreshold $config.privilegedDormantDayThreshold `
                                      -PrivilegedRoleTemplateId $config.privilegedRoleTemplateId
    }
}

# --- Run ------------------------------------------------------------------------------------
$allFindings  = [System.Collections.Generic.List[object]]::new()
$failedModules = [System.Collections.Generic.List[string]]::new()
$runTimestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$startTime    = Get-Date

foreach ($moduleName in $Module) {

    Write-Host "Running module: $moduleName ..." -ForegroundColor Cyan

    try {
        # & invokes the script block. The results are collected rather than streamed so that the
        # console report can be grouped and ordered as a whole.
        $moduleFindings = & $moduleRunner[$moduleName]

        foreach ($finding in @($moduleFindings)) {
            if ($finding) { $allFindings.Add($finding) }
        }

        Write-Host "  $moduleName complete - $(@($moduleFindings).Count) finding(s)." -ForegroundColor DarkGray
    }
    catch {
        # This is the fault isolation boundary. The failure is reported, recorded as a finding so
        # it survives into the CSV, and the loop moves on to the next module.
        $failedModules.Add($moduleName)
        Write-Warning "Module '$moduleName' failed and was skipped: $($_.Exception.Message)"

        $allFindings.Add(
            [pscustomobject]@{
                Category    = $moduleName
                Severity    = 'Warning'
                ObjectName  = "$moduleName module"
                ObjectType  = 'Module'
                Finding     = 'Module failed to complete and was skipped'
                Detail      = $_.Exception.Message
                ObjectId    = ''
                DetectedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            }
        )
    }
}

# --- Output ------------------------------------------------------------------------------------
if (-not $SkipConsoleOutput) {
    Show-EntraScopeReport -Finding $allFindings.ToArray()
}

if (-not $SkipCsvExport) {
    Export-EntraScopeReport -Finding $allFindings.ToArray() `
                             -OutputPath $config.outputPath `
                             -RunTimestamp $runTimestamp | Out-Null
}

if (-not $SkipDashboard) {
    # The tenant's domain is taken from the signed-in account rather than queried, so the
    # dashboard needs no extra Graph call and no extra scope to label itself.
    $graphContext = Get-MgContext
    $tenantName   = if ($graphContext -and $graphContext.Account) { ($graphContext.Account -split '@')[-1] } else { '' }

    # Same OR as DisableWam above: the switch turns it on for a one-off, config turns it on
    # permanently. -OpenDashboard:$false on the command line cannot override a config that
    # asked for it, which is deliberate - config is the operator's standing preference.
    $shouldOpen = $OpenDashboard -or $config.openDashboard

    Export-EntraScopeDashboard -Finding $allFindings.ToArray() `
                               -OutputPath $config.outputPath `
                               -RunTimestamp $runTimestamp `
                               -TenantName $tenantName `
                               -ModuleRun $Module `
                               -ModuleFailed $failedModules.ToArray() `
                               -OpenDashboard:$shouldOpen | Out-Null
}

$duration = (Get-Date) - $startTime
Write-Host ("Run completed in {0:mm}m {0:ss}s. {1} of {2} module(s) succeeded." -f `
            $duration, ($Module.Count - $failedModules.Count), $Module.Count) -ForegroundColor Cyan

if ($failedModules.Count -gt 0) {
    Write-Warning "Skipped module(s): $($failedModules -join ', '). Check the warnings above for the cause."
}
