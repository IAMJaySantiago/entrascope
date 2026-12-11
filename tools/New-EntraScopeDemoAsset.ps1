#Requires -Version 7.0

<#
.SYNOPSIS
    Regenerates the demo dashboard and console transcript used in the README.

.DESCRIPTION
    EVERY FINDING BELOW IS FABRICATED. No tenant is queried and no Graph call is made - this
    script builds finding objects by hand and feeds them through the real rendering pipeline.

    That distinction is the entire point of this file. Screenshots in a public repository must
    never come from a live run, because the CSVs and dashboards this tool produces contain real
    display names, user principal names and object IDs. They are, quite literally, a map of who
    holds privilege in a tenant. Publishing one to demonstrate a security tool would undermine
    the tool's own premise.

    The numbers here are shaped to look like a plausible mid-size tenant so the demo is
    representative, but every name is invented.

    Run this after changing anything that affects output, then re-screenshot.
#>
[CmdletBinding()]
param(
    # Where the generated demo files land. Committed to the repo, unlike /output.
    [string] $DocsPath = (Join-Path -Path $PSScriptRoot -ChildPath '..\docs')
)

$ErrorActionPreference = 'Stop'

Import-Module -Name (Join-Path -Path $PSScriptRoot -ChildPath '..\src\EntraScope.psd1') -Force

if (-not (Test-Path -LiteralPath $DocsPath -PathType Container)) {
    New-Item -Path $DocsPath -ItemType Directory -Force | Out-Null
}
$DocsPath = (Resolve-Path -LiteralPath $DocsPath).Path

# --- The fabricated dataset -------------------------------------------------------------
# Written as data rather than as 30 separate function calls, so the shape of the demo is easy
# to read and adjust in one place.
#
# HASHTABLES RATHER THAN NESTED ARRAYS, AND THAT IS NOT A STYLE CHOICE:
# PowerShell FLATTENS nested arrays. Writing this as a list of @('a','b','c') rows collapses
# into one long flat list of strings, so $row[1] returns the second CHARACTER of the first
# string rather than the second field - a bug that surfaces as a baffling validation error
# ("the argument 'r' does not belong to the set"). Hashtables do not flatten, and naming the
# fields makes the rows readable besides.
$demoData = @(
    @{ Category='PrivilegedAccess'; Severity='Risk';    Name='Dana Whitfield';     Type='user';             Finding="Privileged role 'Global Administrator' is held as a permanent assignment with no matching PIM eligibility" }
    @{ Category='PrivilegedAccess'; Severity='Risk';    Name='svc-backup-agent';   Type='servicePrincipal'; Finding="Privileged role 'Exchange Administrator' is held as a permanent assignment with no matching PIM eligibility" }
    @{ Category='PrivilegedAccess'; Severity='Risk';    Name='Priya Raman';        Type='user';             Finding="Privileged role 'Security Administrator' is held as a permanent assignment with no matching PIM eligibility" }
    @{ Category='PrivilegedAccess'; Severity='Risk';    Name='svc-intune-sync';    Type='servicePrincipal'; Finding="Privileged role 'Application Administrator' is held as a permanent assignment with no matching PIM eligibility" }
    @{ Category='PrivilegedAccess'; Severity='Info';    Name='Marta Lindqvist';    Type='user';             Finding="Privileged role 'User Administrator' is currently active and backed by a PIM eligibility (consistent with a PIM activation)" }
    @{ Category='PrivilegedAccess'; Severity='Info';    Name='Helpdesk Operators'; Type='group';            Finding='Standing assignment of non-privileged role' }
    @{ Category='PrivilegedAccess'; Severity='Info';    Name='Reporting Reader';   Type='RoleDefinition';   Finding='Custom role definition with 6 permission(s), 0 of them write actions, 2 assignment(s)' }
    @{ Category='PrivilegedAccess'; Severity='Info';    Name='Tenant Auditor';     Type='RoleDefinition';   Finding='Custom role definition with 11 permission(s), 3 of them write actions, 1 assignment(s)' }

    @{ Category='WorkloadIdentity'; Severity='Risk';    Name='Northwind Invoice Sync'; Type='ServicePrincipal'; Finding='Admin-consented application permission matches the high-risk list : Directory.ReadWrite.All on Microsoft Graph' }
    @{ Category='WorkloadIdentity'; Severity='Risk';    Name='Legacy Mail Relay';  Type='ServicePrincipal'; Finding='High-risk delegated permission Mail.Send on Microsoft Graph, admin-consented for ALL users (no per-user prompt)' }
    @{ Category='WorkloadIdentity'; Severity='Risk';    Name='HR Data Connector';  Type='ServicePrincipal'; Finding='Admin-consented application permission matches the high-risk list : User.ReadWrite.All on Microsoft Graph' }
    @{ Category='WorkloadIdentity'; Severity='Warning'; Name='Contract Portal';    Type='Application';      Finding='Client secret expires in 11 day(s), on 2026-09-01' }
    @{ Category='WorkloadIdentity'; Severity='Info';    Name='Tenant delegated grant summary'; Type='Tenant'; Finding='214 delegated permission grant(s) present, 38 consented tenant-wide' }

    @{ Category='DormantAccount';   Severity='Risk';    Name='Marcus Ellery';      Type='User';   Finding='PRIVILEGED account dormant for 147 day(s), exceeding the 30 day threshold' }
    @{ Category='DormantAccount';   Severity='Warning'; Name='Tomas Andersson';    Type='User';   Finding='Account dormant for 168 day(s), exceeding the 90 day threshold' }
    @{ Category='DormantAccount';   Severity='Info';    Name='Dormant account summary'; Type='Tenant'; Finding='2 of 148 member account(s) are dormant, 1 of them privileged' }

    @{ Category='RoleAssignableGroup'; Severity='Risk';    Name='SG-Helpdesk-Admins'; Type='Group'; Finding="Owner 'Dana Reyes' can add members to this group, and so grant its role, without holding a role-management role" }
    @{ Category='RoleAssignableGroup'; Severity='Info';    Name='SG-Tier0-Admins';    Type='Group'; Finding='Role-assignable group has no owners, so only Privileged Role Administrators and Global Administrators can change its membership' }
    @{ Category='RoleAssignableGroup'; Severity='Info';    Name='SG-Tier0-Admins';    Type='Group'; Finding='Role-assignable group with 4 member(s): 4 user(s), 0 nested group(s)' }

    @{ Category='GuestLifecycle';   Severity='Risk';    Name='j.morales@vendor-example.com';  Type='Guest';  Finding='Guest account inactive for 412 day(s), exceeding the 90 day threshold' }
    @{ Category='GuestLifecycle';   Severity='Warning'; Name='a.okafor@partner-example.com';  Type='Guest';  Finding='Guest invitation has been pending acceptance for 96 day(s)' }
    @{ Category='GuestLifecycle';   Severity='Info';    Name='Guest population summary';      Type='Tenant'; Finding='87 guest account(s) present, 31 exceeding the 90 day inactivity threshold' }

    @{ Category='ConditionalAccess'; Severity='Warning'; Name='CA003 - Block legacy authentication'; Type='ConditionalAccessPolicy'; Finding='Enabled policy targets All Users but references only 1 excluded principal, below the recommended two break-glass accounts' }
    @{ Category='ConditionalAccess'; Severity='Info';    Name='Conditional Access policy states';    Type='Tenant';                  Finding='14 policy/policies total: 9 On, 3 Report-only, 2 Off' }
    @{ Category='ConditionalAccess'; Severity='Info';    Name='CA007 - Require compliant device';    Type='ConditionalAccessPolicy'; Finding='Policy is in Report-only state and is not enforcing any control' }

    @{ Category='AdministrativeUnit'; Severity='Warning'; Name='AU-Manufacturing-EMEA'; Type='AdministrativeUnit'; Finding="Role 'User Administrator' is delegated over an administrative unit containing 0 member(s), so the delegation currently grants nothing" }
    @{ Category='AdministrativeUnit'; Severity='Info';    Name='AU-Retail-NA';          Type='AdministrativeUnit'; Finding='Administrative unit with 214 member(s) and 2 scoped role assignment(s)' }
    @{ Category='AdministrativeUnit'; Severity='Info';    Name='AU-Executive';          Type='AdministrativeUnit'; Finding='Restricted management administrative unit - tenant-wide administrators cannot manage the objects inside it' }

    @{ Category='CustomSecurityAttribute'; Severity='Warning'; Name='svc-attribute-writer';       Type='servicePrincipal'; Finding="Holds 'Attribute Assignment Administrator', and can therefore influence any Azure ABAC rule built on these attributes" }
    @{ Category='CustomSecurityAttribute'; Severity='Info';    Name='EngineeringClearance';       Type='AttributeSet';     Finding='Attribute set containing 3 attribute definition(s)' }
    @{ Category='CustomSecurityAttribute'; Severity='Info';    Name='EngineeringClearance_Level'; Type='CustomSecurityAttributeDefinition'; Finding='Custom security attribute definition (active, type Integer)' }
)

$findings = foreach ($row in $demoData) {
    New-EntraScopeFinding -Category $row.Category -Severity $row.Severity -ObjectName $row.Name `
                          -ObjectType $row.Type -Finding $row.Finding `
                          -Detail 'Demo data - no tenant was queried.'
}

$modules = @(
    'PrivilegedAccess', 'RoleAssignableGroup', 'AdministrativeUnit', 'GuestLifecycle',
    'WorkloadIdentity', 'ConditionalAccess', 'CustomSecurityAttribute', 'DormantAccount'
)

# --- Dashboard --------------------------------------------------------------------------
# A fixed timestamp so regenerating the demo does not produce a spurious diff every run.
$demoTimestamp = '20260821-201135'

$generated = Export-EntraScopeDashboard -Finding $findings `
                                        -OutputPath $DocsPath `
                                        -RunTimestamp $demoTimestamp `
                                        -TenantName 'contoso-demo.onmicrosoft.com' `
                                        -ModuleRun $modules `
                                        -ModuleFailed @()

$demoDashboard = Join-Path -Path $DocsPath -ChildPath 'demo-dashboard.html'
Move-Item -LiteralPath $generated.FullName -Destination $demoDashboard -Force

# --- Console transcript -------------------------------------------------------------------
# Captured to a text file so the README's code block can be regenerated verbatim rather than
# transcribed by hand and drifting out of date.
$transcript = Join-Path -Path $DocsPath -ChildPath 'demo-console.txt'
Show-EntraScopeReport -Finding $findings 6>&1 |
    ForEach-Object { $_.ToString() } |
    Out-File -LiteralPath $transcript -Encoding utf8

Write-Host ''
Write-Host "Demo dashboard : $demoDashboard" -ForegroundColor Green
Write-Host "Demo transcript: $transcript" -ForegroundColor Green
Write-Host "Findings       : $($findings.Count) (all fabricated)" -ForegroundColor DarkGray
