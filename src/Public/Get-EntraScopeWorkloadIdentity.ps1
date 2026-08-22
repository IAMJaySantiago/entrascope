function Get-EntraScopeWorkloadIdentity {
    <#
    .SYNOPSIS
        Module 5 - Workload identity and app permission risk. Reports admin-consented application
        permissions, tenant-wide delegated grants, and expiring app credentials.

    .DESCRIPTION
        WHY WORKLOAD IDENTITIES DESERVE THEIR OWN MODULE:
        A workload identity is an application or service principal - an account for software
        rather than a person. They now outnumber human accounts in most tenants, and they are
        systematically less well governed: no manager, no joiner-mover-leaver process, no MFA, no
        access review, and frequently no identifiable owner. An app holding
        Directory.ReadWrite.All is functionally a Global Administrator that nobody offboards.

        This module runs three separate checks, each in its own helper so that a failure in one
        does not cost the findings of the other two:

          Get-EntraScopeAppRoleFinding          - APPLICATION permissions (app acts as itself)
          Get-EntraScopeDelegatedGrantFinding   - DELEGATED permissions (app acts as a user)
          Get-EntraScopeAppCredentialFinding    - secrets and certificates nearing expiry

        The application/delegated distinction is the one that matters most and is the one most
        often conflated; each helper's own documentation explains its half.

        SCOPE COST:
        This is the only module that requests Directory.Read.All, and only because tenant-wide
        delegated grants cannot be read with anything narrower that is also read-only. See
        Get-EntraScopeDelegatedGrantFinding for the full reasoning.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        # Wildcard patterns such as '*.ReadWrite.All'. Matched client-side with -like against
        # data already retrieved, so these never reach a server-side query.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string[]] $HighRiskScopePattern,

        [ValidateRange(1, 3650)]
        [int] $CredentialExpiryWarningDay = 30
    )

    $category = 'WorkloadIdentity'

    # One cache shared across all three checks, so a service principal that appears as a client
    # in one grant and a resource in another is resolved once for the whole module.
    $principalCache = @{}

    # Each check is wrapped independently. The module-level contract is "keep going" - the same
    # principle the orchestrator applies to modules, applied here to the checks within a module,
    # because this module makes far more Graph calls than any other and so has the most ways to
    # partially fail.
    try {
        Get-EntraScopeAppRoleFinding -HighRiskScopePattern $HighRiskScopePattern -Category $category
    }
    catch {
        Write-Warning "Application permission check failed: $($_.Exception.Message)"

        New-EntraScopeFinding -Category $category `
                               -ObjectName 'Application permission check' `
                               -ObjectType 'Tenant' `
                               -Severity 'Warning' `
                               -Finding 'Admin-consented application permissions could not be enumerated' `
                               -Detail "Underlying error: $($_.Exception.Message)"
    }

    try {
        Get-EntraScopeDelegatedGrantFinding -HighRiskScopePattern $HighRiskScopePattern `
                                             -Category $category `
                                             -PrincipalCache $principalCache
    }
    catch {
        Write-Warning "Delegated permission grant check failed: $($_.Exception.Message)"

        New-EntraScopeFinding -Category $category `
                               -ObjectName 'Delegated permission grant check' `
                               -ObjectType 'Tenant' `
                               -Severity 'Warning' `
                               -Finding 'Tenant-wide delegated permission grants could not be enumerated' `
                               -Detail "This check requires Directory.Read.All. Underlying error: $($_.Exception.Message)"
    }

    try {
        Get-EntraScopeAppCredentialFinding -CredentialExpiryWarningDay $CredentialExpiryWarningDay -Category $category
    }
    catch {
        Write-Warning "Application credential check failed: $($_.Exception.Message)"

        New-EntraScopeFinding -Category $category `
                               -ObjectName 'Application credential check' `
                               -ObjectType 'Tenant' `
                               -Severity 'Warning' `
                               -Finding 'Application secrets and certificates could not be enumerated' `
                               -Detail "Underlying error: $($_.Exception.Message)"
    }
}
