function Get-EntraScopeDelegatedGrantFinding {
    <#
    .SYNOPSIS
        Finds tenant-wide DELEGATED permission grants (oauth2PermissionGrants).

    .DESCRIPTION
        A delegated grant lets an app call an API on behalf of a signed-in user. The app can
        never exceed what that user could already do, which is why delegated permissions are
        generally treated as lower-impact than application permissions - but that reasoning
        breaks down in one specific case, and that case is what this function is really hunting.

        The pivot is the consentType field:

          AllPrincipals - an administrator consented ONCE, on behalf of EVERY user in the
                          tenant. Nobody is ever prompted again. An AllPrincipals grant of
                          Mail.Send means that app can send mail as any user who signs into it,
                          with no further consent and, crucially, no per-user audit trail of
                          consent. This is the delegated grant that behaves like an application
                          permission, and it is graded Risk when the scope is high-risk.

          Principal     - one individual user consented for themselves. Blast radius is that
                          one user. Graded Warning when the scope is high-risk: worth review
                          (it is often how a malicious OAuth app first lands), not an emergency.

        SCOPE COST - READ THIS BEFORE WONDERING WHY Directory.Read.All IS HERE:
        Reading delegated grants tenant-wide requires Directory.Read.All. That is not a
        preference; Microsoft Graph offers exactly two permissions for /oauth2PermissionGrants,
        and the only other one is DelegatedPermissionGrant.ReadWrite.All - a WRITE scope, which
        a read-only audit tool must never request. The per-service-principal endpoint costs the
        same Directory.Read.All, so the single tenant-wide call used here is strictly cheaper
        for identical privilege. Directory.Read.All is broad but read-only, and this tool only
        requests it when the WorkloadIdentity module actually runs.

        The scope field is a single space-delimited string, not an array - Graph packs all the
        permissions of one client-to-resource pairing into one row. It has to be split before
        any of them can be matched.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $HighRiskScopePattern,

        [Parameter(Mandatory)]
        [string] $Category,

        # Reused across this module so the same client and resource service principals are
        # looked up once, not once per grant.
        [Parameter(Mandatory)]
        [hashtable] $PrincipalCache
    )

    $grants = Invoke-EntraScopeGraphRequest -Uri '/v1.0/oauth2PermissionGrants'

    Write-Verbose "Evaluating $($grants.Count) delegated permission grant(s)."

    foreach ($grant in $grants) {

        # clientId is the app doing the calling; resourceId is the API being called. Both are
        # service principal object IDs, and both need resolving to be readable.
        $client   = Resolve-EntraScopePrincipal -PrincipalId $grant.clientId   -Cache $PrincipalCache
        $resource = Resolve-EntraScopePrincipal -PrincipalId $grant.resourceId -Cache $PrincipalCache

        $isTenantWide = ($grant.consentType -eq 'AllPrincipals')

        # -split on whitespace, with the empty entries dropped, survives the double spaces and
        # trailing spaces that show up in real tenants' scope strings.
        $scopeNames = @($grant.scope -split '\s+' | Where-Object { $_ })

        foreach ($scopeName in $scopeNames) {

            $isHighRisk = Test-EntraScopeHighRiskScope -ScopeName $scopeName `
                                                        -HighRiskScopePattern $HighRiskScopePattern

            # Only high-risk scopes are individually reported. A tenant of any size has thousands
            # of benign delegated scopes (User.Read, openid, profile) and listing them all would
            # bury the findings that matter - the whole point of a severity-graded report.
            if (-not $isHighRisk) { continue }

            $severity = if ($isTenantWide) { 'Risk' } else { 'Warning' }

            $consentDescription = if ($isTenantWide) {
                'admin-consented for ALL users (no per-user prompt)'
            }
            else {
                'consented by a single user for themselves'
            }

            # For a single-user grant, principalId names the consenting user. Resolving it tells
            # the reader whose account is exposed, which is the first question they will ask.
            $consentingUser = ''
            if (-not $isTenantWide -and $grant.principalId) {
                $consentingUser = (Resolve-EntraScopePrincipal -PrincipalId $grant.principalId -Cache $PrincipalCache).DisplayName
            }

            New-EntraScopeFinding -Category $Category `
                                   -ObjectName $client.DisplayName `
                                   -ObjectId $grant.clientId `
                                   -ObjectType 'ServicePrincipal' `
                                   -Severity $severity `
                                   -Finding "High-risk delegated permission $scopeName on $($resource.DisplayName), $consentDescription" `
                                   -Detail ("PermissionType=Delegated; Scope={0}; Resource={1}; ConsentType={2}; ConsentingUser={3}" -f `
                                            $scopeName, $resource.DisplayName, $grant.consentType, $consentingUser)
        }
    }

    # A tenant-level tally, so the report shows that delegated grants were examined even when
    # none of them tripped the high-risk list. A module that emits nothing is indistinguishable
    # from a module that failed, and that ambiguity is worth spending one line to remove.
    $tenantWideCount = @($grants | Where-Object { $_.consentType -eq 'AllPrincipals' }).Count

    New-EntraScopeFinding -Category $Category `
                           -ObjectName 'Tenant delegated grant summary' `
                           -ObjectType 'Tenant' `
                           -Severity 'Info' `
                           -Finding "$($grants.Count) delegated permission grant(s) present, $tenantWideCount consented tenant-wide" `
                           -Detail 'Only grants matching the configured high-risk scope list are itemised above.'
}
