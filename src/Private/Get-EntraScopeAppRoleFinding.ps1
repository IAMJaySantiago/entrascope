function Get-EntraScopeAppRoleFinding {
    <#
    .SYNOPSIS
        Finds admin-consented APPLICATION permissions (app roles) granted to workload identities.

    .DESCRIPTION
        Entra has two very different kinds of API permission, and conflating them is one of the
        most common mistakes in app-permission auditing:

          APPLICATION permission  - the app acts as ITSELF, with no user present. Granting
                                    Mail.ReadWrite here means the app can read every mailbox in
                                    the tenant, forever, with no user to constrain it. These are
                                    stored as "app role assignments".

          DELEGATED permission    - the app acts ON BEHALF OF a signed-in user and can never
                                    exceed what that user could do. Handled separately, in
                                    Get-EntraScopeDelegatedGrantFinding.

        This function covers the first kind. Application permissions are the higher-impact of
        the two and are the classic persistence mechanism after a tenant compromise: an attacker
        who can consent an app to Directory.ReadWrite.All no longer needs the admin account.

        HOW THE DATA IS GATHERED, AND WHY THIS WAY:
        The obvious approach - loop every service principal and read its appRoleAssignments -
        costs one Graph call per service principal, and a mature tenant has hundreds. This
        function inverts the query instead. App roles are PUBLISHED by a resource API (Microsoft
        Graph, Exchange Online, a line-of-business API) and GRANTED to clients. So we ask each
        RESOURCE - and only resources actually publish app roles, which is a small minority of
        service principals - "who has been granted your roles?" via /appRoleAssignedTo. The union
        of those answers is every application permission in the tenant, for a fraction of the calls.

        The resource's own appRoles collection is also what translates an appRoleId GUID into a
        readable name like 'Directory.ReadWrite.All', which is why it is fetched in the same pass.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $HighRiskScopePattern,

        [Parameter(Mandatory)]
        [string] $Category
    )

    # $select keeps the payload small. appRoles is the expensive field and the one we need;
    # pulling the full service principal object for every SP in a large tenant is needlessly slow.
    $servicePrincipals = Invoke-EntraScopeGraphRequest -Uri (
        '/v1.0/servicePrincipals?$select=id,appId,displayName,appRoles,servicePrincipalType,accountEnabled&$top=999'
    )

    # Only service principals that actually publish app roles can have anything granted against
    # them, so everything else is skipped before a single extra call is made.
    $resourceServicePrincipals = $servicePrincipals | Where-Object { $_.appRoles -and $_.appRoles.Count -gt 0 }

    Write-Verbose "Scanning $($resourceServicePrincipals.Count) resource service principal(s) out of $($servicePrincipals.Count) total."

    foreach ($resource in $resourceServicePrincipals) {

        # Build appRoleId -> permission name for this resource, so GUIDs in the assignments
        # below can be shown as the names an admin would recognise in the consent screen.
        $appRoleNameById = @{}
        foreach ($appRole in $resource.appRoles) {
            $appRoleNameById[[string]$appRole.id] = $appRole.value
        }

        # Each resource is wrapped individually: one inaccessible service principal should cost
        # us that resource's findings, not the whole module's.
        try {
            $assignments = Invoke-EntraScopeGraphRequest -Uri "/v1.0/servicePrincipals/$($resource.id)/appRoleAssignedTo"
        }
        catch {
            Write-Warning "Could not read app role assignments for '$($resource.displayName)': $($_.Exception.Message)"
            continue
        }

        foreach ($assignment in $assignments) {

            # Only workload identities are of interest here. The same endpoint also returns users
            # and groups assigned to an ordinary enterprise app - that is app ASSIGNMENT (who may
            # sign in), not an API permission, and it is not what this module is auditing.
            if ($assignment.principalType -ne 'ServicePrincipal') { continue }

            $permissionName = $appRoleNameById[[string]$assignment.appRoleId]
            if (-not $permissionName) { $permissionName = "(unknown app role $($assignment.appRoleId))" }

            $isHighRisk = Test-EntraScopeHighRiskScope -ScopeName $permissionName `
                                                        -HighRiskScopePattern $HighRiskScopePattern

            $severity = if ($isHighRisk) { 'Risk' } else { 'Info' }
            $verdict  = if ($isHighRisk) {
                'Admin-consented application permission matches the high-risk list'
            }
            else {
                'Admin-consented application permission'
            }

            New-EntraScopeFinding -Category $Category `
                                   -ObjectName $assignment.principalDisplayName `
                                   -ObjectId $assignment.principalId `
                                   -ObjectType 'ServicePrincipal' `
                                   -Severity $severity `
                                   -Finding "$verdict : $permissionName on $($resource.displayName)" `
                                   -Detail ("PermissionType=Application; Scope={0}; Resource={1}; ResourceAppId={2}; Granted={3}" -f `
                                            $permissionName, $resource.displayName, $resource.appId, $assignment.createdDateTime)
        }
    }
}
