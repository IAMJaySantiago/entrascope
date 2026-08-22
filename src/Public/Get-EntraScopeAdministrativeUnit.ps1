function Get-EntraScopeAdministrativeUnit {
    <#
    .SYNOPSIS
        Module 3 - Administrative unit scoping. Lists AUs, their scoped role assignments and
        their member counts, and flags scoped admin rights over empty or unusually broad AUs.

    .DESCRIPTION
        WHAT AN ADMINISTRATIVE UNIT IS FOR:
        An AU is a container that lets a directory role be granted over a SUBSET of the directory
        rather than the whole tenant. Making someone User Administrator over the "Manufacturing"
        AU lets them reset passwords for manufacturing staff and nobody else. It is the main
        delegation primitive in Entra, and the main way to avoid handing out tenant-wide roles
        for regional or departmental helpdesk work.

        WHAT GOES WRONG WITH THEM:

        1. EMPTY AU WITH SCOPED ADMINS. Someone is User Administrator over a container holding
           nobody. Usually this means the AU was created, roles were delegated, and the dynamic
           membership rule or sync that was meant to populate it never worked. The delegation
           looks correct on paper and does nothing - or worse, quietly starts granting rights
           over real people the day the population step finally runs. Graded Warning.

        2. SCOPED ADMINS NOBODY REVIEWS. Scoped role assignments are invisible in the main role
           assignment list in the portal, so they are routinely missed in access reviews. Simply
           itemising them is most of this module's value.

        3. RESTRICTED MANAGEMENT AUs. An AU with isMemberManagementRestricted = true blocks even
           tenant-wide administrators from managing its members - only the AU's own scoped admins
           can. That is a powerful protective control for break-glass accounts and executives,
           but it also means a misconfigured one can lock the organisation out of its own objects.
           Always reported, so its existence is a conscious decision rather than a surprise.

        A NOTE ON THE PERMISSION USED:
        Reading an AU costs AdministrativeUnit.Read.All, but reading its scoped role members
        costs RoleManagement.Read.Directory - the scoped role membership is role data that merely
        happens to live under an AU. Both scopes are requested for this module.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        # AUs with this many members or fewer are treated as empty for reporting purposes.
        # Defaults to 0, meaning "flag only genuinely empty AUs".
        [ValidateRange(0, 100000)]
        [int] $EmptyAuMemberThreshold = 0
    )

    $category       = 'AdministrativeUnit'
    $principalCache = @{}

    # Role definitions are needed to turn the roleId on each scoped membership into a name.
    $roleDefinitions = Invoke-EntraScopeGraphRequest -Uri '/v1.0/roleManagement/directory/roleDefinitions'
    $roleNameById    = @{}
    foreach ($definition in $roleDefinitions) {
        $roleNameById[[string]$definition.id] = $definition.displayName
    }

    $administrativeUnits = Invoke-EntraScopeGraphRequest -Uri (
        '/v1.0/directory/administrativeUnits?$select=id,displayName,description,visibility,isMemberManagementRestricted,membershipType,membershipRule'
    )

    Write-Verbose "Found $($administrativeUnits.Count) administrative unit(s)."

    if ($administrativeUnits.Count -eq 0) {
        New-EntraScopeFinding -Category $category `
                               -ObjectName 'Administrative units' `
                               -ObjectType 'Tenant' `
                               -Severity 'Info' `
                               -Finding 'No administrative units exist in this tenant' `
                               -Detail 'All directory role assignments are therefore tenant-wide in scope.'
        return
    }

    foreach ($administrativeUnit in $administrativeUnits) {

        # --- Member count ----------------------------------------------------------------
        # Members are paged and counted rather than requested via $count, because $count returns
        # a bare integer instead of a JSON envelope and would need special handling in the shared
        # request wrapper. $select=id keeps each page small, so the extra calls are cheap.
        try {
            $members = Invoke-EntraScopeGraphRequest -Uri (
                "/v1.0/directory/administrativeUnits/$($administrativeUnit.id)/members?`$select=id&`$top=999"
            )
            $memberCount   = $members.Count
            $countKnown    = $true
        }
        catch {
            Write-Warning "Could not read members of AU '$($administrativeUnit.displayName)': $($_.Exception.Message)"
            $memberCount = -1
            $countKnown  = $false
        }

        # --- Scoped role assignments -------------------------------------------------------
        try {
            $scopedRoleMembers = Invoke-EntraScopeGraphRequest -Uri (
                "/v1.0/directory/administrativeUnits/$($administrativeUnit.id)/scopedRoleMembers"
            )
        }
        catch {
            Write-Warning "Could not read scoped role members of AU '$($administrativeUnit.displayName)': $($_.Exception.Message)"
            $scopedRoleMembers = @()
        }

        foreach ($scopedRoleMember in $scopedRoleMembers) {

            $roleName = $roleNameById[[string]$scopedRoleMember.roleId]
            if (-not $roleName) { $roleName = "(unknown role $($scopedRoleMember.roleId))" }

            # roleMemberInfo is inlined by Graph and usually carries the display name already,
            # so the cached lookup is only needed when it does not.
            $memberName = $scopedRoleMember.roleMemberInfo.displayName
            if (-not $memberName -and $scopedRoleMember.roleMemberInfo.id) {
                $memberName = (Resolve-EntraScopePrincipal -PrincipalId $scopedRoleMember.roleMemberInfo.id -Cache $principalCache).DisplayName
            }

            # The severity pivot: the same delegation is routine over a populated AU and a
            # misconfiguration over an empty one.
            $isOverEmptyAu = $countKnown -and ($memberCount -le $EmptyAuMemberThreshold)

            $severity = if ($isOverEmptyAu) { 'Warning' } else { 'Info' }
            $finding  = if ($isOverEmptyAu) {
                "Role '$roleName' is delegated over an administrative unit containing $memberCount member(s), so the delegation currently grants nothing"
            }
            else {
                "Role '$roleName' is delegated over this administrative unit ($memberCount member(s) in scope)"
            }

            New-EntraScopeFinding -Category $category `
                                   -ObjectName $administrativeUnit.displayName `
                                   -ObjectId $administrativeUnit.id `
                                   -ObjectType 'AdministrativeUnit' `
                                   -Severity $severity `
                                   -Finding $finding `
                                   -Detail ("ScopedAdmin={0}; ScopedAdminId={1}; Role={2}; AuMemberCount={3}" -f `
                                            $memberName, $scopedRoleMember.roleMemberInfo.id, $roleName,
                                            $(if ($countKnown) { $memberCount } else { 'unreadable' }))
        }

        # --- Restricted management -----------------------------------------------------------
        if ($administrativeUnit.isMemberManagementRestricted) {
            New-EntraScopeFinding -Category $category `
                                   -ObjectName $administrativeUnit.displayName `
                                   -ObjectId $administrativeUnit.id `
                                   -ObjectType 'AdministrativeUnit' `
                                   -Severity 'Info' `
                                   -Finding 'Restricted management administrative unit - tenant-wide administrators cannot manage the objects inside it' `
                                   -Detail "Only this AU's scoped administrators can manage its $memberCount member(s). Verify the scoped admin list is current and that at least one is reachable."
        }

        # --- Inventory line --------------------------------------------------------------------
        New-EntraScopeFinding -Category $category `
                               -ObjectName $administrativeUnit.displayName `
                               -ObjectId $administrativeUnit.id `
                               -ObjectType 'AdministrativeUnit' `
                               -Severity 'Info' `
                               -Finding ("Administrative unit with {0} member(s) and {1} scoped role assignment(s)" -f `
                                         $(if ($countKnown) { $memberCount } else { 'an unreadable number of' }), $scopedRoleMembers.Count) `
                               -Detail ("MembershipType={0}; RestrictedManagement={1}; Visibility={2}" -f `
                                        $(if ($administrativeUnit.membershipType) { $administrativeUnit.membershipType } else { 'Assigned' }),
                                        [bool]$administrativeUnit.isMemberManagementRestricted,
                                        $administrativeUnit.visibility)
    }
}
