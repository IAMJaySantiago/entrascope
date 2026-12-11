function Get-EntraScopeRoleAssignableGroup {
    <#
    .SYNOPSIS
        Module 2 - Role-assignable group integrity. Flags owners who can grant the group's role
        without holding a role-management role themselves, and keeps tripwires for the two
        states Entra is meant to block (dynamic membership and nested groups).

    .DESCRIPTION
        WHAT A ROLE-ASSIGNABLE GROUP IS, AND WHY IT NEEDS ITS OWN AUDIT:
        A group created with isAssignableToRole = true can have a directory role assigned to it.
        Everyone in the group holds that role. This is a genuinely useful pattern - it turns
        "grant Bob the Helpdesk Administrator role" into a group membership operation - but it
        means GROUP MEMBERSHIP IS NOW PRIVILEGE ESCALATION. Whoever can add a member to that
        group can mint an administrator.

        That is why Entra applies special protection to these groups: the flag can only be set at
        creation and can never be changed afterwards, and only Privileged Role Administrator or
        Global Administrator can modify them. This module verifies the assumptions that
        protection depends on.

        THE CHECK THAT MATTERS - OWNERS:
        By default only Privileged Role Administrator and Global Administrator can change the
        membership of a role-assignable group. Adding an OWNER delegates that: Microsoft's own
        documentation says an active owner can manage the group's membership. So an owner who
        holds neither of those roles is a person (or an app) who can make anyone an
        administrator - including themselves - without ever being granted a role-management
        role. That is graded Risk. An owner who already holds one of those roles adds no new
        path, so it is reported as Info. A group with no owners is the safest state, because
        only the two role-management roles can touch it; it is reported as Info.

        Only DIRECT, active assignments of those two roles are counted. An owner who holds
        Privileged Role Administrator only through a group, or only as a PIM eligibility, is
        still reported as Risk - which errs toward a finding a human then confirms.

        TWO TRIPWIRES THAT SHOULD NEVER FIRE:
        Entra blocks dynamic membership on role-assignable groups, and blocks nesting another
        group inside one. Both checks are kept so that if either ever appears - legacy state, or
        a creation path that bypassed the restriction - it is reported as Risk rather than
        missed. In a normal tenant they produce nothing.

        WHY THE ConsistencyLevel HEADER:
        isAssignableToRole is one of a set of Entra properties that Graph only permits filtering
        on in "advanced query" mode, which means sending ConsistencyLevel: eventual AND including
        $count=true. Omitting either produces an unhelpful HTTP 400 that reads like a syntax
        error in the filter.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $category = 'RoleAssignableGroup'

    # Built-in role IDs are tenant-independent constants published by Microsoft.
    $globalAdministratorTemplateId        = '62e90394-69f5-4237-9190-012177145e10'
    $privilegedRoleAdministratorTemplateId = 'e8611ab8-c189-46e8-94e1-60213ab1f814'

    $groups = Invoke-EntraScopeGraphRequest -AdvancedQuery -Uri (
        '/v1.0/groups?$filter=isAssignableToRole eq true&$count=true' +
        '&$select=id,displayName,groupTypes,membershipRule,membershipRuleProcessingState,isAssignableToRole,createdDateTime,securityEnabled'
    )

    Write-Verbose "Found $($groups.Count) role-assignable group(s)."

    if ($groups.Count -eq 0) {
        # An explicit "none exist" finding. Silence would be ambiguous - the reader cannot tell
        # a clean result from a module that failed.
        New-EntraScopeFinding -Category $category `
                               -ObjectName 'Role-assignable groups' `
                               -ObjectType 'Tenant' `
                               -Severity 'Info' `
                               -Finding 'No role-assignable groups exist in this tenant' `
                               -Detail 'Directory roles are therefore assigned directly to principals rather than through groups.'
        return
    }

    # --- Role data, read once -------------------------------------------------------------
    # Answers two questions for every group below: which roles does the group itself carry,
    # and does a given owner already hold a role that can manage role-assignable groups anyway.
    $roleDataAvailable  = $true
    $roleNamesByPrincipal = @{}
    $roleManagerIds     = [System.Collections.Generic.HashSet[string]]::new()

    try {
        $roleDefinitions = Invoke-EntraScopeGraphRequest -Uri '/v1.0/roleManagement/directory/roleDefinitions'
        $roleAssignments = Invoke-EntraScopeGraphRequest -Uri '/v1.0/roleManagement/directory/roleAssignments'

        $definitionById = @{}
        foreach ($definition in $roleDefinitions) { $definitionById[[string]$definition.id] = $definition }

        foreach ($assignment in $roleAssignments) {
            $definition = $definitionById[[string]$assignment.roleDefinitionId]
            $templateId = if ($definition -and $definition.templateId) { [string]$definition.templateId } else { [string]$assignment.roleDefinitionId }
            $roleName   = if ($definition) { $definition.displayName } else { [string]$assignment.roleDefinitionId }
            $principal  = [string]$assignment.principalId

            if (-not $roleNamesByPrincipal.ContainsKey($principal)) { $roleNamesByPrincipal[$principal] = [System.Collections.Generic.List[string]]::new() }
            $roleNamesByPrincipal[$principal].Add($roleName)

            # Only tenant-wide grants count: an AU-scoped Privileged Role Administrator cannot
            # manage a role-assignable group outside that AU.
            if ($assignment.directoryScopeId -eq '/' -and
                $templateId -in @($globalAdministratorTemplateId, $privilegedRoleAdministratorTemplateId)) {
                [void] $roleManagerIds.Add($principal)
            }
        }
    }
    catch {
        $roleDataAvailable = $false
        Write-Warning "Role assignments could not be read, so group owners cannot be checked for privilege: $($_.Exception.Message)"

        New-EntraScopeFinding -Category $category `
                               -ObjectName 'Role-assignable group owners' `
                               -ObjectType 'Tenant' `
                               -Severity 'Warning' `
                               -Finding 'Role assignments could not be read, so owners below could not be checked for whether they can grant roles' `
                               -Detail "Underlying error: $($_.Exception.Message)"
    }

    foreach ($group in $groups) {

        $groupRoles = if ($roleNamesByPrincipal.ContainsKey([string]$group.id)) { ($roleNamesByPrincipal[[string]$group.id] | Sort-Object -Unique) -join ', ' } else { 'none active' }

        # --- Check 1: dynamic membership ------------------------------------------------
        # Entra marks dynamic groups by putting 'DynamicMembership' in the groupTypes array.
        # membershipRule is checked as well, because a rule present on a group that is not
        # marked dynamic is its own kind of inconsistency worth surfacing.
        $isDynamic = (@($group.groupTypes) -contains 'DynamicMembership') -or
                     (-not [string]::IsNullOrWhiteSpace($group.membershipRule))

        if ($isDynamic) {
            New-EntraScopeFinding -Category $category `
                                   -ObjectName $group.displayName `
                                   -ObjectId $group.id `
                                   -ObjectType 'Group' `
                                   -Severity 'Risk' `
                                   -Finding 'Role-assignable group uses dynamic membership, so editing a user attribute can grant a directory role' `
                                   -Detail ("GroupTypes={0}; MembershipRule={1}; RuleState={2}" -f `
                                            (@($group.groupTypes) -join ','), $group.membershipRule, $group.membershipRuleProcessingState)
        }

        # --- Check 2: nested group members ----------------------------------------------
        # Each group is wrapped individually so one unreadable group does not end the module.
        try {
            $members = Invoke-EntraScopeGraphRequest -Uri (
                "/v1.0/groups/$($group.id)/members?`$select=id,displayName,userPrincipalName&`$top=999"
            )
        }
        catch {
            Write-Warning "Could not read members of role-assignable group '$($group.displayName)': $($_.Exception.Message)"
            continue
        }

        # Graph returns mixed object types from a members collection and tags each with
        # '@odata.type'. That tag is the only reliable way to tell a nested group from a user.
        $nestedGroups = @($members | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.group' })

        foreach ($nestedGroup in $nestedGroups) {
            New-EntraScopeFinding -Category $category `
                                   -ObjectName $group.displayName `
                                   -ObjectId $group.id `
                                   -ObjectType 'Group' `
                                   -Severity 'Risk' `
                                   -Finding "Role-assignable group contains a nested group member '$($nestedGroup.displayName)', creating an indirect path to the role" `
                                   -Detail ("NestedGroupId={0}; NestedGroupName={1}" -f $nestedGroup.id, $nestedGroup.displayName)
        }

        # --- Check 3: ownership ----------------------------------------------------------
        $ownersReadable = $true
        try {
            $owners = Invoke-EntraScopeGraphRequest -Uri (
                "/v1.0/groups/$($group.id)/owners?`$select=id,displayName&`$top=999"
            )
        }
        catch {
            Write-Warning "Could not read owners of role-assignable group '$($group.displayName)': $($_.Exception.Message)"
            $owners = @()
            $ownersReadable = $false
        }

        if ($ownersReadable -and $owners.Count -eq 0) {
            New-EntraScopeFinding -Category $category `
                                   -ObjectName $group.displayName `
                                   -ObjectId $group.id `
                                   -ObjectType 'Group' `
                                   -Severity 'Info' `
                                   -Finding 'Role-assignable group has no owners, so only Privileged Role Administrators and Global Administrators can change its membership' `
                                   -Detail "MemberCount=$($members.Count); GroupRoles=$groupRoles"
        }

        foreach ($owner in $owners) {
            $ownerName = if ($owner.displayName) { $owner.displayName } else { [string]$owner.id }
            $ownerType = ($owner.'@odata.type' -replace '^#microsoft\.graph\.', '')

            if (-not $roleDataAvailable) {
                $severity = 'Warning'
                $finding  = "Owner '$ownerName' can change this group's membership; whether they already hold a role-management role could not be checked"
            }
            elseif ($roleManagerIds.Contains([string]$owner.id)) {
                $severity = 'Info'
                $finding  = "Owner '$ownerName' already holds Global Administrator or Privileged Role Administrator, so ownership adds no new path to the role"
            }
            else {
                $severity = 'Risk'
                $finding  = "Owner '$ownerName' can add members to this group, and so grant its role, without holding a role-management role"
            }

            New-EntraScopeFinding -Category $category `
                                   -ObjectName $group.displayName `
                                   -ObjectId $group.id `
                                   -ObjectType 'Group' `
                                   -Severity $severity `
                                   -Finding $finding `
                                   -Detail ("OwnerId={0}; OwnerType={1}; GroupRoles={2}; Checked=direct tenant-wide role assignments only" -f `
                                            $owner.id, $ownerType, $groupRoles)
        }

        # --- Inventory line ---------------------------------------------------------------
        # Emitted for every group regardless of findings, so the report doubles as a register of
        # which groups can confer directory roles.
        $userMemberCount = @($members | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.user' }).Count

        New-EntraScopeFinding -Category $category `
                               -ObjectName $group.displayName `
                               -ObjectId $group.id `
                               -ObjectType 'Group' `
                               -Severity 'Info' `
                               -Finding ("Role-assignable group with {0} member(s): {1} user(s), {2} nested group(s)" -f `
                                         $members.Count, $userMemberCount, $nestedGroups.Count) `
                               -Detail ("MembershipType={0}; Owners={1}; GroupRoles={2}; Created={3}" -f `
                                        $(if ($isDynamic) { 'Dynamic' } else { 'Assigned (static)' }),
                                        $owners.Count, $groupRoles, $group.createdDateTime)
    }
}
