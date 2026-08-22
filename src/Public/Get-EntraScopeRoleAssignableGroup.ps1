function Get-EntraScopeRoleAssignableGroup {
    <#
    .SYNOPSIS
        Module 2 - Role-assignable group integrity. Confirms membership is static, flags nested
        group members, and flags groups with no owner.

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

        THE THREE CHECKS:

        1. MEMBERSHIP TYPE. Entra will not let you create a role-assignable group with dynamic
           membership, precisely because a membership RULE evaluated against user attributes
           would mean that editing a user attribute grants an admin role. If one is ever found,
           something is badly wrong - either legacy state predating the restriction, or a
           creation path that bypassed it. Graded Risk.

        2. NESTED GROUPS. A group inside a role-assignable group is a hidden path to privilege:
           the inner group is an ordinary group, so it does NOT carry the elevated protection,
           yet its members inherit the role. That means someone with rights over a normal group
           can grant an admin role. Graded Risk.

        3. OWNERLESS GROUPS. Not an escalation path by itself, but an accountability gap - a
           group that grants admin rights with nobody responsible for reviewing who is in it.
           Graded Warning.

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

    foreach ($group in $groups) {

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
        try {
            $owners = Invoke-EntraScopeGraphRequest -Uri (
                "/v1.0/groups/$($group.id)/owners?`$select=id,displayName&`$top=999"
            )
        }
        catch {
            Write-Warning "Could not read owners of role-assignable group '$($group.displayName)': $($_.Exception.Message)"
            $owners = @()
        }

        if ($owners.Count -eq 0) {
            New-EntraScopeFinding -Category $category `
                                   -ObjectName $group.displayName `
                                   -ObjectId $group.id `
                                   -ObjectType 'Group' `
                                   -Severity 'Warning' `
                                   -Finding 'Role-assignable group has no owner, so nobody is accountable for reviewing its membership' `
                                   -Detail "MemberCount=$($members.Count)"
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
                               -Detail ("MembershipType={0}; Owners={1}; Created={2}" -f `
                                        $(if ($isDynamic) { 'Dynamic' } else { 'Assigned (static)' }),
                                        $owners.Count, $group.createdDateTime)
    }
}
