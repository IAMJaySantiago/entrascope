function Get-EntraScopePrivilegedAccess {
    <#
    .SYNOPSIS
        Module 1 - Privileged access hygiene. Finds directory roles held permanently instead of
        through PIM eligibility, and inventories custom role definitions.

    .DESCRIPTION
        THE GOVERNANCE QUESTION THIS ANSWERS:
        "Which of our administrators are Global Admin right now, at this instant, without having
        had to activate it?" Standing privilege is the single largest blast-radius multiplier in
        a tenant: a phished account that is permanently Global Administrator is a tenant takeover,
        whereas the same account holding only PIM ELIGIBILITY still needs an activation the
        attacker has to survive - approval, justification, MFA, and an alert.

        THE CROSS-REFERENCE, AND THE SUBTLETY THAT MAKES IT NECESSARY:
        Reading /roleManagement/directory/roleAssignments does NOT give you "permanent
        assignments". It gives you every ACTIVE assignment - which includes anyone who activated
        a PIM role five minutes ago and will lose it again in eight hours. Reporting that list as
        "standing privilege" would be wrong, and would be wrong in the direction that generates
        false alarms and gets the report ignored.

        So the two lists are compared:

            roleAssignments                    -> who holds the role RIGHT NOW
            roleEligibilityScheduleInstances   -> who is ALLOWED to activate the role

        An active assignment WITH a matching eligibility is almost certainly a PIM activation in
        progress - working as designed. An active assignment with NO matching eligibility is a
        permanent grant that bypasses PIM entirely. That second set is the finding.

        WHY "PRIVILEGED" COMES FROM CONFIG:
        Graph's v1.0 unifiedRoleDefinition has no isPrivileged property - it exists only in beta,
        and this tool stays on v1.0 for stability. So the set of tier-0 roles is supplied as
        template GUIDs in config.json, validated on load. Those GUIDs are Microsoft's published,
        tenant-independent constants, which is why they can live in a committed example file.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        # Validated again here, not just in the config loader, because this function is designed
        # to be run standalone - someone can call it directly with their own list and must get
        # the same protection the orchestrated path gets.
        [Parameter(Mandatory)]
        [ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
        [string[]] $PrivilegedRoleTemplateId,

        [switch] $SkipCustomRoleDefinition
    )

    $category       = 'PrivilegedAccess'
    $principalCache = @{}

    # --- Step 1: role definitions -------------------------------------------------------
    # Fetched first because assignments reference roles only by GUID. This one call turns every
    # later roleDefinitionId into a name a human can act on.
    $roleDefinitions = Invoke-EntraScopeGraphRequest -Uri '/v1.0/roleManagement/directory/roleDefinitions'

    $roleDefinitionById = @{}
    foreach ($definition in $roleDefinitions) {
        $roleDefinitionById[[string]$definition.id] = $definition
    }

    # --- Step 2: active assignments -----------------------------------------------------
    # $expand=principal asks Graph to inline the user/group/app object with each assignment,
    # which is documented as supported here and saves one lookup per assignment.
    $roleAssignments = Invoke-EntraScopeGraphRequest -Uri (
        '/v1.0/roleManagement/directory/roleAssignments?$expand=principal'
    )

    # --- Step 3: PIM eligibilities ------------------------------------------------------
    # Wrapped separately because PIM requires Entra ID P2. In a tenant without it, this endpoint
    # fails while everything else in the module still works. Degrading to "could not verify" is
    # far more useful than either crashing or silently reporting every admin as a Risk.
    $eligibilityAvailable = $true
    $eligibilityKeys      = [System.Collections.Generic.HashSet[string]]::new()

    try {
        $eligibilities = Invoke-EntraScopeGraphRequest -Uri (
            '/v1.0/roleManagement/directory/roleEligibilityScheduleInstances'
        )

        # A HashSet is used rather than an array because the lookup below runs once per
        # assignment. HashSet membership is effectively instant regardless of size; searching an
        # array is a scan, so on a large tenant the array version does thousands of comparisons.
        # The key pairs principal with role, because eligibility is specific to both.
        foreach ($eligibility in $eligibilities) {
            [void] $eligibilityKeys.Add("$($eligibility.principalId)|$($eligibility.roleDefinitionId)")
        }

        Write-Verbose "Loaded $($eligibilityKeys.Count) PIM eligibility instance(s)."
    }
    catch {
        $eligibilityAvailable = $false
        Write-Warning "PIM eligibility schedules could not be read (Entra ID P2 may not be licensed, or the scope was not granted): $($_.Exception.Message)"

        New-EntraScopeFinding -Category $category `
                               -ObjectName 'PIM eligibility data' `
                               -ObjectType 'Tenant' `
                               -Severity 'Warning' `
                               -Finding 'PIM eligibility schedules could not be read, so standing assignments below could not be confirmed as bypassing PIM' `
                               -Detail "Underlying error: $($_.Exception.Message)"
    }

    # --- Step 4: evaluate each active assignment ----------------------------------------
    foreach ($assignment in $roleAssignments) {

        $definition = $roleDefinitionById[[string]$assignment.roleDefinitionId]
        $roleName   = if ($definition) { $definition.displayName } else { "(unknown role $($assignment.roleDefinitionId))" }

        # For Microsoft's built-in roles the templateId and the id are the same well-known GUID,
        # but that is a convention rather than a guarantee, so both are checked.
        $roleTemplateId = if ($definition -and $definition.templateId) { [string]$definition.templateId } else { [string]$assignment.roleDefinitionId }
        $isPrivileged   = ($roleTemplateId -in $PrivilegedRoleTemplateId) -or
                          ([string]$assignment.roleDefinitionId -in $PrivilegedRoleTemplateId)

        # Prefer the expanded principal; fall back to a cached lookup when Graph returned null
        # (which happens for principals the signed-in user cannot read).
        if ($assignment.principal -and $assignment.principal.displayName) {
            $principalName = $assignment.principal.displayName
            $principalType = ($assignment.principal.'@odata.type' -replace '^#microsoft\.graph\.', '')
        }
        else {
            $principal     = Resolve-EntraScopePrincipal -PrincipalId $assignment.principalId -Cache $principalCache
            $principalName = $principal.DisplayName
            $principalType = $principal.ObjectType
        }

        $hasEligibility = $eligibilityKeys.Contains("$($assignment.principalId)|$($assignment.roleDefinitionId)")

        # directoryScopeId '/' means the whole tenant. Anything else - an administrative unit or
        # a single application - is a narrower grant, and that difference changes the severity
        # conversation entirely, so it is always reported.
        $scopeDescription = if ($assignment.directoryScopeId -eq '/') { 'tenant-wide' } else { "scoped to $($assignment.directoryScopeId)" }

        if ($isPrivileged -and -not $hasEligibility) {
            # The headline finding. Downgraded to Warning when eligibility data was unavailable,
            # because in that case the absence of a match proves nothing.
            $severity = if ($eligibilityAvailable) { 'Risk' } else { 'Warning' }
            $finding  = if ($eligibilityAvailable) {
                "Privileged role '$roleName' is held as a permanent assignment with no matching PIM eligibility"
            }
            else {
                "Privileged role '$roleName' is held as an active assignment; PIM eligibility could not be verified"
            }
        }
        elseif ($isPrivileged) {
            $severity = 'Info'
            $finding  = "Privileged role '$roleName' is currently active and backed by a PIM eligibility (consistent with a PIM activation)"
        }
        else {
            $severity = 'Info'
            $finding  = "Standing assignment of non-privileged role '$roleName'"
        }

        New-EntraScopeFinding -Category $category `
                               -ObjectName $principalName `
                               -ObjectId $assignment.principalId `
                               -ObjectType $principalType `
                               -Severity $severity `
                               -Finding $finding `
                               -Detail ("Role={0}; RoleTemplateId={1}; Scope={2}; PimEligibility={3}" -f `
                                        $roleName, $roleTemplateId, $scopeDescription,
                                        $(if (-not $eligibilityAvailable) { 'unknown' } elseif ($hasEligibility) { 'present' } else { 'none' }))
    }

    # --- Step 5: custom role definitions ------------------------------------------------
    if ($SkipCustomRoleDefinition) { return }

    $customRoles = $roleDefinitions | Where-Object { -not $_.isBuiltIn }

    foreach ($customRole in $customRoles) {

        # Which permissions a custom role actually grants is the thing worth surfacing. A custom
        # role named "Helpdesk Read" that happens to include a write action is precisely the kind
        # of drift that a role inventory is supposed to catch.
        $allowedActions = @(
            foreach ($permission in @($customRole.rolePermissions)) { $permission.allowedResourceActions }
        ) | Where-Object { $_ }

        $writeActions = @($allowedActions | Where-Object { $_ -notmatch '/read$' })

        # Assignments of this specific custom role. The role definition ID is a GUID that came
        # from Graph, and it is placed inside a filter literal, so it is escaped on the way in.
        $safeRoleId = ConvertTo-EntraScopeODataLiteral -Value ([string]$customRole.id)

        try {
            $customRoleAssignments = Invoke-EntraScopeGraphRequest -Uri (
                "/v1.0/roleManagement/directory/roleAssignments?`$filter=roleDefinitionId eq '$safeRoleId'"
            )
            $scopes = @($customRoleAssignments | ForEach-Object { $_.directoryScopeId } | Select-Object -Unique)
            $scopeSummary = if ($scopes) { $scopes -join ', ' } else { 'not assigned' }
        }
        catch {
            Write-Warning "Could not read assignments for custom role '$($customRole.displayName)': $($_.Exception.Message)"
            $customRoleAssignments = @()
            $scopeSummary = 'unreadable'
        }

        $severity = if ($writeActions.Count -gt 0 -and $scopes -contains '/') { 'Warning' } else { 'Info' }

        New-EntraScopeFinding -Category $category `
                               -ObjectName $customRole.displayName `
                               -ObjectId $customRole.id `
                               -ObjectType 'RoleDefinition' `
                               -Severity $severity `
                               -Finding ("Custom role definition with {0} permission(s), {1} of them write actions, {2} assignment(s)" -f `
                                         $allowedActions.Count, $writeActions.Count, $customRoleAssignments.Count) `
                               -Detail ("Enabled={0}; AssignedScopes={1}; WriteActions={2}" -f `
                                        $customRole.isEnabled, $scopeSummary, ($writeActions -join ' '))
    }
}
