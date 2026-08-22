function Get-EntraScopeCustomSecurityAttribute {
    <#
    .SYNOPSIS
        Module 7 - Custom security attributes. Lists attribute sets and definitions, and reports
        who holds Attribute Definition Administrator and Attribute Assignment Administrator.

    .DESCRIPTION
        WHAT CUSTOM SECURITY ATTRIBUTES ARE AND WHY THEY MATTER TO SECURITY:
        They are key-value pairs you define and attach to users and service principals -
        "Project = Apollo", "ClearanceLevel = 3". On their own they are just metadata. What makes
        them a security control is Azure ABAC (attribute-based access control): an Azure role
        assignment can be conditioned on an attribute, so "grant Storage Blob Data Reader where
        the principal's ClearanceLevel is 3" becomes an enforceable rule.

        The consequence: WHOEVER CAN ASSIGN THE ATTRIBUTE CAN GRANT THE ACCESS. Attribute
        Assignment Administrator becomes an indirect grant of every Azure permission that is
        conditioned on those attributes, without ever appearing in an Azure role assignment
        review. That is why this module exists and why the role holders matter more than the
        attribute inventory.

        THE PERMISSION TRAP THAT MAKES THIS MODULE FAIL FOR MOST PEOPLE:
        Custom security attributes are deliberately walled off from normal directory admin. By
        design, Global Administrator has NO access to read them. A Graph scope alone is not
        enough - the signed-in user must ALSO hold one of these Entra directory roles:

            Attribute Definition Reader / Administrator
            Attribute Assignment Reader / Administrator

        Without one, this module gets HTTP 403 even though consent to
        CustomSecAttributeDefinition.Read.All succeeded. That combination looks exactly like a
        bug in the tool, so the 403 is caught and translated into a finding that explains what
        is actually required. Being clear about what could not be checked, and why, is part of
        the report - not an error to be swallowed.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $category       = 'CustomSecurityAttribute'
    $principalCache = @{}

    # --- Attribute sets and definitions -------------------------------------------------
    try {
        $attributeSets = Invoke-EntraScopeGraphRequest -Uri '/v1.0/directory/attributeSets'
        $definitions   = Invoke-EntraScopeGraphRequest -Uri '/v1.0/directory/customSecurityAttributeDefinitions'
    }
    catch {
        # -match on the message rather than a status code, because by this point the wrapper has
        # already converted the HTTP failure into a descriptive exception string.
        $isAccessDenied = $_.Exception.Message -match 'HTTP 403|Forbidden|Insufficient privileges'

        $detail = if ($isAccessDenied) {
            'Access denied. The CustomSecAttributeDefinition.Read.All scope is not sufficient on its own: the signed-in account must also hold the Attribute Definition Reader or Attribute Definition Administrator Entra role. Global Administrator does NOT include this access by design.'
        }
        else {
            "Underlying error: $($_.Exception.Message)"
        }

        New-EntraScopeFinding -Category $category `
                               -ObjectName 'Custom security attribute definitions' `
                               -ObjectType 'Tenant' `
                               -Severity 'Warning' `
                               -Finding 'Attribute sets and definitions could not be read' `
                               -Detail $detail
        return
    }

    Write-Verbose "Found $($attributeSets.Count) attribute set(s) and $($definitions.Count) definition(s)."

    foreach ($attributeSet in $attributeSets) {
        # Definitions carry their parent set's name in attributeSet, so they can be counted
        # per set without another call.
        $definitionsInSet = @($definitions | Where-Object { $_.attributeSet -eq $attributeSet.id })

        New-EntraScopeFinding -Category $category `
                               -ObjectName $attributeSet.id `
                               -ObjectId $attributeSet.id `
                               -ObjectType 'AttributeSet' `
                               -Severity 'Info' `
                               -Finding ("Attribute set containing {0} attribute definition(s)" -f $definitionsInSet.Count) `
                               -Detail ("Description={0}; MaxAttributesPerSet={1}" -f `
                                        $attributeSet.description, $attributeSet.maxAttributesPerSet)
    }

    foreach ($definition in $definitions) {
        # A deactivated definition still exists and can still appear in ABAC conditions, so its
        # status is worth stating explicitly rather than filtering out.
        $statusNote = if ($definition.status -eq 'Available') { 'active' } else { "status '$($definition.status)'" }

        New-EntraScopeFinding -Category $category `
                               -ObjectName "$($definition.attributeSet)_$($definition.name)" `
                               -ObjectId $definition.id `
                               -ObjectType 'CustomSecurityAttributeDefinition' `
                               -Severity 'Info' `
                               -Finding ("Custom security attribute definition ({0}, type {1})" -f $statusNote, $definition.type) `
                               -Detail ("AttributeSet={0}; Name={1}; IsCollection={2}; IsSearchable={3}; UsePredefinedValuesOnly={4}" -f `
                                        $definition.attributeSet, $definition.name, $definition.isCollection,
                                        $definition.isSearchable, $definition.usePredefinedValuesOnly)
    }

    # --- Who administers them -----------------------------------------------------------
    # Roles are located by display name rather than by hard-coded GUID, so no object IDs appear
    # in this script. Built-in role display names are stable and not localised in Graph, which is
    # what makes this safe; the trade-off is one extra query per role.
    $attributeRoleNames = @(
        'Attribute Definition Administrator',
        'Attribute Assignment Administrator'
    )

    foreach ($roleName in $attributeRoleNames) {

        # Escaped before interpolation. These are fixed literals today, but the escape means the
        # function stays safe if the list ever becomes configurable.
        $safeRoleName = ConvertTo-EntraScopeODataLiteral -Value $roleName

        try {
            $roleDefinition = Invoke-EntraScopeGraphRequest -Uri (
                "/v1.0/roleManagement/directory/roleDefinitions?`$filter=displayName eq '$safeRoleName'"
            ) | Select-Object -First 1

            if (-not $roleDefinition) {
                New-EntraScopeFinding -Category $category `
                                       -ObjectName $roleName `
                                       -ObjectType 'RoleDefinition' `
                                       -Severity 'Info' `
                                       -Finding "Role '$roleName' was not found in this tenant" `
                                       -Detail 'The role may not be available in this tenant edition.'
                continue
            }

            $safeRoleId = ConvertTo-EntraScopeODataLiteral -Value ([string]$roleDefinition.id)

            $assignments = Invoke-EntraScopeGraphRequest -Uri (
                "/v1.0/roleManagement/directory/roleAssignments?`$filter=roleDefinitionId eq '$safeRoleId'"
            )
        }
        catch {
            Write-Warning "Could not read holders of '$roleName': $($_.Exception.Message)"
            continue
        }

        if ($assignments.Count -eq 0) {
            # Nobody holding the role is a legitimate and healthy state - it means the feature is
            # unused - so this is Info, not a finding of absence.
            New-EntraScopeFinding -Category $category `
                                   -ObjectName $roleName `
                                   -ObjectId $roleDefinition.id `
                                   -ObjectType 'RoleDefinition' `
                                   -Severity 'Info' `
                                   -Finding "No principal currently holds '$roleName'" `
                                   -Detail 'Custom security attributes cannot be administered by anyone until this role is assigned.'
            continue
        }

        foreach ($assignment in $assignments) {

            $principal = Resolve-EntraScopePrincipal -PrincipalId $assignment.principalId -Cache $principalCache

            # A service principal holding an attribute admin role is materially different from a
            # person holding it: an app can rewrite attributes at machine speed with no MFA and no
            # interactive sign-in to alert on. Graded higher for that reason.
            $severity = if ($principal.ObjectType -eq 'servicePrincipal') { 'Warning' } else { 'Info' }

            New-EntraScopeFinding -Category $category `
                                   -ObjectName $principal.DisplayName `
                                   -ObjectId $assignment.principalId `
                                   -ObjectType $principal.ObjectType `
                                   -Severity $severity `
                                   -Finding "Holds '$roleName', and can therefore influence any Azure ABAC rule built on these attributes" `
                                   -Detail ("Role={0}; Scope={1}; PrincipalType={2}; UPN={3}" -f `
                                            $roleName, $assignment.directoryScopeId,
                                            $principal.ObjectType, $principal.UserPrincipalName)
        }
    }
}
