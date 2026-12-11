function Get-EntraScopeDormantAccount {
    <#
    .SYNOPSIS
        Module 8 - Dormant account signal. Flags member accounts past a sign-in threshold, with a
        tighter threshold applied to accounts holding directory roles.

    .DESCRIPTION
        WHY DORMANCY IS WEIGHTED BY PRIVILEGE RATHER THAN MEASURED FLATLY:
        A dormant standard user is housekeeping - an unused licence, a small piece of attack
        surface. A dormant ADMINISTRATOR is a different category of problem entirely:

          - It is unmonitored. Nobody notices anomalous sign-ins on an account that nobody uses,
            so a compromise of it can persist indefinitely.
          - It is usually orphaned. An admin account nobody has touched in six months normally
            belongs to someone who changed roles or left, and whose offboarding missed it.
          - It is a preferred target. Attackers specifically hunt privileged accounts with no
            recent legitimate activity, because there is no real user to notice the interference.

        So the module applies two thresholds. The privileged threshold should be materially
        shorter than the standard one - an admin who has not signed in for 30 days deserves a
        question, while a standard user at 30 days is just on extended leave.

        HOW "PRIVILEGED" IS DETERMINED HERE:
        This module deliberately re-derives the privileged principal set from role assignments
        rather than depending on module 1 having run. Each module must be independently runnable,
        and a module that silently produces different results depending on what ran before it is
        worse than one that costs an extra query.

        ON GROUPS HOLDING ROLES:
        A directory role can be assigned to a role-assignable group, in which case the group's
        members hold the role without appearing in the role assignment list themselves. This
        module resolves those group memberships so that an admin-by-group-membership is weighted
        correctly - missing them would understate exactly the population the module cares most about.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [ValidateRange(1, 3650)]
        [int] $DormantDayThreshold = 90,

        [ValidateRange(1, 3650)]
        [int] $PrivilegedDormantDayThreshold = 30,

        [Parameter(Mandatory)]
        [ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
        [string[]] $PrivilegedRoleTemplateId
    )

    $category = 'DormantAccount'

    # --- Build the set of privileged user IDs --------------------------------------------
    # A HashSet is used because every user in the tenant is tested against it once. Membership
    # testing on a HashSet does not slow down as the set grows; testing against an array does.
    $privilegedUserIds = [System.Collections.Generic.HashSet[string]]::new()

    try {
        $roleDefinitions = Invoke-EntraScopeGraphRequest -Uri '/v1.0/roleManagement/directory/roleDefinitions'
        # $expand=principal tells us which principals are groups, so only groups are expanded
        # into members (instead of trying every user and service principal as if it were one).
        $roleAssignments = Invoke-EntraScopeGraphRequest -Uri '/v1.0/roleManagement/directory/roleAssignments?$expand=principal'

        # Map every role definition to its template ID once, so the assignment loop below is a
        # cheap lookup instead of a repeated search.
        $templateIdByDefinitionId = @{}
        foreach ($definition in $roleDefinitions) {
            $templateIdByDefinitionId[[string]$definition.id] =
                if ($definition.templateId) { [string]$definition.templateId } else { [string]$definition.id }
        }

        foreach ($assignment in $roleAssignments) {

            $templateId = $templateIdByDefinitionId[[string]$assignment.roleDefinitionId]
            $isPrivileged = ($templateId -in $PrivilegedRoleTemplateId) -or
                            ([string]$assignment.roleDefinitionId -in $PrivilegedRoleTemplateId)

            if (-not $isPrivileged) { continue }

            [void] $privilegedUserIds.Add([string]$assignment.principalId)

            # If the principal is a role-assignable group, its members hold the role too.
            # GroupMember.Read.All (in this module's scope list) is what allows reading them.
            # When Graph could not expand the principal (it returns null for objects the
            # signed-in user cannot read), the type is unknown and the lookup is still tried.
            $principalType = [string]$assignment.principal.'@odata.type'
            $knownGroup    = $principalType -eq '#microsoft.graph.group'
            if ($principalType -and -not $knownGroup) { continue }

            try {
                $groupMembers = Invoke-EntraScopeGraphRequest -Uri (
                    "/v1.0/groups/$($assignment.principalId)/members?`$select=id&`$top=999"
                )
                foreach ($member in $groupMembers) {
                    [void] $privilegedUserIds.Add([string]$member.id)
                }
            }
            catch {
                if (-not $knownGroup) {
                    # Unknown type: most likely a user or app, for which this lookup fails.
                    Write-Verbose "Principal $($assignment.principalId) is not an expandable group."
                    continue
                }

                # A real group that cannot be read means its members would silently be judged
                # against the standard threshold, so this is said out loud.
                Write-Warning "Members of privileged group $($assignment.principalId) could not be read: $($_.Exception.Message)"

                New-EntraScopeFinding -Category $category `
                                       -ObjectName $(if ($assignment.principal.displayName) { $assignment.principal.displayName } else { [string]$assignment.principalId }) `
                                       -ObjectId $assignment.principalId `
                                       -ObjectType 'Group' `
                                       -Severity 'Warning' `
                                       -Finding 'Group holds a privileged role but its members could not be read, so they are judged against the standard dormancy threshold' `
                                       -Detail "Underlying error: $($_.Exception.Message)"
            }
        }

        $privilegeDataAvailable = $true
        Write-Verbose "Identified $($privilegedUserIds.Count) privileged principal(s)."
    }
    catch {
        $privilegeDataAvailable = $false
        Write-Warning "Could not determine which accounts are privileged: $($_.Exception.Message)"

        New-EntraScopeFinding -Category $category `
                               -ObjectName 'Privileged account weighting' `
                               -ObjectType 'Tenant' `
                               -Severity 'Warning' `
                               -Finding 'Role assignments could not be read, so dormancy could not be weighted toward privileged accounts' `
                               -Detail "All accounts below are assessed against the standard $DormantDayThreshold day threshold. Underlying error: $($_.Exception.Message)"
    }

    # --- Fetch member accounts ------------------------------------------------------------
    # Guests are excluded here because module 4 covers them against guest-specific thresholds.
    # Auditing them twice against two different thresholds would double-report the same accounts.
    $result              = Get-EntraScopeUserWithSignInActivity -Filter "userType eq 'Member'"
    $users               = $result.Users
    $signInDataAvailable = $result.SignInDataAvailable

    if (-not $signInDataAvailable) {
        New-EntraScopeFinding -Category $category `
                               -ObjectName 'Member sign-in activity' `
                               -ObjectType 'Tenant' `
                               -Severity 'Warning' `
                               -Finding 'Sign-in activity data is unavailable, so account dormancy could not be assessed' `
                               -Detail 'signInActivity requires an Entra ID P1 or P2 licence and the AuditLog.Read.All permission.'
        return
    }

    Write-Verbose "Evaluating $($users.Count) member account(s)."

    $nowUtc                  = (Get-Date).ToUniversalTime()
    $standardCutoff          = $nowUtc.AddDays(-$DormantDayThreshold)
    $privilegedCutoff        = $nowUtc.AddDays(-$PrivilegedDormantDayThreshold)
    $dormantCount            = 0
    $dormantPrivilegedCount  = 0

    foreach ($user in $users) {

        $isPrivileged = $privilegeDataAvailable -and $privilegedUserIds.Contains([string]$user.id)
        $cutoff       = if ($isPrivileged) { $privilegedCutoff } else { $standardCutoff }
        $threshold    = if ($isPrivileged) { $PrivilegedDormantDayThreshold } else { $DormantDayThreshold }

        $userName   = if ($user.displayName) { $user.displayName } else { $user.userPrincipalName }
        $lastSignIn = $user.signInActivity.lastSignInDateTime

        # lastNonInteractiveSignInDateTime covers service-style usage - a token refresh, a mail
        # client polling - where an account is genuinely in use but never signs in interactively.
        # Ignoring it would report busy service accounts as dormant, which is the fastest way to
        # get a dormancy report dismissed as inaccurate.
        $lastNonInteractive = $user.signInActivity.lastNonInteractiveSignInDateTime

        $mostRecentUtc = $null
        foreach ($candidate in @($lastSignIn, $lastNonInteractive)) {
            if (-not $candidate) { continue }
            $candidateUtc = ([datetime]$candidate).ToUniversalTime()
            if (-not $mostRecentUtc -or $candidateUtc -gt $mostRecentUtc) { $mostRecentUtc = $candidateUtc }
        }

        if (-not $mostRecentUtc) {
            # Never signed in at all. Gated on account age so newly provisioned accounts that
            # have not been handed to their user yet are not reported.
            $createdUtc = if ($user.createdDateTime) { ([datetime]$user.createdDateTime).ToUniversalTime() } else { $null }
            if (-not $createdUtc -or $createdUtc -ge $cutoff) { continue }

            $daysSinceCreation = [Math]::Floor(($nowUtc - $createdUtc).TotalDays)
            $dormantCount++
            if ($isPrivileged) { $dormantPrivilegedCount++ }

            New-EntraScopeFinding -Category $category `
                                   -ObjectName $userName `
                                   -ObjectId $user.id `
                                   -ObjectType 'User' `
                                   -Severity $(if ($isPrivileged) { 'Risk' } else { 'Warning' }) `
                                   -Finding ("{0}account has never signed in, {1} day(s) after being created" -f `
                                             $(if ($isPrivileged) { 'PRIVILEGED ' } else { '' }), $daysSinceCreation) `
                                   -Detail ("UPN={0}; Created={1}; Enabled={2}; Privileged={3}; ThresholdDays={4}" -f `
                                            $user.userPrincipalName, $createdUtc.ToString('yyyy-MM-dd'),
                                            $user.accountEnabled, $isPrivileged, $threshold)
            continue
        }

        if ($mostRecentUtc -ge $cutoff) { continue }

        $daysInactive = [Math]::Floor(($nowUtc - $mostRecentUtc).TotalDays)
        $dormantCount++
        if ($isPrivileged) { $dormantPrivilegedCount++ }

        # A disabled account is already contained, so it drops a severity level - it is cleanup
        # work, not exposure.
        $severity = if (-not $user.accountEnabled) { 'Info' }
                    elseif ($isPrivileged)         { 'Risk' }
                    else                           { 'Warning' }

        New-EntraScopeFinding -Category $category `
                               -ObjectName $userName `
                               -ObjectId $user.id `
                               -ObjectType 'User' `
                               -Severity $severity `
                               -Finding ("{0}account dormant for {1} day(s), exceeding the {2} day threshold" -f `
                                         $(if ($isPrivileged) { 'PRIVILEGED ' } else { '' }), $daysInactive, $threshold) `
                               -Detail ("UPN={0}; LastInteractive={1}; LastNonInteractive={2}; Enabled={3}; Privileged={4}" -f `
                                        $user.userPrincipalName,
                                        $(if ($lastSignIn) { ([datetime]$lastSignIn).ToUniversalTime().ToString('yyyy-MM-dd') } else { 'never' }),
                                        $(if ($lastNonInteractive) { ([datetime]$lastNonInteractive).ToUniversalTime().ToString('yyyy-MM-dd') } else { 'never' }),
                                        $user.accountEnabled, $isPrivileged)
    }

    New-EntraScopeFinding -Category $category `
                           -ObjectName 'Dormant account summary' `
                           -ObjectType 'Tenant' `
                           -Severity 'Info' `
                           -Finding ("{0} of {1} member account(s) are dormant, {2} of them privileged" -f `
                                     $dormantCount, $users.Count, $dormantPrivilegedCount) `
                           -Detail ("StandardThresholdDays={0}; PrivilegedThresholdDays={1}; PrivilegeWeightingApplied={2}" -f `
                                    $DormantDayThreshold, $PrivilegedDormantDayThreshold, $privilegeDataAvailable)
}
