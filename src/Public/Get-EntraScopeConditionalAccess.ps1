function Get-EntraScopeConditionalAccess {
    <#
    .SYNOPSIS
        Module 6 - Conditional Access posture. Counts policies by state and flags enabled policies
        targeting All Users with inadequate exclusions.

    .DESCRIPTION
        THE LOCKOUT PATTERN THIS HUNTS FOR:
        Conditional Access is evaluated on every sign-in, INCLUDING the sign-in of the
        administrator who wants to turn the policy off. A policy that targets All Users and grants
        access only on a control nobody can currently satisfy - a compliant device when Intune
        enrolment is broken, an authentication strength nobody has registered, a trusted location
        when the office IP changes - locks out the entire organisation, administrators included.
        Recovering from that requires Microsoft support, and takes hours or days.

        The standard defence is an excluded break-glass account: a cloud-only account, MFA-hardened
        and monitored, excluded from every policy, that can always get in and switch the policy off.

        WHAT THIS MODULE CHECKS, AND WHY IT IS NOT JUST "excludeUsers IS EMPTY":

        1. NO EXCLUSIONS AT ALL - graded Risk.
           An enabled policy with includeUsers containing 'All' and BOTH excludeUsers AND
           excludeGroups empty. Checking only excludeUsers would be wrong, and wrong in the
           direction that produces false alarms: excluding break-glass accounts via a group is
           a perfectly standard - arguably better - practice, because it scales to two accounts
           and to new policies without editing each one. A policy that excludes a group IS
           protected, and reporting it as a lockout risk would train the reader to ignore the tool.

        2. EXCLUSIONS TOO THIN - graded Warning.
           Fewer than two excluded principals in total. Microsoft's own guidance is at least two
           break-glass accounts, because a single one is a single point of failure - if that one
           account is itself locked out, expired, deleted, or has a lost credential, the exclusion
           is worthless at the exact moment it is needed. Note that a single excluded GROUP counts
           as one principal here: this check counts what the policy references, not what those
           references currently contain, since group membership can change without the policy
           changing.

        3. POLICY STATE TALLY - graded Info.
           Policies sitting in report-only for months are a governance smell in their own right:
           somebody built a control, never enforced it, and everyone forgot. Disabled policies are
           equally worth surfacing - a disabled MFA policy is a control the organisation believes
           it has.

        A NOTE ON PERMISSIONS: Policy.Read.All is the ONLY permission that reads Conditional
        Access policies. There is no narrower option to fall back to.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $category = 'ConditionalAccess'

    $policies = Invoke-EntraScopeGraphRequest -Uri '/v1.0/identity/conditionalAccess/policies'

    Write-Verbose "Evaluating $($policies.Count) Conditional Access policy/policies."

    if ($policies.Count -eq 0) {
        # No CA policies at all is itself a significant finding, not an empty result.
        New-EntraScopeFinding -Category $category `
                               -ObjectName 'Conditional Access' `
                               -ObjectType 'Tenant' `
                               -Severity 'Risk' `
                               -Finding 'No Conditional Access policies exist in this tenant' `
                               -Detail 'Sign-ins are unconstrained by Conditional Access. Verify whether security defaults are enabled instead.'
        return
    }

    # Graph spells the three states as 'enabled', 'enabledForReportingButNotEnforced' and
    # 'disabled'. The middle one is what the portal calls "Report-only".
    $enabledPolicies    = @($policies | Where-Object { $_.state -eq 'enabled' })
    $reportOnlyPolicies = @($policies | Where-Object { $_.state -eq 'enabledForReportingButNotEnforced' })
    $disabledPolicies   = @($policies | Where-Object { $_.state -eq 'disabled' })

    New-EntraScopeFinding -Category $category `
                           -ObjectName 'Conditional Access policy states' `
                           -ObjectType 'Tenant' `
                           -Severity 'Info' `
                           -Finding ("{0} policy/policies total: {1} On, {2} Report-only, {3} Off" -f `
                                     $policies.Count, $enabledPolicies.Count,
                                     $reportOnlyPolicies.Count, $disabledPolicies.Count) `
                           -Detail 'Report-only policies are evaluated and logged but never enforced. Off policies provide no protection at all.'

    # Report-only and disabled policies are listed individually so a long-forgotten control is
    # visible by name rather than hidden inside a count.
    foreach ($policy in ($reportOnlyPolicies + $disabledPolicies)) {
        $stateLabel = if ($policy.state -eq 'disabled') { 'Off' } else { 'Report-only' }

        New-EntraScopeFinding -Category $category `
                               -ObjectName $policy.displayName `
                               -ObjectId $policy.id `
                               -ObjectType 'ConditionalAccessPolicy' `
                               -Severity 'Info' `
                               -Finding "Policy is in $stateLabel state and is not enforcing any control" `
                               -Detail ("State={0}; Created={1}; Modified={2}" -f `
                                        $policy.state, $policy.createdDateTime, $policy.modifiedDateTime)
    }

    # --- The lockout check, enabled policies only --------------------------------------------
    # A report-only or disabled policy cannot lock anyone out, so evaluating them here would
    # produce findings that are true statements about harmless objects.
    foreach ($policy in $enabledPolicies) {

        $users = $policy.conditions.users

        # @() around each ensures a missing or single-item value still behaves as a countable
        # collection - PowerShell unrolls single-element arrays, which would otherwise make
        # .Count return the length of a string rather than 1.
        $includeUsers  = @($users.includeUsers)
        $excludeUsers  = @($users.excludeUsers)
        $excludeGroups = @($users.excludeGroups)
        $excludeRoles  = @($users.excludeRoles)

        # 'All' is the literal Graph uses for the All Users target.
        if ($includeUsers -notcontains 'All') { continue }

        $totalExcludedPrincipals = $excludeUsers.Count + $excludeGroups.Count + $excludeRoles.Count

        if ($excludeUsers.Count -eq 0 -and $excludeGroups.Count -eq 0) {
            New-EntraScopeFinding -Category $category `
                                   -ObjectName $policy.displayName `
                                   -ObjectId $policy.id `
                                   -ObjectType 'ConditionalAccessPolicy' `
                                   -Severity 'Risk' `
                                   -Finding 'Enabled policy targets All Users with no user or group exclusions, creating a tenant-wide lockout risk' `
                                   -Detail ("State={0}; ExcludedUsers=0; ExcludedGroups=0; ExcludedRoles={1}; GrantControls={2}" -f `
                                            $policy.state, $excludeRoles.Count,
                                            (@($policy.grantControls.builtInControls) -join ','))
        }
        elseif ($totalExcludedPrincipals -lt 2) {
            New-EntraScopeFinding -Category $category `
                                   -ObjectName $policy.displayName `
                                   -ObjectId $policy.id `
                                   -ObjectType 'ConditionalAccessPolicy' `
                                   -Severity 'Warning' `
                                   -Finding "Enabled policy targets All Users but references only $totalExcludedPrincipals excluded principal, below the recommended two break-glass accounts" `
                                   -Detail ("State={0}; ExcludedUsers={1}; ExcludedGroups={2}; ExcludedRoles={3}; GrantControls={4}" -f `
                                            $policy.state, $excludeUsers.Count, $excludeGroups.Count, $excludeRoles.Count,
                                            (@($policy.grantControls.builtInControls) -join ','))
        }
        else {
            New-EntraScopeFinding -Category $category `
                                   -ObjectName $policy.displayName `
                                   -ObjectId $policy.id `
                                   -ObjectType 'ConditionalAccessPolicy' `
                                   -Severity 'Info' `
                                   -Finding "Enabled policy targets All Users with $totalExcludedPrincipals excluded principal(s)" `
                                   -Detail ("State={0}; ExcludedUsers={1}; ExcludedGroups={2}; ExcludedRoles={3}. Verify the excluded principals are live, monitored break-glass accounts." -f `
                                            $policy.state, $excludeUsers.Count, $excludeGroups.Count, $excludeRoles.Count)
        }
    }
}
