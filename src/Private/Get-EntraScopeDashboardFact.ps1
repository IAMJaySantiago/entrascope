function Get-EntraScopeDashboardFact {
    <#
    .SYNOPSIS
        Derives the plain-English narrative statements from the findings themselves.

    .DESCRIPTION
        These are the large statements a CSO reads while scrolling. They are the highest-stakes
        text in the whole tool, because they make CLAIMS rather than descriptions - so every one
        of them is COMPUTED from the actual findings, never hardcoded.

        WHY THAT MATTERS MORE THAN IT SOUNDS:
        Hardcoding "privileged access is where your risk concentrates" would be true for one
        tenant and false for the next. A report that states something confident and wrong, in
        48-point type, to an executive, loses the room permanently - and every accurate finding
        underneath it gets discounted too. So each rule below is gated on a threshold, and a
        rule that does not clearly apply produces NOTHING rather than reaching for something to
        say. An empty slot is always better than a fabricated one.

        The rules, in the order they are offered:

          1. CONCENTRATION  - one check holds a large share of the Risk findings
          2. WORKLOAD       - applications hold high-risk permissions
          3. DORMANT        - a privileged account is dormant and still enabled
          4. COVERAGE       - always fires; states honestly whether every check completed

        Rule 4 is the one that must never be skipped or softened. If a module failed, silence
        would let a partial run read as a clean bill of health, which is the most dangerous
        thing this report could imply.

    .OUTPUTS
        Objects with: Key (matches a chart row so the pinned chart can highlight it),
        Eyebrow, Headline, Body, Caption (the short line under the chart title), Tone.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [pscustomobject[]] $Finding,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $ModuleRun,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $ModuleFailed
    )

    # Friendly names for the categories. Kept here rather than in each module so the audit code
    # stays free of presentation concerns.
    $friendlyName = @{
        PrivilegedAccess        = 'privileged access'
        RoleAssignableGroup     = 'role-assignable groups'
        AdministrativeUnit      = 'administrative units'
        GuestLifecycle          = 'guest accounts'
        WorkloadIdentity        = 'workload identity'
        ConditionalAccess       = 'Conditional Access'
        CustomSecurityAttribute = 'custom security attributes'
        DormantAccount          = 'dormant accounts'
    }

    # One sentence per category explaining WHY that concentration matters. Written for a reader
    # who does not know what PIM is and should not need to.
    $consequence = @{
        PrivilegedAccess        = 'Accounts hold privileged roles around the clock instead of activating them when needed. Standing admin rights are the biggest multiplier on what a single phished account can do.'
        RoleAssignableGroup     = 'Group membership now grants administrator rights, so whoever can add a member can create an administrator.'
        AdministrativeUnit      = 'Delegated administrative scopes are not matching the objects they were meant to cover.'
        GuestLifecycle          = 'External accounts remain active long after the work that justified them ended. Their owners are offboarded by another organisation, not yours.'
        WorkloadIdentity        = 'Applications hold broad permissions over the directory. They have no multi-factor authentication and no leaver process.'
        ConditionalAccess       = 'Sign-in policy is either absent or configured in a way that could lock the organisation out of its own tenant.'
        CustomSecurityAttribute = 'Attribute administrators can influence access decisions that never appear in a normal access review.'
        DormantAccount          = 'Accounts sit unused but still enabled. Nobody watches an account nobody uses.'
    }

    $riskFindings = @($Finding | Where-Object { $_.Severity -eq 'Risk' })
    $totalRisk    = $riskFindings.Count
    $facts        = [System.Collections.Generic.List[object]]::new()

    # Built from its code point rather than typed literally, so this file stays pure ASCII.
    # Windows PowerShell reads a .ps1 as ANSI unless it carries a UTF-8 byte-order mark, so a
    # literal em-dash in the source parses as mojibake there and throws. Keeping the source
    # ASCII means the script behaves identically in PowerShell 5.1 and 7 regardless of encoding.
    $emDash = [char]0x2014

    # --- Rule 1: concentration -----------------------------------------------------------
    # Only fires when one check genuinely dominates. Two risks split across two checks is not
    # a concentration story and saying so would be noise dressed as insight.
    if ($totalRisk -ge 3) {

        $byCategory = $riskFindings | Group-Object -Property Category | Sort-Object Count -Descending
        $top        = $byCategory | Select-Object -First 1
        $share      = $top.Count / $totalRisk

        if ($top.Count -ge 2 -and $share -ge 0.35) {

            # The headline adapts to the actual proportion. Claiming "half" when it is 80%
            # understates; claiming it when it is 36% is simply false.
            $headline = if ($share -ge 0.66) {
                'Most of your exposure sits in one place.'
            }
            elseif ($share -ge 0.45 -and $share -le 0.55) {
                'Half your exposure sits in one place.'
            }
            else {
                '{0} of your {1} risk findings trace back to one check.' -f $top.Count, $totalRisk
            }

            $categoryName = $friendlyName[$top.Name]
            if (-not $categoryName) { $categoryName = $top.Name }

            # The -f arguments stay on the same line as the operator. PowerShell does not
            # continue an expression across a newline after -f, and splitting it there is a
            # parse error rather than a formatting choice.
            $titleCaseName = (Get-Culture).TextInfo.ToTitleCase($categoryName)
            $caption = '{0} holds {1} of the {2} Risk findings.' -f $titleCaseName, $top.Count, $totalRisk

            $facts.Add([pscustomobject]@{
                Key      = $top.Name
                Eyebrow  = 'Where it concentrates'
                Headline = $headline
                Body     = $consequence[$top.Name]
                Caption  = $caption
                Tone     = 'risk'
            })
        }
    }

    # --- Rule 2: workload identity -------------------------------------------------------
    # Counted by DISTINCT object, not by finding. One app holding four high-risk permissions is
    # one exposed application, and reporting it as "four applications" would overstate.
    $workloadRisk = @($riskFindings | Where-Object { $_.Category -eq 'WorkloadIdentity' })
    $workloadApps = @($workloadRisk | Select-Object -ExpandProperty ObjectName -Unique)

    if ($workloadApps.Count -ge 1) {
        $headline = if ($workloadApps.Count -eq 1) {
            'One application can act on your directory with no person involved.'
        }
        else {
            '{0} applications can act on your directory with no person involved.' -f $workloadApps.Count
        }

        $facts.Add([pscustomobject]@{
            Key      = 'WorkloadIdentity'
            Eyebrow  = 'Machine accounts'
            Headline = $headline
            Body     = 'Applications have no multi-factor authentication, no manager, and no leaver process. Nobody offboards an application.'
            Caption  = 'Workload identity holds {0} Risk finding(s).' -f $workloadRisk.Count
            Tone     = 'risk'
        })
    }

    # --- Rule 3: dormant privileged accounts ---------------------------------------------
    $dormantPrivileged = @($riskFindings | Where-Object {
        $_.Category -eq 'DormantAccount' -and $_.Finding -match 'PRIVILEGED'
    })

    if ($dormantPrivileged.Count -ge 1) {

        # Pull the largest inactivity figure out of the finding text so the statement can be
        # specific. Regex on our OWN generated text, not on tenant data - and if the shape ever
        # changes, $longestDays stays 0 and the wording falls back to the count instead of
        # printing a wrong number. Failing to a vaguer true statement is the right failure.
        $longestDays = 0
        foreach ($item in $dormantPrivileged) {
            if ($item.Finding -match 'dormant for (\d+) day') {
                $days = [int]$Matches[1]
                if ($days -gt $longestDays) { $longestDays = $days }
            }
        }

        $headline = if ($longestDays -gt 0 -and $dormantPrivileged.Count -eq 1) {
            "One administrator account hasn't been touched in {0} days {1} and still works." -f $longestDays, $emDash
        }
        elseif ($dormantPrivileged.Count -eq 1) {
            'One administrator account sits unused and still enabled.'
        }
        else {
            '{0} administrator accounts sit unused and still enabled.' -f $dormantPrivileged.Count
        }

        $facts.Add([pscustomobject]@{
            Key      = 'DormantAccount'
            Eyebrow  = 'Unwatched'
            Headline = $headline
            Body     = 'Dormant admin accounts are attacker-preferred precisely because nobody would notice the login.'
            Caption  = '{0} dormant account(s) carry admin rights.' -f $dormantPrivileged.Count
            Tone     = 'warning'
        })
    }

    # --- Rule 4: coverage (always fires) --------------------------------------------------
    # The honesty rule. A partial run must never be able to read as a clean result.
    $infoCount   = @($Finding | Where-Object { $_.Severity -eq 'Info' }).Count
    $ranCount    = $ModuleRun.Count
    $failedCount = $ModuleFailed.Count

    # NOTE ON WHY THESE STRINGS ARE BUILT BEFORE THE HASHTABLE RATHER THAN INSIDE IT:
    # Within a hashtable literal, PowerShell reads a comma as the separator between entries.
    # So a multi-argument format expression written inline -
    #     Headline = '{0} of {1}' -f $a, $b
    # - is parsed as "Headline = ('{0} of {1}' -f $a)" followed by a stray ", $b", which fails
    # with a misleading "hash literal was incomplete". Assigning to a variable first sidesteps
    # the ambiguity and reads better than wrapping the whole expression in another set of
    # parentheses.
    if ($failedCount -eq 0) {

        $coverageHeadline = 'All {0} checks completed.' -f $ranCount
        $coverageBody     = ('The {0} informational findings are inventory, not problems {1} the roles, ' +
                             'groups, policies and attributes examined and found sound. This is what a ' +
                             'clean result looks like.') -f $infoCount, $emDash
        $coverageCaption  = 'All {0} checks reported; nothing was skipped.' -f $ranCount

        $facts.Add([pscustomobject]@{
            Key      = 'all'
            Eyebrow  = 'Coverage'
            Headline = $coverageHeadline
            Body     = $coverageBody
            Caption  = $coverageCaption
            Tone     = 'neutral'
        })
    }
    else {

        $coverageHeadline = '{0} of {1} checks completed.' -f ($ranCount - $failedCount), $ranCount
        $coverageBody     = ('These checks did not run, and nothing below reflects them: {0}. ' +
                             'Treat their absence as unknown, not as clear.') -f ($ModuleFailed -join ', ')
        $coverageCaption  = '{0} check(s) failed to run.' -f $failedCount

        $facts.Add([pscustomobject]@{
            Key      = 'all'
            Eyebrow  = 'Incomplete coverage'
            Headline = $coverageHeadline
            Body     = $coverageBody
            Caption  = $coverageCaption
            Tone     = 'warning'
        })
    }

    return $facts.ToArray()
}
