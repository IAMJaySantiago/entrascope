function Get-EntraScopeGuestLifecycle {
    <#
    .SYNOPSIS
        Module 4 - Guest and external identity lifecycle. Lists B2B guests with creation date and
        last sign-in, and flags guests inactive beyond a configurable threshold.

    .DESCRIPTION
        THE PROBLEM THIS ADDRESSES:
        B2B guest accounts are created constantly - a document is shared, a Teams channel gets an
        external member, a vendor is added to a project - and almost never removed. They accumulate.
        Each one is a live credential belonging to someone at another organisation, over whose
        employment status, offboarding process and security posture you have no visibility. When
        that vendor's contract ends, or that contractor is dismissed, the guest object in YOUR
        tenant is not touched by THEIR offboarding. It just sits there.

        This is consistently one of the highest-yield checks in an identity audit, because the
        findings are usually numerous, genuinely stale, and safe to act on.

        THE THREE STATES REPORTED:

        1. INACTIVE. Signed in at some point, but not within the threshold. The core finding.
           A guest inactive for a year is an account that has outlived its purpose.

        2. NEVER SIGNED IN. Invited but never accepted or never used. These are the easiest wins -
           an invitation that was never taken up has no business value at all - but the account's
           AGE matters: a guest invited yesterday has simply not got round to it yet, so the
           creation date is checked before flagging.

        3. PENDING ACCEPTANCE. externalUserState is 'PendingAcceptance' - the invitation was sent
           and never redeemed. Old pending invitations are clutter, and the redemption link
           represents an outstanding standing offer of access.

        ON THE DATE COMPARISON BEING DONE IN POWERSHELL RATHER THAN IN THE FILTER:
        See Get-EntraScopeUserWithSignInActivity - Graph forbids filtering signInActivity
        together with any other property, so the userType filter runs server-side and the
        staleness arithmetic runs here.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        # Days of inactivity before a guest is considered stale.
        [ValidateRange(1, 3650)]
        [int] $StaleDayThreshold = 90,

        # Days an invitation may sit unredeemed before it is worth reporting.
        [ValidateRange(1, 3650)]
        [int] $PendingAcceptanceDayThreshold = 30
    )

    $category = 'GuestLifecycle'

    # The filter is a fixed literal, not built from any parameter, so there is nothing here for
    # a hostile value to influence.
    $result              = Get-EntraScopeUserWithSignInActivity -Filter "userType eq 'Guest'"
    $guests              = $result.Users
    $signInDataAvailable = $result.SignInDataAvailable

    Write-Verbose "Evaluating $($guests.Count) guest account(s)."

    if ($guests.Count -eq 0) {
        New-EntraScopeFinding -Category $category `
                               -ObjectName 'Guest accounts' `
                               -ObjectType 'Tenant' `
                               -Severity 'Info' `
                               -Finding 'No B2B guest accounts exist in this tenant' `
                               -Detail 'External collaboration is either unused or handled through another mechanism.'
        return
    }

    if (-not $signInDataAvailable) {
        New-EntraScopeFinding -Category $category `
                               -ObjectName 'Guest sign-in activity' `
                               -ObjectType 'Tenant' `
                               -Severity 'Warning' `
                               -Finding 'Sign-in activity data is unavailable, so guest inactivity could not be assessed' `
                               -Detail 'signInActivity requires an Entra ID P1 or P2 licence and the AuditLog.Read.All permission. Guest inventory below is still accurate.'
    }

    # UTC throughout, because Graph returns UTC. Mixing local and UTC times shifts every result
    # by the machine's offset - a bug that stays hidden until the report runs from another region.
    $nowUtc              = (Get-Date).ToUniversalTime()
    $staleCutoff         = $nowUtc.AddDays(-$StaleDayThreshold)
    $pendingCutoff       = $nowUtc.AddDays(-$PendingAcceptanceDayThreshold)
    $staleGuestCount     = 0

    foreach ($guest in $guests) {

        $guestName    = if ($guest.displayName) { $guest.displayName } else { $guest.userPrincipalName }
        $lastSignIn   = $guest.signInActivity.lastSignInDateTime
        $createdUtc   = if ($guest.createdDateTime) { ([datetime]$guest.createdDateTime).ToUniversalTime() } else { $null }

        # --- Pending invitation check -------------------------------------------------------
        # Evaluated independently of sign-in data, because a pending invitation is a state on the
        # account itself and remains detectable without a P1 licence.
        if ($guest.externalUserState -eq 'PendingAcceptance') {

            $stateChangedUtc = if ($guest.externalUserStateChangeDateTime) {
                ([datetime]$guest.externalUserStateChangeDateTime).ToUniversalTime()
            }
            else { $createdUtc }

            if ($stateChangedUtc -and $stateChangedUtc -lt $pendingCutoff) {
                $daysPending = [Math]::Floor(($nowUtc - $stateChangedUtc).TotalDays)

                New-EntraScopeFinding -Category $category `
                                       -ObjectName $guestName `
                                       -ObjectId $guest.id `
                                       -ObjectType 'Guest' `
                                       -Severity 'Warning' `
                                       -Finding "Guest invitation has been pending acceptance for $daysPending day(s)" `
                                       -Detail ("UPN={0}; Mail={1}; InvitedOrChanged={2}; ExternalUserState={3}" -f `
                                                $guest.userPrincipalName, $guest.mail,
                                                $stateChangedUtc.ToString('yyyy-MM-dd'), $guest.externalUserState)
            }
        }

        # --- Inactivity check -----------------------------------------------------------------
        if (-not $signInDataAvailable) {
            # Inventory only. Reporting inactivity here would be a guess presented as a finding.
            New-EntraScopeFinding -Category $category `
                                   -ObjectName $guestName `
                                   -ObjectId $guest.id `
                                   -ObjectType 'Guest' `
                                   -Severity 'Info' `
                                   -Finding 'Guest account present; last sign-in unknown because sign-in activity data is unavailable' `
                                   -Detail ("UPN={0}; Created={1}; Enabled={2}; ExternalUserState={3}" -f `
                                            $guest.userPrincipalName, $guest.createdDateTime,
                                            $guest.accountEnabled, $guest.externalUserState)
            continue
        }

        if (-not $lastSignIn) {
            # Never signed in. Only interesting once the account has had a fair chance to be used,
            # so the invitation age gates the finding.
            if ($createdUtc -and $createdUtc -lt $staleCutoff) {
                $daysSinceCreation = [Math]::Floor(($nowUtc - $createdUtc).TotalDays)
                $staleGuestCount++

                New-EntraScopeFinding -Category $category `
                                       -ObjectName $guestName `
                                       -ObjectId $guest.id `
                                       -ObjectType 'Guest' `
                                       -Severity 'Risk' `
                                       -Finding "Guest account has never signed in, $daysSinceCreation day(s) after being created" `
                                       -Detail ("UPN={0}; Mail={1}; Created={2}; Enabled={3}; ExternalUserState={4}" -f `
                                                $guest.userPrincipalName, $guest.mail,
                                                $createdUtc.ToString('yyyy-MM-dd'), $guest.accountEnabled, $guest.externalUserState)
            }
            continue
        }

        $lastSignInUtc = ([datetime]$lastSignIn).ToUniversalTime()

        if ($lastSignInUtc -lt $staleCutoff) {
            $daysInactive = [Math]::Floor(($nowUtc - $lastSignInUtc).TotalDays)
            $staleGuestCount++

            # An inactive guest that is still ENABLED is the live one. A disabled stale guest is
            # untidy rather than dangerous, so the severity splits on that.
            $severity = if ($guest.accountEnabled) { 'Risk' } else { 'Warning' }

            New-EntraScopeFinding -Category $category `
                                   -ObjectName $guestName `
                                   -ObjectId $guest.id `
                                   -ObjectType 'Guest' `
                                   -Severity $severity `
                                   -Finding "Guest account inactive for $daysInactive day(s), exceeding the $StaleDayThreshold day threshold" `
                                   -Detail ("UPN={0}; Mail={1}; LastSignIn={2}; Created={3}; Enabled={4}" -f `
                                            $guest.userPrincipalName, $guest.mail,
                                            $lastSignInUtc.ToString('yyyy-MM-dd'),
                                            $guest.createdDateTime, $guest.accountEnabled)
        }
    }

    # --- Tenant summary -------------------------------------------------------------------------
    New-EntraScopeFinding -Category $category `
                           -ObjectName 'Guest population summary' `
                           -ObjectType 'Tenant' `
                           -Severity 'Info' `
                           -Finding ("{0} guest account(s) present, {1} exceeding the {2} day inactivity threshold" -f `
                                     $guests.Count, $staleGuestCount, $StaleDayThreshold) `
                           -Detail ("EnabledGuests={0}; DisabledGuests={1}; SignInDataAvailable={2}" -f `
                                    @($guests | Where-Object { $_.accountEnabled }).Count,
                                    @($guests | Where-Object { -not $_.accountEnabled }).Count,
                                    $signInDataAvailable)
}
