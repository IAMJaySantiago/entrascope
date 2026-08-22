function Get-EntraScopeUserWithSignInActivity {
    <#
    .SYNOPSIS
        Fetches users including signInActivity, degrading gracefully when that data is unavailable.

    .DESCRIPTION
        Both the guest lifecycle and dormant account modules need the same thing - a set of users
        with their last sign-in date - and both hit the same three constraints. Those constraints
        are unusual enough that they are worth solving once, here, rather than twice, subtly
        differently, in two audit modules.

        CONSTRAINT 1 - signInActivity CANNOT BE FILTERED ALONGSIDE ANYTHING ELSE.
        Graph's documentation is explicit: signInActivity supports $filter, "but not with any
        other filterable properties." So a query like

            $filter=userType eq 'Guest' and signInActivity/lastSignInDateTime le 2025-01-01

        is rejected. The only workable shape is to filter server-side on the cheap property
        (userType), retrieve signInActivity as a selected field, and evaluate the date threshold
        client-side in PowerShell. That is why the staleness comparison in the calling modules
        looks like ordinary date arithmetic instead of a filter - it is not an oversight.

        CONSTRAINT 2 - THE PAGE SIZE DROPS.
        Selecting signInActivity reduces the maximum page size from 999 to 500. Asking for more
        does not error; Graph silently returns 500. $top is set accordingly so the intent matches
        the behaviour.

        CONSTRAINT 3 - IT NEEDS A LICENCE AND AN EXTRA PERMISSION.
        signInActivity requires Entra ID P1 or P2 and the AuditLog.Read.All permission. Where
        either is missing, the request fails. Rather than let that kill two whole modules, this
        function retries once WITHOUT signInActivity and reports back that the data is
        unavailable, so the caller can still report account inventory and say plainly that
        staleness could not be determined. A report that admits what it could not check is
        trustworthy; one that quietly omits it is not.

    .OUTPUTS
        A hashtable with two keys:
            Users               - the retrieved user objects
            SignInDataAvailable - $true if signInActivity was returned, $false if degraded
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        # An OData filter expression on cheap, filterable user properties only. Callers pass
        # fixed literals such as "userType eq 'Guest'" - no config or user input reaches this.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $Filter
    )

    $baseProperties = 'id,displayName,userPrincipalName,mail,userType,accountEnabled,createdDateTime,externalUserState,externalUserStateChangeDateTime'

    # [uri]::EscapeDataString turns spaces and quotes into their percent-encoded form so the
    # filter survives the trip intact regardless of what is in it.
    $encodedFilter = [uri]::EscapeDataString($Filter)

    try {
        # $top=500 is the documented ceiling once signInActivity is selected.
        $users = Invoke-EntraScopeGraphRequest -Uri (
            "/v1.0/users?`$filter=$encodedFilter&`$select=$baseProperties,signInActivity&`$top=500"
        )

        return @{
            Users               = $users
            SignInDataAvailable = $true
        }
    }
    catch {
        Write-Warning "Could not retrieve signInActivity (Entra ID P1/P2 licence and AuditLog.Read.All are both required). Retrying without sign-in data. Underlying error: $($_.Exception.Message)"

        # The retry drops signInActivity only. If this fails too, the problem is not the licence
        # and the exception is allowed to propagate to the calling module's own catch block.
        $users = Invoke-EntraScopeGraphRequest -Uri (
            "/v1.0/users?`$filter=$encodedFilter&`$select=$baseProperties&`$top=999"
        )

        return @{
            Users               = $users
            SignInDataAvailable = $false
        }
    }
}
