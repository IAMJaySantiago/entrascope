function Resolve-EntraScopePrincipal {
    <#
    .SYNOPSIS
        Turns a principal object ID into a display name and object type, with caching.

    .DESCRIPTION
        Role assignments, PIM eligibilities and app grants all identify people and apps by
        GUID only. A report full of GUIDs is useless to a human, so each one must be looked up.

        The catch: the SAME admin typically holds several roles, so a naive implementation
        re-queries Graph for the same GUID over and over. On a tenant with 60 role assignments
        spread across 12 admins that is 60 calls where 12 would do - and a fast route to being
        throttled.

        The fix is a cache: a hashtable the CALLER owns and passes in. A hashtable is just a
        lookup table (key -> value); here the key is the object ID and the value is the resolved
        principal. Because the caller owns it, the cache lives exactly as long as one report run
        and is never shared between runs, so stale data cannot leak from one report into the next.

        Failure is non-fatal by design. A deleted-but-still-referenced principal, or an object
        the signed-in user cannot read, yields a placeholder rather than killing the module -
        "this role assignment exists but its principal cannot be resolved" is itself worth seeing.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        # GUID shape is enforced before the value is ever interpolated into a URL path.
        [Parameter(Mandatory)]
        [ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
        [string] $PrincipalId,

        [Parameter(Mandatory)]
        [hashtable] $Cache
    )

    if ($Cache.ContainsKey($PrincipalId)) {
        return $Cache[$PrincipalId]
    }

    try {
        $object = Invoke-EntraScopeGraphRequest -Uri "/v1.0/directoryObjects/$PrincipalId" -NoPaging |
            Select-Object -First 1

        # Graph tags every directory object with an '@odata.type' such as '#microsoft.graph.user'.
        # Stripping the prefix leaves a clean 'user' / 'group' / 'servicePrincipal', which is how
        # this tool tells a human admin apart from a service principal holding the same role.
        $objectType = ($object.'@odata.type' -replace '^#microsoft\.graph\.', '')

        $displayName = if ($object.displayName) { $object.displayName } else { '(no display name)' }
        if (-not $objectType) { $objectType = 'unknown' }

        $resolved = [pscustomobject]@{
            DisplayName       = $displayName
            UserPrincipalName = $object.userPrincipalName
            ObjectType        = $objectType
            AccountEnabled    = $object.accountEnabled
            Resolved          = $true
        }
    }
    catch {
        Write-Verbose "Could not resolve principal $PrincipalId - $($_.Exception.Message)"

        $resolved = [pscustomobject]@{
            DisplayName       = "(unresolvable principal $PrincipalId)"
            UserPrincipalName = $null
            ObjectType        = 'unknown'
            AccountEnabled    = $null
            Resolved          = $false
        }
    }

    $Cache[$PrincipalId] = $resolved
    return $resolved
}
