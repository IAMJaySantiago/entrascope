function ConvertTo-EntraScopeODataLiteral {
    <#
    .SYNOPSIS
        Escapes a string so it is safe to place inside single quotes in an OData $filter.

    .DESCRIPTION
        OData filters are strings parsed on the server, which makes them the same class of
        problem as SQL or LDAP filters: if a value containing a quote is pasted straight in,
        that quote closes the literal early and whatever follows is read as filter SYNTAX
        rather than as data. That is filter injection.

            Unsafe:  displayName eq 'OBrien-with-an-apostrophe'   -> parser error, or worse
            Safe:    the apostrophe is doubled, so it stays data

        The OData escape for a single quote is to double it, exactly as in T-SQL.

        This tool deliberately keeps its exposure here tiny. Almost all matching against
        config values - the high-risk scope list, for instance - is done client-side against
        data already retrieved, so a hostile pattern can at worst produce a wrong finding,
        never a crafted server-side query. This function covers the handful of places where
        a value genuinely must reach a filter.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Value
    )

    # Control characters have no legitimate place in an Entra display name, and are how query
    # or header splitting is attempted. Reject rather than strip: silently altering input hides
    # the fact that something anomalous arrived.
    if ($Value -match '[\x00-\x1F\x7F]') {
        throw 'Value rejected: contains control characters and cannot be used in an OData filter.'
    }

    return $Value.Replace("'", "''")
}
