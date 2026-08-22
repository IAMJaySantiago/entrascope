function Test-EntraScopeHighRiskScope {
    <#
    .SYNOPSIS
        Returns $true if a Graph permission name matches any configured high-risk pattern.

    .DESCRIPTION
        The high-risk list in config is made of wildcard patterns such as '*.ReadWrite.All'
        rather than exact names, because the interesting property is the SHAPE of the
        permission, not its exact spelling. '*.ReadWrite.All' catches Directory.ReadWrite.All,
        User.ReadWrite.All, Group.ReadWrite.All and every future one Microsoft adds, without
        anyone having to maintain a list.

        PowerShell's -like operator does exactly this kind of wildcard match - the same
        matching you already use in Get-ChildItem *.log.

        SECURITY NOTE ON WHY THIS IS -like AND NOT -match:
        -match takes a regular expression. A regex supplied from a config file can be crafted
        to backtrack catastrophically and hang the script for minutes on a short input (a
        "ReDoS"). -like has no such failure mode: its wildcard grammar is just * and ?, with
        no backtracking. Since patterns arrive from a file on disk, the safer operator is the
        correct choice even though the file is one the operator controls.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $ScopeName,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $HighRiskScopePattern
    )

    foreach ($pattern in $HighRiskScopePattern) {
        if ($ScopeName -like $pattern) {
            return $true
        }
    }

    return $false
}
