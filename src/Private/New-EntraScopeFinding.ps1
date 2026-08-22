function New-EntraScopeFinding {
    <#
    .SYNOPSIS
        Builds one finding object. Every audit module emits these and nothing else.

    .DESCRIPTION
        This is a "factory" - a function whose only job is to stamp out objects of a
        consistent shape. It exists so that eight independently-written audit modules
        cannot drift apart on field names or severity spelling. Think of it as the schema
        for the report: if a column needs adding, it gets added here once and every module
        gets it for free.

        Severity is constrained by ValidateSet, so a typo like 'Warn' fails at the point of
        the mistake with a clear message, rather than producing a report with a phantom
        severity that the console colouring and the summary CSV both silently ignore.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        # Which audit module produced this. Groups the console output and the summary CSV.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $Category,

        # Human-readable name of the thing the finding is about (user, group, app, policy...).
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $ObjectName,

        # What is true about it, in one sentence a non-engineer can read.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $Finding,

        #   Risk    - exploitable as it stands today
        #   Warning - drift that becomes risk if left alone
        #   Info    - inventory, no defect implied
        [Parameter(Mandatory)]
        [ValidateSet('Info', 'Warning', 'Risk')]
        [string] $Severity,

        [string] $ObjectId = '',

        [string] $ObjectType = '',

        # Supporting evidence: dates, scopes, IDs. This is what someone needs in order to
        # verify the finding without re-running the tool.
        [string] $Detail = ''
    )

    [pscustomobject]@{
        Category    = $Category
        Severity    = $Severity
        ObjectName  = $ObjectName
        ObjectType  = $ObjectType
        Finding     = $Finding
        Detail      = $Detail
        ObjectId    = $ObjectId
        DetectedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    }
}
