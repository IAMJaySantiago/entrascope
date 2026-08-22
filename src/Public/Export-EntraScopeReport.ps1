function Export-EntraScopeReport {
    <#
    .SYNOPSIS
        Writes a timestamped detail CSV and a consolidated summary CSV for one report run.

    .DESCRIPTION
        TWO FILES, TWO AUDIENCES:

          findings-<timestamp>.csv  - every finding, one per row, with the evidence fields. This
                                      is the working file: filter it, sort it, assign it.

          summary-<timestamp>.csv   - one row per Category and Severity with a count. This is the
                                      trend file. Run the report monthly, keep the summaries, and
                                      you have a defensible record of posture improving or
                                      degrading over time - which is the artefact an auditor or a
                                      steering group actually wants.

        WHY TIMESTAMPED FILENAMES RATHER THAN OVERWRITING:
        Point-in-time evidence. An audit finding is a statement about a moment, and overwriting
        destroys the ability to show when something appeared or was remediated. It also means
        this function never has to overwrite an existing file, so a run cannot destroy a previous
        run's output - there is no destructive path here at all.

        A NOTE ON WHAT THESE FILES CONTAIN:
        Real display names, user principal names and object IDs. That is why the output folder is
        in .gitignore and why the CSVs should be handled as sensitive material - they are a map of
        who holds privilege in the tenant, which is exactly what an attacker would want.
    #>
    [CmdletBinding()]
    [OutputType([System.IO.FileInfo])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [pscustomobject[]] $Finding,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $OutputPath,

        # Passed in rather than generated here so that the detail file and the summary file from
        # one run always carry the identical timestamp and can be paired at a glance.
        [ValidatePattern('^\d{8}-\d{6}$')]
        [string] $RunTimestamp = (Get-Date -Format 'yyyyMMdd-HHmmss')
    )

    if (-not (Test-Path -LiteralPath $OutputPath -PathType Container)) {
        # -Force here creates missing intermediate directories. On a DIRECTORY that is safe and
        # is the documented way to do it; note that -Force on a FILE would truncate it, which is
        # why this is scoped to the directory case only.
        New-Item -Path $OutputPath -ItemType Directory -Force -ErrorAction Stop | Out-Null
        Write-Verbose "Created output folder '$OutputPath'."
    }

    $findingsFile = Join-Path -Path $OutputPath -ChildPath "findings-$RunTimestamp.csv"
    $summaryFile  = Join-Path -Path $OutputPath -ChildPath "summary-$RunTimestamp.csv"

    # --- Detail file --------------------------------------------------------------------
    try {
        # -NoTypeInformation suppresses the #TYPE header line that older PowerShell wrote, which
        # Excel and most parsers treat as a junk first row.
        # -Encoding utf8 is explicit because the default varies by platform and version, and a
        # display name with an accent in it becomes mojibake under the wrong one.
        $Finding |
            Select-Object Category, Severity, ObjectName, ObjectType, Finding, Detail, ObjectId, DetectedUtc |
            Export-Csv -LiteralPath $findingsFile -NoTypeInformation -Encoding utf8 -ErrorAction Stop
    }
    catch {
        throw "Could not write findings CSV to '$findingsFile': $($_.Exception.Message)"
    }

    # --- Summary file -------------------------------------------------------------------
    # Group-Object on two properties produces one group per Category/Severity combination, which
    # is exactly the shape of the summary. The Name property of each group is the joined key, so
    # the values are read back off the first item in the group instead of parsing that string.
    try {
        $summary = $Finding |
            Group-Object -Property Category, Severity |
            ForEach-Object {
                [pscustomobject]@{
                    Category     = $_.Group[0].Category
                    Severity     = $_.Group[0].Severity
                    FindingCount = $_.Count
                    RunTimestamp = $RunTimestamp
                }
            } |
            Sort-Object Category, @{ Expression = { @{ 'Risk' = 0; 'Warning' = 1; 'Info' = 2 }[$_.Severity] } }

        $summary | Export-Csv -LiteralPath $summaryFile -NoTypeInformation -Encoding utf8 -ErrorAction Stop
    }
    catch {
        throw "Could not write summary CSV to '$summaryFile': $($_.Exception.Message)"
    }

    Write-Host "Detail CSV : $findingsFile" -ForegroundColor Green
    Write-Host "Summary CSV: $summaryFile"  -ForegroundColor Green

    # Returning FileInfo objects rather than paths lets a caller pipe straight into Get-Content,
    # Send-MailMessage or an archive step without re-resolving anything.
    return @(
        (Get-Item -LiteralPath $findingsFile),
        (Get-Item -LiteralPath $summaryFile)
    )
}
