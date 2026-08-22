function Show-EntraScopeReport {
    <#
    .SYNOPSIS
        Renders findings to the console, grouped by module and colour-coded by severity.

    .DESCRIPTION
        HOW THE COLOURING WORKS, AND WHY IT IS NOT DONE PER ROW:
        Format-Table produces a single block of formatted text; it has no per-row colour concept.
        So rather than fight it, the findings are sorted into severity buckets first, each bucket
        is formatted into a string with Out-String, and each string is written in one colour.

        The reading order is deliberate: Risk, then Warning, then Info, within each module. A
        report that opens with forty Info lines is a report whose Risk findings get scrolled past.

    .PARAMETER Finding
        The finding objects to render. Accepts pipeline input, so this composes naturally with
        the audit functions: Get-EntraScopeGuestLifecycle | Show-EntraScopeReport
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline)]
        [AllowEmptyCollection()]
        [pscustomobject[]] $Finding
    )

    # A pipeline-aware function runs its process block once per input item. Collecting into a
    # list here and rendering in end{} means the grouping below sees the complete set, rather
    # than trying to format one finding at a time.
    begin {
        $allFindings = [System.Collections.Generic.List[object]]::new()
    }

    process {
        foreach ($item in $Finding) {
            if ($item) { $allFindings.Add($item) }
        }
    }

    end {
        if ($allFindings.Count -eq 0) {
            Write-Host 'No findings were produced.' -ForegroundColor Yellow
            return
        }

        $severityColour = @{
            'Risk'    = 'Red'
            'Warning' = 'Yellow'
            'Info'    = 'Gray'
        }

        # Severity is a string, so sorting it alphabetically would give Info, Risk, Warning -
        # exactly the wrong order. This map forces the intended precedence.
        $severityOrder = @{ 'Risk' = 0; 'Warning' = 1; 'Info' = 2 }

        Write-Host ''
        Write-Host ('=' * 100) -ForegroundColor Cyan
        Write-Host ' ENTRASCOPE  /  IDENTITY POSTURE REPORT' -ForegroundColor Cyan
        Write-Host ('=' * 100) -ForegroundColor Cyan

        foreach ($group in ($allFindings | Group-Object -Property Category | Sort-Object Name)) {

            $riskCount    = @($group.Group | Where-Object { $_.Severity -eq 'Risk' }).Count
            $warningCount = @($group.Group | Where-Object { $_.Severity -eq 'Warning' }).Count

            Write-Host ''
            Write-Host ('-' * 100) -ForegroundColor White
            Write-Host (' {0}   [{1} finding(s): {2} Risk, {3} Warning]' -f `
                        $group.Name, $group.Count, $riskCount, $warningCount) -ForegroundColor White
            Write-Host ('-' * 100) -ForegroundColor White

            # Fixed column widths rather than -AutoSize. -AutoSize measures only the rows in the
            # call it is given, so formatting each severity bucket separately would size every
            # bucket differently and the columns would not line up down the module. Fixed widths
            # make the three buckets read as one continuous table.
            # ObjectId and DetectedUtc are omitted here and kept for the CSV - the console is for
            # reading, the CSV is for evidence.
            $columns = @(
                @{ Name = 'Severity';   Expression = { $_.Severity };   Width = 8  }
                @{ Name = 'ObjectName'; Expression = { $_.ObjectName }; Width = 34 }
                @{ Name = 'ObjectType'; Expression = { $_.ObjectType }; Width = 18 }
                @{ Name = 'Finding';    Expression = { $_.Finding }                }
            )

            # The header belongs to the module, not to each severity, so it is printed once with
            # the first bucket that has rows and suppressed thereafter.
            $headerShown = $false

            foreach ($severity in @('Risk', 'Warning', 'Info')) {

                $bucket = @($group.Group | Where-Object { $_.Severity -eq $severity })
                if ($bucket.Count -eq 0) { continue }

                $formatParameters = @{ Property = $columns; Wrap = $true }
                if ($headerShown) { $formatParameters['HideTableHeaders'] = $true }

                # -Wrap keeps long finding text readable instead of truncating it with an
                # ellipsis, which would hide the most useful part of the line.
                $table = $bucket |
                    Sort-Object -Property @{ Expression = { $severityOrder[$_.Severity] } }, ObjectName |
                    Format-Table @formatParameters |
                    Out-String

                Write-Host $table.Trim("`r", "`n") -ForegroundColor $severityColour[$severity]
                $headerShown = $true
            }
        }

        # --- Closing tally --------------------------------------------------------------
        $totalRisk    = @($allFindings | Where-Object { $_.Severity -eq 'Risk' }).Count
        $totalWarning = @($allFindings | Where-Object { $_.Severity -eq 'Warning' }).Count
        $totalInfo    = @($allFindings | Where-Object { $_.Severity -eq 'Info' }).Count

        Write-Host ''
        Write-Host ('=' * 100) -ForegroundColor Cyan
        Write-Host (' TOTAL: {0} finding(s)' -f $allFindings.Count) -ForegroundColor Cyan
        Write-Host ('   Risk    : {0}' -f $totalRisk)    -ForegroundColor Red
        Write-Host ('   Warning : {0}' -f $totalWarning) -ForegroundColor Yellow
        Write-Host ('   Info    : {0}' -f $totalInfo)    -ForegroundColor Gray
        Write-Host ('=' * 100) -ForegroundColor Cyan
        Write-Host ''
    }
}
