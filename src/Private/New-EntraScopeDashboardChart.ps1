function New-EntraScopeDashboardChart {
    <#
    .SYNOPSIS
        Builds the stacked-bar SVG for findings by check, sized to the real counts.

    .DESCRIPTION
        The chart is hand-generated SVG rather than a charting library, for the same reason the
        rest of the tool avoids dependencies: a chart library would mean either a CDN request
        (which breaks the offline, self-contained guarantee and adds a third party to a security
        report) or bundling hundreds of kilobytes of JavaScript into every generated file.

        Stacked bars are just rectangles, so the maths is small: work out how many pixels one
        finding is worth, then lay segments end to end.

        THE 2px GAPS BETWEEN SEGMENTS ARE DELIBERATE, not a rounding artefact. Adjacent fills
        need separation, and a drawn border around each segment would add visual weight and
        muddy the colour. A gap of surface colour separates them cleanly - which is why each
        segment's width has 2 subtracted and the next one starts 2 further along.

        Each row carries data-key so the pinned narrative can highlight it, and rows are sorted
        by Risk first so the worst check is at the top where the eye lands.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [pscustomobject[]] $Finding
    )

    # Geometry. The plot starts after the labels and runs to the right edge of the viewBox.
    $plotLeft   = 240
    $plotRight  = 760
    $plotWidth  = $plotRight - $plotLeft
    $rowHeight  = 35
    $barHeight  = 21
    $gap        = 2

    $friendlyName = @{
        PrivilegedAccess        = 'Privileged access'
        RoleAssignableGroup     = 'Role-assignable groups'
        AdministrativeUnit      = 'Administrative units'
        GuestLifecycle          = 'Guest lifecycle'
        WorkloadIdentity        = 'Workload identity'
        ConditionalAccess       = 'Conditional Access'
        CustomSecurityAttribute = 'Custom security attributes'
        DormantAccount          = 'Dormant accounts'
    }

    # Tally each category once, rather than filtering the collection repeatedly per row.
    $rows = @(
        foreach ($group in ($Finding | Group-Object -Property Category)) {
            $label = $friendlyName[$group.Name]
            if (-not $label) { $label = $group.Name }

            [pscustomobject]@{
                Key     = $group.Name
                Label   = $label
                Risk    = @($group.Group | Where-Object { $_.Severity -eq 'Risk' }).Count
                Warning = @($group.Group | Where-Object { $_.Severity -eq 'Warning' }).Count
                Info    = @($group.Group | Where-Object { $_.Severity -eq 'Info' }).Count
                Total   = $group.Count
            }
        }
    ) | Sort-Object -Property @{ Expression = 'Risk'; Descending = $true },
                              @{ Expression = 'Warning'; Descending = $true },
                              @{ Expression = 'Total'; Descending = $true }

    if ($rows.Count -eq 0) { return '<p class="chart-cap">No findings to chart.</p>' }

    # The axis runs to the largest single check, so the busiest bar always fills the width.
    $maxTotal = ($rows | Measure-Object -Property Total -Maximum).Maximum
    if ($maxTotal -lt 1) { $maxTotal = 1 }
    $unit = $plotWidth / $maxTotal

    $plotHeight = $rows.Count * $rowHeight
    $axisY      = $plotHeight + 6
    $viewHeight = $plotHeight + 40

    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.AppendLine(('<svg viewBox="0 0 {0} {1}" role="img" aria-label="Findings by check, segmented by severity.">' -f $plotRight, $viewHeight))

    # Gridlines at whole-finding intervals. Kept to about five so the grid stays recessive.
    $tickStep = [Math]::Max(1, [Math]::Ceiling($maxTotal / 4))
    [void]$sb.AppendLine('  <g stroke="var(--grid)" stroke-width="1">')
    for ($tick = $tickStep; $tick -le $maxTotal; $tick += $tickStep) {
        $x = [Math]::Round($plotLeft + ($tick * $unit), 1)
        [void]$sb.AppendLine(('    <line x1="{0}" y1="6" x2="{0}" y2="{1}" />' -f $x, $axisY))
    }
    [void]$sb.AppendLine('  </g>')
    [void]$sb.AppendLine(('  <line x1="{0}" y1="6" x2="{0}" y2="{1}" stroke="var(--axis)" stroke-width="1" />' -f $plotLeft, $axisY))

    $y = 14
    foreach ($row in $rows) {

        $labelY = $y + 15
        [void]$sb.AppendLine(('  <g class="row" data-key="{0}">' -f (ConvertTo-EntraScopeHtml -Value $row.Key)))
        [void]$sb.AppendLine(('    <text class="bar-label" x="{0}" y="{1}" text-anchor="end">{2}</text>' -f
                              ($plotLeft - 12), $labelY, (ConvertTo-EntraScopeHtml -Value $row.Label)))

        # Segments are emitted into one <g class="bar"> so the reveal animation can scale the
        # whole stack from the axis as a single unit.
        $segments = @(
            [pscustomobject]@{ Count = $row.Risk;    Fill = 'var(--risk)';    Ink = '' }
            [pscustomobject]@{ Count = $row.Warning; Fill = 'var(--warning)'; Ink = ' fill="#5c3e00"' }
            [pscustomobject]@{ Count = $row.Info;    Fill = 'var(--info)';    Ink = '' }
        )

        $cursor      = $plotLeft
        $labelMarkup = ''

        [void]$sb.AppendLine('    <g class="bar">')
        foreach ($segment in $segments) {
            if ($segment.Count -le 0) { continue }

            $rawWidth = $segment.Count * $unit
            # Subtract the gap so neighbouring fills never touch. Floor at 3px so a single
            # finding on a wide axis is still a visible mark rather than a hairline.
            $width = [Math]::Max(3, [Math]::Round($rawWidth - $gap, 1))

            [void]$sb.AppendLine(('      <rect x="{0}" y="{1}" width="{2}" height="{3}" rx="4" fill="{4}" />' -f
                                  [Math]::Round($cursor, 1), $y, $width, $barHeight, $segment.Fill))

            # Only label a segment wide enough to hold the text without clipping it.
            if ($width -ge 22) {
                $labelMarkup += '    <text class="seg-label" x="{0}" y="{1}" text-anchor="middle"{2}>{3}</text>{4}' -f
                                [Math]::Round($cursor + ($width / 2), 1), ($y + 15), $segment.Ink, $segment.Count, [Environment]::NewLine
            }

            $cursor += $rawWidth
        }
        [void]$sb.AppendLine('    </g>')

        if ($labelMarkup) { [void]$sb.Append($labelMarkup) }
        [void]$sb.AppendLine('  </g>')

        $y += $rowHeight
    }

    # Axis ticks.
    [void]$sb.AppendLine('  <g class="bar-tick" text-anchor="middle">')
    [void]$sb.AppendLine(('    <text x="{0}" y="{1}">0</text>' -f $plotLeft, ($axisY + 20)))
    for ($tick = $tickStep; $tick -le $maxTotal; $tick += $tickStep) {
        $x = [Math]::Round($plotLeft + ($tick * $unit), 1)
        [void]$sb.AppendLine(('    <text x="{0}" y="{1}">{2}</text>' -f $x, ($axisY + 20), $tick))
    }
    [void]$sb.AppendLine('  </g>')
    [void]$sb.AppendLine('</svg>')

    return $sb.ToString()
}
