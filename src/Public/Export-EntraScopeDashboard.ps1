function Export-EntraScopeDashboard {
    <#
    .SYNOPSIS
        Writes a self-contained HTML dashboard for one report run, and optionally opens it.

    .DESCRIPTION
        The CSV files are the machine-readable evidence. This is the human view of the same run:
        an executive can read the four large statements and leave with an accurate picture, while
        whoever has to act on it works from the table below.

        SELF-CONTAINED BY DESIGN. Every byte - stylesheet, script, chart - is written into the
        single .html file. No CDN, no external font, no network request of any kind. That matters
        for three reasons: the file works on an air-gapped machine, it survives being emailed to
        an auditor, and a security report that phones out to a third party when opened is a
        contradiction in terms.

        EVERY TENANT-SUPPLIED STRING IS HTML-ENCODED via ConvertTo-EntraScopeHtml. That function
        carries the full reasoning; the short version is that Entra display names are
        attacker-influenceable, and pasting one unencoded into a report builds stored XSS aimed
        at the administrator reading it.

        NOTHING IS ANIMATED THAT COULD MISLEAD. Bars grow and the ring sweeps, because those are
        marks drawing themselves. No figure ever counts up from zero: a report that displays "0
        findings need attention" for even half a second is a report that lied, and this one is
        read by people making decisions on it.

    .PARAMETER OpenDashboard
        Launch the finished file in the default browser. Off by default - a scheduled run should
        not spawn a browser window on somebody's console.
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

        [ValidatePattern('^\d{8}-\d{6}$')]
        [string] $RunTimestamp = (Get-Date -Format 'yyyyMMdd-HHmmss'),

        # Shown in the header. Pass an empty string to omit it entirely - useful when the report
        # is going to be shared as a work sample rather than used internally.
        [AllowEmptyString()]
        [string] $TenantName = '',

        [AllowEmptyCollection()]
        [string[]] $ModuleRun = @(),

        [AllowEmptyCollection()]
        [string[]] $ModuleFailed = @(),

        [switch] $OpenDashboard
    )

    if (-not (Test-Path -LiteralPath $OutputPath -PathType Container)) {
        New-Item -Path $OutputPath -ItemType Directory -Force -ErrorAction Stop | Out-Null
    }

    $dashboardFile = Join-Path -Path $OutputPath -ChildPath "dashboard-$RunTimestamp.html"

    # --- Tallies ------------------------------------------------------------------------
    $riskCount    = @($Finding | Where-Object { $_.Severity -eq 'Risk' }).Count
    $warningCount = @($Finding | Where-Object { $_.Severity -eq 'Warning' }).Count
    $infoCount    = @($Finding | Where-Object { $_.Severity -eq 'Info' }).Count
    $totalCount   = $Finding.Count

    # Ring geometry. Guarded against a zero total so an empty run cannot divide by zero.
    $riskDegrees    = if ($totalCount -gt 0) { [Math]::Round(($riskCount / $totalCount) * 360, 2) } else { 0 }
    $warningDegrees = if ($totalCount -gt 0) { [Math]::Round((($riskCount + $warningCount) / $totalCount) * 360, 2) } else { 0 }
    $riskPercent    = if ($totalCount -gt 0) { [Math]::Round(($riskCount / $totalCount) * 100) } else { 0 }

    $headline = if ($riskCount -eq 0) {
        'No findings need immediate attention.'
    }
    elseif ($riskCount -eq 1) {
        '1 finding needs attention now.'
    }
    else {
        '{0} findings need attention now.' -f $riskCount
    }

    # Built from its code point so this file stays pure ASCII - see Get-EntraScopeDashboardFact
    # for why a literal em-dash in a .ps1 breaks under Windows PowerShell.
    $emDash = [char]0x2014

    $subhead = if ($riskCount -eq 0) {
        'Nothing in this tenant is graded as exploitable today. The findings below are drift and inventory.'
    }
    else {
        'Each one is exploitable as the tenant stands today {0} not a theoretical weakness or a future concern.' -f $emDash
    }

    $facts    = @(Get-EntraScopeDashboardFact -Finding $Finding -ModuleRun $ModuleRun -ModuleFailed $ModuleFailed)
    $chartSvg = New-EntraScopeDashboardChart -Finding $Finding
    $template = Get-EntraScopeDashboardTemplate

    # --- Assemble ------------------------------------------------------------------------
    # A StringBuilder rather than repeated string concatenation: strings are immutable in .NET,
    # so "$html += ..." rebuilds the entire document on every line. On a report with hundreds of
    # findings that is thousands of full copies of a growing string.
    $sb = [System.Text.StringBuilder]::new()

    [void]$sb.AppendLine('<!doctype html>')
    [void]$sb.AppendLine('<html lang="en">')
    [void]$sb.AppendLine('<head>')
    [void]$sb.AppendLine('<meta charset="utf-8">')
    [void]$sb.AppendLine('<meta name="viewport" content="width=device-width, initial-scale=1">')
    [void]$sb.AppendLine('<title>EntraScope</title>')
    [void]$sb.AppendLine('<style>')
    [void]$sb.AppendLine($template.Style)
    [void]$sb.AppendLine('</style>')
    [void]$sb.AppendLine('</head>')
    [void]$sb.AppendLine('<body>')
    [void]$sb.AppendLine('<div class="progress" aria-hidden="true"></div>')

    $safeTenant = ConvertTo-EntraScopeHtml -Value $TenantName
    $runDate    = [datetime]::ParseExact($RunTimestamp, 'yyyyMMdd-HHmmss', $null)

    # Sticky chrome + condensing stat strip
    [void]$sb.AppendLine('<div class="sticky" id="sticky">')
    [void]$sb.AppendLine('  <div class="sticky-inner">')
    [void]$sb.AppendLine('    <span class="sticky-title">EntraScope</span>')
    if ($safeTenant) { [void]$sb.AppendLine(('    <span>{0}</span>' -f $safeTenant)) }
    [void]$sb.AppendLine('  </div>')
    [void]$sb.AppendLine('  <div class="strip" id="strip"><div class="strip-inner">')
    [void]$sb.AppendLine(('    <button class="s-item risk" data-jump="Risk"><i class="dot" style="background:var(--risk)"></i><b>{0}</b> Risk</button>' -f $riskCount))
    [void]$sb.AppendLine(('    <button class="s-item" data-jump="Warning"><i class="dot" style="background:var(--warning)"></i><b>{0}</b> Warning</button>' -f $warningCount))
    [void]$sb.AppendLine(('    <button class="s-item" data-jump="Info"><i class="dot" style="background:var(--info)"></i><b>{0}</b> Info</button>' -f $infoCount))
    [void]$sb.AppendLine(('    <span class="s-total">{0} findings &middot; {1} of {2} checks</span>' -f
                          $totalCount, ($ModuleRun.Count - $ModuleFailed.Count), $ModuleRun.Count))
    [void]$sb.AppendLine('  </div></div>')
    [void]$sb.AppendLine('</div>')

    [void]$sb.AppendLine('<div class="wrap">')

    # Hero. The figure is in the markup at full value - it is never animated up from zero.
    [void]$sb.AppendLine('  <header class="hero">')
    [void]$sb.AppendLine('    <div>')
    [void]$sb.AppendLine(('      <div class="eyebrow">Identity posture &middot; {0}</div>' -f $runDate.ToString('d MMMM yyyy')))
    [void]$sb.AppendLine(('      <h1>{0}</h1>' -f (ConvertTo-EntraScopeHtml -Value $headline)))
    [void]$sb.AppendLine(('      <p class="hero-sub">{0}</p>' -f (ConvertTo-EntraScopeHtml -Value $subhead)))
    [void]$sb.AppendLine('    </div>')
    [void]$sb.AppendLine('    <div class="ring-wrap reveal">')
    [void]$sb.AppendLine(('      <div class="ring" style="--risk-deg:{0}deg; --warn-deg:{1}deg" aria-hidden="true"></div>' -f $riskDegrees, $warningDegrees))
    [void]$sb.AppendLine('      <div class="ring-mid">')
    [void]$sb.AppendLine(('        <div class="ring-num">{0}%</div>' -f $riskPercent))
    [void]$sb.AppendLine('        <div class="ring-cap">At risk</div>')
    [void]$sb.AppendLine('      </div>')
    [void]$sb.AppendLine('    </div>')
    [void]$sb.AppendLine('    <div class="hero-meta">')
    if ($safeTenant) { [void]$sb.AppendLine(('      <span><b>Tenant</b> {0}</span>' -f $safeTenant)) }
    [void]$sb.AppendLine(('      <span><b>Completed</b> {0}</span>' -f $runDate.ToString('HH:mm')))
    [void]$sb.AppendLine(('      <span><b>Coverage</b> {0} of {1} checks</span>' -f ($ModuleRun.Count - $ModuleFailed.Count), $ModuleRun.Count))
    [void]$sb.AppendLine('      <span><b>Access used</b> read-only</span>')
    [void]$sb.AppendLine('    </div>')
    [void]$sb.AppendLine('  </header>')

    # Stat tiles - each one an anchor into the filtered findings table.
    $tiles = @(
        @{ Sev = 'Risk';    Count = $riskCount;    Foot = 'Exploitable today';    Class = ' is-risk' }
        @{ Sev = 'Warning'; Count = $warningCount; Foot = 'Drifting toward risk'; Class = '' }
        @{ Sev = 'Info';    Count = $infoCount;    Foot = 'Inventory, no defect'; Class = '' }
    )
    [void]$sb.AppendLine('  <section class="reveal" id="tiles-section"><div class="tiles">')
    foreach ($tile in $tiles) {
        [void]$sb.AppendLine(('    <button class="tile{0} spot" data-jump="{1}">' -f $tile.Class, $tile.Sev))
        [void]$sb.AppendLine(('      <div class="tile-label">{0}</div>' -f $tile.Sev))
        [void]$sb.AppendLine(('      <div class="tile-value">{0}</div>' -f $tile.Count))
        [void]$sb.AppendLine(('      <div class="tile-foot">{0} <span class="tile-go">&rarr;</span></div>' -f $tile.Foot))
        [void]$sb.AppendLine('    </button>')
    }
    [void]$sb.AppendLine('    <button class="tile spot" data-jump="all">')
    [void]$sb.AppendLine('      <div class="tile-label">Total findings</div>')
    [void]$sb.AppendLine(('      <div class="tile-value">{0}</div>' -f $totalCount))
    [void]$sb.AppendLine(('      <div class="tile-foot">Across {0} checks <span class="tile-go">&rarr;</span></div>' -f $ModuleRun.Count))
    [void]$sb.AppendLine('    </button>')
    [void]$sb.AppendLine('  </div></section>')

    # Scrollytelling: narrative steps on the left, pinned chart on the right.
    [void]$sb.AppendLine('  <div class="story">')
    [void]$sb.AppendLine('    <div class="story-steps">')
    foreach ($fact in $facts) {
        $toneClass = switch ($fact.Tone) { 'warning' { ' warning' } 'neutral' { ' neutral' } default { '' } }
        [void]$sb.AppendLine(('      <div class="step" data-key="{0}" data-tone="{1}" data-cap="{2}">' -f
                              (ConvertTo-EntraScopeHtml -Value $fact.Key),
                              (ConvertTo-EntraScopeHtml -Value $fact.Tone),
                              (ConvertTo-EntraScopeHtml -Value $fact.Caption)))
        [void]$sb.AppendLine(('        <div class="step-eyebrow{0}">{1}</div>' -f $toneClass, (ConvertTo-EntraScopeHtml -Value $fact.Eyebrow)))
        [void]$sb.AppendLine(('        <h2>{0}</h2>' -f (ConvertTo-EntraScopeHtml -Value $fact.Headline)))
        [void]$sb.AppendLine(('        <p>{0}</p>' -f (ConvertTo-EntraScopeHtml -Value $fact.Body)))
        [void]$sb.AppendLine('      </div>')
    }
    [void]$sb.AppendLine('    </div>')
    [void]$sb.AppendLine('    <div class="story-visual"><div class="panel chart-card spot reveal">')
    [void]$sb.AppendLine('      <div class="sec-head" style="margin-bottom:6px"><h3>Findings by check</h3>')
    [void]$sb.AppendLine('        <div class="legend"><span><i class="dot" style="background:var(--risk)"></i>Risk</span>')
    [void]$sb.AppendLine('        <span><i class="dot" style="background:var(--warning)"></i>Warning</span>')
    [void]$sb.AppendLine('        <span><i class="dot" style="background:var(--info)"></i>Info</span></div></div>')
    [void]$sb.AppendLine(('      <div class="chart-cap" id="chart-cap">{0} checks, {1} findings.</div>' -f $ModuleRun.Count, $totalCount))
    [void]$sb.AppendLine($chartSvg)
    [void]$sb.AppendLine('    </div></div>')
    [void]$sb.AppendLine('  </div>')

    # What to fix first - Risk then Warning, capped so the section stays scannable.
    $priority = @($Finding | Where-Object { $_.Severity -eq 'Risk' }) +
                @($Finding | Where-Object { $_.Severity -eq 'Warning' }) |
                Select-Object -First 12

    if ($priority.Count -gt 0) {
        [void]$sb.AppendLine('  <section class="reveal" style="margin-top:56px">')
        [void]$sb.AppendLine('    <div class="sec-head"><h3>What to fix first</h3><div class="sec-note">Highest impact first</div></div>')
        [void]$sb.AppendLine('    <div class="panel spot">')
        foreach ($item in $priority) {
            $chipClass = if ($item.Severity -eq 'Risk') { 'chip-risk' } else { 'chip-warning' }
            [void]$sb.AppendLine('      <div class="risk-item">')
            [void]$sb.AppendLine(('        <span class="chip {0}">{1}</span><div class="risk-body">' -f $chipClass, $item.Severity))
            [void]$sb.AppendLine(('        <div class="risk-name">{0}</div>' -f (ConvertTo-EntraScopeHtml -Value $item.ObjectName)))
            [void]$sb.AppendLine(('        <div class="risk-finding">{0}</div>' -f (ConvertTo-EntraScopeHtml -Value $item.Finding)))
            [void]$sb.AppendLine(('        <div class="cat">{0} &middot; {1}</div>' -f
                                  (ConvertTo-EntraScopeHtml -Value $item.Category),
                                  (ConvertTo-EntraScopeHtml -Value $item.ObjectType)))
            [void]$sb.AppendLine('      </div></div>')
        }
        [void]$sb.AppendLine('    </div></section>')
    }

    # Every finding.
    [void]$sb.AppendLine('  <section class="reveal" id="findings">')
    [void]$sb.AppendLine(('    <div class="sec-head"><h3>Every finding</h3><div class="sec-note">{0} findings &middot; identical rows to the CSV export</div></div>' -f $totalCount))
    [void]$sb.AppendLine('    <div class="filters">')
    [void]$sb.AppendLine(('      <button class="fbtn" aria-pressed="true" data-sev="all">All {0}</button>' -f $totalCount))
    [void]$sb.AppendLine(('      <button class="fbtn" aria-pressed="false" data-sev="Risk">Risk {0}</button>' -f $riskCount))
    [void]$sb.AppendLine(('      <button class="fbtn" aria-pressed="false" data-sev="Warning">Warning {0}</button>' -f $warningCount))
    [void]$sb.AppendLine(('      <button class="fbtn" aria-pressed="false" data-sev="Info">Info {0}</button>' -f $infoCount))
    [void]$sb.AppendLine('      <input class="search" type="search" placeholder="Search findings&hellip;" aria-label="Search findings">')
    [void]$sb.AppendLine('    </div>')
    [void]$sb.AppendLine('    <div class="panel tbl-scroll spot"><table id="tbl">')
    [void]$sb.AppendLine('      <thead><tr><th>Severity</th><th>Object</th><th>Check</th><th>Finding</th></tr></thead><tbody>')

    $severityOrder = @{ 'Risk' = 0; 'Warning' = 1; 'Info' = 2 }
    $ordered = $Finding | Sort-Object -Property @{ Expression = { $severityOrder[$_.Severity] } }, Category, ObjectName

    foreach ($item in $ordered) {
        $chipClass = switch ($item.Severity) { 'Risk' { 'chip-risk' } 'Warning' { 'chip-warning' } default { 'chip-info' } }
        [void]$sb.AppendLine(('        <tr data-sev="{0}"><td><span class="chip {1}">{0}</span></td><td class="obj">{2}</td><td class="mod">{3}</td><td>{4}</td></tr>' -f
                              $item.Severity, $chipClass,
                              (ConvertTo-EntraScopeHtml -Value $item.ObjectName),
                              (ConvertTo-EntraScopeHtml -Value $item.Category),
                              (ConvertTo-EntraScopeHtml -Value $item.Finding)))
    }

    [void]$sb.AppendLine('      </tbody></table>')
    [void]$sb.AppendLine('      <div class="empty" id="empty" hidden>No findings match this filter.</div>')
    [void]$sb.AppendLine('    </div></section>')

    [void]$sb.AppendLine('  <footer>')
    [void]$sb.AppendLine('    Generated by <code>entrascope.ps1</code> &mdash; a read-only audit.')
    [void]$sb.AppendLine('    No object in this tenant was created, modified or deleted.<br>')
    [void]$sb.AppendLine('    This file contains real directory data. Treat it as sensitive: it is a map of who holds privilege.')
    [void]$sb.AppendLine('  </footer>')
    [void]$sb.AppendLine('</div>')
    [void]$sb.AppendLine('<script>')
    [void]$sb.AppendLine($template.Script)
    [void]$sb.AppendLine('</script>')
    [void]$sb.AppendLine('</body>')
    [void]$sb.AppendLine('</html>')

    try {
        # UTF-8 without a byte-order mark. A BOM at the start of an HTML file can be rendered as
        # stray characters before the doctype by some browsers and tools.
        [System.IO.File]::WriteAllText($dashboardFile, $sb.ToString(), [System.Text.UTF8Encoding]::new($false))
    }
    catch {
        throw "Could not write the dashboard to '$dashboardFile': $($_.Exception.Message)"
    }

    Write-Host "Dashboard  : $dashboardFile" -ForegroundColor Green

    if ($OpenDashboard) {
        try {
            # Hands the local file to whatever the user has set as their default browser.
            Start-Process -FilePath $dashboardFile -ErrorAction Stop
        }
        catch {
            Write-Warning "Could not open the dashboard automatically: $($_.Exception.Message)"
        }
    }

    return (Get-Item -LiteralPath $dashboardFile)
}
