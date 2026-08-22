function Get-EntraScopeConfig {
    <#
    .SYNOPSIS
        Loads config.json, falling back to config.example.json, and validates it.

    .DESCRIPTION
        THE FALLBACK CHAIN, AND WHY IT EXISTS:

            config.json          <- your real values.    In .gitignore. Never committed.
            config.example.json  <- placeholder values.  Committed, so the repo runs on clone.
            parameter defaults   <- last resort, inside each audit function.

        This is a common pattern for tools that live in a public repo. Someone can clone this
        project and run it immediately with sensible defaults, while your actual thresholds
        stay on your machine. Because the loader prefers config.json and that file is
        git-ignored, there is no sequence of ordinary actions that commits real values.

        WHY -AsHashtable:
        ConvertFrom-Json returns a PSCustomObject by default, and testing whether a property
        exists on one is awkward. -AsHashtable (PowerShell 7 and later) returns a plain
        hashtable where .ContainsKey() answers the question directly - which is what the
        validation below needs.

        VALIDATION IS NOT OPTIONAL HERE. This file is external input. A missing key would
        otherwise surface much later as a null threshold, and a null day-threshold silently
        turns "flag guests inactive over 90 days" into "flag every guest" - a report that is
        confidently wrong is worse than one that fails.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        # Optional explicit path. When omitted, the fallback chain above is used.
        [ValidateScript({
            if (-not (Test-Path -LiteralPath $_ -PathType Leaf)) {
                throw "Config file not found: $_"
            }
            $true
        })]
        [string] $ConfigPath
    )

    # $PSScriptRoot is this file's folder (src\Public). The repo root is two levels up.
    $repositoryRoot = Split-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -Parent

    if (-not $ConfigPath) {
        $realConfig    = Join-Path -Path $repositoryRoot -ChildPath 'config.json'
        $exampleConfig = Join-Path -Path $repositoryRoot -ChildPath 'config.example.json'

        if (Test-Path -LiteralPath $realConfig -PathType Leaf) {
            $ConfigPath = $realConfig
        }
        elseif (Test-Path -LiteralPath $exampleConfig -PathType Leaf) {
            $ConfigPath = $exampleConfig
            Write-Warning "config.json not found - using placeholder values from config.example.json."
        }
        else {
            throw "Neither config.json nor config.example.json was found in '$repositoryRoot'."
        }
    }

    try {
        $config = Get-Content -LiteralPath $ConfigPath -Raw -ErrorAction Stop |
            ConvertFrom-Json -AsHashtable -ErrorAction Stop
    }
    catch {
        # The path is named but the file's CONTENTS are not echoed into the error. An error
        # message is the easiest place to accidentally leak the contents of a config file.
        throw "Could not read or parse '$ConfigPath'. Check that it is valid JSON. $($_.Exception.Message)"
    }

    # --- Validate the numeric thresholds -------------------------------------------------
    # Each must be present, be a whole number, and fall in a sane range. 3650 days is ten
    # years; anything beyond that is a typo rather than an intention.
    $integerKeys = @(
        'guestStaleDayThreshold',
        'guestPendingAcceptanceDayThreshold',
        'dormantDayThreshold',
        'privilegedDormantDayThreshold',
        'credentialExpiryWarningDay'
    )

    # NOTE ON WHY THIS USES TryParse RATHER THAN "-isnot [int]":
    # ConvertFrom-Json does not guarantee which integer type it hands back - depending on the
    # PowerShell version and the code path, a JSON 90 can arrive as Int32 or Int64. A check of
    # "-isnot [int]" would therefore reject a perfectly valid config on some hosts and accept it
    # on others, which is the worst kind of bug: environment-dependent and total. Parsing the
    # value instead is version-independent, still rejects decimals and junk, and normalises the
    # result to [int] so it binds cleanly to the audit functions' [int] parameters downstream.
    foreach ($key in $integerKeys) {
        if (-not $config.ContainsKey($key)) {
            throw "Config '$ConfigPath' is missing required key '$key'."
        }

        $parsedValue = 0
        if (-not [int]::TryParse([string]$config[$key], [ref]$parsedValue)) {
            throw "Config key '$key' must be a whole number. Found: '$($config[$key])'."
        }
        if ($parsedValue -lt 1 -or $parsedValue -gt 3650) {
            throw "Config key '$key' must be between 1 and 3650. Found: $parsedValue."
        }

        $config[$key] = $parsedValue
    }

    # emptyAuMemberThreshold is allowed to be 0 - "flag administrative units with no members
    # at all" is the default and most useful setting, so it gets its own check.
    if (-not $config.ContainsKey('emptyAuMemberThreshold')) {
        $config['emptyAuMemberThreshold'] = 0
    }

    $parsedAuThreshold = 0
    if (-not [int]::TryParse([string]$config['emptyAuMemberThreshold'], [ref]$parsedAuThreshold) -or $parsedAuThreshold -lt 0) {
        throw "Config key 'emptyAuMemberThreshold' must be a whole number of 0 or greater. Found: '$($config['emptyAuMemberThreshold'])'."
    }
    $config['emptyAuMemberThreshold'] = $parsedAuThreshold

    # --- Validate the high-risk scope list ------------------------------------------------
    if (-not $config.ContainsKey('highRiskScopePattern') -or -not $config['highRiskScopePattern']) {
        throw "Config '$ConfigPath' is missing required key 'highRiskScopePattern' (an array of wildcard patterns)."
    }
    $config['highRiskScopePattern'] = @($config['highRiskScopePattern'] | ForEach-Object { [string]$_ })

    # --- Validate the privileged role template IDs ----------------------------------------
    # These are Microsoft's published, tenant-independent role template GUIDs. They live in
    # config rather than in the script so that no object ID is hard-coded in code, and so an
    # organisation can add roles it considers tier-0 without editing PowerShell.
    #
    # Shape is checked HERE, once, at the boundary - because these values are later interpolated
    # into OData filters. Validating at the edge means the audit modules can use them without
    # re-checking, which is the whole point of validating at a boundary.
    if (-not $config.ContainsKey('privilegedRoleTemplateId') -or -not $config['privilegedRoleTemplateId']) {
        throw "Config '$ConfigPath' is missing required key 'privilegedRoleTemplateId' (an array of role template GUIDs)."
    }

    $guidPattern = '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'
    foreach ($templateId in $config['privilegedRoleTemplateId']) {
        if ($templateId -notmatch $guidPattern) {
            throw "Config key 'privilegedRoleTemplateId' contains '$templateId', which is not a valid GUID."
        }
    }
    $config['privilegedRoleTemplateId'] = @($config['privilegedRoleTemplateId'] | ForEach-Object { [string]$_ })

    # --- Behavioural defaults ----------------------------------------------------------------
    # These two describe THE MACHINE AND THE OPERATOR, not the tenant, which is why they belong
    # in config rather than being typed as switches on every run:
    #
    #   disableWam    - whether Windows' account broker should be bypassed. That is a property
    #                   of how this workstation relates to the tenant (a lab tenant you only use
    #                   online needs it; a domain-joined workstation does not), and it does not
    #                   change between runs.
    #   openDashboard - whether to launch the browser when the report finishes. A preference.
    #
    # Both default to false so a fresh clone behaves conservatively: no persistent SDK setting is
    # changed and no browser window is opened unless someone asked for it. The command-line
    # switches still override, so a one-off run can always go the other way.
    foreach ($booleanKey in @('disableWam', 'openDashboard')) {
        if (-not $config.ContainsKey($booleanKey)) {
            $config[$booleanKey] = $false
        }
        elseif ($config[$booleanKey] -isnot [bool]) {
            throw "Config key '$booleanKey' must be true or false (unquoted JSON boolean). Found: '$($config[$booleanKey])'."
        }
    }

    # --- Resolve the output path ------------------------------------------------------------
    if (-not $config.ContainsKey('outputPath') -or -not $config['outputPath']) {
        $config['outputPath'] = './output'
    }

    # A relative path in config is resolved against the REPO root, not the caller's current
    # directory. Otherwise running the script from another folder scatters CSVs somewhere
    # unexpected - and, worse, somewhere that is not covered by .gitignore.
    if (-not [System.IO.Path]::IsPathRooted($config['outputPath'])) {
        $config['outputPath'] = Join-Path -Path $repositoryRoot -ChildPath $config['outputPath']
    }

    $config['configFileUsed'] = $ConfigPath
    return $config
}
