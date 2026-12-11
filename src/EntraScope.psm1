<#
    EntraScope.psm1

    A PowerShell module is just a folder of functions that get loaded together, the same
    way a snap-in used to add cmdlets to a console. This file is the loader: it reads every
    .ps1 file in Private\ and Public\ and runs it, which defines the functions inside them.

    Why two folders?
      Private\  - helper functions the audit modules call internally. Not exported, so they
                  do not clutter tab-completion and are not part of the supported surface.
      Public\   - the functions you are meant to call. Only these get exported.

    "Dot-sourcing" (the . $file syntax below) runs a script in the CURRENT scope rather than
    a child scope, so the functions it defines stick around after the file finishes. Without
    the leading dot the functions would be defined and then immediately thrown away.
#>

$ErrorActionPreference = 'Stop'

# -Erroraction Stop above means a syntax error in any one file fails the import loudly,
# rather than half-loading the module and producing confusing "command not found" errors later.
foreach ($folder in 'Private', 'Public') {
    $folderPath = Join-Path -Path $PSScriptRoot -ChildPath $folder

    if (-not (Test-Path -LiteralPath $folderPath)) {
        throw "Module layout is broken: expected folder '$folderPath' was not found."
    }

    Get-ChildItem -LiteralPath $folderPath -Filter '*.ps1' -File | ForEach-Object {
        # Kept in its own variable because inside catch, $_ is the error, not the file.
        $file = $_
        try {
            . $file.FullName
        }
        catch {
            throw "Failed to load '$($file.Name)': $($_.Exception.Message)"
        }
    }
}
