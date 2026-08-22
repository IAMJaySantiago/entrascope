function Get-EntraScopeAppCredentialFinding {
    <#
    .SYNOPSIS
        Flags app registration secrets and certificates that have expired or expire soon.

    .DESCRIPTION
        An app registration authenticates with either a client secret (a password) or a
        certificate. Both carry an expiry date, and both produce the same two operational
        problems that this check exists to get ahead of:

          EXPIRED but still present - dead weight that clutters the app and, more importantly,
                                      often indicates an app nobody owns any more. Unowned apps
                                      holding live API permissions are exactly what module 5's
                                      other two checks are worried about.

          EXPIRING SOON            - the classic Monday-morning outage. Nothing warns you; the
                                      integration simply stops working at the moment of expiry.

        WHY THIS READS /applications AND NOT /servicePrincipals:
        Credentials live on the application object (the registration), not on the service
        principal (the tenant-local instance of it). Reading service principals would return
        credentials only for apps homed in this tenant and would miss the distinction entirely.

        NOTE ON WHAT IS NOT COLLECTED:
        passwordCredentials never contains the secret VALUE - Graph returns it exactly once, at
        creation, and never again. Only the metadata (hint, display name, dates) is readable, so
        there is no risk of this report writing a live credential into a CSV.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [ValidateRange(1, 3650)]
        [int] $CredentialExpiryWarningDay,

        [Parameter(Mandatory)]
        [string] $Category
    )

    $applications = Invoke-EntraScopeGraphRequest -Uri (
        '/v1.0/applications?$select=id,appId,displayName,passwordCredentials,keyCredentials&$top=999'
    )

    # Comparisons are done in UTC because Graph returns UTC. Comparing a UTC timestamp against
    # a local Get-Date silently shifts every result by the machine's offset - a bug that hides
    # perfectly well until someone runs the report from a different time zone.
    $nowUtc       = (Get-Date).ToUniversalTime()
    $warningPoint = $nowUtc.AddDays($CredentialExpiryWarningDay)

    foreach ($application in $applications) {

        # Secrets and certificates are separate collections with the same shape, so they are
        # walked together rather than duplicating the logic twice.
        $credentials = @()
        foreach ($secret in @($application.passwordCredentials)) {
            if ($secret) { $credentials += [pscustomobject]@{ Kind = 'Client secret'; Item = $secret } }
        }
        foreach ($certificate in @($application.keyCredentials)) {
            if ($certificate) { $credentials += [pscustomobject]@{ Kind = 'Certificate'; Item = $certificate } }
        }

        foreach ($credential in $credentials) {

            $endDate = $credential.Item.endDateTime
            if (-not $endDate) { continue }

            $endDateUtc = ([datetime]$endDate).ToUniversalTime()

            if ($endDateUtc -lt $nowUtc) {
                $severity = 'Warning'
                $finding  = "$($credential.Kind) expired on $($endDateUtc.ToString('yyyy-MM-dd')) and is still present on the registration"
            }
            elseif ($endDateUtc -le $warningPoint) {
                $daysRemaining = [Math]::Floor(($endDateUtc - $nowUtc).TotalDays)
                $severity = 'Warning'
                $finding  = "$($credential.Kind) expires in $daysRemaining day(s), on $($endDateUtc.ToString('yyyy-MM-dd'))"
            }
            else {
                # Healthy credential - not reported. Listing every valid secret in the tenant
                # would be inventory noise, and this module already emits an Info summary.
                continue
            }

            $credentialName = if ($credential.Item.displayName) { $credential.Item.displayName } else { '(unnamed)' }

            New-EntraScopeFinding -Category $Category `
                                   -ObjectName $application.displayName `
                                   -ObjectId $application.id `
                                   -ObjectType 'Application' `
                                   -Severity $severity `
                                   -Finding $finding `
                                   -Detail ("CredentialName={0}; CredentialType={1}; AppId={2}; Expires={3}" -f `
                                            $credentialName, $credential.Kind, $application.appId, $endDateUtc.ToString('u'))
        }
    }
}
