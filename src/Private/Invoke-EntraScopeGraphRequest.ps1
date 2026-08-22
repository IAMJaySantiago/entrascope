function Invoke-EntraScopeGraphRequest {
    <#
    .SYNOPSIS
        The single, read-only choke point for every Microsoft Graph call this tool makes.

    .DESCRIPTION
        Every audit module calls Graph through this one function. That is a deliberate design
        choice with three payoffs:

          1. READ-ONLY IS STRUCTURAL, NOT A PROMISE. There is no -Method parameter. This
             function hard-codes GET. No amount of editing an audit module can produce a
             PATCH or DELETE, because no code path exists to express one.

          2. PAGING IS SOLVED ONCE. Graph never returns more than a page of results at a
             time (typically 100, or 500 when signInActivity is selected). It hands back an
             '@odata.nextLink' URL meaning "there is more, ask again here". Forgetting to
             follow that link is the classic way an audit script silently under-reports -
             you get 100 users in a 1,500-user tenant and never notice.

          3. THROTTLING IS SOLVED ONCE. Graph answers HTTP 429 "Too Many Requests" when you
             query too fast, and includes a Retry-After header telling you how long to wait.
             Handling that in one place means eight audit modules cannot each get it wrong.

    .PARAMETER Uri
        A RELATIVE Graph path beginning with /v1.0/ or /beta/, e.g. '/v1.0/users?$top=10'.
        Relative-only is a safety property: because this function prepends the Graph hostname
        itself, a malformed or hostile value cannot redirect the request (and its bearer
        token) to some other server.

    .PARAMETER AdvancedQuery
        Adds the 'ConsistencyLevel: eventual' header. Some Entra properties - isAssignableToRole,
        $count on a members collection - are only filterable when this header is present AND
        $count=true is in the query string. Graph calls these "advanced queries".

    .PARAMETER NoPaging
        Return the first response as-is. Use for single-object GETs (e.g. /directoryObjects/{id})
        where there is no .value collection to accumulate.

    .PARAMETER MaxRetry
        How many times to retry a throttled or transiently-failed request before giving up.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        # Input validation happens HERE, at the boundary, before the value is ever used.
        # The pattern enforces two things:
        #   - must start /v1.0/ or /beta/  -> the API version is ours to choose, not the caller's
        #   - no control characters (\x00-\x1F) -> blocks CR/LF, which is how HTTP header
        #     injection works if a value ever reached a raw request builder
        [Parameter(Mandatory)]
        [ValidatePattern('^/(v1\.0|beta)/[^\x00-\x1F]*$')]
        [string] $Uri,

        [switch] $AdvancedQuery,

        [switch] $NoPaging,

        [ValidateRange(1, 10)]
        [int] $MaxRetry = 5
    )

    $graphHost = 'https://graph.microsoft.com'
    $nextLink  = $graphHost + $Uri

    # A generic List is used rather than $array += $item because += rebuilds the entire array
    # on every addition. On a 1,500-user tenant that is thousands of needless array copies.
    $collected = [System.Collections.Generic.List[object]]::new()

    $headers = @{}
    if ($AdvancedQuery) { $headers['ConsistencyLevel'] = 'eventual' }

    # Outer loop walks the pages. Inner loop retries a single page.
    while (-not [string]::IsNullOrWhiteSpace($nextLink)) {

        $attempt  = 0
        $response = $null

        while ($true) {
            try {
                # -ErrorAction Stop is ESSENTIAL and is the most common PowerShell trap:
                # most cmdlets raise "non-terminating" errors by default, which try/catch
                # does NOT see. Without this, a failed Graph call would print red text,
                # leave $response as $null, and carry on as though nothing happened.
                $response = Invoke-MgGraphRequest -Method GET -Uri $nextLink -Headers $headers `
                                                  -OutputType PSObject -ErrorAction Stop
                break
            }
            catch {
                $attempt++

                # Dig the HTTP status code out of the exception. The Graph SDK has changed the
                # shape of this object between versions, so read it defensively rather than
                # assuming a property exists - a missing property here would itself throw and
                # mask the real error.
                $httpResponse = $_.Exception.PSObject.Properties['Response'].Value
                $statusCode   = 0
                if ($httpResponse -and $httpResponse.PSObject.Properties['StatusCode']) {
                    $statusCode = [int] $httpResponse.StatusCode
                }

                # 429 = throttled. 5xx = Graph had a transient problem. Both are worth retrying.
                # Anything else (401 not signed in, 403 missing scope, 400 bad filter) is a real
                # fault that retrying cannot fix, so fail fast and let the caller's catch report it.
                $isRetryable = ($statusCode -eq 429) -or ($statusCode -ge 500 -and $statusCode -le 599)

                if (-not $isRetryable -or $attempt -gt $MaxRetry) {
                    throw "Graph GET '$nextLink' failed with HTTP $statusCode after $attempt attempt(s): $($_.Exception.Message)"
                }

                # Graph tells us exactly how long to wait via Retry-After. Honour it when present;
                # inventing our own shorter delay just gets us throttled again immediately.
                $waitSeconds = 0
                if ($httpResponse -and $httpResponse.PSObject.Properties['Headers']) {
                    $retryAfter = $httpResponse.Headers.RetryAfter
                    if ($retryAfter -and $retryAfter.Delta) {
                        $waitSeconds = [int] $retryAfter.Delta.TotalSeconds
                    }
                }

                if ($waitSeconds -le 0) {
                    # No header, so fall back to exponential backoff: 2, 4, 8, 16 seconds.
                    # The random jitter matters when several requests are throttled at once -
                    # without it they would all wake up simultaneously and throttle each other again.
                    $waitSeconds = [Math]::Min([Math]::Pow(2, $attempt), 60) + (Get-Random -Minimum 0 -Maximum 3)
                }

                Write-Verbose "Throttled or transient failure (HTTP $statusCode). Waiting $waitSeconds s, retry $attempt of $MaxRetry."
                Start-Sleep -Seconds $waitSeconds
            }
        }

        # A collection response looks like { value: [...], '@odata.nextLink': '...' }.
        # A single-object response is just the object. Handle both.
        if ($null -ne $response.PSObject.Properties['value']) {
            foreach ($item in $response.value) { $collected.Add($item) }
        }
        else {
            $collected.Add($response)
        }

        if ($NoPaging) { break }

        # The nextLink Graph hands back is an absolute URL that already contains the skip token.
        # It comes from Graph itself, so it is not re-validated against the relative-path pattern.
        $nextLink = $response.'@odata.nextLink'
    }

    # The comma prevents PowerShell from unrolling a single-element result into a bare object,
    # which would make "$result.Count" behave differently for 1 item vs 2 - a nasty bug source.
    return , $collected.ToArray()
}
