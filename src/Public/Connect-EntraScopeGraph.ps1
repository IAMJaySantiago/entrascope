function Connect-EntraScopeGraph {
    <#
    .SYNOPSIS
        Signs in to Microsoft Graph interactively, requesting only the scopes the selected
        audit modules actually need.

    .DESCRIPTION
        AUTHENTICATION MODEL - AND WHY IT IS THE ONLY ONE OFFERED:
        This function exposes no -ClientSecretCredential, no -CertificateThumbprint and no
        -ClientId parameter. That is deliberate. App-only authentication would require a stored
        credential somewhere, and a stored credential for a tool that reads the entire directory
        is a standing liability - it works at 3am, unattended, for whoever holds the file.
        Interactive delegated auth means every run is tied to a named human, appears in the
        sign-in logs as that human, and inherits that human's role limits. There is no code path
        here that can do otherwise, because the parameters to express it do not exist.

        LEAST PRIVILEGE, PER RUN RATHER THAN PER TOOL:
        Rather than requesting every scope every time, the scope map below is consulted for
        only the modules being run. Auditing guests asks for User.Read.All and AuditLog.Read.All
        and nothing else. This matters because the consent prompt is where an admin decides
        whether to trust a tool - showing them a dozen scopes when the job needs two trains them to
        click through consent screens without reading, which is the exact habit that gets tenants
        compromised.

        NOTE ON Directory.Read.All:
        Only the WorkloadIdentity module requests it, and only because tenant-wide delegated
        permission grants (/oauth2PermissionGrants) cannot be read with anything narrower -
        Graph's only alternative is DelegatedPermissionGrant.ReadWrite.All, a write scope this
        tool will not request. Directory.Read.All is broad but strictly read-only.

    .EXAMPLE
        Connect-EntraScopeGraph -Module GuestLifecycle
        Signs in requesting only User.Read.All and AuditLog.Read.All.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [ValidateSet(
            'PrivilegedAccess', 'RoleAssignableGroup', 'AdministrativeUnit', 'GuestLifecycle',
            'WorkloadIdentity', 'ConditionalAccess', 'CustomSecurityAttribute', 'DormantAccount'
        )]
        [string[]] $Module,

        # Optional. Useful when an account is a guest or admin in several tenants and the
        # default would be the wrong one. A tenant ID is not a secret and nothing is stored.
        [ValidatePattern('^$|^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$|^[\w.-]+\.[A-Za-z]{2,}$')]
        [string] $TenantId,

        # Sign in with a device code instead of the embedded browser dialog.
        #
        # WHY THIS EXISTS: on Windows, the Graph SDK defaults to WAM (Web Account Manager), the
        # operating system's account broker. WAM frequently routes a work/school account into the
        # PERSONAL Microsoft account sign-in flow, which then reports "That Microsoft account
        # doesn't exist" - because as a personal account it genuinely does not. The account is
        # fine; the broker simply asked the wrong identity provider.
        #
        # Device code authentication skips the broker entirely. You are given a short code to
        # enter at microsoft.com/devicelogin in an ordinary browser tab, where you can pick the
        # correct work account explicitly. It is still interactive delegated auth - the same
        # named human, the same consent, the same sign-in log entry - so nothing about the
        # security model changes.
        [switch] $UseDeviceCode,

        # Turn off WAM broker sign-in before connecting.
        #
        # WAM is the right default on a domain-joined workstation where the operator is already
        # signed into Windows with the account they want to audit. It is the wrong default when
        # the tenant is one you only ever use online - a lab or a customer tenant you are not
        # signed into locally - because the broker has no such account registered and falls back
        # to the personal Microsoft account provider, which reports that your work account does
        # not exist.
        #
        # NOTE: this setting PERSISTS across PowerShell sessions - it is stored by the Graph SDK,
        # not held in this process. Undo it with: Set-MgGraphOption -DisableLoginByWAM $false
        [switch] $DisableWam
    )

    # Which scope each module needs, and why. Every entry here was checked against the
    # "Permissions" table of the specific Graph API the module calls, not guessed from the
    # permission's name - several of these are not the obvious choice.
    $scopesByModule = @{
        # Standing role assignments AND the PIM eligibility schedules they are compared against.
        # RoleEligibilitySchedule.Read.Directory is the least-privileged way to read
        # roleEligibilityScheduleInstances; RoleManagement.Read.Directory does not cover it alone.
        # RoleAssignmentSchedule.Read.Directory reads roleAssignmentScheduleInstances, which say
        # outright whether an active assignment was Assigned or Activated through PIM.
        # PrivilegedEligibilitySchedule.Read.AzureADGroup reads PIM for Groups eligibility, so a
        # role held by a group can be checked for members who reach it just-in-time.
        'PrivilegedAccess'        = @('RoleManagement.Read.Directory', 'RoleEligibilitySchedule.Read.Directory',
                                      'RoleAssignmentSchedule.Read.Directory', 'PrivilegedEligibilitySchedule.Read.AzureADGroup')

        # Group objects, their membership rules, members and owners, plus role data to tell
        # whether each owner already holds a role that could change the group anyway.
        'RoleAssignableGroup'     = @('Group.Read.All', 'RoleManagement.Read.Directory')

        # AU objects themselves, plus their scoped role assignments - which, despite living
        # under an AU, are read with RoleManagement.Read.Directory rather than the AU scope.
        'AdministrativeUnit'      = @('AdministrativeUnit.Read.All', 'RoleManagement.Read.Directory')

        # User objects, plus AuditLog.Read.All - which is required for the signInActivity
        # property. User.Read.All alone returns users but leaves signInActivity empty, and the
        # failure is silent, which makes it a genuinely nasty trap.
        'GuestLifecycle'          = @('User.Read.All', 'AuditLog.Read.All')

        # Application.Read.All covers app registrations and app role assignments.
        # Directory.Read.All is required, and only required, for tenant-wide delegated grants.
        'WorkloadIdentity'        = @('Application.Read.All', 'Directory.Read.All')

        # The only permission that reads Conditional Access policies. No narrower option exists.
        'ConditionalAccess'       = @('Policy.Read.All')

        # Attribute sets and definitions, plus the role assignments that show who administers them.
        'CustomSecurityAttribute' = @('CustomSecAttributeDefinition.Read.All', 'RoleManagement.Read.Directory')

        # Same signInActivity dependency as guests, plus role data to weight privileged accounts.
        # GroupMember.Read.All lets it expand a role-assignable group into the users who hold the
        # role through it; without it, admins-by-group are silently treated as standard users.
        'DormantAccount'          = @('User.Read.All', 'AuditLog.Read.All', 'RoleManagement.Read.Directory', 'GroupMember.Read.All')
    }

    if (-not $Module) { $Module = $scopesByModule.Keys }

    # Select-Object -Unique de-duplicates: several modules ask for User.Read.All, and requesting
    # the same scope repeatedly in one consent request is untidy at best.
    $requestedScopes = @(
        foreach ($moduleName in $Module) { $scopesByModule[$moduleName] }
    ) | Select-Object -Unique | Sort-Object

    Write-Host ''
    Write-Host 'Requesting the following read-only Microsoft Graph scopes:' -ForegroundColor Cyan
    foreach ($scope in $requestedScopes) {
        Write-Host "  - $scope" -ForegroundColor Cyan
    }
    Write-Host ''

    if ($DisableWam) {
        try {
            Set-MgGraphOption -DisableLoginByWAM $true -ErrorAction Stop
            Write-Host 'WAM broker sign-in disabled - using the standard browser flow.' -ForegroundColor Yellow
            Write-Host ''
        }
        catch {
            Write-Warning "Could not disable WAM sign-in: $($_.Exception.Message)"
        }
    }

    try {
        $connectParameters = @{
            Scopes      = $requestedScopes
            NoWelcome   = $true
            ErrorAction = 'Stop'
        }
        if ($TenantId) { $connectParameters['TenantId'] = $TenantId }

        if ($UseDeviceCode) {
            $connectParameters['UseDeviceCode'] = $true

            # -InformationAction Continue IS REQUIRED HERE, not cosmetic.
            # Connect-MgGraph emits the device code and its URL on PowerShell's INFORMATION
            # stream (via Write-Information), and $InformationPreference defaults to
            # 'SilentlyContinue'. Without this, PowerShell silently discards the one piece of
            # text the whole flow depends on: the code prints, you never see it, and the command
            # simply hangs waiting for an authentication you cannot complete.
            # This is scoped to the device code path so ordinary runs stay quiet.
            $connectParameters['InformationAction'] = 'Continue'

            Write-Host 'Device code sign-in: a code and URL will appear below.' -ForegroundColor Yellow
            Write-Host 'Open the URL, enter the code, and choose your work or school account.' -ForegroundColor Yellow
            Write-Host ''
        }

        # Splatting: passing a hashtable of parameters with @ instead of listing them inline.
        # It keeps the optional parameters out of the call when they were not supplied.
        #
        # THE ForEach-Object/Write-Host IS LOAD-BEARING - DO NOT SIMPLIFY IT AWAY.
        # Connect-MgGraph writes the device code and its URL to the OUTPUT stream rather than
        # to the host (a known SDK limitation). This function is called by the entry script as
        # "if (-not (Connect-EntraScopeGraph ...))", and wrapping a call in an expression like
        # that CAPTURES its entire output stream - so the device code was being swallowed by our
        # own boolean check and never reached the screen, leaving the command hanging on an
        # authentication the operator could not see how to complete.
        # Write-Host writes straight to the console and cannot be captured by a caller, so the
        # code is guaranteed to be visible no matter how this function is invoked. ForEach-Object
        # streams each message as it arrives, rather than buffering until the call finishes -
        # which matters, because the code is only useful BEFORE authentication completes.
        Connect-MgGraph @connectParameters | ForEach-Object { Write-Host $_ }
    }
    catch {
        Write-Error "Sign-in to Microsoft Graph failed: $($_.Exception.Message)"
        return $false
    }

    $context = Get-MgContext
    if (-not $context) {
        Write-Error 'Sign-in appeared to succeed but no Graph context is present.'
        return $false
    }

    # Consent is not guaranteed. An admin can approve some scopes and decline others, and a
    # non-admin may only receive what has already been consented tenant-wide. Comparing what was
    # asked for against what was granted turns a later confusing 403 into a clear warning now.
    $grantedScopes = @($context.Scopes)
    $missingScopes = @($requestedScopes | Where-Object { $_ -notin $grantedScopes })

    if ($missingScopes.Count -gt 0) {
        Write-Warning "The following requested scopes were not granted. Modules needing them will fail and be skipped:"
        foreach ($scope in $missingScopes) {
            Write-Warning "  - $scope"
        }
    }

    Write-Host "Signed in as $($context.Account) on tenant $($context.TenantId)." -ForegroundColor Green
    Write-Host ''

    return $true
}
