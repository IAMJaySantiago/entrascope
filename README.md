# EntraScope

A read-only PowerShell audit tool that reports on governance and security posture in a Microsoft Entra ID tenant. It answers the questions an identity security review actually asks. Who holds standing privilege, which apps can act on the whole directory, which guests were never offboarded, and produces evidence you can hand to an auditor.

**The tool never writes to your tenant.** Every Graph call goes through a single wrapper that hard-codes the `GET` verb, so there is no code path capable of creating, modifying or deleting anything.

One honest caveat: the *first* sign-in shows a Microsoft consent screen for the read scopes listed below. Approving it is done by Entra, not by this tool, and it records a delegated permission grant for the **Microsoft Graph Command Line Tools** enterprise app in your tenant. That grant is the only trace a run leaves behind, and you can review or remove it under **Entra ID > Enterprise apps > Microsoft Graph Command Line Tools > Permissions**.

---

## The problem this solves

Entra ID governance drifts quietly. Nothing breaks, no alert fires, and the tenant gets less defensible every month:

- An admin is granted Global Administrator "temporarily" during an incident, and keeps it for two years.
- A vendor's guest account outlives the contract by eighteen months.
- An integration is consented `Directory.ReadWrite.All` in 2023 and nobody can now say what it does.
- A Conditional Access policy targets All Users with no break-glass exclusion — one bad grant control from locking out the entire organisation.
- A departed engineer's admin account sits unused and unmonitored, which is exactly what makes it attractive.

Each is individually findable in the portal. Collectively they are not, because they live across seven different blades and none of them raise a flag on their own. This tool reads all of it in one pass and reports it by severity.

The output is designed for three audiences: a **console report** for the person doing the review, **timestamped CSVs** for evidence and trending, and an **HTML dashboard** written for whoever has to approve the remediation.

---

## The dashboard

Every run also writes a self-contained `dashboard-<timestamp>.html`. Open it with `-OpenDashboard` and it launches in your browser.

> **Try it without a tenant.** [`docs/demo-dashboard.html`](docs/demo-dashboard.html) is a complete working dashboard built from fabricated data — download it and open it locally. Every name in it is invented; no tenant was ever queried.

It is built for a CSO or VP of IT who has ninety seconds. The headline number is the count of findings that are exploitable *today*. Four large statements — computed from the findings, never hardcoded — explain what the data means in consequence terms rather than mechanism terms. A pinned chart stays on screen while those statements scroll past, dimming every check except the one being discussed. Below that sit the prioritised fix list and the full filterable table.

- **Self-contained.** No CDN, no external font, no network request of any kind. It works offline, survives being emailed, and a security report that phones home when opened is a contradiction in terms.
- **Every tenant string is HTML-encoded.** Entra display names are attacker-influenceable; pasting one unencoded into a report builds stored XSS aimed at the administrator reading it.
- **No figure ever animates upward.** Bars grow and the ring sweeps, but every number is correct on the first frame. A report that shows "0 findings need attention" for even half a second is a report that lied.
- **Degrades completely.** `prefers-reduced-motion` stops all animation, print flattens it to a linear document, and with JavaScript blocked the full report is still visible — nothing is hidden by default and revealed by script.
- **Never implies coverage it didn't earn.** If a module fails, the coverage statement names it and says to treat its absence as unknown rather than clear.

Modern Chromium browsers get scroll-driven CSS animation, View Transitions on the table filter, and a `@property`-driven conic sweep. Firefox and Safari render a complete, static version.

---

## What it checks

| # | Module | What it surfaces |
|---|---|---|
| 1 | **Privileged access hygiene** | Every active directory role assignment, checked against PIM's own record of whether it was assigned or activated (falling back to a cross-reference with eligibility schedules). Flags privileged roles held permanently rather than activated through PIM, and notes when a group holding a role hands it out through PIM for Groups. Inventories custom role definitions and their assignment scope. |
| 2 | **Role-assignable group integrity** | Groups that can carry directory roles, the roles they carry, and their owners. Flags owners who can add members, and so grant the group's role, without holding Privileged Role Administrator or Global Administrator themselves. Keeps tripwires for dynamic membership and nested groups, which Entra blocks, so a hit there means something unexpected. |
| 3 | **Administrative unit scoping** | AUs, their scoped role assignments and member counts. Flags admin rights delegated over empty AUs, and reports restricted-management AUs. |
| 4 | **Guest / external identity lifecycle** | B2B guests with creation date and last sign-in. Flags guests inactive past a threshold, guests who never signed in, and invitations left pending. |
| 5 | **Workload identity / app permission risk** | Admin-consented **application** permissions, tenant-wide **delegated** grants, and app credentials nearing expiry. Flags anything matching a configurable high-risk scope list. |
| 6 | **Conditional Access posture** | Whether security defaults are on, then policy counts by state (On / Report-only / Off). Flags a tenant with neither, enabled policies targeting All Users with no exclusions, and policies whose exclusions are too thin to be a reliable break-glass path. |
| 7 | **Custom security attributes** | Attribute sets and definitions, plus who holds Attribute Definition Administrator and Attribute Assignment Administrator — roles that indirectly control Azure ABAC access decisions. |
| 8 | **Dormant account signal** | Member accounts past a sign-in threshold, with a **tighter threshold applied to privileged accounts**, including privilege inherited through role-assignable group membership. |

Every module returns the same object shape — `Category`, `Severity`, `ObjectName`, `ObjectType`, `Finding`, `Detail`, `ObjectId`, `DetectedUtc` — and every module runs independently. If one fails, the rest still report.

Severity means:

- **Risk** — exploitable as it stands today.
- **Warning** — drift that becomes risk if left alone.
- **Info** — inventory, no defect implied.

---

## Sample output

Fabricated data — no real tenant is represented here. The full transcript is at [`docs/demo-console.txt`](docs/demo-console.txt), and both demo files are regenerated by [`tools/New-EntraScopeDemoAsset.ps1`](tools/New-EntraScopeDemoAsset.ps1).

```
====================================================================================================
 ENTRASCOPE  /  IDENTITY POSTURE REPORT
====================================================================================================

----------------------------------------------------------------------------------------------------
 PrivilegedAccess   [4 finding(s): 2 Risk, 1 Warning]
----------------------------------------------------------------------------------------------------
Severity ObjectName                         ObjectType         Finding
-------- ----------                         ----------         -------
Risk     Dana Whitfield                     user               Privileged role 'Global Administrator' is held as a
                                                               permanent assignment with no matching PIM eligibility
Risk     svc-backup-agent                   servicePrincipal   Privileged role 'Exchange Administrator' is held as a
                                                               permanent assignment with no matching PIM eligibility
Warning  SG-Tier0-Admins                    group              Standing assignment held via a role-assignable group
                                                               with no owner
Info     Priya Raman                        user               Privileged role 'Security Administrator' is currently
                                                               active and backed by a PIM eligibility (consistent with
                                                               a PIM activation)

----------------------------------------------------------------------------------------------------
 WorkloadIdentity   [2 finding(s): 1 Risk, 1 Warning]
----------------------------------------------------------------------------------------------------
Severity ObjectName                         ObjectType         Finding
-------- ----------                         ----------         -------
Risk     Legacy Mail Relay                  ServicePrincipal   High-risk delegated permission Mail.Send on Microsoft
                                                               Graph, admin-consented for ALL users (no per-user
                                                               prompt)
Warning  HR Data Connector                  Application        Client secret expires in 11 day(s), on 2026-09-01

====================================================================================================
 TOTAL: 6 finding(s)
   Risk    : 3
   Warning : 2
   Info    : 1
====================================================================================================
```

Risk lines print red, Warning yellow, Info grey.

The run also writes two CSVs to `/output`:

`findings-20260821-143012.csv` — one row per finding, with evidence:

```csv
"Category","Severity","ObjectName","ObjectType","Finding","Detail","ObjectId","DetectedUtc"
"PrivilegedAccess","Risk","Dana Whitfield","user","Privileged role 'Global Administrator' is held as a permanent assignment with no matching PIM eligibility","Role=Global Administrator; RoleTemplateId=62e90394-69f5-4237-9190-012177145e10; Scope=tenant-wide; PimEligibility=none","1111...","2026-08-21T14:30:12Z"
```

`summary-20260821-143012.csv` — counts per category and severity, for trending:

```csv
"Category","Severity","FindingCount","RunTimestamp"
"ConditionalAccess","Risk","1","20260821-143012"
"ConditionalAccess","Warning","1","20260821-143012"
"PrivilegedAccess","Risk","2","20260821-143012"
"WorkloadIdentity","Risk","2","20260821-143012"
```

Keep the summaries and you have a defensible record of posture improving or degrading over time.

### Lab tenant run

EntraScope was run against a personal SC-300 lab tenant on 11 December 2026, signed in with delegated access. All eight checks completed, and everything above this section is still fabricated demo data.

![Dashboard summary from the lab run: 119 findings, 9 Risk, 92 Warning, 18 Info, 8 of 8 checks, read-only access](docs/lab-run/dashboard-summary.png)

What the run confirmed:

- **Read-only in practice.** The consent screen listed only `.Read` scopes, with no `ReadWrite` anywhere.
- **Security defaults are detected.** Module 6 reported security defaults as on.
- **Real findings, not just warnings.** The Graph Explorer app held an admin-consented `Directory.ReadWrite.All` delegated grant for all users, five guest accounts had never signed in 139 days after creation, and one dormant account still held an admin role.
- **Lab noise shows up too.** The dormant check flagged 83 member accounts that are unused test users. In a lab that is expected, and it is why the dashboard leads with Risk rather than the raw total.

![Findings by check, with the dormant accounts check highlighted](docs/lab-run/dashboard-findings-chart.png)

![What to fix first: guest accounts that never signed in and the Graph Explorer consent](docs/lab-run/dashboard-fix-first.png)

The browser bar and taskbar are cropped out, and the tenant name and one guest's display name are covered with solid boxes.

---

## Prerequisites

- **PowerShell 7.0 or later**
- **Microsoft.Graph.Authentication** module (`Install-Module Microsoft.Graph.Authentication`)
- An Entra ID account with sufficient read rights — **Global Reader** covers modules 1–6 and 8; module 7 also needs **Attribute Definition Reader** (see below)

No other dependencies. The tool deliberately does not take a dependency on the full `Microsoft.Graph` cmdlet set, because every call goes through one hand-rolled request wrapper instead.

### What each module needs

Every module runs on any tenant, but several only have something to find, or only return full data, at a given licence level. Where data is missing the module says so in its output instead of reporting a clean result.

| # | Module | Graph scopes | Licence needed for full results |
|---|---|---|---|
| 1 | PrivilegedAccess | `RoleManagement.Read.Directory`, `RoleEligibilitySchedule.Read.Directory`, `RoleAssignmentSchedule.Read.Directory`, `PrivilegedEligibilitySchedule.Read.AzureADGroup` | **P2** for PIM data. Without it, standing admins are reported as *Warning: PIM could not be verified* rather than *Risk*. Custom roles need P1 to exist. |
| 2 | RoleAssignableGroup | `Group.Read.All`, `RoleManagement.Read.Directory` | **P1**. Role-assignable groups can't be created without it, so a Free tenant reports none. |
| 3 | AdministrativeUnit | `AdministrativeUnit.Read.All`, `RoleManagement.Read.Directory` | Free to create AUs; **P1** for each admin scoped to one. |
| 4 | GuestLifecycle | `User.Read.All`, `AuditLog.Read.All` | **P1** for `signInActivity`. Without it you get the guest inventory and pending invitations, but no staleness. |
| 5 | WorkloadIdentity | `Application.Read.All`, `Directory.Read.All` | Free. |
| 6 | ConditionalAccess | `Policy.Read.All` | **P1** for Conditional Access. The security defaults check works on Free. |
| 7 | CustomSecurityAttribute | `CustomSecAttributeDefinition.Read.All`, `RoleManagement.Read.Directory` | Free, but the signed-in account needs an attribute reader role. |
| 8 | DormantAccount | `User.Read.All`, `AuditLog.Read.All`, `RoleManagement.Read.Directory`, `GroupMember.Read.All` | **P1** for `signInActivity`. Without it the module reports that dormancy could not be assessed. |

### Graph scopes requested, and why

Every scope below was verified against the Permissions table of the specific Graph API that needs it — several are not the obvious choice. **The tool requests only the scopes the modules you select actually need**, so running one module does not force consent to all thirteen.

| Scope | Why it is needed |
|---|---|
| `RoleManagement.Read.Directory` | Directory role assignments and definitions — and, less obviously, administrative unit **scoped** role members, which are role data despite living under an AU. |
| `RoleEligibilitySchedule.Read.Directory` | PIM eligibility schedules. `RoleManagement.Read.Directory` does **not** cover these on its own, and without them module 1's cross-reference cannot run. |
| `RoleAssignmentSchedule.Read.Directory` | PIM's record of each active assignment: `Assigned` or `Activated`, and when it ends. Lets module 1 say outright whether an admin activated through PIM instead of inferring it. |
| `PrivilegedEligibilitySchedule.Read.AzureADGroup` | PIM for Groups eligibility, so module 1 can tell when a group holding a role hands it out just-in-time. |
| `Group.Read.All` | Role-assignable groups, their membership rules, members and owners. |
| `GroupMember.Read.All` | **Module 8 only.** Expands a group that holds a privileged role into the users who hold it through that group. Narrower than `Group.Read.All`. |
| `AdministrativeUnit.Read.All` | Administrative unit objects and their members. |
| `User.Read.All` | User objects, `userType`, creation date, `externalUserState`. |
| `AuditLog.Read.All` | **Required for `signInActivity`.** `User.Read.All` alone returns users with the sign-in field empty, and the failure is silent — a genuinely nasty trap. |
| `Application.Read.All` | App registrations, service principals, and admin-consented application permissions. |
| `Policy.Read.All` | Conditional Access policies and the security defaults setting. The only permission that reads them; there is no narrower option. |
| `CustomSecAttributeDefinition.Read.All` | Attribute sets and custom security attribute definitions. |
| `Directory.Read.All` | **Module 5 only.** Tenant-wide delegated permission grants (`/oauth2PermissionGrants`) cannot be read with anything narrower — Graph's only alternative is `DelegatedPermissionGrant.ReadWrite.All`, a *write* scope this tool will not request. Broad, but strictly read-only, and requested only when module 5 runs. |

### Two permission traps worth knowing

**Custom security attributes (module 7) need a directory role, not just a scope.** By design, Global Administrator has *no* access to read them. The signed-in account must also hold **Attribute Definition Reader** or **Attribute Definition Administrator**. Without it the module returns HTTP 403 even though consent succeeded — so the tool catches that specific failure and explains it rather than reporting a generic error.

**`signInActivity` needs an Entra ID P1 or P2 licence.** Where it is unavailable, modules 4 and 8 retry without it, still report account inventory, and state plainly that staleness could not be assessed. A report that admits what it could not check is trustworthy; one that quietly omits it is not.

---

## How to run

Run these in **PowerShell 7** (`pwsh`), not Windows PowerShell 5.1.

```powershell
git clone https://github.com/IAMJaySantiago/entrascope.git
Set-Location ./entrascope
```

Run everything:

```powershell
./entrascope.ps1
```

Run selected modules, which also narrows the consent request:

```powershell
./entrascope.ps1 -Module PrivilegedAccess,ConditionalAccess
```

Console only, no files written:

```powershell
./entrascope.ps1 -SkipCsvExport -SkipDashboard
```

Any single module can also be run on its own after connecting:

```powershell
Import-Module ./src/EntraScope.psd1
Connect-EntraScopeGraph -Module GuestLifecycle
Get-EntraScopeGuestLifecycle -StaleDayThreshold 60
```

A browser window opens for interactive sign-in. There is no unattended mode, by design (see Design decisions). When you are done, `Disconnect-MgGraph` clears the cached sign-in.

### If sign-in says "That Microsoft account doesn't exist"

On Windows the Graph SDK defaults to **WAM** (Web Account Manager), the OS account broker. WAM often routes a work/school account into the *personal* Microsoft account flow, which then reports that the account doesn't exist — because as a personal account, it doesn't. The account is fine; the broker asked the wrong identity provider.

Use device code sign-in, which bypasses the broker:

```powershell
./entrascope.ps1 -UseDeviceCode
```

You get a code to enter at `microsoft.com/devicelogin`, where you pick the work account explicitly. This is still interactive delegated auth — same named user, same consent, same sign-in log entry — so the security model is unchanged.

### If module loading fails on a OneDrive-synced profile

If your `Documents` folder is redirected into OneDrive with Files On-Demand, `Install-Module -Scope CurrentUser` can fail with "could not find a part of the path", because directory creation there reports success without persisting. Install to a plain local folder instead:

```powershell
Save-Module -Name Microsoft.Graph.Authentication -Path C:\PSModules
```

```powershell
[Environment]::SetEnvironmentVariable('PSModulePath','C:\PSModules','User')
```

Then open a **new** shell — environment variables only apply to processes started after they are set.

---

## Configuration

`config.example.json` is committed with placeholder values. Copy it to `config.json` for your real settings; `config.json` is git-ignored and never committed.

```json
{
  "guestStaleDayThreshold": 90,
  "guestPendingAcceptanceDayThreshold": 30,
  "dormantDayThreshold": 90,
  "privilegedDormantDayThreshold": 30,
  "credentialExpiryWarningDay": 30,
  "emptyAuMemberThreshold": 0,
  "outputPath": "./output",
  "disableWam": false,
  "openDashboard": false,
  "highRiskScopePattern": [ "*.ReadWrite.All", "Mail.Send", "..." ],
  "privilegedRoleTemplateId": [ "62e90394-69f5-4237-9190-012177145e10", "..." ]
}
```

The loader prefers `config.json`, falls back to `config.example.json`, and falls back again to parameter defaults — so a fresh clone runs immediately with sensible values, and real thresholds stay on your machine.

**`disableWam`** and **`openDashboard`** describe your machine and your preference rather than the tenant, so they live in config instead of being typed as flags on every run. Set `disableWam` to `true` if you audit a tenant you are not signed into on this workstation — Windows' account broker routes work accounts into the personal-account sign-in flow there, which fails confusingly. Both ship as `false` so a fresh clone changes no persistent SDK setting and opens no browser unasked. The `-DisableWam` and `-OpenDashboard` switches still turn them on for a one-off.

**`highRiskScopePattern`** takes wildcards, because what matters is the *shape* of a permission, not its exact spelling. `*.ReadWrite.All` catches every current and future permission of that form without anyone maintaining a list.

**`privilegedRoleTemplateId`** defines which roles count as tier-0. It lives in config rather than in code for two reasons: Graph's v1.0 `unifiedRoleDefinition` has no `isPrivileged` property (it exists only in beta, and this tool stays on v1.0), and an organisation should be able to add roles it considers privileged without editing PowerShell. These GUIDs are Microsoft's published, tenant-independent role template constants, not tenant data — which is why they can ship in a committed file.

The shipped list covers Global Administrator, Privileged Role Administrator, Privileged Authentication Administrator, Application Administrator, Cloud Application Administrator, Security Administrator, Exchange Administrator, SharePoint Administrator, User Administrator and Helpdesk Administrator.

No tenant name, domain, object ID or user name appears anywhere in the script itself.

---

## Repository layout

```
entrascope/
├─ entrascope.ps1      # entry point - the only file you run
├─ config.example.json               # committed template
├─ config.json                       # your real values (git-ignored)
├─ .gitignore
├─ output/                           # timestamped CSVs and dashboard (git-ignored)
├─ docs/                             # fabricated demo console and dashboard
│  └─ lab-run/                       # redacted screenshots from the lab tenant run
├─ tools/                            # regenerates the demo files
└─ src/
   ├─ EntraScope.psd1         # manifest: PS 7.0 min, one dependency
   ├─ EntraScope.psm1         # loader
   ├─ Private/                       # shared helpers, not exported
   │  ├─ Invoke-EntraScopeGraphRequest.ps1     # GET-only wrapper: paging + 429 retry
   │  ├─ New-EntraScopeFinding.ps1             # the finding schema
   │  ├─ Resolve-EntraScopePrincipal.ps1       # GUID -> name, cached
   │  ├─ ConvertTo-EntraScopeODataLiteral.ps1  # filter escaping
   │  ├─ Test-EntraScopeHighRiskScope.ps1
   │  ├─ Get-EntraScopeUserWithSignInActivity.ps1
   │  ├─ Get-EntraScopeAppRoleFinding.ps1
   │  ├─ Get-EntraScopeDelegatedGrantFinding.ps1
   │  └─ Get-EntraScopeAppCredentialFinding.ps1
   └─ Public/                        # the eight modules, auth, and output
```

Every source file is heavily commented, and the comments explain **why** a Graph call is shaped the way it is — the API constraints, the permission traps, and the reasoning behind each severity grade — not just what the syntax does.

---

## Design decisions

**Read-only is structural, not a promise.** `Invoke-EntraScopeGraphRequest` has no `-Method` parameter. It hard-codes `GET`. No amount of editing an audit module can produce a write, because no code path exists to express one. There is consequently no `-WhatIf`: there is nothing to preview, and the only rollback ever needed is deleting a CSV.

**Interactive delegated auth only.** `Connect-EntraScopeGraph` exposes no `-ClientSecretCredential`, no `-CertificateThumbprint` and no `-ClientId`. App-only auth would require a stored credential, and a stored credential for a tool that reads the entire directory is a standing liability — it works at 3am, unattended, for whoever holds the file. Every run here is tied to a named human, appears in the sign-in logs as that human, and inherits that human's role limits.

**One module's failure costs one module.** Each module runs inside its own try/catch, and the failure is recorded *as a finding* so it survives into the CSV. Module 5 applies the same isolation internally across its three checks, since it makes the most Graph calls and so has the most ways to partially fail.

**Filtering happens client-side where Graph forces it.** `signInActivity` cannot be filtered alongside any other property — Graph's documentation is explicit about this — so modules 4 and 8 filter `userType` server-side and evaluate staleness in PowerShell. Selecting it also drops the maximum page size from 999 to 500, which the request builder accounts for.

**No dynamic code execution.** Module dispatch uses a hashtable of script blocks, not a command string passed to `Invoke-Expression`. Config values are only ever data passed as parameters, never anything that can execute.

**Input is validated at the boundary.** Thresholds are range-checked, role template IDs are GUID-shape-checked, and the Graph URI builder rejects control characters. The high-risk scope list is matched with `-like` rather than `-match` deliberately: a regex from a config file can be crafted to backtrack catastrophically and hang the script, and `-like` has no such failure mode.

---

## Known limitations

- **PIM activation falls back to inference without P2.** Module 1 reads PIM's own record of whether each active assignment was assigned or activated. When that can't be read, it falls back to matching active assignments against eligibilities, and in that mode an admin who holds both a permanent assignment *and* an eligibility for the same role reads as PIM-backed.
- **Module 2 counts direct, tenant-wide role assignments only** when deciding whether a group owner already holds Privileged Role Administrator or Global Administrator. An owner who holds one only through a group, or only as an eligibility, is still flagged, for a person to confirm.
- **A group holding a role is reported, not its permanent members.** When PIM for Groups hands out membership just-in-time, module 1 says how many eligible members a group has, but does not list who is a permanent member.
- **Module 6 counts referenced principals, not effective ones.** A Conditional Access policy excluding one group counts as one excluded principal regardless of how many accounts that group contains, because group membership can change without the policy changing.
- **Tested against one small lab tenant so far.** The December 2026 lab run above covers all eight checks, but not a large or long-lived production tenant, where paging, throttling and odd directory objects get a harder workout.
- Modules 4 and 8 require Entra ID P1/P2 for sign-in data, and module 7 requires an attribute-reader directory role, as described above.
- **Some checks depend on scopes from other modules.** When a module runs on its own, principal names it has to look up separately can show as `(unresolvable principal …)`, because that lookup needs `Directory.Read.All` (requested by module 5). A full run has every scope and is not affected.
- **The sample output above and the demo files in `docs/` predate the module 1, 2 and 6 changes.** Their wording is out of date until `tools/New-EntraScopeDemoAsset.ps1` is run again. The lab run section shows current output.
- **Microsoft's own apps are not filtered out of module 5.** Application permissions held by Microsoft first-party service principals are reported alongside your own apps.

---

## Safety summary

| | |
|---|---|
| Writes to the tenant | None. `GET` only, enforced structurally. |
| Credentials stored | None. Interactive sign-in only; no credential parameters exist. |
| Dynamic code execution | None. No `Invoke-Expression`, no `Add-Type`, no download-and-run. |
| Destructive operations | None, so no `-WhatIf` is required. |
| Sensitive output | The CSVs contain real names, UPNs and object IDs. `/output` is git-ignored. Treat the files as a map of who holds privilege — because that is what they are. |

---

## License

[MIT](LICENSE) — free to use, modify and distribute, with no warranty.
