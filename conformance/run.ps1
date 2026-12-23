#Requires -Version 7.3
<#
.SYNOPSIS
Runs OpenID Foundation conformance test plans against a conformance test host, locally and without a person.

.DESCRIPTION
Starts the suite from its published images, publishes the test host and runs it as a container on the suite's
network, runs the suite's own plan runner, then removes what it started. The exit code is zero when every module passed,
waits only for a reviewer to look at a screenshot, or was skipped or failed as expected-skips.json or
expected-failures.json lists for its configuration, and non-zero on any unexpected failure, warning or skip, or on a
module the suite did not let finish.

Without -SuitePath the run takes the suite's newest numbered release: its scripts from the git tag and its images
under the same tag. A release that is tagged but whose images are not published yet stops the run, naming it, rather
than falling back to an older release.

.PARAMETER SuitePath
A checkout of https://gitlab.com/openid/conformance-suite to take the runner script and compose file from, instead
of the newest release. The images are then the ones the IMAGE_TAG environment variable names, or latest.

.PARAMETER Target
The library under test: Oidc, the default, runs the OpenID Connect server's conformance host; AuthZen runs the
AuthZEN decision point's, whose plans the suite drives over its API alone, so no browser driver is started.

.PARAMETER Plan
Test plans to run, each with its variants and optionally a module list after a colon, in the runner's syntax.
Several are passed from a PowerShell prompt or with the call operator; under pwsh -File a list arrives as one
string, so there one plan goes here and several go in a file named by -PlanFile.

A plan run with static clients - the FAPI and FAPI-CIBA plans - ends with ' @ ' and the alias of the configuration
it runs with, which the host writes when it starts, with the clients' freshly minted keys and certificates. A plan
without one runs with oidcc.json, whose clients the suite registers itself.

.PARAMETER PlanFile
A file with one plan per line, lines starting with # ignored. Used when -Plan is not given; by default the plans
Abblix OIDC Server is certified against, certified-plans.txt, or with -Target AuthZen the AuthZEN plans,
authzen-plans.txt. fapi-plans.txt holds the FAPI and FAPI-CIBA plans.

.PARAMETER ResultsPath
A directory to leave the evidence of the run in: the runner's exported results, the screenshots the browser driver
took, and the logs of the host and the driver.

.PARAMETER KeepRunning
Leaves the suite and the host running afterwards, so a failed module can be opened in the suite's web interface.

.PARAMETER Adapter
The transport adapter the host serves the protocol endpoints through: MinimalApi, the default, or Mvc. Both hosts
are the same server apart from it, so a module failing on one adapter only is that adapter's defect.

.PARAMETER HostedSuiteUrl
Runs the plans on a suite that is already running, such as the OpenID Foundation's hosted suite at
https://www.certification.openid.net/, against a server that is already deployed. The script then starts neither the
suite nor the test host: it runs the suite's runner and the browser driver against this URL, with certificates
verified. The runner's scripts come from the newest release, as without this parameter, or from -SuitePath.

In this mode every plan runs with the configuration -PlanConfiguration names, so a plan line ending in ' @ ' and an
alias, whose configuration the test host writes, is refused. The key rotation module is left out, since nobody rotates
the deployed server's keys. Run it from the suite's web interface after this run ends: until then the driver drives
every module the token's account starts, and the run judges every such plan. The runner exports no results into
-ResultsPath, because an export carries the plan's configuration; the suite keeps them. The pass criteria are the same as for a
local run: any failure, warning or skip that expected-failures.json and expected-skips.json do not list fails it.

The suite's API token is read from the CONFORMANCE_TOKEN environment variable and the end user's password from
LOGIN_PASSWORD; either one missing is asked for without echo. Both reach the containers by name only, never on a
command line, and the script puts back what the environment held before when it ends.

.PARAMETER HostedSuiteMtlsUrl
The hosted suite's mutual-TLS base URL, which the runner substitutes for {BASEURLMTLS} in a configuration. Defaults to
-HostedSuiteUrl, which serves a configuration that does not use it.

.PARAMETER PlanConfiguration
With -HostedSuiteUrl, the plan configuration every plan runs with in place of oidcc.json: the deployed server's
discovery URL, its clients or how to register them. The file is handed to the runner as it is and is not read, printed
or copied by this script, so it may carry an initial access token.

.PARAMETER SignInOrigin
With -HostedSuiteUrl, the origin of the deployed server's pages, which the browser driver signs in on and captures.

.PARAMETER LoginEmail
With -HostedSuiteUrl, the email of the end user the driver signs in as; defaults to the LOGIN_EMAIL environment
variable.

.PARAMETER LoginTwoStep
With -HostedSuiteUrl, tells the driver the email and the secret are asked on two screens (LOGIN_TWO_STEP=1).

.PARAMETER LoginSecretSelector
With -HostedSuiteUrl, the field the driver types the password into (LOGIN_SECRET_SELECTOR).

.PARAMETER LoginSubmitSelector
With -HostedSuiteUrl, the button that submits a sign-in screen (LOGIN_SUBMIT_SELECTOR).

.PARAMETER ConsentGrantSelector
With -HostedSuiteUrl, the consent screen's grant button (CONSENT_GRANT_SELECTOR); given together with
-ConsentRefuseSelector. Each driver setting from -LoginTwoStep to -LogoutConfirmSelector not given as a parameter is
taken from the environment variable of the same name when that is set.

.PARAMETER ConsentRefuseSelector
With -HostedSuiteUrl, the consent screen's refuse button (CONSENT_REFUSE_SELECTOR).

.PARAMETER TermsAgreeSelector
With -HostedSuiteUrl, the box to tick on a screen asking to accept documents (TERMS_AGREE_SELECTOR); given together
with -TermsAcceptSelector. Without them such a screen is a page the module stops on.

.PARAMETER TermsAcceptSelector
With -HostedSuiteUrl, the button accepting those documents (TERMS_ACCEPT_SELECTOR).

.PARAMETER ClientLogoSelector
With -HostedSuiteUrl, the element showing the client's registered logo (CLIENT_LOGO_SELECTOR, default #client-logo),
by its src or a CSS background image.

.PARAMETER ClientPolicySelector
With -HostedSuiteUrl, the links that may lead to the client's policy (CLIENT_POLICY_SELECTOR, default #client-policy);
only one leading off the server under test counts.

.PARAMETER ClientTermsSelector
With -HostedSuiteUrl, the links that may lead to the client's terms of service (CLIENT_TERMS_SELECTOR, default
#client-tos), counted the same way.

.PARAMETER LogoutConfirmSelector
With -HostedSuiteUrl, the button that confirms a logout (LOGOUT_CONFIRM_SELECTOR, default #sign-out); the page it
leads to is captured for the logout modules' review.

.PARAMETER DryRun
With -HostedSuiteUrl, prints the commands the run would start and stops before any network call. The secrets appear in
them only as the names of the environment variables that carry them.

.EXAMPLE
./conformance/run.ps1

.EXAMPLE
./conformance/run.ps1 -Adapter Mvc -PlanFile conformance/fapi-plans.txt

.EXAMPLE
./conformance/run.ps1 -Target AuthZen

.EXAMPLE
./conformance/run.ps1 -SuitePath ../conformance-suite -Plan 'oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=dynamic_client]:oidcc-server'

.EXAMPLE
./conformance/run.ps1 -PlanFile conformance/fapi-plans.txt

.EXAMPLE
./conformance/run.ps1 -HostedSuiteUrl https://www.certification.openid.net/ -PlanConfiguration ./deployment.json -SignInOrigin https://id.example.com -LoginEmail tester@example.com -LoginTwoStep -LoginSecretSelector "input[name='code']" -ConsentGrantSelector "button[value='allow']" -ConsentRefuseSelector "button[value='deny']" -Plan 'oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=dynamic_client]' -DryRun
#>
[CmdletBinding()]
param(
    [string] $SuitePath,

    [string[]] $Plan,

    [string] $PlanFile,

    [string] $ResultsPath,

    [switch] $KeepRunning,

    [ValidateSet('Oidc', 'AuthZen')]
    [string] $Target = 'Oidc',

    [ValidateSet('MinimalApi', 'Mvc')]
    [string] $Adapter = 'MinimalApi',

    [string] $HostedSuiteUrl,

    [string] $HostedSuiteMtlsUrl,

    [string] $PlanConfiguration,

    [string] $SignInOrigin,

    [string] $LoginEmail,

    [switch] $LoginTwoStep,

    [string] $LoginSecretSelector,

    [string] $LoginSubmitSelector,

    [string] $ConsentGrantSelector,

    [string] $ConsentRefuseSelector,

    [string] $TermsAgreeSelector,

    [string] $TermsAcceptSelector,

    [string] $ClientLogoSelector,

    [string] $ClientPolicySelector,

    [string] $ClientTermsSelector,

    [string] $LogoutConfirmSelector,

    [switch] $DryRun
)

$ErrorActionPreference = 'Stop'

# The names the configuration file and the suite agree on: the host is reached as oidc-host, and the suite
# publishes its own base URL, which resolves to the suite's nginx both inside its network and on this machine.
$ProjectName = 'abblix-oidf'
$Network = "${ProjectName}_default"
$HostContainer = 'oidc-host'
# The host's mutual-TLS endpoint aliases, Conformance:MtlsBaseUrl in its settings
$HostMtlsAlias = 'oidc-mtls'
$SuiteUrl = 'https://localhost.emobix.co.uk:8443/'
$SuiteMtlsUrl = 'https://localhost.emobix.co.uk:8444/'
$DiscoveryUrl = 'https://oidc-host:9443/.well-known/openid-configuration'
# The browser driver plays the end user, whom only the OpenID Connect plans have
$DrivesBrowser = $Target -eq 'Oidc'
$RotateUrl = 'https://oidc-host:9443/conformance/rotate-keys'
$KeyRotationModule = 'oidcc-server-rotate-keys'

# Where the suite's releases come from: the git tags carry the scripts, the registry the images built from them
$SuiteRepository = 'https://gitlab.com/openid/conformance-suite.git'
$SuiteProjectApi = 'https://gitlab.com/api/v4/projects/openid%2Fconformance-suite'
$SuiteImages = @('openid/conformance-suite', 'openid/conformance-suite/nginx')

$RuntimeImage = 'mcr.microsoft.com/dotnet/aspnet:11.0'
$ProbeImage = 'curlimages/curl:8.24.0'
$RunnerImage = 'python:3.15-slim'

$RepositoryRoot = Split-Path -Parent $PSScriptRoot
if ($Target -eq 'AuthZen') {
    # The AuthZEN server is Minimal API route handlers only
    if ($PSBoundParameters.ContainsKey('Adapter')) {
        throw '-Adapter chooses the OpenID Connect server''s adapter and does not apply with -Target AuthZen'
    }
    $HostName = 'Abblix.AuthZen.Conformance.TestHost'
    $DiscoveryUrl = 'https://oidc-host:9443/.well-known/authzen-configuration'
    # The settings the AuthZEN host starts with
    $HostSettingsFile = Join-Path $RepositoryRoot "tests/$HostName/appsettings.json"
}
else {
    $HostName = switch ($Adapter) {
        'MinimalApi' { 'Abblix.Oidc.Server.MinimalApi.Conformance.TestHost' }
        'Mvc' { 'Abblix.Oidc.Server.Mvc.Conformance.TestHost' }
        default { throw "No conformance host serves the $Adapter adapter" }
    }
    # The settings both hosts start with, kept in the library they share
    $HostSettingsFile = Join-Path $RepositoryRoot 'tests/Abblix.Oidc.Server.Conformance.TestHost/appsettings.json'
}
if (-not $PlanFile) {
    $PlanFile = Join-Path $PSScriptRoot ($Target -eq 'AuthZen' ? 'authzen-plans.txt' : 'certified-plans.txt')
}
$HostProject = Join-Path $RepositoryRoot "tests/$HostName"
$HostAssembly = "$HostName.dll"
# A directory per host: a publish leaves a newer file of the same name in place, so one host would start with another's
# settings
$PublishDirectory = Join-Path ([IO.Path]::GetTempPath()) "abblix-conformance-host/$HostName"
# Where the host writes the configuration of each plan run with static clients, private keys included, and where the
# runner reads it from
$PlanConfigurationsDirectory = Join-Path ([IO.Path]::GetTempPath()) 'abblix-conformance-plan-configurations'
$PlanConfigurationsMount = '/plan-configurations'
$BrowserContainer = 'oidf-browser'
$BrowserImage = 'abblix-oidf-browser'
$BrowserScreenshots = '/tmp/screenshots'

# The runner's own dependencies, pinned with their hashes in place of the suite's unpinned requirements.txt
$RunnerInstall = 'pip install -q --root-user-action=ignore --only-binary :all: --require-hashes -r /config/requirements-runner.txt'

function Write-Step([string] $Message) {
    Write-Host "==> $Message" -ForegroundColor Cyan
}

# 32 random bytes in base64url without padding, which an environment variable and a form post carry unchanged
function New-UserPassword {
    [CmdletBinding()]
    param()

    [Convert]::ToBase64String([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).
        TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function Assert-LastExit([string] $What) {
    if ($LASTEXITCODE -ne 0) {
        throw "$What failed with exit code $LASTEXITCODE"
    }
}

function Wait-Until {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [scriptblock] $Condition,
        [Parameter(Mandatory)] [string] $What,
        [int] $TimeoutSeconds = 180
    )

    $deadline = [DateTimeOffset]::UtcNow.AddSeconds($TimeoutSeconds)
    while ([DateTimeOffset]::UtcNow -lt $deadline) {
        if (& $Condition) {
            return
        }
        Start-Sleep -Seconds 2
    }
    throw "$What did not become ready within $TimeoutSeconds seconds"
}

function Test-SuiteReady {
    try {
        $response = Invoke-WebRequest -Uri "${SuiteUrl}api/runner/available" -SkipCertificateCheck `
            -TimeoutSec 5 -SkipHttpErrorCheck
        return $response.StatusCode -eq 200
    }
    catch {
        return $false
    }
}

function Test-HostReady {
    # The host is reachable only on the suite's network, so the probe runs there too
    $status = & $Docker run --rm --network $Network $ProbeImage -sk -o /dev/null -w '%{http_code}' $DiscoveryUrl 2>$null
    return ($status -join '') -eq '200'
}

function Select-SuiteReleases {
    # The numbered releases among the tags, newest first, compared as versions so that release-v5.3.10 comes before
    # release-v5.3.4; a tag of any other shape is not a release and is left out
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $Tags
    )
    @($Tags | ForEach-Object {
            if ($_ -match '^release-v(\d+)\.(\d+)\.(\d+)$') {
                [pscustomobject]@{ Tag = $_; Version = [version]::new([int]$Matches[1], [int]$Matches[2], [int]$Matches[3]) }
            }
        } | Sort-Object -Property Version -Descending | ForEach-Object { $_.Tag })
}

function Get-SuiteReleaseTags {
    [CmdletBinding()]
    param()
    $lines = @(git ls-remote --tags --refs $SuiteRepository 'release-v*')
    Assert-LastExit 'git ls-remote (conformance suite tags)'
    @($lines | ForEach-Object { ($_ -split "`t", 2)[1] } | Where-Object { $_ } | ForEach-Object { $_ -replace '^refs/tags/', '' })
}

function Test-SuiteImagesPublished {
    # Whether every image the compose file starts is published under the tag; an answer other than found or not
    # found is a failure of the question, never a no
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Tag,
        [Parameter(Mandatory)] [object[]] $Repositories
    )
    foreach ($repository in $Repositories) {
        $response = Invoke-WebRequest -Uri "$SuiteProjectApi/registry/repositories/$($repository.id)/tags/$Tag" `
            -SkipHttpErrorCheck -TimeoutSec 30
        if ($response.StatusCode -eq 404) {
            return $false
        }
        if ($response.StatusCode -ne 200) {
            throw "The suite's registry answered $($response.StatusCode) about $($repository.path):$Tag"
        }
    }
    return $true
}

function Resolve-SuiteRelease {
    # The newest numbered release of the suite. A newer release that is tagged but not yet built stops the run instead
    # of being passed over, because then the run would test against a release the suite has already replaced
    [CmdletBinding()]
    param()
    $repositories = @(Invoke-RestMethod -Uri "$SuiteProjectApi/registry/repositories?per_page=100" -TimeoutSec 30 |
        ForEach-Object { $_ } | Where-Object { $_.path -in $SuiteImages })
    if ($repositories.Count -ne $SuiteImages.Count) {
        throw "The suite's registry does not list all of $($SuiteImages -join ', ')"
    }
    $newest = @(Select-SuiteReleases -Tags @(Get-SuiteReleaseTags)) | Select-Object -First 1
    if (-not $newest) {
        throw "The suite has no tag shaped like release-vX.Y.Z at $SuiteRepository"
    }
    if (-not (Test-SuiteImagesPublished -Tag $newest -Repositories $repositories)) {
        throw "The suite's newest release $newest is tagged, but its images are not published yet; run again once they are"
    }
    return $newest
}

function Split-PlanConfiguration {
    # A plan line as the plan file or -Plan writes it, parted into the plan specification the runner gets and the
    # alias of the configuration the plan runs with, or none for a plan that runs with oidcc.json. A plan
    # specification holds no '@', so the last ' @ ' is the separator
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Line
    )
    $separator = $Line.LastIndexOf(' @ ')
    if ($separator -lt 0) {
        return [pscustomobject]@{ Plan = $Line.Trim(); Configuration = $null }
    }
    $alias = $Line.Substring($separator + 3).Trim()
    if ($alias -notmatch '^[A-Za-z0-9_-]+$') {
        throw "'$alias' in '$Line' is not a configuration alias: letters, digits, '-' and '_' only"
    }
    return [pscustomobject]@{ Plan = $Line.Substring(0, $separator).Trim(); Configuration = $alias }
}

function Select-ExpectedEntries {
    # The entries of expected-skips.json or expected-failures.json that a plan of this run can meet: its configuration
    # file matches the entry's
    # configuration-filename, one of the modules it runs matches the entry's test-name, and no variant the plan names
    # differs from the entry's, a variant of "*" naming none. The two patterns are matched as the runner's fnmatch
    # matches them on Linux, case-sensitive with *, ? and [...]; -clike has no [!...], so an entry using it is refused
    # rather than read another way. The runner fails a run on a listed skip or failure that no module reached, so an
    # entry for another configuration, for a module the plan leaves out or for one the suite's release does not have
    # would fail it. Always an array, so an empty selection is written as [] and a single entry is not unwrapped
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Entries,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Runs
    )
    foreach ($entry in $Entries) {
        if ("$($entry.'configuration-filename') $($entry.'test-name')".Contains('[!')) {
            throw "The expected entry of '$($entry.'test-name')' for '$($entry.'configuration-filename')' uses [!...], " +
                'which this script cannot match as the runner does; list the characters to match instead'
        }
    }
    , @($Entries | Where-Object {
            $entry = $_
            @($Runs | Where-Object {
                    $run = $_
                    $variants = @{}
                    foreach ($match in [regex]::Matches(($run.Runner -split ':', 2)[0], '\[([^=\]]+)=([^\]]*)\]')) {
                        $variants[$match.Groups[1].Value] = $match.Groups[2].Value
                    }
                    $entry.'configuration-filename' -and $run.Configuration -clike $entry.'configuration-filename' -and
                    @($run.Modules | Where-Object { $_ -clike $entry.'test-name' }) -and
                    ($entry.variant -eq '*' -or -not @($entry.variant.PSObject.Properties | Where-Object {
                            $variants.ContainsKey($_.Name) -and $variants[$_.Name] -ne $_.Value
                        }))
                })
        })
}

function Split-KeyRotation {
    # The plan specification the runner gets, without the key rotation module, and whether the plan had that module.
    # The runner starts the module the moment it is configured, before anyone can rotate the server's keys, so it
    # runs in a step of its own; a specification already naming its modules keeps the others it names. Also Modules:
    # the plan's modules as /api/plan/available lists them, or of those the ones the specification names, since the
    # runner passes over a named module its plan does not have. The listing is not narrowed by the plan's variants, so
    # a module the suite leaves out for them is still among these
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Specification,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $AvailablePlans
    )
    $parts = $Specification -split ':', 2
    $name = ($parts[0] -split '\[', 2)[0].Trim()
    $available = $AvailablePlans | Where-Object { $_.planName -is [string] -and $_.planName -eq $name } |
        Select-Object -First 1
    if (-not $available) {
        throw "The suite has no test plan named '$name'"
    }
    $planModules = @($available.modules | ForEach-Object { $_.testModule })
    $modules = if ($parts.Count -eq 2) {
        @($parts[1] -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -cin $planModules })
    }
    else {
        $planModules
    }

    if ($modules -notcontains $KeyRotationModule) {
        return [pscustomobject]@{ Runner = $Specification; KeyRotation = $false; Modules = $modules }
    }
    $others = @($modules | Where-Object { $_ -ne $KeyRotationModule })
    return [pscustomobject]@{ Runner = "$($parts[0]):$($others -join ',')"; KeyRotation = $true; Modules = $others }
}

function Invoke-Suite {
    # A call to the suite's API: the local suite's certificate is self-signed and it signs every request in itself
    # (dev mode), while a hosted suite's certificate is verified and the token is sent from a SecureString, so it
    # appears on no command line
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [switch] $Web,
        [int] $TimeoutSec = 0
    )
    $request = @{ Uri = "$SuiteUrl$Path"; TimeoutSec = $TimeoutSec }
    if (-not $Hosted) {
        $request.SkipCertificateCheck = $true
        if ($Web) { return Invoke-WebRequest @request }
        return Invoke-RestMethod @request
    }
    $request.Authentication = 'Bearer'
    $request.Token = $SuiteToken
    try {
        if ($Web) { return Invoke-WebRequest @request }
        return Invoke-RestMethod @request
    }
    catch {
        # The failed request, its Authorization header included, is the error record's target; the error passed on
        # carries the message alone, and the finally block clears the record
        throw "The suite's API failed on ${Path}: $($_.Exception.Message)"
    }
}

function Get-SuiteTime {
    # The suite's clock, read from the Date header of one of its answers; whole seconds, which is how the plan
    # listing compares a start time
    [CmdletBinding()]
    param()
    $response = Invoke-Suite -Path 'api/runner/available' -Web -TimeoutSec 30
    $date = @($response.Headers['Date']) | Select-Object -First 1
    if (-not $date) {
        throw "The suite answered without a Date header, so the start of this run cannot be read off its clock"
    }
    [DateTimeOffset]::ParseExact($date, 'r', [Globalization.CultureInfo]::InvariantCulture)
}

function Get-RunModules {
    # Every module of the plans started since $Since that ran, with the status and verdict the suite records for it
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [DateTimeOffset] $Since,
        [Parameter(Mandatory)] [int] $ExpectedPlans
    )
    $pageSize = 1000
    # Formatted by the invariant culture, since a culture's own time separator or calendar makes the suite refuse it
    $stamp = $Since.UtcDateTime.ToString("yyyy-MM-dd'T'HH':'mm':'ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
    $from = [Uri]::EscapeDataString($stamp)
    $plans = @()
    for ($start = 0; ; $start += $pageSize) {
        $page = Invoke-Suite -Path "api/plan?from=$from&start=$start&length=$pageSize"
        $plans += @($page.data | ForEach-Object { $_ } | Where-Object { $_._id })
        if (@($page.data).Count -lt $pageSize) {
            break
        }
    }
    if ($plans.Count -lt $ExpectedPlans) {
        throw "The suite lists $($plans.Count) plan(s) started since $Since, fewer than the $ExpectedPlans this run started"
    }

    foreach ($plan in $plans) {
        $detail = Invoke-Suite -Path "api/plan/$($plan._id)"
        foreach ($module in @($detail.modules | ForEach-Object { $_ } | Where-Object { $_.status })) {
            [pscustomobject]@{
                PlanId  = $plan._id
                Plan    = $detail.planName
                Variant = (@($detail.variant.PSObject.Properties | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ', ')
                Module  = $module.testModule
                Status  = $module.status
                Result  = $module.result
            }
        }
    }
}

function Select-UnfinishedModules {
    # Every module that ran and did not end FINISHED with a verdict. The suite's runner counts a module the suite
    # INTERRUPTED as complete and passes it when its log holds no FAILURE entry, so the outcome is read from the suite
    # itself. A module that never ran is not judged here: each plan deliberately leaves some out, and the runner already
    # reports a module it meant to run and did not. Which verdict passes is the runner's to say: it judges every FAILURE
    # and WARNING entry of each module's log against expected-failures.json, and a SKIPPED result against
    # expected-skips.json, and fails the run on one they do not list, so a finished module's verdict is not judged a
    # second time here.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Modules
    )
    @($Modules | Where-Object {
            $_.Status -ne 'FINISHED' -or $_.Result -notin 'PASSED', 'REVIEW', 'SKIPPED', 'WARNING', 'FAILED'
        })
}

function Format-RunSummary {
    # The run as Markdown: how many modules of each plan ended with each verdict, and every one that did not pass
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Modules,
        [Parameter(Mandatory)] [string] $Title
    )
    $lines = @("### $Title", '')
    if (-not $Modules) {
        return $lines + 'No module ran.'
    }
    $lines += '| Plan | Modules | Verdicts |', '| --- | --- | --- |'
    foreach ($plan in $Modules | Group-Object -Property PlanId) {
        $first = $plan.Group[0]
        $name = if ($first.Variant) { "$($first.Plan) [$($first.Variant)]" } else { $first.Plan }
        $verdicts = @($plan.Group | Group-Object -Property Result | Sort-Object -Property Name |
                ForEach-Object { "$($_.Name ? $_.Name : 'none') $($_.Count)" }) -join ', '
        $lines += "| $name | $($plan.Count) | $verdicts |"
    }
    $others = @($Modules | Where-Object { $_.Result -ne 'PASSED' -or $_.Status -ne 'FINISHED' })
    if ($others) {
        $lines += '', '| Module | Plan | Status | Verdict |', '| --- | --- | --- | --- |'
        $lines += @($others | ForEach-Object { "| $($_.Module) | $($_.Plan) | $($_.Status) | $($_.Result) |" })
    }
    $lines
}

function Save-Evidence {
    # Written before the containers are removed, since the logs and the screenshots live in them
    if (-not $ResultsPath) {
        return
    }
    if (-not $Hosted) {
        & $Docker logs $HostContainer *> (Join-Path $ResultsPath 'host.log')
    }
    if ($DrivesBrowser) {
        & $Docker logs $BrowserContainer *> (Join-Path $ResultsPath 'driver.log')
        & $Docker cp "${BrowserContainer}:$BrowserScreenshots" (Join-Path $ResultsPath 'screenshots') *> $null
    }
}

function Get-DriverCommand {
    # The browser driver's container. The password, and on a hosted suite the token and the sign-in settings, go by
    # name from this process's environment, so no secret is on a command line
    [CmdletBinding()]
    param()
    $arguments = @('run', '-d', '--name', $BrowserContainer, '--shm-size', '1g', '-e', "CONFORMANCE_SERVER=$SuiteUrl")
    if ($Hosted) {
        $arguments += '-e', 'CONFORMANCE_TOKEN', '-e', "HOST_ORIGIN=$SignInOrigin", '-e', "LOGIN_EMAIL=$LoginEmail"
        foreach ($name in $DriverSettings.Keys) {
            if ($DriverSettings[$name] -or [Environment]::GetEnvironmentVariable($name)) {
                $arguments += '-e', $name
            }
        }
    }
    else {
        # The local suite and the host serve self-signed certificates
        $arguments += '--network', $Network, '-e', "HOST_ORIGIN=$($hostSettings.Issuer)",
            '-e', "LOGIN_EMAIL=$($hostSettings.UserEmail)", '-e', 'DRIVER_INSECURE_TLS=1'
    }
    $arguments + @('-e', 'LOGIN_PASSWORD', '-e', 'DRIVER_DEADLINE_SECONDS=14400',
        '-e', "DRIVER_SCREENSHOT_DIR=$BrowserScreenshots", $BrowserImage)
}

function Get-RunnerCommand {
    # The suite's runner, given its arguments in a file, one per line, which the container reads into its own argument
    # list, so a plan specification's brackets and spaces are never re-parsed by a shell
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $SuiteScripts,
        [Parameter(Mandatory)] [string] $ArgumentsDirectory,
        [AllowEmptyCollection()] [string[]] $ExportMount = @()
    )
    $arguments = @('run', '--rm')
    if (-not $Hosted) {
        $arguments += '--network', $Network
    }
    $arguments += '-v', "${SuiteScripts}:/suite:ro", '-v', "${PSScriptRoot}:/config:ro", '-v', "${ArgumentsDirectory}:/arguments:ro"
    if ($Hosted) {
        # The operator's configuration alone, so nothing else of its directory reaches the container
        $arguments += '-v', "${PlanConfiguration}:${HostedConfigurationPath}:ro"
    }
    else {
        $arguments += '-v', "${PlanConfigurationsDirectory}:${PlanConfigurationsMount}:ro"
    }
    $arguments += $ExportMount
    $arguments += '-w', '/suite/scripts', '-e', "CONFORMANCE_SERVER=$SuiteUrl", '-e', "CONFORMANCE_SERVER_MTLS=$SuiteMtlsUrl"
    # Without dev mode the runner signs in with CONFORMANCE_TOKEN and verifies the suite's certificate
    $arguments += if ($Hosted) { @('-e', 'CONFORMANCE_TOKEN') } else { @('-e', 'CONFORMANCE_DEV_MODE=1') }
    $arguments + @(
        # The runner gives up after a few modules in a row fail to finish, taking that for a dead server. Here the
        # server is alive by construction, and one broken behavior fails every module that exercises it, one after
        # another - the report on all of them is what the run is for
        '-e', 'CONFORMANCE_MAX_CONSECUTIVE_FAILURES=1000',
        $RunnerImage,
        # Through run-plan.py, which reads a module's details only once the suite has recorded how it ended
        'sh', '-c', "$RunnerInstall && $ReadArguments && exec python /config/run-plan.py `"`$@`""
    )
}

function Format-Command {
    # A command as it would be typed, for -DryRun; an argument with a space or a quote is shown quoted
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string[]] $Arguments
    )
    'docker ' + (@($Arguments | ForEach-Object {
                if ($_ -match "[\s'`"]") { "'" + $_.Replace("'", "''") + "'" } else { $_ }
            }) -join ' ')
}

function Read-SecretIntoEnvironment {
    # A secret the environment does not already hold is asked for without echo and kept in this process's environment
    # only, from which the containers take it by name
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Name,
        [Parameter(Mandatory)] [string] $Prompt
    )
    if ([Environment]::GetEnvironmentVariable($Name)) {
        return
    }
    $secure = Read-Host -Prompt $Prompt -AsSecureString
    $plain = ConvertFrom-SecureString -SecureString $secure -AsPlainText
    if (-not $plain) {
        throw "$Name is empty: set the environment variable or type it when asked"
    }
    [Environment]::SetEnvironmentVariable($Name, $plain)
}

function Remove-Everything {
    & $Docker rm -f $BrowserContainer 2>$null | Out-Null
    & $Docker rm -f $HostContainer 2>$null | Out-Null
    if ($ComposeFile) {
        & $Docker compose -f $ComposeFile -p $ProjectName down 2>$null | Out-Null
    }
}

function Remove-SuiteClone([string] $Path) {
    # The suite's database writes its files into the clone as its own user, which the user running this script may not
    # be allowed to delete on Linux, so a container removes them first
    & $Docker run --rm -v "${Path}:/suite" $RunnerImage rm -rf /suite/mongo | Out-Null
    Assert-LastExit 'docker run (removing the database files of the previous suite clone)'
    Remove-Item -LiteralPath $Path -Recurse -Force
}

function Remove-PlanConfigurations {
    # The host writes the configurations as its container's user, which the user running this script may not be allowed
    # to delete on Linux, so a container removes them first
    if (-not (Test-Path -LiteralPath $PlanConfigurationsDirectory)) {
        return
    }
    & $Docker run --rm -v "${PlanConfigurationsDirectory}:/configurations" $RunnerImage `
        sh -c 'rm -rf /configurations/* /configurations/.[!.]*' | Out-Null
    Assert-LastExit 'docker run (removing the plan configurations of the previous host)'
    Remove-Item -LiteralPath $PlanConfigurationsDirectory -Recurse -Force
}

# A run against a suite that is already running and a server already deployed, in place of the local suite and host
$Hosted = [bool] $HostedSuiteUrl
$SuiteToken = $null
# The driver's sign-in settings a hosted run passes on; one not given here is taken from the environment variable
$DriverSettings = [ordered]@{
    LOGIN_TWO_STEP          = if ($LoginTwoStep) { '1' } else { $null }
    LOGIN_SECRET_SELECTOR   = $LoginSecretSelector
    LOGIN_SUBMIT_SELECTOR   = $LoginSubmitSelector
    CONSENT_GRANT_SELECTOR  = $ConsentGrantSelector
    CONSENT_REFUSE_SELECTOR = $ConsentRefuseSelector
    TERMS_AGREE_SELECTOR    = $TermsAgreeSelector
    TERMS_ACCEPT_SELECTOR   = $TermsAcceptSelector
    CLIENT_LOGO_SELECTOR    = $ClientLogoSelector
    CLIENT_POLICY_SELECTOR  = $ClientPolicySelector
    CLIENT_TERMS_SELECTOR   = $ClientTermsSelector
    LOGOUT_CONFIRM_SELECTOR = $LogoutConfirmSelector
}
if ($Hosted) {
    if ($Target -ne 'Oidc') {
        throw '-HostedSuiteUrl runs the OpenID Connect plans against a deployed server, so it does not apply with -Target AuthZen'
    }
    if (-not $HostedSuiteUrl.StartsWith('https://', [StringComparison]::OrdinalIgnoreCase)) {
        throw "-HostedSuiteUrl has to be an https URL, such as https://www.certification.openid.net/, not '$HostedSuiteUrl'"
    }
    $SuiteUrl = $HostedSuiteUrl.TrimEnd('/') + '/'
    $SuiteMtlsUrl = if ($HostedSuiteMtlsUrl) { $HostedSuiteMtlsUrl.TrimEnd('/') + '/' } else { $SuiteUrl }
    if (-not $PlanConfiguration -or -not (Test-Path -LiteralPath $PlanConfiguration -PathType Leaf)) {
        throw "-PlanConfiguration has to name the plan configuration file the plans run with on the hosted suite"
    }
    $PlanConfiguration = (Resolve-Path -LiteralPath $PlanConfiguration).Path
    $HostedConfigurationPath = "/plan-configuration/$(Split-Path -Leaf $PlanConfiguration)"
    if (-not $SignInOrigin) {
        throw '-SignInOrigin has to name the origin of the deployed server, where the browser driver signs in'
    }
    if (-not $LoginEmail) {
        $LoginEmail = $env:LOGIN_EMAIL
    }
    if (-not $LoginEmail) {
        throw '-LoginEmail, or the LOGIN_EMAIL environment variable, has to name the end user the driver signs in as'
    }
    if ($KeepRunning) {
        throw '-KeepRunning keeps the local suite and host running, and -HostedSuiteUrl starts neither'
    }
    # An omitted string parameter is empty rather than null, so each value falls back on the environment by truth
    $grant = $DriverSettings.CONSENT_GRANT_SELECTOR -or $env:CONSENT_GRANT_SELECTOR
    $refuse = $DriverSettings.CONSENT_REFUSE_SELECTOR -or $env:CONSENT_REFUSE_SELECTOR
    if ($grant -ne $refuse) {
        throw 'The consent screen takes both selectors or neither: -ConsentGrantSelector and -ConsentRefuseSelector, ' +
            'or CONSENT_GRANT_SELECTOR and CONSENT_REFUSE_SELECTOR'
    }
    $agree = $DriverSettings.TERMS_AGREE_SELECTOR -or $env:TERMS_AGREE_SELECTOR
    $accept = $DriverSettings.TERMS_ACCEPT_SELECTOR -or $env:TERMS_ACCEPT_SELECTOR
    if ($agree -ne $accept) {
        throw 'The terms screen takes both selectors or neither: -TermsAgreeSelector and -TermsAcceptSelector, ' +
            'or TERMS_AGREE_SELECTOR and TERMS_ACCEPT_SELECTOR'
    }
}
else {
    $hostedOnly = @('HostedSuiteMtlsUrl', 'PlanConfiguration', 'SignInOrigin', 'LoginEmail', 'LoginTwoStep',
        'LoginSecretSelector', 'LoginSubmitSelector', 'ConsentGrantSelector', 'ConsentRefuseSelector',
        'TermsAgreeSelector', 'TermsAcceptSelector', 'ClientLogoSelector', 'ClientPolicySelector', 'ClientTermsSelector',
        'LogoutConfirmSelector',
        'DryRun') |
        Where-Object { $PSBoundParameters.ContainsKey($_) }
    if ($hostedOnly) {
        throw "-$($hostedOnly -join ', -') apply only with -HostedSuiteUrl"
    }
}

if ($Plan) {
    # Quotes typed around a plan survive pwsh -File and would reach the runner as part of the name
    $Plan = @($Plan | ForEach-Object { $_.Trim().Trim("'", '"') } | Where-Object { $_ })
}
else {
    $Plan = @(Get-Content -LiteralPath $PlanFile |
        ForEach-Object { $_.Trim() } |
        Where-Object { $_ -and -not $_.StartsWith('#') })
}
if (-not $Plan) {
    throw 'No test plan to run: -Plan is empty and so is the plan file'
}
$planLines = @($Plan | ForEach-Object { Split-PlanConfiguration -Line $_ })
$ReadArguments = 'set --; while IFS= read -r line; do set -- "$@" "$line"; done < /arguments/runner.txt'
$ArgumentsDirectory = Join-Path ([IO.Path]::GetTempPath()) 'abblix-conformance-arguments'
if ($Hosted) {
    $static = @($planLines | Where-Object { $_.Configuration } | ForEach-Object { $_.Configuration })
    if ($static) {
        throw "A plan with static clients runs with the configuration the local test host writes, so it cannot run on " +
            "a hosted suite: $($static -join ', '). Give these plans' clients in -PlanConfiguration instead"
    }
}

if ($DryRun) {
    $suiteScripts = if ($SuitePath) { $SuitePath } else { '<a clone of the newest suite release>' }
    Write-Step 'Dry run: nothing is started and no network is called. The run would start the browser driver with'
    Write-Output (Format-Command -Arguments (Get-DriverCommand))
    Write-Step 'and the suite runner with'
    Write-Output (Format-Command -Arguments (Get-RunnerCommand -SuiteScripts $suiteScripts -ArgumentsDirectory $ArgumentsDirectory))
    Write-Step "the runner's arguments being, one per line, each plan with ${HostedConfigurationPath}:"
    $planLines | ForEach-Object { Write-Output "  $($_.Plan)" }
    foreach ($name in 'CONFORMANCE_TOKEN', 'LOGIN_PASSWORD') {
        $source = if ([Environment]::GetEnvironmentVariable($name)) { 'taken from the environment' } else { 'asked for' }
        Write-Output "$name would be $source and passed by name"
    }
    exit 0
}
# The executable itself, never a function or an alias of the same name: a profile may route docker through a wrapper
# that hands the containers none of this process's environment, and the secrets go to them by name from it
$Docker = Get-Command docker -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source
if (-not $Docker) {
    throw 'docker was not found on PATH: the suite and the host both run in containers'
}

function Get-RunContainers {
    # The containers a run starts are found by their fixed names and by the compose project, so another run on this
    # machine, or one left running with -KeepRunning, is seen before this one touches anything of it
    $named = @(& $Docker ps -a --format '{{.Names}}' --filter "name=^${HostContainer}$" --filter "name=^${BrowserContainer}$")
    Assert-LastExit 'docker ps'
    $composed = @(& $Docker ps -a --format '{{.Names}}' --filter "label=com.docker.compose.project=$ProjectName")
    Assert-LastExit 'docker ps'
    @($named + $composed | Where-Object { $_ } | Sort-Object -Unique)
}

$running = Get-RunContainers
if ($running) {
    throw "Another conformance run is going on this machine, or one left its containers: $($running -join ', '). " +
        "Wait for it to finish, or remove them with: docker rm -f $HostContainer $BrowserContainer; docker compose -p $ProjectName down --remove-orphans"
}

if ($ResultsPath) {
    # Two runs' evidence in one place cannot be told apart afterwards
    if ((Test-Path -LiteralPath $ResultsPath) -and (-not (Test-Path -LiteralPath $ResultsPath -PathType Container) -or
            (Get-ChildItem -LiteralPath $ResultsPath -Force | Select-Object -First 1))) {
        throw "$ResultsPath is not an empty directory: -ResultsPath has to name a new or empty directory"
    }
    # Created before anything else changes, since the finally block writes the evidence into it
    $ResultsPath = (New-Item -ItemType Directory -Force $ResultsPath).FullName
}

# Every variable this script sets in its own environment, put back as it was when the script ends
$environmentBefore = @{}
foreach ($name in @('IMAGE_TAG', 'Conformance__UserPassword', 'LOGIN_PASSWORD', 'CONFORMANCE_TOKEN') + @($DriverSettings.Keys)) {
    $environmentBefore[$name] = [Environment]::GetEnvironmentVariable($name)
}
$ComposeFile = $null
$exitCode = 1
try {
    if (-not $SuitePath) {
        $release = Resolve-SuiteRelease
        $SuitePath = Join-Path ([IO.Path]::GetTempPath()) 'abblix-conformance-suite'
        if (Test-Path -LiteralPath $SuitePath) {
            Remove-SuiteClone $SuitePath
        }
        git -c advice.detachedHead=false clone --quiet --depth 1 --branch $release $SuiteRepository $SuitePath
        Assert-LastExit "git clone (conformance suite $release)"
        # Read by the suite's compose file, which names both of its images by it
        $env:IMAGE_TAG = $release
    }

    $SuitePath = (Resolve-Path -LiteralPath $SuitePath).Path
    $requiredFiles = if ($Hosted) { @('scripts/run-test-plan.py') } else { @('docker-compose-prebuilt.yml', 'scripts/run-test-plan.py') }
    foreach ($required in $requiredFiles) {
        if (-not (Test-Path -LiteralPath (Join-Path $SuitePath $required) -PathType Leaf)) {
            throw "$required is missing from $SuitePath`: -SuitePath has to point at a checkout of the conformance suite"
        }
    }

    if ($Hosted) {
        Read-SecretIntoEnvironment -Name CONFORMANCE_TOKEN -Prompt "The API token of $SuiteUrl"
        Read-SecretIntoEnvironment -Name LOGIN_PASSWORD -Prompt "The password of $LoginEmail at $SignInOrigin"
        # Invoke-RestMethod takes a bearer token as a SecureString
        $SuiteToken = [securestring]::new()
        foreach ($character in $env:CONFORMANCE_TOKEN.ToCharArray()) {
            $SuiteToken.AppendChar($character)
        }
        $SuiteToken.MakeReadOnly()
        foreach ($name in @($DriverSettings.Keys)) {
            if ($DriverSettings[$name]) {
                [Environment]::SetEnvironmentVariable($name, $DriverSettings[$name])
            }
        }
    }
    else {
        $ComposeFile = Join-Path $SuitePath 'docker-compose-prebuilt.yml'

        Write-Step "Starting the conformance suite, images $($env:IMAGE_TAG ?? 'latest'), scripts from $SuitePath"
        & $Docker compose -f $ComposeFile -p $ProjectName up -d
        Assert-LastExit 'docker compose up'
        Wait-Until -What 'The conformance suite' -Condition { Test-SuiteReady }

        Write-Step "Publishing the conformance test host on the $Adapter adapter"
        dotnet publish $HostProject -c Release -o $PublishDirectory --nologo -v quiet
        Assert-LastExit 'dotnet publish'

        Write-Step "Starting the host as $HostContainer on $Network"
        & $Docker rm -f $HostContainer 2>$null | Out-Null
        # Emptied first, so a configuration the host no longer writes is not read from an earlier run
        Remove-PlanConfigurations
        New-Item -ItemType Directory $PlanConfigurationsDirectory | Out-Null
        # The conformance user's password is fresh for every run and kept nowhere. The host and the browser driver take it
        # from this process's environment by name, so it is on no command line, and the finally block puts back what the
        # environment held before
        $env:Conformance__UserPassword = New-UserPassword
        $env:LOGIN_PASSWORD = $env:Conformance__UserPassword
        & $Docker run -d --name $HostContainer --network $Network --network-alias $HostMtlsAlias `
            -v "${PublishDirectory}:/app:ro" -v "${PlanConfigurationsDirectory}:${PlanConfigurationsMount}" -w /app `
            -e "Conformance__PlanConfigurations=$PlanConfigurationsMount" `
            -e Conformance__UserPassword `
            $RuntimeImage dotnet $HostAssembly | Out-Null
        Assert-LastExit 'docker run (host)'
        try {
            Wait-Until -What 'The conformance test host' -TimeoutSeconds 60 -Condition { Test-HostReady }
        }
        catch {
            & $Docker logs --tail 50 $HostContainer
            throw
        }

        # The host writes every configuration before it serves its first request, so one missing now is one it never writes
        $missing = @($planLines | Where-Object { $_.Configuration } | Where-Object {
                -not (Test-Path -LiteralPath (Join-Path $PlanConfigurationsDirectory "$($_.Configuration).json") -PathType Leaf)
            } | ForEach-Object { $_.Configuration } | Sort-Object -Unique)
        if ($missing) {
            $written = @(Get-ChildItem -LiteralPath $PlanConfigurationsDirectory -Filter '*.json' | ForEach-Object BaseName)
            throw "The host wrote no configuration named $($missing -join ', '); it wrote: $($written -join ', ')"
        }

        $hostSettings = (Get-Content -Raw -LiteralPath $HostSettingsFile | ConvertFrom-Json).Conformance
    }

    # A real browser plays the end user for every page the suite publishes, in place of the suite's own headless
    # one, which can neither take the screenshots review modules wait for nor run the session check's hashing
    if ($DrivesBrowser) {
        Write-Step 'Starting the browser driver'
        & $Docker build -q -t $BrowserImage (Join-Path $PSScriptRoot 'browser') | Out-Null
        Assert-LastExit 'docker build (browser driver)'
        & $Docker rm -f $BrowserContainer 2>$null | Out-Null
        # The screenshots stay inside the container and are copied out at the end, so whoever owns the results
        # directory does not decide whether the driver can write them
        $driver = Get-DriverCommand
        & $Docker @driver | Out-Null
        Assert-LastExit 'docker run (browser driver)'
    }

    # Invoke-RestMethod hands a JSON array on as one object, so it is enumerated here into the plans it holds
    $availablePlans = @(Invoke-Suite -Path 'api/plan/available' |
        ForEach-Object { $_ })
    $split = @($planLines | ForEach-Object {
            $rotation = Split-KeyRotation -Specification $_.Plan -AvailablePlans $availablePlans
            $configuration = if ($Hosted) { $HostedConfigurationPath }
            elseif ($_.Configuration) { "$PlanConfigurationsMount/$($_.Configuration).json" }
            else { '/config/oidcc.json' }
            $rotation | Add-Member -NotePropertyName Configuration -NotePropertyValue $configuration -PassThru
        })
    $keyRotationPlans = @($split | Where-Object KeyRotation | ForEach-Object { ($_.Runner -split ':', 2)[0] })
    if ($Hosted -and $keyRotationPlans) {
        # Rotating the keys takes the test host's own endpoint, which a deployed server does not have
        Write-Warning "$KeyRotationModule is left out of $($keyRotationPlans -join ', '); run it from the suite's web interface once this run has ended"
        $keyRotationPlans = @()
    }

    # A plan naming every module but one outgrows the command line Windows allows a process, so the runner's
    # arguments go in a file, one per line, which the container reads into its own argument list
    $argumentsDirectory = $ArgumentsDirectory
    New-Item -ItemType Directory -Force $argumentsDirectory | Out-Null
    foreach ($list in 'expected-failures.json', 'expected-skips.json') {
        $selected = Select-ExpectedEntries -Entries @(Get-Content -Raw (Join-Path $PSScriptRoot $list) |
                ConvertFrom-Json) -Runs $split
        [IO.File]::WriteAllText((Join-Path $argumentsDirectory $list), (ConvertTo-Json -InputObject $selected -Depth 5))
    }
    $runnerArguments = @(
        '--expected-failures-file', '/arguments/expected-failures.json',
        '--expected-skips-file', '/arguments/expected-skips.json')
    $exportMount = @()
    # A hosted suite keeps the results itself; its export would carry the plan's configuration into -ResultsPath
    if ($ResultsPath -and -not $Hosted) {
        $exportDirectory = (New-Item -ItemType Directory -Force (Join-Path $ResultsPath 'export')).FullName
        $exportMount = @('-v', "${exportDirectory}:/export")
        $runnerArguments += '--export-dir', '/export'
    }
    foreach ($spec in $split) {
        $runnerArguments += $spec.Runner, $spec.Configuration
    }
    # Line feeds alone: the shell's read keeps a carriage return as part of the argument
    [IO.File]::WriteAllText((Join-Path $argumentsDirectory 'runner.txt'), (($runnerArguments -join "`n") + "`n"))

    # The plans of this run are found by when they started, on the suite's own clock, which in a container may differ
    # from this machine's
    $plansSince = Get-SuiteTime
    Write-Step "Running $($Plan.Count) test plan(s)"
    # The runner's dependencies are installed in a throwaway container rather than on this machine
    $runner = Get-RunnerCommand -SuiteScripts $SuitePath -ArgumentsDirectory $argumentsDirectory -ExportMount $exportMount
    & $Docker @runner
    $exitCode = $LASTEXITCODE

    # The key rotation module, kept out of the runner's plans, runs once in each of them with the host rotating its
    # keys between the module's two reads of the key set, as the operator does at certification
    Write-Step "Running the key rotation module in $($keyRotationPlans.Count) plan(s) with the host rotating its keys"
    $rotation = @(
        'run', '--rm', '--network', $Network,
        '-v', "${SuitePath}:/suite:ro",
        '-v', "${PSScriptRoot}:/config:ro",
        '-w', '/suite/scripts',
        '-e', "CONFORMANCE_SERVER=$SuiteUrl",
        '-e', "HOST_ROTATE_URL=$RotateUrl",
        '-e', 'PYTHONPATH=/suite/scripts',
        $RunnerImage,
        'sh', '-c', "$RunnerInstall && exec python /config/rotate-keys.py `"`$@`"", 'sh',
        '/config/oidcc.json'
    ) + $keyRotationPlans
    if ($keyRotationPlans.Count -gt 0) {
        & $Docker @rotation
        if ($LASTEXITCODE -ne 0 -and $exitCode -eq 0) {
            $exitCode = $LASTEXITCODE
        }
    }

    if ($DrivesBrowser) {
        # The driver reports each module it could not drive once it is told to stop
        Write-Step 'Stopping the browser driver'
        & $Docker stop -t 30 $BrowserContainer | Out-Null
        $driverExit = [int](& $Docker wait $BrowserContainer)
        & $Docker logs $BrowserContainer 2>&1 | Select-Object -Last 40
        if ($driverExit -ne 0 -and $exitCode -eq 0) {
            $exitCode = $driverExit
        }
    }

    Write-Step 'Reading the outcome of every module from the suite'
    $modules = @(Get-RunModules -Since $plansSince -ExpectedPlans ($Plan.Count + $keyRotationPlans.Count))
    if ($env:GITHUB_STEP_SUMMARY) {
        $title = if ($Target -eq 'AuthZen') { 'AuthZEN conformance' } else { "OpenID Connect conformance, $Adapter" }
        Format-RunSummary -Title $title -Modules $modules | Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY
    }
    $unfinished = @(Select-UnfinishedModules -Modules $modules)
    if ($unfinished) {
        $unfinished | Format-Table -AutoSize | Out-String | Write-Host
        Write-Host "$($unfinished.Count) module(s) did not finish with a verdict" -ForegroundColor Red
        if ($exitCode -eq 0) {
            $exitCode = 1
        }
    }
}
finally {
    foreach ($name in $environmentBefore.Keys) {
        [Environment]::SetEnvironmentVariable($name, $environmentBefore[$name])
    }
    $SuiteToken = $null
    # PowerShell 7 keeps a failed request's headers inside its error record, the token's Authorization header among them
    $Error.Clear()
    # Collecting the evidence must neither hide why the run failed nor stop the cleanup after it
    try {
        Save-Evidence
    }
    catch {
        Write-Warning "The evidence of the run was not saved in full: $($_.Exception.Message)"
    }
    if ($KeepRunning) {
        Write-Step "Left running: the suite at $SuiteUrl and the host as $HostContainer; stop them with"
        $stopSuite = if ($ComposeFile) { "; docker compose -f `"$ComposeFile`" -p $ProjectName down" } else { '' }
        Write-Host "  docker rm -f $HostContainer$stopSuite"
        if ($DrivesBrowser) {
            # The password was made for this run only, so the one copy left is in the host's environment
            Write-Host "Signing in by hand takes the conformance user's password, which this prints:"
            Write-Host "  docker exec $HostContainer printenv Conformance__UserPassword"
        }
    }
    else {
        Write-Step ($Hosted ? 'Removing the browser driver' : 'Removing the host and the suite')
        Remove-Everything
        # The configurations hold the private keys of the static clients, which nothing needs once the host is gone;
        # a failure to remove them must not hide why the run failed
        try {
            Remove-PlanConfigurations
        }
        catch {
            Write-Warning "The plan configurations were not removed from ${PlanConfigurationsDirectory}: $($_.Exception.Message)"
        }
    }
}

exit $exitCode
