# Browser driver for the conformance suite

A container that plays the end user for the OpenID Foundation conformance suite in a real Chromium, in place of the suite's built-in HtmlUnit browser. It opens the URLs each running test module wants visited, signs in on the server under test or confirms a logout there, and waits for the suite's own pages to report back. When a module waits for a screenshot, the driver uploads one to the placeholder the module created.

`run.ps1` builds the image, starts the driver on the suite's network before the plans run, and stops it afterwards. A failure the driver reports fails the run.

## How it talks to the suite

All calls go to the suite's REST API under `CONFORMANCE_SERVER`:

- `GET api/runner/running` lists the modules the suite holds.
- `GET api/info/{id}` returns the module name and status.
- `GET api/runner/{id}` returns `browser.urlsWithMethod`, the URLs still to visit, and `browser.uploadsRequired`, the number of open image placeholders.
- `POST api/runner/browser/{id}/visit?url=...` marks a URL visited. The URL has to match exactly. It is sent before the page opens, in the order the suite's own browser uses.
- `GET api/log/{id}/images` lists log entries with images. An entry carrying an `upload` field is an unfilled placeholder.
- `POST api/log/{id}/images/{placeholder}` takes a `data:image/png;base64,...` or `data:image/jpeg;base64,...` body (`text/plain`). The suite accepts at most 500 KB decoded and two images per test, so the driver falls back from PNG to JPEG to stay under the limit.

The suite publishes a URL in `urlsWithMethod` only when no entry of the configuration's `browser` array matches it, which is why `oidcc.json` has no `browser` array and no per-module overrides.

## Screenshots

The driver uploads only when all of these hold for two polls in a row:

- the module is `WAITING`
- it has no URL left to visit
- it still has an open placeholder

The image comes from the module's most recent visit, from the last page of the server under test seen there:

- a login form is captured before it is filled
- a logout confirmation is clicked, and the page that follows is captured
- a screen asking to accept documents is captured before the box is ticked, unless the page captured before it already shows what the module asks for and this one does not. For the modules registering a policy or terms of service, the driver also opens the address of that document's link in a page of its own and uploads one image: the server's screen above, the page the link opens below, each captioned with its address (the one it ended on, after a redirect). When the document does not open, answers an error, or the combined image fits the upload limit only cut short, the server's screen goes alone
- any other page that stays put, such as an error page or the signed-out page, is captured as is

For the modules that register a logo, a policy or terms of service, the driver checks the captured page before uploading it: the logo is the first shown `CLIENT_LOGO_SELECTOR` element with a `src` or a CSS background image, and a document counts only as a shown `CLIENT_POLICY_SELECTOR` or `CLIENT_TERMS_SELECTOR` link leading off the server under test. A relative link is the server's own document, and an empty one names none.

If that visit showed no page of the server under test, the module fails in the driver's log rather than receiving an unrelated picture. A module with more than one open placeholder fails the same way.

A module that receives an image ends with the result `REVIEW`, which `run-test-plan.py` counts as a completed module. At certification a person looks at these images.

## Modules from an earlier run

A suite left running keeps its waiting modules indefinitely. The driver notes the modules the suite holds when it starts and leaves them alone, so leftovers of an earlier run are not reported as this run's failures.

## Signing in

A page of the server under test is a login page when it shows the email field `input[name='email']` and the secret field, `input[name='password']` unless `LOGIN_SECRET_SELECTOR` names another. Only visible fields count, since a single-page application keeps a screen it has left in the page, hidden. The driver types `LOGIN_EMAIL` and `LOGIN_PASSWORD` and presses the button `LOGIN_SUBMIT_SELECTOR` names, `#sign-in` by default, or else a visible submit button of the form holding the field, inside it or outside it and joined to it by the `form` attribute.

With `LOGIN_TWO_STEP=1`, a page showing only one of the two fields is a login page too. On the email screen the driver types the email, submits it and waits for the secret field to appear; on the secret screen it types the secret and submits. After the secret is submitted it waits for the secret field to go away, because such a page can move on without changing its address. A secret field still shown means the sign-in was not accepted, and the module fails.

A two-step server may ask a browser it already signed in to choose an account before a new sign-in (`prompt=login`, `max_age`). A page of the server that shows the exact text of `LOGIN_EMAIL` (case included) and no login field, consent button or logout confirmation, before the visit's first sign-in, is taken for that chooser. After a sign-in such a page is another screen (terms to accept, a choice of method), and the visit stops on it with a capture. On the chooser the driver clicks the account and waits for a login field, and the secret screen that follows is the login page the second-login modules hand to a reviewer. When no login field follows, the module fails, naming the page as a screen the driver does not recognize.

With `CONSENT_GRANT_SELECTOR` and `CONSENT_REFUSE_SELECTOR`, a page showing either button is a consent screen, and the driver presses the grant button. Without them, a consent screen is a page of the server that the visit stops on.

With `TERMS_AGREE_SELECTOR` and `TERMS_ACCEPT_SELECTOR`, a page showing the accept button is a screen asking to accept documents, where a server may show the client's policy and terms. The driver captures it, ticks the box, presses the button once and waits for the button to go. Without them, such a screen is a page the visit stops on.

A module whose name ends in `-user-rejects-authentication` expects the end user to refuse:

- When the login page offers `#deny`, as the test host's does, the driver presses it in place of signing in.
- Otherwise, with the consent selectors set, it signs in and presses the refuse button on the consent screen. If no consent screen follows that sign-in, because the server sends the browser back to the suite (the user already granted this client, for example) or stops on another page, the module fails.
- With neither, the module fails.

The driver writes no secret anywhere: the password and the token appear in no log line and in no file name, and a screenshot of a login page is taken before anything is typed into it.

## Authentication

None is needed with the compose file `run.ps1` uses: `docker-compose-prebuilt.yml` defaults `SPRING_PROFILES_ACTIVE` to `dev`, which signs every request in as an administrator (`DummyUserFilter`).

Against a suite outside dev mode, set `CONFORMANCE_TOKEN` to an API token created in the suite's web interface, for the user who owns the tests: the image endpoints accept only the test's owner or an administrator.

## Running against the hosted suite

The driver works with the OpenID Foundation's hosted suite as with a local one. `run.ps1 -HostedSuiteUrl` runs plans there against a deployed server, starting the suite's runner and this driver with the settings below; its help lists the parameters. To drive modules started some other way, such as from the suite's web interface, start the driver alone with the suite's address, a token and the deployment's sign-in:

```
docker build -t abblix-oidf-browser conformance/browser
docker run --rm --shm-size 1g \
    -e CONFORMANCE_SERVER=https://www.certification.openid.net/ -e CONFORMANCE_TOKEN \
    -e HOST_ORIGIN=https://id.example.com -e LOGIN_EMAIL=tester@example.com -e LOGIN_PASSWORD \
    -e LOGIN_TWO_STEP=1 -e "LOGIN_SECRET_SELECTOR=input[name='code']" \
    -e "CONSENT_GRANT_SELECTOR=button[value='allow']" -e "CONSENT_REFUSE_SELECTOR=button[value='deny']" \
    -e DRIVER_DEADLINE_SECONDS=14400 abblix-oidf-browser
```

`-e CONFORMANCE_TOKEN` and `-e LOGIN_PASSWORD` without a value take them from the calling shell, so they stay off the command line. Certificates are verified, as `DRIVER_INSECURE_TLS` is not set. The driver only drives modules that start after it does, so start it before running the plan's modules.

## Checking the driver

`test_signin.py` walks the driver through sign-in pages served from fixtures, the test host's form and a two-step single-page application with a consent screen, and checks its settings. It runs in the driver's image, without the suite or a server under test:

```
docker run --rm -v "$PWD/conformance/browser:/src:ro" -w /src -e PYTHONDONTWRITEBYTECODE=1 \
    --entrypoint python3 abblix-oidf-browser -m unittest -v test_signin
```

## Environment variables

- `CONFORMANCE_SERVER` (required): the suite's base URL.
- `HOST_ORIGIN` (required): the origin of the server under test. Its pages are the ones the driver signs in on and captures.
- `LOGIN_EMAIL`, `LOGIN_PASSWORD` (required): the end user's email and secret, typed in as Signing in describes. `run.ps1` reads the email from the `appsettings.json` both test hosts share, in `tests/Abblix.Oidc.Server.Conformance.TestHost`, and makes a fresh password for every run, which it gives the host as well.
- `LOGIN_TWO_STEP` (default 0): with 1, the email and the secret may be asked on two screens, one after the other.
- `LOGIN_SECRET_SELECTOR` (default `input[name='password']`): the field the secret is typed into.
- `LOGIN_SUBMIT_SELECTOR` (default `#sign-in`): the button that submits a sign-in screen.
- `CONSENT_GRANT_SELECTOR`, `CONSENT_REFUSE_SELECTOR` (optional, both or neither): the buttons of the consent screen that grant and refuse the request.
- `TERMS_AGREE_SELECTOR`, `TERMS_ACCEPT_SELECTOR` (optional, both or neither): the box and the button of a screen asking to accept documents.
- `CLIENT_LOGO_SELECTOR` (default `#client-logo`): the element showing the client's logo.
- `CLIENT_POLICY_SELECTOR` (default `#client-policy`), `CLIENT_TERMS_SELECTOR` (default `#client-tos`): the links that may lead to the client's policy and terms of service.
- `LOGOUT_CONFIRM_SELECTOR` (default `#sign-out`): the button that confirms a logout; the page it leads to is the one captured for review.
- `DRIVER_DEADLINE_SECONDS` (required): the driver exits with code 1 when this runs out, whatever is in progress.
- `DRIVER_POLL_SECONDS` (default 2): the pause between two reads of the suite's state.
- `DRIVER_PAGE_TIMEOUT_SECONDS` (default 30): the longest wait for a page to load, an element to appear or a page to stop navigating.
- `DRIVER_SETTLE_MS` (default 1500): how long an address has to hold still before the page counts as settled, so that auto-submitting forms move on first.
- `CONFORMANCE_TOKEN` (optional): sent as a bearer token. Not needed in dev mode.
- `DRIVER_SCREENSHOT_DIR` (optional): a directory that receives a copy of every screenshot, for inspection.
- `DRIVER_INSECURE_TLS` (default 0): with 1, the driver accepts any certificate, both from the suite's API and in the browser. `run.ps1` sets it, because the local suite and the test host serve self-signed certificates. Leave it unset against the hosted suite and a real deployment, so the token and the password go only to the hosts their certificates name.

## Behavior

- Each test module gets its own browser context, shared by all of that module's visits. A second authorization, a logout after a sign-in and a session check all need the session from the first visit, as in the suite's own browser.
- Modules run concurrently, because the suite runs several modules of a plan at once.
- A URL the suite publishes with method `POST` is opened as a form posted to the URL without its query, with the query parameters as the body.
- On a suite page under `/test/.../callback`, the driver waits for `#submission_complete`. On a `session_verify` page it waits for the address to carry `session_result`. The suite's page asks the server's frame about the session once, so while no result comes the driver has it ask again every two seconds.
- A page on any other origin, a login form that returns after two sign-ins, or a page that keeps navigating fails the module in the driver's log.
- A module the driver fails, on a page, on a check or because the suite stopped answering, is stopped on the suite right away (`DELETE /api/runner/{id}`), so the suite marks it `INTERRUPTED` and the plan moves on instead of waiting for a browser that never comes back. A refused stop is logged and leaves the module waiting until the suite's runner gives up on it. The runner counts an `INTERRUPTED` module as ended, so the run is failed by the driver's exit code and by `run.ps1`, which accepts only a module that `FINISHED`.
- On `SIGTERM` the driver stops, prints one summary line per failed module, and exits with 1 if any module failed or 0 otherwise.
