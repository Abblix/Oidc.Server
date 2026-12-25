"""Drives a real Chromium through the front-channel steps of OpenID Foundation conformance suite test modules.

The suite publishes, for each running test module, the URLs a browser has to visit when no scripted HtmlUnit
automation in the test configuration matches them. This driver opens those URLs, signs in on the server under
test, confirms a logout, waits until the suite's own pages report completion, tells the suite the URL was visited,
and fills an image placeholder with a real screenshot when a module waits for one.

One browser context per test module: a module visits several URLs in one session (a second authorization, a
logout after a sign-in, a session check), exactly as the suite's own HtmlUnit browser shares its cookies between
the visits of one module.

Every action prints one line. A state the driver does not recognize fails that module loudly and is counted; the
process exits non-zero when any module failed, and stops at the deadline whatever happens.
"""

from __future__ import annotations

import asyncio
import base64
import html
import os
import re
import signal
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlsplit, urlunsplit

import httpx
from playwright.async_api import Browser, BrowserContext, Page, async_playwright
from playwright.async_api import Error as PlaywrightError
from playwright.async_api import TimeoutError as PlaywrightTimeoutError

# ImageAPI.UPLOAD_SIZE_LIMIT: the decoded image may not exceed this many bytes
UPLOAD_SIZE_LIMIT = 500 * 1024
# How long a document opened beside the terms screen may keep loading after its content is in place
DOCUMENT_LOAD_MS = 5000

# TestModule.Status values that end a module
FINAL_STATES = {"FINISHED", "INTERRUPTED"}

# The suite renders implicitCallback.html for its redirect endpoints and adds this element once the response has
# been submitted back to the test module
SUBMISSION_COMPLETE_SELECTOR = "#submission_complete"

# The most page transitions one visit may take before the driver gives up on it
MAX_STEPS_PER_VISIT = 15

# The most sign-ins one visit may perform: a third login form means the credentials are not accepted
MAX_SIGN_INS_PER_VISIT = 2

# How long a session check waits for its answer before the driver has the suite's page ask again
SESSION_CHECK_INTERVAL_MS = 2000

# Modules whose end user signs in and then refuses the request, which the host's login page offers as #deny and a
# deployment asking for consent offers on its consent screen: the module expects access_denied back from the
# authorization endpoint
REFUSING_MODULE_SUFFIX = "-user-rejects-authentication"

# The field the end user's email is typed into, on the login form or on the first screen of a two-step sign-in
EMAIL_SELECTOR = "input[name='email']"

# The buttons that can submit a form; with no button LOGIN_SUBMIT_SELECTOR names, the driver presses the one the
# browser associates with the form of the field just filled
FORM_SUBMIT_SELECTOR = "button:not([type]), button[type='submit'], input[type='submit']"

# Modules that open the authorization endpoint twice with one request_uri and want no sign-in on the first visit
# (FAPI 2.0 Security Profile section 5.3.2.2, note 3): the first visit stops at the login page
ABANDONING_MODULE_SUFFIX = "-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds"

# The FAPI modules: one that waits for a screenshot asks a reviewer to confirm the error page the server showed the end
# user instead of redirecting back, whatever the request it refused
FAPI_MODULE_PREFIXES = ("fapi1-advanced-final-", "fapi2-security-profile-final-")


class ModuleFailure(Exception):
    """A state the driver does not know how to continue from; fails the current module."""


def log(scope: str, action: str, detail: str = "") -> None:
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")[:-4] + "Z"
    print(f"{stamp} [{scope}] {action} {detail}".rstrip(), flush=True)


def required_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise SystemExit(f"driver: environment variable {name} is required and is empty or missing")
    return value


def positive_number_env(name: str, default: float | None = None) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        if default is None:
            raise SystemExit(f"driver: environment variable {name} is required and is empty or missing")
        return default
    try:
        value = float(raw)
    except ValueError:
        raise SystemExit(f"driver: environment variable {name} must be a number, got '{raw}'") from None
    if value <= 0:
        raise SystemExit(f"driver: environment variable {name} must be positive, got '{raw}'")
    return value


def optional_env(name: str) -> str | None:
    return os.environ.get(name, "").strip() or None


def flag_env(name: str) -> bool:
    raw = os.environ.get(name, "").strip()
    if raw not in ("", "0", "1"):
        raise SystemExit(f"driver: environment variable {name} must be 0 or 1, got '{raw}'")
    return raw == "1"


def origin_of(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}".lower()


@dataclass(frozen=True)
class Settings:
    suite_url: str
    host_origin: str
    login_email: str
    login_password: str
    api_token: str | None
    deadline_seconds: float
    poll_seconds: float
    page_timeout_ms: float
    settle_ms: float
    screenshot_dir: str | None
    insecure_tls: bool
    two_step: bool
    secret_selector: str
    submit_selector: str
    consent_grant_selector: str | None
    consent_refuse_selector: str | None
    terms_agree_selector: str | None
    terms_accept_selector: str | None
    client_logo_selector: str
    client_policy_selector: str
    client_terms_selector: str
    logout_confirm_selector: str

    @property
    def suite_origin(self) -> str:
        return origin_of(self.suite_url)

    @staticmethod
    def from_environment() -> "Settings":
        suite_url = required_env("CONFORMANCE_SERVER")
        if not suite_url.endswith("/"):
            suite_url += "/"
        host_origin = origin_of(required_env("HOST_ORIGIN"))
        consent_grant_selector = optional_env("CONSENT_GRANT_SELECTOR")
        consent_refuse_selector = optional_env("CONSENT_REFUSE_SELECTOR")
        if (consent_grant_selector is None) != (consent_refuse_selector is None):
            raise SystemExit("driver: CONSENT_GRANT_SELECTOR and CONSENT_REFUSE_SELECTOR are set together or not at all")
        terms_agree_selector = optional_env("TERMS_AGREE_SELECTOR")
        terms_accept_selector = optional_env("TERMS_ACCEPT_SELECTOR")
        if (terms_agree_selector is None) != (terms_accept_selector is None):
            raise SystemExit("driver: TERMS_AGREE_SELECTOR and TERMS_ACCEPT_SELECTOR are set together or not at all")
        return Settings(
            suite_url=suite_url,
            host_origin=host_origin,
            login_email=required_env("LOGIN_EMAIL"),
            login_password=required_env("LOGIN_PASSWORD"),
            api_token=os.environ.get("CONFORMANCE_TOKEN", "").strip() or None,
            deadline_seconds=positive_number_env("DRIVER_DEADLINE_SECONDS"),
            poll_seconds=positive_number_env("DRIVER_POLL_SECONDS", 2),
            page_timeout_ms=positive_number_env("DRIVER_PAGE_TIMEOUT_SECONDS", 30) * 1000,
            settle_ms=positive_number_env("DRIVER_SETTLE_MS", 1500),
            screenshot_dir=os.environ.get("DRIVER_SCREENSHOT_DIR", "").strip() or None,
            insecure_tls=flag_env("DRIVER_INSECURE_TLS"),
            two_step=flag_env("LOGIN_TWO_STEP"),
            secret_selector=optional_env("LOGIN_SECRET_SELECTOR") or "input[name='password']",
            submit_selector=optional_env("LOGIN_SUBMIT_SELECTOR") or "#sign-in",
            consent_grant_selector=consent_grant_selector,
            consent_refuse_selector=consent_refuse_selector,
            terms_agree_selector=terms_agree_selector,
            terms_accept_selector=terms_accept_selector,
            client_logo_selector=optional_env("CLIENT_LOGO_SELECTOR") or "#client-logo",
            client_policy_selector=optional_env("CLIENT_POLICY_SELECTOR") or "#client-policy",
            client_terms_selector=optional_env("CLIENT_TERMS_SELECTOR") or "#client-tos",
            logout_confirm_selector=optional_env("LOGOUT_CONFIRM_SELECTOR") or "#sign-out",
        )


@dataclass
class Screenshot:
    data_uri: str
    size: int
    page_url: str
    kind: str
    facts: PageFacts


@dataclass
class PageFacts:
    """What a captured page of the server under test shows, read from its structure when it was captured."""
    login_form: bool
    client_logo: str | None
    client_policy: str | None
    client_terms: str | None


# What the page a module waits to see has to show, by module, so a run fails on a wrong page rather than handing it
# to a reviewer: a second sign-in for the modules that make the server ask again, the client's registered logo,
# policy and terms on the login page, and for a bad request or a logout a page of the server that is not a login form,
# rather than a redirect back to the client
def expectation_for(module: str):
    if module in ("oidcc-prompt-login", "oidcc-max-age-1"):
        return "a login form", lambda shot: shot.facts.login_form
    if module == "oidcc-registration-logo-uri":
        return "the client's logo", lambda shot: bool(shot.facts.client_logo)
    if module == "oidcc-registration-policy-uri":
        return "a link to the client's policy", lambda shot: bool(shot.facts.client_policy)
    if module == "oidcc-registration-tos-uri":
        return "a link to the client's terms", lambda shot: bool(shot.facts.client_terms)
    if module in ("oidcc-ensure-redirect-uri-in-authorization-request", "oidcc-redirect-uri-query-mismatch",
                  "oidcc-redirect-uri-query-added", "oidcc-ensure-registered-redirect-uri") \
            or module.startswith("oidcc-rp-initiated-logout") \
            or module.startswith(FAPI_MODULE_PREFIXES):
        return "a page of the server that is not a login form", \
            lambda shot: shot.kind == "server page" and not shot.facts.login_form
    return None


@dataclass
class VisitResult:
    last_server_page: Screenshot | None


@dataclass
class WalkState:
    """What one visit has seen so far: how often it signed in, the last page of the server under test, and whether
    a refusal is still due on a consent screen."""
    sign_ins: int = 0
    last_server_page: Screenshot | None = None
    refusal_pending: bool = False


class SuiteApi:
    """The suite's REST endpoints this driver uses; each name matches the operationId in the suite source."""

    def __init__(self, settings: Settings):
        headers = {}
        if settings.api_token:
            headers["Authorization"] = f"Bearer {settings.api_token}"
        self._client = httpx.AsyncClient(base_url=settings.suite_url, headers=headers,
                                         verify=not settings.insecure_tls, timeout=30)

    async def close(self) -> None:
        await self._client.aclose()

    async def list_running_test_ids(self) -> list[str]:
        # TestRunner.getAllRunningTestIds: GET /api/runner/running
        response = await self._client.get("api/runner/running")
        self._expect(response, 200, "list running tests")
        return list(response.json())

    async def get_test_info(self, test_id: str) -> dict | None:
        # TestInfoApi.getTestInfo: GET /api/info/{id}; carries testName and status
        response = await self._client.get(f"api/info/{test_id}")
        if response.status_code == 404:
            return None
        self._expect(response, 200, f"read test info of {test_id}")
        return response.json()

    async def get_test_status(self, test_id: str) -> dict | None:
        # TestRunner.getTestStatus: GET /api/runner/{id}; carries browser.urlsWithMethod and browser.uploadsRequired
        response = await self._client.get(f"api/runner/{test_id}")
        if response.status_code == 404:
            return None
        self._expect(response, 200, f"read runner state of {test_id}")
        return response.json()

    async def mark_visited(self, test_id: str, url: str) -> None:
        # TestRunner.visitBrowserUrl: POST /api/runner/browser/{id}/visit?url=..., matched by exact string
        response = await self._client.post(f"api/runner/browser/{test_id}/visit", params={"url": url})
        self._expect(response, 204, f"mark {url} visited")

    async def list_images(self, test_id: str) -> list[dict]:
        # ImageAPI.getAllImages: GET /api/log/{id}/images; an unfilled placeholder is an entry with an 'upload' field
        response = await self._client.get(f"api/log/{test_id}/images")
        self._expect(response, 200, f"list images of {test_id}")
        return list(response.json())

    async def fill_placeholder(self, test_id: str, placeholder: str, data_uri: str) -> None:
        # ImageAPI.uploadTestImageToPlaceholder: POST /api/log/{id}/images/{placeholder}, body is the data URI
        response = await self._client.post(
            f"api/log/{test_id}/images/{placeholder}",
            content=data_uri.encode("ascii"),
            headers={"Content-Type": "text/plain"},
        )
        self._expect(response, 200, f"upload to placeholder {placeholder}")
        # A 200 with an empty body means no unfilled placeholder by that id existed, so nothing was stored
        if not response.content.strip() or response.json() is None:
            raise ModuleFailure(f"the suite stored nothing for placeholder {placeholder}: no unfilled placeholder by that id")

    async def cancel_test(self, test_id: str) -> bool:
        """Whether the module was still running and is now being stopped; False when it had already ended."""
        # TestRunner.cancelTest: DELETE /api/runner/{id}; 404 once the module has already ended
        response = await self._client.delete(f"api/runner/{test_id}")
        if response.status_code == 404:
            return False
        self._expect(response, 200, f"stop module {test_id}")
        return True

    @staticmethod
    def _expect(response: httpx.Response, status: int, what: str) -> None:
        if response.status_code != status:
            body = response.text[:300].replace("\n", " ")
            raise ModuleFailure(f"suite API could not {what}: HTTP {response.status_code}, expected {status}: {body}")


class ModuleDriver:
    """Carries one test module through every URL it publishes, in one browser context, until it ends."""

    def __init__(self, test_id: str, settings: Settings, api: SuiteApi, browser: Browser):
        self.test_id = test_id
        self.settings = settings
        self.api = api
        self.browser = browser
        self.scope = test_id
        self.module_name = ""
        # How many times each URL was marked visited, compared with the suite's own record of visits
        self.marked_urls: dict[str, int] = {}
        self.abandoned_login = False
        self.filled_placeholders: set[str] = set()
        self.last_visit: VisitResult | None = None
        self.upload_ready_polls = 0
        self.missing_info_polls = 0

    async def run(self) -> None:
        context = await self.browser.new_context(ignore_https_errors=self.settings.insecure_tls,
                                                 viewport={"width": 1280, "height": 900})
        context.set_default_timeout(self.settings.page_timeout_ms)
        try:
            running = True
            while running:
                running = await self.poll(context)
        finally:
            await context.close()

    async def poll(self, context: BrowserContext) -> bool:
        """Acts once on what the module asks for; False once the module has ended."""
        status = await self.read_status()
        if status is None:
            await asyncio.sleep(self.settings.poll_seconds)
            return True
        if status in FINAL_STATES:
            return False

        runner = await self.api.get_test_status(self.test_id)
        if runner is None:
            log(self.scope, "end", "the runner no longer holds this module")
            return False
        browser_state = runner.get("browser") or {}
        pending = browser_state.get("urlsWithMethod") or []

        if pending:
            self.upload_ready_polls = 0
            target = pending[0]
            await self.visit(context, target["url"], (target.get("method") or "GET").upper(),
                             browser_state.get("visited"))
            return True

        await self.upload_when_waiting(status, browser_state)
        await asyncio.sleep(self.settings.poll_seconds)
        return True

    async def read_status(self) -> str | None:
        """The module's status, or None while the suite has not stored its test info yet."""
        info = await self.api.get_test_info(self.test_id)
        if info is None:
            # The runner lists a module a moment before its test info is stored
            self.missing_info_polls += 1
            if self.missing_info_polls > 5:
                raise ModuleFailure("the runner lists this module, but the suite keeps no test info for it")
            return None
        self.module_name = info.get("testName", "")
        self.scope = f"{self.module_name or '?'} {self.test_id}"
        status = info.get("status")
        if not status:
            raise ModuleFailure("the suite's test info carries no status")
        if status in FINAL_STATES:
            log(self.scope, "end", f"status {status}, result {info.get('result')}")
        return status

    async def upload_when_waiting(self, status: str, browser_state: dict) -> None:
        uploads_required = int(browser_state.get("uploadsRequired") or 0)
        if status == "WAITING" and uploads_required > 0:
            # The module waits on a placeholder and asks for no further URL; two polls in a row rule out
            # the moment between one visit finishing and the module publishing its next URL
            self.upload_ready_polls += 1
            if self.upload_ready_polls >= 2:
                await self.upload_screenshot()
                self.upload_ready_polls = 0
        else:
            self.upload_ready_polls = 0

    async def visit(self, context: BrowserContext, url: str, method: str, visited: list | None) -> None:
        # A module may publish a URL it already had visited, to open it again (a request_uri used twice). The suite
        # records every visit in browser.visited, so a URL listed again after each earlier mark was recorded there is a
        # new request; one the suite has not recorded as often as it was marked is a mark that did not take
        marks = self.marked_urls.get(url, 0)
        if marks and (not isinstance(visited, list) or visited.count(url) < marks):
            raise ModuleFailure(f"the suite still lists {url} after it was marked visited")
        log(self.scope, "visit", f"{method} {url}")
        # The suite's own runner marks the URL visited before it opens it (BrowserControl.WebRunner.call)
        await self.api.mark_visited(self.test_id, url)
        self.marked_urls[url] = marks + 1

        page = await context.new_page()
        try:
            if method == "POST":
                await self.open_with_post(page, url)
            elif method == "GET":
                await page.goto(url, wait_until="load")
            else:
                raise ModuleFailure(f"the suite asks for HTTP method {method}, which the driver does not send")
            self.last_visit = await self.walk(page)
        except PlaywrightTimeoutError as error:
            raise ModuleFailure(f"timed out on {page.url}: {error.message.splitlines()[0]}") from error
        except PlaywrightError as error:
            raise ModuleFailure(f"browser error on {page.url}: {error.message.splitlines()[0]}") from error
        finally:
            await page.close()

    async def open_with_post(self, page: Page, url: str) -> None:
        # The query string becomes a form body posted to the URL without it, as the suite's own runner does
        parts = urlsplit(url)
        action = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
        inputs = "".join(
            f'<input type="hidden" name="{html.escape(name)}" value="{html.escape(value)}">'
            for name, value in parse_qsl(parts.query, keep_blank_values=True)
        )
        await page.set_content(f'<form method="post" action="{html.escape(action)}">{inputs}</form>')
        async with page.expect_navigation(wait_until="load"):
            await page.evaluate("document.forms[0].submit()")

    async def walk(self, page: Page) -> VisitResult:
        """Follows the page from the server under test back to the suite, acting on each page it recognizes."""
        walk = WalkState()
        for _ in range(MAX_STEPS_PER_VISIT):
            await self.settle(page)
            current = page.url
            origin = origin_of(current)

            if origin == self.settings.host_origin:
                if await self.step_on_server(page, current, walk):
                    continue
                return VisitResult(walk.last_server_page)

            if origin == self.settings.suite_origin:
                if walk.refusal_pending:
                    raise ModuleFailure(f"the driver signed in to refuse on the consent screen, but the server sent "
                                        f"the browser back to {current} without showing one")
                await self.finish_on_suite(page)
                return VisitResult(walk.last_server_page)

            raise ModuleFailure(f"the browser reached {current}, neither the suite nor the server under test")

        raise ModuleFailure(f"no stable page after {MAX_STEPS_PER_VISIT} steps, last at {page.url}")

    async def step_on_server(self, page: Page, current: str, walk: WalkState) -> bool:
        """Acts on a page of the server under test; False when the visit stops on it."""
        screen = await self.login_screen(page)
        if screen is not None:
            walk.sign_ins += 1
            if walk.sign_ins > MAX_SIGN_INS_PER_VISIT:
                raise ModuleFailure(f"the login page came back after {MAX_SIGN_INS_PER_VISIT} sign-ins: "
                                    f"the server under test does not accept LOGIN_EMAIL and LOGIN_PASSWORD")
            # Taken before the form is filled: the logo, policy, terms and second-login modules want this page
            walk.last_server_page = await self.capture(page, "login page")
            if self.module_name.endswith(ABANDONING_MODULE_SUFFIX) and not self.abandoned_login:
                self.abandoned_login = True
                log(self.scope, "stop", f"login page left without signing in, as the module asks, at {current}")
                return False
            await self.sign_in(page, screen, walk)
            return True
        if await self.on_consent_screen(page):
            await self.answer_consent(page, walk)
            return True
        confirm = self.shown(page, self.settings.logout_confirm_selector)
        if await confirm.count() > 0:
            log(self.scope, "click", f"sign-out on {current}")
            button = confirm.first
            await button.click()
            # The confirmation may take a moment to leave, as on the consent screen: a button still shown would be
            # clicked again, sending the logout twice
            try:
                await button.wait_for(state="hidden")
            except PlaywrightTimeoutError:
                raise ModuleFailure(f"the logout confirmation stays on {current} after it was confirmed") from None
            return True
        # Before the chooser: a terms screen names the account too, as a button going back
        if await self.on_terms_screen(page):
            await self.accept_terms(page, current, walk)
            return True
        if await self.choose_account(page, current, walk):
            return True
        if walk.refusal_pending:
            raise ModuleFailure(f"the driver signed in to refuse on the consent screen, but the visit stopped on "
                                f"{current}, which shows neither CONSENT_GRANT_SELECTOR nor CONSENT_REFUSE_SELECTOR")
        # A page of the server under test that neither asks to sign in nor to confirm a logout and does not
        # move on: an error page or a logged-out page, the one a module expecting a screenshot wants
        walk.last_server_page = await self.capture(page, "server page")
        log(self.scope, "stop", f"server page '{await page.title()}' at {current}")
        return False

    async def choose_account(self, page: Page, current: str, walk: WalkState) -> bool:
        """Picks LOGIN_EMAIL on an account chooser, the screen a two-step server may show a browser it already signed in
        when the client asks for a new sign-in (prompt=login, max_age); its secret screen follows, and that is the
        login page a second-login module hands to a reviewer. A page showing the exact text of LOGIN_EMAIL, with no
        login field, consent button or logout confirmation, is taken for the chooser, but only before the visit's first
        sign-in: a screen naming the account after it (terms to accept, a choice of method) is another screen, and its email
        typically leads back to signing in. The visit fails when clicking the email leads to no login field."""
        if not self.settings.two_step or walk.sign_ins > 0:
            return False
        account = page.get_by_text(self.settings.login_email, exact=True).filter(visible=True)
        if await account.count() == 0:
            return False
        log(self.scope, "click", f"account {self.settings.login_email} on {current}")
        await account.first.click()
        # The screen may change without navigating, and the next one may show the email too (the secret screen
        # names the account it asks for), so the walk goes on only once a login field is shown: the page was a
        # chooser only if choosing the account leads to signing in
        try:
            await self.shown(page, f"{EMAIL_SELECTOR}, {self.settings.secret_selector}").first.wait_for(
                state="visible")
        except PlaywrightTimeoutError:
            raise ModuleFailure(f"{current} shows {self.settings.login_email} with no login field, and clicking it "
                                f"led to none: a screen the driver does not recognize") from None
        return True

    async def on_terms_screen(self, page: Page) -> bool:
        accept = self.settings.terms_accept_selector
        return accept is not None and await self.shown(page, accept).count() > 0

    async def accept_terms(self, page: Page, current: str, walk: WalkState) -> None:
        """Captures the screen asking to accept documents, where a server may show the client's policy and terms,
        then ticks TERMS_AGREE_SELECTOR and presses TERMS_ACCEPT_SELECTOR once. The capture becomes the page for
        review unless the page captured before it already shows what the module asks and this one does not."""
        shot = await self.capture(page, "terms page")
        expectation = expectation_for(self.module_name)
        earlier = walk.last_server_page
        if expectation is None or earlier is None or expectation[1](shot) or not expectation[1](earlier):
            walk.last_server_page = await self.with_asked_document(page, shot)
        log(self.scope, "click", f"accept terms on {current}")
        await self.shown(page, self.settings.terms_agree_selector).first.check()
        accept = self.shown(page, self.settings.terms_accept_selector).first
        await accept.click()
        # The answer may take a moment to leave the screen, as on the consent screen: a button still shown would be
        # clicked again
        try:
            await accept.wait_for(state="hidden")
        except PlaywrightTimeoutError:
            raise ModuleFailure(f"the terms screen stays on {current} after it was accepted") from None

    async def with_asked_document(self, page: Page, shot: Screenshot) -> Screenshot:
        """The terms screen with the client's document the module asks about, when it is one of the two modules
        registering a policy or terms of service and the screen links that document."""
        asked = {
            "oidcc-registration-policy-uri": ("policy_uri", shot.facts.client_policy),
            "oidcc-registration-tos-uri": ("tos_uri", shot.facts.client_terms),
        }.get(self.module_name)
        if asked is None or asked[1] is None:
            return shot
        name, address = asked
        return await self.with_document(page, shot, address, name)

    async def settle(self, page: Page) -> None:
        """Waits until the page stops loading and its address holds still: auto-submitting forms move on by then."""
        deadline = time.monotonic() + self.settings.page_timeout_ms / 1000
        while True:
            await page.wait_for_load_state("load")
            try:
                await page.wait_for_load_state("networkidle", timeout=5000)
            except PlaywrightTimeoutError:
                pass  # a page polling the network never idles; the address check below still decides
            before = page.url
            await page.wait_for_timeout(self.settings.settle_ms)
            if page.url == before:
                return
            if time.monotonic() > deadline:
                raise ModuleFailure(f"the page kept navigating for {self.settings.page_timeout_ms / 1000:.0f}s, "
                                    f"last at {page.url}")

    @staticmethod
    def shown(page: Page, selector: str):
        """The elements matching the selector that are visible: a single-page application keeps a screen it has left
        in the document, hidden."""
        return page.locator(selector).filter(visible=True)

    async def login_screen(self, page: Page) -> str | None:
        """The sign-in screen the page shows: 'form' for the email and the secret together, 'email' or 'secret'
        for one step of a two-step sign-in, None for a page that asks for neither."""
        email = await self.shown(page, EMAIL_SELECTOR).count() > 0
        secret = await self.shown(page, self.settings.secret_selector).count() > 0
        if email and secret:
            return "form"
        if not self.settings.two_step:
            return None
        if email:
            return "email"
        if secret:
            return "secret"
        return None

    async def sign_in(self, page: Page, screen: str, walk: WalkState) -> None:
        log(self.scope, "sign-in", f"as {self.settings.login_email} on {page.url}")
        if screen != "secret":
            await self.shown(page, EMAIL_SELECTOR).first.fill(self.settings.login_email)
        if screen == "email":
            await self.submit(page, EMAIL_SELECTOR)
            try:
                await self.shown(page, self.settings.secret_selector).first.wait_for(state="visible")
            except PlaywrightTimeoutError:
                raise ModuleFailure(f"the email was submitted on {page.url}, and no field "
                                    f"{self.settings.secret_selector} followed") from None
        await self.shown(page, self.settings.secret_selector).first.fill(self.settings.login_password)

        if self.module_name.endswith(REFUSING_MODULE_SUFFIX):
            deny = self.shown(page, "#deny")
            if await deny.count() > 0:
                log(self.scope, "click", f"deny on {page.url}")
                await deny.first.click()
                return
            if self.settings.consent_refuse_selector is None:
                raise ModuleFailure(f"the module expects the end user to refuse, the login page at {page.url} "
                                    f"offers no #deny, and CONSENT_REFUSE_SELECTOR names no consent screen button")
            walk.refusal_pending = True
            log(self.scope, "plan", "signing in to refuse on the consent screen")
        await self.submit(page, self.settings.secret_selector)
        if self.settings.two_step:
            # The page may change without navigating, so the next step waits for the secret field to go rather than
            # for an address to change: a field still shown means the sign-in was not accepted
            try:
                await self.shown(page, self.settings.secret_selector).first.wait_for(state="detached")
            except PlaywrightTimeoutError:
                raise ModuleFailure(f"the secret field stays on {page.url} after the sign-in: the server under test "
                                    f"does not accept LOGIN_EMAIL and LOGIN_PASSWORD") from None

    async def submit(self, page: Page, field_selector: str) -> None:
        """Presses LOGIN_SUBMIT_SELECTOR when the page shows it, or else the submit button of the form holding the
        field just filled. The browser decides which form a button submits, so a button outside the form that the form
        attribute joins to it counts as well."""
        button = self.shown(page, self.settings.submit_selector)
        if await button.count() > 0:
            await button.first.click()
            return
        field = await self.shown(page, field_selector).first.element_handle()
        candidates = self.shown(page, FORM_SUBMIT_SELECTOR)
        for index in range(await candidates.count()):
            candidate = candidates.nth(index)
            if await candidate.evaluate("(button, field) => button.form !== null && button.form === field.form",
                                        field):
                await candidate.click()
                return
        raise ModuleFailure(f"the login page at {page.url} has no submit button")

    async def on_consent_screen(self, page: Page) -> bool:
        grant, refuse = self.settings.consent_grant_selector, self.settings.consent_refuse_selector
        if grant is None or refuse is None:
            return False
        return (await self.shown(page, grant).count() > 0
                or await self.shown(page, refuse).count() > 0)

    async def answer_consent(self, page: Page, walk: WalkState) -> None:
        refusing = self.module_name.endswith(REFUSING_MODULE_SUFFIX)
        selector = self.settings.consent_refuse_selector if refusing else self.settings.consent_grant_selector
        log(self.scope, "click", f"{'refuse' if refusing else 'grant'} consent on {page.url}")
        button = self.shown(page, selector).first
        await button.click()
        # The answer may take a moment to leave the screen, and the walk goes on only once it has: a button still
        # shown would be clicked again, and that click waits for a button the page then removes
        try:
            await button.wait_for(state="hidden")
        except PlaywrightTimeoutError:
            raise ModuleFailure(f"the consent screen stays on {page.url} after it was answered") from None
        walk.refusal_pending = False

    async def finish_on_suite(self, page: Page) -> None:
        current = page.url
        path = urlsplit(current).path
        if re.search(r"/test/.+/callback", path):
            # implicitCallback.html posts the response back to the module, then adds this element
            try:
                await page.locator(SUBMISSION_COMPLETE_SELECTOR).wait_for(state="attached")
            except PlaywrightTimeoutError:
                raise ModuleFailure(f"the suite callback page at {current} never reported its submission complete") from None
            log(self.scope, "done", f"suite callback submitted at {current}")
            return
        if "session_verify" in current:
            await self.await_session_result(page, current)
            log(self.scope, "done", f"session check reported at {page.url}")
            return
        log(self.scope, "done", f"back on the suite at {current}")

    async def await_session_result(self, page: Page, current: str) -> None:
        """Waits for the suite's page to read the session through the server's check_session_iframe and navigate on.

        The page asks once, 500 ms after its own frame loads, so a question put before the server's frame has loaded
        is lost. A client polls (OpenID Connect Session Management 1.0 section 3.1), so the driver has the page ask
        again."""
        deadline = time.monotonic() + self.settings.page_timeout_ms / 1000
        while True:
            try:
                await page.wait_for_url(re.compile("session_result"), timeout=SESSION_CHECK_INTERVAL_MS)
                return
            except PlaywrightTimeoutError:
                if time.monotonic() > deadline:
                    raise ModuleFailure(f"the session check page at {current} never reported a session_result") from None
            for frame in page.frames:
                if "rp_session_iframe" in frame.url:
                    log(self.scope, "ask", f"the session check again on {current}")
                    try:
                        await frame.evaluate("checkSession()")
                    except PlaywrightError as error:
                        # The answer to the previous question may be taking the page away right now
                        log(self.scope, "note", f"the session check was not asked: {error}")

    async def capture(self, page: Page, kind: str) -> Screenshot:
        facts = PageFacts(
            login_form=await self.login_screen(page) is not None,
            client_logo=await self.logo_of(page),
            client_policy=await self.client_link(page, self.settings.client_policy_selector),
            client_terms=await self.client_link(page, self.settings.client_terms_selector),
        )
        return await self.screenshot_within_limit(page, page.url, kind, facts)

    async def screenshot_within_limit(self, page: Page, page_url: str, kind: str, facts: PageFacts,
                                      whole_page: bool = False) -> Screenshot:
        """A screenshot of the page in the first form that fits the suite's upload limit; with whole_page, only the
        forms showing the whole page, for a page whose lower part matters."""
        attempts = [
            {"full_page": True, "type": "png"},
            {"full_page": True, "type": "jpeg", "quality": 80},
            {"full_page": True, "type": "jpeg", "quality": 60},
            {"full_page": True, "type": "jpeg", "quality": 40},
        ]
        if not whole_page:
            attempts.append({"full_page": False, "type": "jpeg", "quality": 40})
        for options in attempts:
            image = await page.screenshot(**options)
            if len(image) <= UPLOAD_SIZE_LIMIT:
                mime = "image/png" if options["type"] == "png" else "image/jpeg"
                shot = Screenshot(
                    f"data:{mime};base64,{base64.b64encode(image).decode('ascii')}", len(image), page_url, kind, facts)
                log(self.scope, "screenshot", f"{kind}, {len(image)} bytes {mime}, of {page_url}")
                self.save_copy(image, options["type"])
                return shot
        raise ModuleFailure(f"no screenshot of {page_url} fits the suite's {UPLOAD_SIZE_LIMIT} byte upload limit")

    async def with_document(self, page: Page, shot: Screenshot, address: str, name: str) -> Screenshot:
        """The terms screen with the page its link to the client's document opens below it, captioned with that
        address, so a reviewer sees where the link leads as well as the link. The document is opened in a page of
        its own, leaving the terms screen as it is. The extra image costs the module nothing: when the document does
        not open or answers an error, or the composite fits the upload limit only cut short, the terms screen goes
        alone."""
        try:
            picture, opened = await self.document_picture(page, address)
            return await self.compose(page, shot, picture, address, opened, name)
        except (PlaywrightError, ModuleFailure) as error:
            reason = (getattr(error, "message", None) or str(error)).split("\n", 1)[0]
            log(self.scope, "document", f"{address} not shown beside the terms page ({reason}); it goes alone")
            return shot

    async def document_picture(self, page: Page, address: str) -> tuple[bytes, str]:
        """A picture of the page the address opens, and the address it ended on after any redirect."""
        document = await page.context.new_page()
        try:
            response = await document.goto(address, wait_until="domcontentloaded")
            if response is None or not response.ok:
                raise ModuleFailure(f"answered {response.status if response else 'nothing'}")
            # A request the page keeps waiting on (a font, a counter) must not cost the whole page timeout
            try:
                await document.wait_for_load_state("load", timeout=DOCUMENT_LOAD_MS)
            except PlaywrightTimeoutError:
                pass
            return await document.screenshot(type="jpeg", quality=70), document.url
        finally:
            await document.close()

    async def compose(self, page: Page, shot: Screenshot, picture: bytes, address: str, opened: str,
                      name: str) -> Screenshot:
        """One image: the server's screen, then the page its link opened, each captioned with its address."""
        landed = address if opened == address else f"{address}, which led to {opened}"
        sheet = await page.context.new_page()
        try:
            await sheet.set_content(
                '<body style="margin:0;font:16px sans-serif;background:#fff">'
                '<p style="margin:0;padding:12px;border-bottom:4px solid #888">The page of the server under test: '
                f'{html.escape(shot.page_url)}</p>'
                f'<img src="{shot.data_uri}" style="display:block;width:100%">'
                f'<p style="margin:0;padding:12px;border-top:4px solid #888">The page its link to the client\'s '
                f'{html.escape(name)} opens: {html.escape(landed)}</p>'
                f'<img src="data:image/jpeg;base64,{base64.b64encode(picture).decode("ascii")}" '
                'style="display:block;width:100%"></body>',
                wait_until="load")
            return await self.screenshot_within_limit(sheet, shot.page_url, f"{shot.kind} with document", shot.facts,
                                                      whole_page=True)
        finally:
            await sheet.close()

    async def logo_of(self, page: Page) -> str | None:
        """The picture the first shown CLIENT_LOGO_SELECTOR element draws: its src, or a CSS background image,
        which is how a page drawing the logo inside markup it sanitizes may show it."""
        logos = self.shown(page, self.settings.client_logo_selector)
        for index in range(await logos.count()):
            picture = await logos.nth(index).evaluate(
                "element => element.getAttribute('src') || "
                "(getComputedStyle(element).backgroundImage.startsWith('url(') ? "
                "getComputedStyle(element).backgroundImage : null)")
            if picture:
                return picture
        return None

    async def client_link(self, page: Page, selector: str) -> str | None:
        """The address of the first shown link matching the selector that leads off the server under test: the
        client's own document. A relative or same-origin link is the server's own document, and an empty one
        names no document, so neither counts."""
        links = self.shown(page, selector)
        for index in range(await links.count()):
            address = await links.nth(index).evaluate("link => link.href")
            if address and urlsplit(address).scheme in ("http", "https") and origin_of(address) != \
                    self.settings.host_origin:
                return address
        return None

    def save_copy(self, image: bytes, extension: str) -> None:
        if not self.settings.screenshot_dir:
            return
        os.makedirs(self.settings.screenshot_dir, exist_ok=True)
        name = f"{self.test_id}-{int(time.time() * 1000)}.{extension}"
        with open(os.path.join(self.settings.screenshot_dir, name), "wb") as file:
            file.write(image)

    async def upload_screenshot(self) -> None:
        remaining = [str(entry["upload"]) for entry in await self.api.list_images(self.test_id) if "upload" in entry]
        remaining = [placeholder for placeholder in remaining if placeholder not in self.filled_placeholders]
        if not remaining:
            return
        if len(remaining) > 1:
            raise ModuleFailure(f"the module waits on {len(remaining)} placeholders ({', '.join(remaining)}); "
                                f"the driver cannot tell which page belongs to which")
        shot = self.last_visit.last_server_page if self.last_visit else None
        if shot is None:
            raise ModuleFailure("the module waits for a screenshot, but its last visit showed no page of the "
                                "server under test")
        expectation = expectation_for(self.module_name)
        if expectation is None:
            raise ModuleFailure("the module waits for a screenshot, and the driver knows no check of what its page "
                                "has to show; add one to expectation_for")
        description, holds = expectation
        if not holds(shot):
            raise ModuleFailure(f"the page captured for review should show {description}, "
                                f"but {shot.page_url} shows {shot.facts}")
        log(self.scope, "check", f"the page shows {description}")
        placeholder = remaining[0]
        await self.api.fill_placeholder(self.test_id, placeholder, shot.data_uri)
        self.filled_placeholders.add(placeholder)
        log(self.scope, "upload", f"{shot.kind} of {shot.page_url} to placeholder {placeholder}, {shot.size} bytes")


class Driver:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.tasks: dict[str, asyncio.Task] = {}
        self.failures: list[str] = []
        self.stop_requested = asyncio.Event()
        # Modules the suite already held when the driver started belong to an earlier run: a suite left running keeps
        # its waiting modules forever, and driving them would report that run's leftovers as this one's failures
        self.earlier: set[str] = set()

    async def run(self) -> int:
        settings = self.settings
        log("driver", "start", f"suite {settings.suite_url}, server under test {settings.host_origin}, "
                               f"deadline {settings.deadline_seconds:.0f}s")
        loop = asyncio.get_running_loop()
        for signum in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(signum, self.stop_requested.set)

        deadline = time.monotonic() + settings.deadline_seconds
        api = SuiteApi(settings)
        deadline_hit = False
        try:
            async with async_playwright() as playwright:
                browser = await playwright.chromium.launch()
                log("driver", "browser", f"chromium {browser.version}")
                self.earlier = set(await api.list_running_test_ids())
                log("driver", "earlier", f"{len(self.earlier)} module(s) left by an earlier run, not driven")
                try:
                    while not self.stop_requested.is_set():
                        if time.monotonic() > deadline:
                            deadline_hit = True
                            break
                        await self.start_new_modules(api, browser)
                        try:
                            await asyncio.wait_for(self.stop_requested.wait(), timeout=settings.poll_seconds)
                        except asyncio.TimeoutError:
                            pass
                finally:
                    await self.cancel_unfinished()
                    await browser.close()
        finally:
            await api.close()

        if deadline_hit:
            log("driver", "FAIL", f"deadline of {settings.deadline_seconds:.0f}s reached while the suite was still "
                                  f"running modules; nobody stopped the driver")
            self.failures.append("deadline reached")
        for failure in self.failures:
            log("driver", "summary", f"failed: {failure}")
        log("driver", "exit", f"{len(self.tasks)} module(s) seen, {len(self.failures)} failure(s)")
        return 1 if self.failures else 0

    async def start_new_modules(self, api: SuiteApi, browser: Browser) -> None:
        try:
            running = await api.list_running_test_ids()
        except (ModuleFailure, httpx.HTTPError) as error:
            # The suite is shared with the runner, which waits for it to come back after a restart; so does this
            log("driver", "suite-unreachable", str(error))
            return
        for test_id in running:
            if test_id not in self.tasks and test_id not in self.earlier:
                module = ModuleDriver(test_id, self.settings, api, browser)
                self.tasks[test_id] = asyncio.create_task(self.drive(module))

    async def drive(self, module: ModuleDriver) -> None:
        try:
            await module.run()
        except ModuleFailure as failure:
            log(module.scope, "FAIL", str(failure))
            self.failures.append(f"{module.scope}: {failure}")
            await self.stop_on_suite(module)
        except httpx.HTTPError as error:
            log(module.scope, "FAIL", f"suite API unreachable: {error}")
            self.failures.append(f"{module.scope}: suite API unreachable: {error}")
            # One request that timed out does not mean the next one will
            await self.stop_on_suite(module)

    @staticmethod
    async def stop_on_suite(module: ModuleDriver) -> None:
        """A module the driver gave up on waits for a browser that never comes, until the runner stops waiting for it;
        it is stopped right away, so the suite marks it INTERRUPTED and the plan moves on."""
        try:
            stopped = await module.api.cancel_test(module.test_id)
            log(module.scope, "stopped" if stopped else "already-ended", "on the suite")
        except (ModuleFailure, httpx.HTTPError) as error:
            log(module.scope, "stop-failed", str(error))

    async def cancel_unfinished(self) -> None:
        for test_id, task in self.tasks.items():
            if not task.done():
                log("driver", "cancel", f"module {test_id} still in progress at shutdown")
                task.cancel()
        await asyncio.gather(*self.tasks.values(), return_exceptions=True)


def main() -> int:
    settings = Settings.from_environment()
    return asyncio.run(Driver(settings).run())


if __name__ == "__main__":
    sys.exit(main())
