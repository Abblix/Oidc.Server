"""Drives ModuleDriver.walk through sign-in pages served from fixtures, and checks the driver's settings, without the
suite or a server under test.

Both origins are answered by Playwright route interception: the server's pages are the fixtures below, and the
suite's callback page adds #submission_complete as the suite's implicitCallback.html does. Runs inside the driver's
image, which carries Playwright and its Chromium:

    docker build -t abblix-oidf-browser conformance/browser
    docker run --rm -v "$PWD/conformance/browser:/src:ro" -w /src -e PYTHONDONTWRITEBYTECODE=1 \
        --entrypoint python3 abblix-oidf-browser -m unittest -v test_signin
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import ssl
import tempfile
import unittest
from unittest import mock
from urllib.parse import parse_qsl, urlsplit

import httpx
from playwright.async_api import async_playwright

import driver

SERVER = "https://server.test"
SUITE = "https://suite.test"
CALLBACK = f"{SUITE}/test/a/fixture/callback"
CLIENT = "https://client.test"
CLIENT_DOCUMENT = "<!doctype html><title>Client document</title><h1>The client's document</h1>"
EMAIL = "user@example.test"
PASSWORD = "fixture-secret-7f3a"
TOKEN = "fixture-token-91c2"

# The conformance test host's login page: email and password on one form, #sign-in and #deny posting it
SINGLE_PAGE_LOGIN = """<!doctype html><title>Sign in</title>
<form method="post" action="/login">
  <input type="email" name="email"><input type="password" name="password">
  <button type="submit" id="sign-in" name="action" value="allow">Sign in</button>
  <button type="submit" id="deny" name="action" value="deny">Sign in and refuse</button>
</form>"""

# A single-page application: the address never changes, each screen renders after a delay, the first screen's form
# stays in the document hidden, the secret is checked by a request the page sends itself, and consent is asked
# outside any form. With ?known the page opens on the secret screen, as for a user it already knows; with
# ?consent-recorded an accepted secret goes straight back to the client; with ?late-consent the consent screen comes
# long after the secret screen has gone
TWO_STEP_LOGIN = """<!doctype html><title>Sign in</title>
<div id="app">
  <form id="email-step"><input type="email" name="email"><button type="submit">Continue</button><p id="unknown"></p></form>
</div>
<script>
const later = (action) => setTimeout(action, 300);
const app = document.getElementById('app');
const query = new URLSearchParams(location.search);
const emailStep = document.getElementById('email-step');

// With ?logo-bg the page draws the client's logo as a CSS background of an svg, with ?logo-img as an image
if (query.has('logo-bg')) {
  // An icon without a background comes first, as the account button's icons do in a page header
  app.insertAdjacentHTML('beforebegin', '<header><svg id="icon" viewBox="0 0 24 24" style="width:16px;height:16px">'
    + '<circle cx="12" cy="12" r="10"/></svg><svg id="bg-logo" viewBox="0 0 24 24" style="width:40px;height:40px;'
    + 'background:url(data:image/png;base64,iVBORw0KGgo=) center/contain no-repeat"></svg></header>');
}
// With ?policy-on-login the email screen links the client's policy, and the screens after it do not
if (query.has('policy-on-login')) {
  emailStep.insertAdjacentHTML('beforeend', '<a href="https://client.test/policy">Privacy Policy</a>');
}
if (query.has('logo-img')) {
  app.insertAdjacentHTML('beforebegin', '<img id="client-logo" src="https://client.test/logo.png" width="40" height="40">');
}

// With ?terms=policy or ?terms=tos a screen asking to accept documents follows the secret: the site's own documents
// by relative links, the client's by absolute ones, the one it did not register as an empty link. Accept stays
// disabled until the box is ticked, and the answer takes a while to leave the screen
function showTerms() {
  // With ?doc-down the client's documents sit on a host that does not answer, with ?doc-missing they answer 404
  const host = query.has('doc-down') ? 'https://down.test' : 'https://client.test';
  const policy = query.get('terms') === 'policy' ? host + (query.has('doc-missing') ? '/missing-policy' : '/policy') : '';
  const terms = query.get('terms') === 'tos' ? host + '/terms' : '';
  const screen = document.createElement('div');
  // A screen the page has left stays in the document hidden, its links included
  screen.innerHTML = '<p hidden><a href="https://other.test/policy">Privacy Policy</a>'
    + '<a href="https://other.test/terms">Terms of Use</a></p>'
    + '<p>Site: <a href="/terms">Terms of Use</a>, <a href="/privacy">Privacy Policy</a></p>'
    + '<p>Client: <a href="' + terms + '">Terms of Use</a>, <a href="' + policy + '">Privacy Policy</a></p>'
    + '<form id="terms-form"><span id="agree" role="checkbox" aria-checked="false" tabindex="0">I agree</span></form>'
    + '<button type="submit" form="terms-form" id="accept" disabled>Accept</button>';
  app.appendChild(screen);
  const agree = screen.querySelector('#agree');
  const accept = screen.querySelector('#accept');
  agree.onclick = () => {
    const ticked = agree.getAttribute('aria-checked') !== 'true';
    agree.setAttribute('aria-checked', String(ticked));
    accept.disabled = !ticked;
  };
  screen.querySelector('#terms-form').onsubmit = (event) => {
    event.preventDefault();
    accept.disabled = true;
    setTimeout(() => {
      screen.remove();
      showConsent();
    }, 2000);
  };
}

function showConsent() {
  const consent = document.createElement('div');
  consent.innerHTML = '<button data-consent="allow">Allow</button><button data-consent="deny">Deny</button>';
  app.appendChild(consent);
  const answer = (button, target) => button.onclick = () => {
    // With ?pending-consent the answer is sent and the page waits for it, its button disabled, before moving on
    if (!query.has('pending-consent')) {
      location.href = target;
      return;
    }
    button.disabled = true;
    setTimeout(() => location.href = target, 2000);
  };
  answer(consent.querySelector('[data-consent=allow]'), '__CALLBACK__?code=granted');
  answer(consent.querySelector('[data-consent=deny]'), '__CALLBACK__?error=access_denied');
}

function showSecretStep(address) {
  emailStep.style.display = 'none';
  const form = document.createElement('form');
  form.innerHTML = '<input type="hidden" name="username"><input type="password" name="code">'
    + '<button type="submit">Sign in</button><p id="error"></p>';
  form.username.value = address;
  // The address the secret is asked for, shown as a button going back to the email screen
  app.insertAdjacentHTML('beforeend', '<button type="button" id="user"><span>' + address + '</span></button>');
  app.appendChild(form);
  form.onsubmit = async (submitted) => {
    submitted.preventDefault();
    const response = await fetch('/verify', {method: 'POST',
      body: JSON.stringify({username: form.username.value, code: form.code.value})});
    const accepted = (await response.json()).accepted;
    later(() => {
      if (!accepted) {
        form.code.value = '';
        form.querySelector('#error').textContent = 'Wrong code';
        return;
      }
      form.style.display = 'none';
      document.getElementById('user')?.remove();
      // With ?screen-after-secret a screen the driver does not know follows the secret, the address in its header
      // as a button going back to the secret screen (terms to accept, say)
      if (query.has('screen-after-secret')) {
        const screen = document.createElement('div');
        screen.innerHTML = '<button type="button" id="back"><span>' + address + '</span></button><p>Accept the terms</p>';
        app.appendChild(screen);
        screen.querySelector('#back').onclick = () => later(() => {
          screen.remove();
          form.code.value = '';
          form.style.display = '';
        });
        return;
      }
      if (query.has('terms')) {
        showTerms();
        return;
      }
      if (query.has('late-consent')) {
        setTimeout(showConsent, 3000);
        return;
      }
      if (query.has('consent-recorded')) {
        location.href = '__CALLBACK__?code=granted';
        return;
      }
      showConsent();
    });
  };
}

emailStep.onsubmit = (event) => {
  event.preventDefault();
  const address = emailStep.email.value;
  later(() => {
    if (address !== '__EMAIL__') {
      emailStep.querySelector('#unknown').textContent = 'Unknown address';
      return;
    }
    showSecretStep(address);
  });
};

if (query.has('known')) {
  showSecretStep('__EMAIL__');
}

// The account chooser a server shows a browser it already signed in, when the client asks for a new sign-in: the
// remembered account leads to its secret screen, the other choice to the email screen
// A screen with no login field that shows the address as a button leading nowhere new (a choice of sign-in method,
// terms to accept)
if (query.has('email-header')) {
  emailStep.style.display = 'none';
  app.insertAdjacentHTML('beforeend', '<button type="button" id="user"><span>__EMAIL__</span></button><p>Choose how to sign in</p>');
}

if (query.has('chooser')) {
  emailStep.style.display = 'none';
  const chooser = document.createElement('div');
  chooser.innerHTML = '<button id="remembered"><span>' + (query.get('chooser') || '__EMAIL__') + '</span></button>'
    + '<button id="another">Use another account</button>';
  app.appendChild(chooser);
  chooser.querySelector('#remembered').onclick = () => later(() => {
    chooser.remove();
    showSecretStep('__EMAIL__');
  });
  chooser.querySelector('#another').onclick = () => later(() => {
    chooser.remove();
    emailStep.style.display = '';
  });
}
</script>"""

# The same application with each screen's button outside its form, joined to it by the form attribute; the email
# screen's button stays shown after that screen goes, so only the form attribute tells the two buttons apart
DETACHED_BUTTONS_LOGIN = TWO_STEP_LOGIN.replace(
    '<button type="submit">Continue</button><p id="unknown"></p></form>',
    '<p id="unknown"></p></form><button type="submit" form="email-step">Continue</button>',
).replace(
    "+ '<button type=\"submit\">Sign in</button><p id=\"error\"></p>';",
    "+ '<p id=\"error\"></p>';",
).replace(
    "  app.appendChild(form);",
    "  form.id = 'secret-step';\n  app.appendChild(form);\n"
    "  app.insertAdjacentHTML('beforeend', '<button type=\"submit\" form=\"secret-step\">Sign in</button>');",
)

# A logout confirmation whose button sits outside its form, joined to it by the form attribute; confirming posts the
# form and the server answers with the signed-out page
LOGOUT_CONFIRMATION = """<!doctype html><title>Sign out?</title>
<form id="end-session-form" method="post" action="/end-session"></form>
<button type="submit" form="end-session-form">Sign out</button>"""

SIGNED_OUT = "<!doctype html><title>Signed out</title><p>You are signed out.</p>"

SUITE_CALLBACK = """<!doctype html><title>Callback</title>
<script>setTimeout(() => document.body.appendChild(Object.assign(document.createElement('span'),
  {id: 'submission_complete'})), 100);</script>"""

# The suite's session check: its page frames the server's check_session_iframe and a page of its own, which asks the
# first about the session once, 500 ms after it loads, and moves the page on with the answer
SESSION_VERIFY = f"{SUITE}/test/a/fixture/session_verify"
SESSION_RESULT = f"{SUITE}/test/a/fixture/session_result"
SESSION_VERIFY_PAGE = f"""<!doctype html><title>Session verification</title>
<iframe id="op_iframe" src="{SERVER}/checksession" hidden></iframe>
<iframe id="rp_iframe" src="{SUITE}/test/a/fixture/rp_session_iframe" hidden></iframe>"""
RP_SESSION_IFRAME = f"""<!doctype html><title></title>
<script>
window.addEventListener('message', (e) => {{ window.parent.location.href = '{SESSION_RESULT}?state=' + e.data; }});
function checkSession() {{
  window.parent.document.getElementById('op_iframe').contentWindow.postMessage('client state.salt', '*');
}}
setTimeout(checkSession, 500);
</script>"""
CHECK_SESSION_IFRAME = """<!doctype html><title></title>
<script>window.addEventListener('message', (e) => e.source.postMessage('unchanged', e.origin));</script>"""
TO_SESSION_VERIFY = f"<!doctype html><script>location.replace('{SESSION_VERIFY}')</script>"

TWO_STEP_ENVIRONMENT = {
    "LOGIN_TWO_STEP": "1",
    "LOGIN_SECRET_SELECTOR": "input[name='code']",
    "CONSENT_GRANT_SELECTOR": "[data-consent=allow]",
    "CONSENT_REFUSE_SELECTOR": "[data-consent=deny]",
}


TERMS_ENVIRONMENT = {
    "TERMS_AGREE_SELECTOR": "#agree",
    "TERMS_ACCEPT_SELECTOR": "#accept",
    "CLIENT_POLICY_SELECTOR": "a:has-text('Privacy Policy')",
    "CLIENT_TERMS_SELECTOR": "a:has-text('Terms of Use')",
}


def environment(**extra: str) -> dict[str, str]:
    return {
        "CONFORMANCE_SERVER": SUITE,
        "HOST_ORIGIN": SERVER,
        "LOGIN_EMAIL": EMAIL,
        "LOGIN_PASSWORD": PASSWORD,
        "DRIVER_DEADLINE_SECONDS": "60",
        "DRIVER_PAGE_TIMEOUT_SECONDS": "5",
        "DRIVER_SETTLE_MS": "200",
        **extra,
    }


def settings_from(variables: dict[str, str]) -> driver.Settings:
    with mock.patch.dict(os.environ, variables, clear=True):
        return driver.Settings.from_environment()


class SignInTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.playwright = await async_playwright().start()
        self.browser = await self.playwright.chromium.launch()

    async def asyncTearDown(self) -> None:
        await self.browser.close()
        await self.playwright.stop()

    async def walk(self, login_page: str, variables: dict[str, str], module: str = "oidcc-server", query: str = "",
                   check_session: str = CHECK_SESSION_IFRAME, check_session_delay: float = 0):
        """Opens the server's authorization page in a fresh context and walks it as the module would; the page
        the walk ended on and the result. self.verifications counts the secrets the two-step page sent for checking."""
        self.verifications = 0
        self.documents_opened = 0
        settings = settings_from(variables)
        module_driver = driver.ModuleDriver("fixture", settings, api=None, browser=self.browser)
        module_driver.module_name = module
        context = await self.browser.new_context()
        context.set_default_timeout(settings.page_timeout_ms)

        async def serve_server(route) -> None:
            request = route.request
            if request.method == "POST" and urlsplit(request.url).path == "/login":
                form = dict(parse_qsl(request.post_data or ""))
                accepted = form.get("email") == EMAIL and form.get("password") == PASSWORD
                if not accepted:
                    await route.fulfill(content_type="text/html", body=SINGLE_PAGE_LOGIN)
                    return
                answer = "code=granted" if form.get("action") == "allow" else "error=access_denied"
                await route.fulfill(content_type="text/html",
                                    body=f"<script>location.replace('{CALLBACK}?{answer}')</script>")
                return
            if request.method == "POST" and urlsplit(request.url).path == "/end-session":
                await route.fulfill(content_type="text/html",
                                    body=f"<script>location.replace('{SERVER}/signed-out')</script>")
                return
            if urlsplit(request.url).path == "/checksession":
                await asyncio.sleep(check_session_delay)
                await route.fulfill(content_type="text/html", body=check_session)
                return
            if urlsplit(request.url).path == "/signed-out":
                await route.fulfill(content_type="text/html", body=SIGNED_OUT)
                return
            if request.method == "POST" and urlsplit(request.url).path == "/verify":
                self.verifications += 1
                sent = json.loads(request.post_data or "{}")
                accepted = sent.get("username") == EMAIL and sent.get("code") == PASSWORD
                await route.fulfill(content_type="application/json", body=json.dumps({"accepted": accepted}))
                return
            body = login_page.replace("__EMAIL__", EMAIL).replace("__PASSWORD__", PASSWORD) \
                .replace("__CALLBACK__", CALLBACK)
            await route.fulfill(content_type="text/html", body=body)

        async def serve_suite(route) -> None:
            pages = {"session_verify": SESSION_VERIFY_PAGE, "rp_session_iframe": RP_SESSION_IFRAME}
            await route.fulfill(content_type="text/html",
                                body=pages.get(urlsplit(route.request.url).path.rsplit("/", 1)[-1], SUITE_CALLBACK))

        async def serve_client(route) -> None:
            self.documents_opened += 1
            missing = "missing" in urlsplit(route.request.url).path
            await route.fulfill(status=404 if missing else 200, content_type="text/html", body=CLIENT_DOCUMENT)

        await context.route(f"{SERVER}/**", serve_server)
        await context.route(f"{SUITE}/**", serve_suite)
        await context.route(f"{CLIENT}/**", serve_client)
        await context.route("https://down.test/**", lambda route: route.abort())
        page = await context.new_page()
        await page.goto(f"{SERVER}/authorize{query}", wait_until="load")
        try:
            result = await module_driver.walk(page)
            return page.url, result
        finally:
            await context.close()

    async def test_single_page_sign_in_grants(self) -> None:
        url, _ = await self.walk(SINGLE_PAGE_LOGIN, environment())
        self.assertEqual(f"{CALLBACK}?code=granted", url)

    async def test_single_page_refusing_module_clicks_deny(self) -> None:
        url, _ = await self.walk(SINGLE_PAGE_LOGIN, environment(),
                                 module="fapi2-security-profile-final-user-rejects-authentication")
        self.assertEqual(f"{CALLBACK}?error=access_denied", url)

    async def test_single_page_login_is_a_login_form_in_its_capture(self) -> None:
        _, result = await self.walk(SINGLE_PAGE_LOGIN, environment())
        self.assertTrue(result.last_server_page.facts.login_form)

    async def test_two_step_sign_in_grants_on_consent(self) -> None:
        url, _ = await self.walk(TWO_STEP_LOGIN, environment(**TWO_STEP_ENVIRONMENT))
        self.assertEqual(f"{CALLBACK}?code=granted", url)
        self.assertEqual(1, self.verifications)

    async def test_two_step_sign_in_presses_buttons_joined_to_their_forms_by_attribute(self) -> None:
        # The fixture's replacements all applied: no button left inside a form, both joined by the attribute
        self.assertNotIn('<button type="submit">', DETACHED_BUTTONS_LOGIN)
        self.assertEqual(TWO_STEP_LOGIN.count(" form=") + 2, DETACHED_BUTTONS_LOGIN.count(" form="))
        url, _ = await self.walk(DETACHED_BUTTONS_LOGIN, environment(**TWO_STEP_ENVIRONMENT))
        self.assertEqual(f"{CALLBACK}?code=granted", url)
        self.assertEqual(1, self.verifications)

    async def test_two_step_sign_in_starting_on_the_secret_screen_grants(self) -> None:
        url, result = await self.walk(TWO_STEP_LOGIN, environment(**TWO_STEP_ENVIRONMENT), query="?known")
        self.assertEqual(f"{CALLBACK}?code=granted", url)
        self.assertEqual(1, self.verifications)
        self.assertTrue(result.last_server_page.facts.login_form)

    async def test_two_step_account_chooser_picks_the_login_email_and_signs_in(self) -> None:
        url, result = await self.walk(TWO_STEP_LOGIN, environment(**TWO_STEP_ENVIRONMENT), query="?chooser")
        self.assertEqual(f"{CALLBACK}?code=granted", url)
        self.assertEqual(1, self.verifications)
        # The page a second-login module hands to a reviewer is the secret screen the chosen account led to
        self.assertEqual("login page", result.last_server_page.kind)
        self.assertTrue(result.last_server_page.facts.login_form)

    async def test_two_step_account_chooser_without_the_login_email_is_left_alone(self) -> None:
        url, result = await self.walk(TWO_STEP_LOGIN, environment(**TWO_STEP_ENVIRONMENT),
                                      query="?chooser=other@example.test")
        self.assertEqual(f"{SERVER}/authorize?chooser=other@example.test", url)
        self.assertEqual("server page", result.last_server_page.kind)
        self.assertEqual(0, self.verifications)

    async def test_two_step_screen_showing_the_email_after_the_sign_in_is_captured_not_chosen(self) -> None:
        url, result = await self.walk(TWO_STEP_LOGIN, environment(**TWO_STEP_ENVIRONMENT),
                                      query="?screen-after-secret")
        self.assertEqual(f"{SERVER}/authorize?screen-after-secret", url)
        self.assertEqual("server page", result.last_server_page.kind)
        self.assertEqual(1, self.verifications)

    async def test_two_step_chooser_then_a_screen_showing_the_email_signs_in_once_and_stops(self) -> None:
        url, result = await self.walk(TWO_STEP_LOGIN, environment(**TWO_STEP_ENVIRONMENT),
                                      query="?chooser&screen-after-secret")
        self.assertEqual(f"{SERVER}/authorize?chooser&screen-after-secret", url)
        self.assertEqual("server page", result.last_server_page.kind)
        self.assertEqual(1, self.verifications)

    async def test_two_step_email_on_a_screen_leading_to_no_login_field_fails_as_unrecognized(self) -> None:
        variables = environment(**TWO_STEP_ENVIRONMENT)
        with self.assertRaisesRegex(driver.ModuleFailure, "does not recognize"):
            await self.walk(TWO_STEP_LOGIN, variables, query="?email-header")
        self.assertEqual(0, self.verifications)

    async def test_without_two_step_an_account_chooser_is_not_a_login_page(self) -> None:
        url, result = await self.walk(TWO_STEP_LOGIN, environment(), query="?chooser")
        self.assertEqual(f"{SERVER}/authorize?chooser", url)
        self.assertEqual("server page", result.last_server_page.kind)
        self.assertEqual(0, self.verifications)

    async def test_consent_answered_once_while_the_page_waits_for_the_answer(self) -> None:
        url, _ = await self.walk(TWO_STEP_LOGIN, environment(**TWO_STEP_ENVIRONMENT), query="?pending-consent")
        self.assertEqual(f"{CALLBACK}?code=granted", url)

    async def test_terms_screen_is_captured_with_the_clients_policy_then_accepted(self) -> None:
        url, result = await self.walk(TWO_STEP_LOGIN, environment(**TWO_STEP_ENVIRONMENT, **TERMS_ENVIRONMENT),
                                      module="oidcc-registration-policy-uri", query="?terms=policy")
        self.assertEqual(f"{CALLBACK}?code=granted", url)
        # The terms screen goes to the reviewer with the page the client's policy link opens below it
        self.assertEqual("terms page with document", result.last_server_page.kind)
        self.assertEqual(1, self.documents_opened)
        # The site's own relative links and the empty link of the document the client did not register do not count
        self.assertEqual("https://client.test/policy", result.last_server_page.facts.client_policy)
        self.assertIsNone(result.last_server_page.facts.client_terms)

    async def test_terms_screen_is_captured_with_the_clients_terms_then_accepted(self) -> None:
        url, result = await self.walk(TWO_STEP_LOGIN, environment(**TWO_STEP_ENVIRONMENT, **TERMS_ENVIRONMENT),
                                      module="oidcc-registration-tos-uri", query="?terms=tos")
        self.assertEqual(f"{CALLBACK}?code=granted", url)
        self.assertEqual("terms page with document", result.last_server_page.kind)
        self.assertEqual(1, self.documents_opened)
        self.assertEqual("https://client.test/terms", result.last_server_page.facts.client_terms)
        self.assertIsNone(result.last_server_page.facts.client_policy)

    async def test_a_document_that_does_not_open_leaves_the_terms_page_alone(self) -> None:
        url, result = await self.walk(TWO_STEP_LOGIN, environment(**TWO_STEP_ENVIRONMENT, **TERMS_ENVIRONMENT),
                                      module="oidcc-registration-policy-uri", query="?terms=policy&doc-down")
        self.assertEqual(f"{CALLBACK}?code=granted", url)
        self.assertEqual("terms page", result.last_server_page.kind)
        self.assertEqual("https://down.test/policy", result.last_server_page.facts.client_policy)

    async def test_a_document_answering_an_error_leaves_the_terms_page_alone(self) -> None:
        url, result = await self.walk(TWO_STEP_LOGIN, environment(**TWO_STEP_ENVIRONMENT, **TERMS_ENVIRONMENT),
                                      module="oidcc-registration-policy-uri", query="?terms=policy&doc-missing")
        self.assertEqual(f"{CALLBACK}?code=granted", url)
        self.assertEqual("terms page", result.last_server_page.kind)
        self.assertEqual(1, self.documents_opened)

    async def test_a_composite_too_large_as_a_full_page_leaves_the_terms_page_alone(self) -> None:
        # No form showing the whole composite fits the upload limit; a viewport-only one would cut the document off
        original = driver.ModuleDriver.screenshot_within_limit

        async def no_whole_page_fits(module_driver, page, page_url, kind, facts, whole_page=False):
            if whole_page:
                raise driver.ModuleFailure("no form showing the whole page fits")
            return await original(module_driver, page, page_url, kind, facts, whole_page)

        with mock.patch.object(driver.ModuleDriver, "screenshot_within_limit", no_whole_page_fits):
            _, result = await self.walk(TWO_STEP_LOGIN, environment(**TWO_STEP_ENVIRONMENT, **TERMS_ENVIRONMENT),
                                        module="oidcc-registration-policy-uri", query="?terms=policy")
        self.assertEqual("terms page", result.last_server_page.kind)
        self.assertEqual(1, self.documents_opened)

    async def test_a_module_not_asking_for_a_document_gets_the_terms_page_alone(self) -> None:
        _, result = await self.walk(TWO_STEP_LOGIN, environment(**TWO_STEP_ENVIRONMENT, **TERMS_ENVIRONMENT),
                                    query="?terms=policy")
        self.assertEqual("terms page", result.last_server_page.kind)
        self.assertEqual(0, self.documents_opened)

    async def test_terms_capture_without_the_document_keeps_the_earlier_capture_showing_it(self) -> None:
        url, result = await self.walk(TWO_STEP_LOGIN, environment(**TWO_STEP_ENVIRONMENT, **TERMS_ENVIRONMENT),
                                      module="oidcc-registration-policy-uri", query="?policy-on-login&terms=tos")
        self.assertEqual(f"{CALLBACK}?code=granted", url)
        self.assertEqual("login page", result.last_server_page.kind)
        self.assertEqual("https://client.test/policy", result.last_server_page.facts.client_policy)

    async def test_without_terms_selectors_the_terms_screen_is_a_page_the_visit_stops_on(self) -> None:
        url, result = await self.walk(TWO_STEP_LOGIN, environment(**TWO_STEP_ENVIRONMENT), query="?terms=policy")
        self.assertEqual(f"{SERVER}/authorize?terms=policy", url)
        self.assertEqual("server page", result.last_server_page.kind)

    async def test_logo_drawn_as_a_css_background_is_the_clients_logo(self) -> None:
        _, result = await self.walk(TWO_STEP_LOGIN, environment(**TWO_STEP_ENVIRONMENT, CLIENT_LOGO_SELECTOR="header svg"),
                                    query="?logo-bg")
        self.assertTrue(result.last_server_page.facts.client_logo.startswith('url("data:image/png'))

    async def test_logo_image_is_the_clients_logo(self) -> None:
        _, result = await self.walk(TWO_STEP_LOGIN, environment(**TWO_STEP_ENVIRONMENT), query="?logo-img")
        self.assertEqual("https://client.test/logo.png", result.last_server_page.facts.client_logo)

    async def test_logout_confirmed_by_its_selector_captures_the_signed_out_page(self) -> None:
        url, result = await self.walk(LOGOUT_CONFIRMATION,
                                      environment(LOGOUT_CONFIRM_SELECTOR="button[form='end-session-form']"),
                                      module="oidcc-rp-initiated-logout-no-params")
        self.assertEqual(f"{SERVER}/signed-out", url)
        self.assertEqual("server page", result.last_server_page.kind)
        self.assertEqual(f"{SERVER}/signed-out", result.last_server_page.page_url)

    async def test_a_hidden_logout_confirmation_is_not_clicked(self) -> None:
        hidden = LOGOUT_CONFIRMATION.replace('<button type="submit"', '<button hidden type="submit"')
        self.assertNotEqual(LOGOUT_CONFIRMATION, hidden)
        url, result = await self.walk(hidden, environment(LOGOUT_CONFIRM_SELECTOR="button[form='end-session-form']"),
                                      module="oidcc-rp-initiated-logout-no-params")
        self.assertEqual(f"{SERVER}/authorize", url)
        self.assertEqual("server page", result.last_server_page.kind)

    async def test_logout_confirmation_not_matched_stops_on_the_confirmation(self) -> None:
        url, result = await self.walk(LOGOUT_CONFIRMATION, environment(), module="oidcc-rp-initiated-logout-no-params")
        self.assertEqual(f"{SERVER}/authorize", url)
        self.assertEqual("server page", result.last_server_page.kind)

    async def test_session_check_is_reported(self) -> None:
        url, _ = await self.walk(TO_SESSION_VERIFY, environment())
        self.assertEqual(f"{SESSION_RESULT}?state=unchanged", url)

    async def test_session_check_asked_before_the_servers_frame_loads_is_asked_again(self) -> None:
        url, _ = await self.walk(TO_SESSION_VERIFY, environment(), check_session_delay=1.5)
        self.assertEqual(f"{SESSION_RESULT}?state=unchanged", url)

    async def test_session_check_the_server_never_answers_fails(self) -> None:
        with self.assertRaisesRegex(driver.ModuleFailure, "never reported a session_result"):
            await self.walk(TO_SESSION_VERIFY, environment(), check_session="<!doctype html><title></title>")

    async def test_two_step_unknown_email_fails(self) -> None:
        variables = environment(**TWO_STEP_ENVIRONMENT, LOGIN_EMAIL="other@example.test")
        with self.assertRaises(driver.ModuleFailure):
            await self.walk(TWO_STEP_LOGIN, variables)
        self.assertEqual(0, self.verifications)

    async def test_refusing_module_fails_when_no_consent_screen_follows(self) -> None:
        variables = environment(**TWO_STEP_ENVIRONMENT)
        with self.assertRaises(driver.ModuleFailure):
            await self.walk(TWO_STEP_LOGIN, variables, query="?consent-recorded",
                            module="fapi2-security-profile-final-user-rejects-authentication")
        self.assertEqual(1, self.verifications)

    async def test_refusing_module_fails_when_its_visit_stops_before_the_consent_screen(self) -> None:
        variables = environment(**TWO_STEP_ENVIRONMENT)
        with self.assertRaises(driver.ModuleFailure):
            await self.walk(TWO_STEP_LOGIN, variables, query="?late-consent",
                            module="fapi2-security-profile-final-user-rejects-authentication")
        self.assertEqual(1, self.verifications)

    async def test_without_two_step_a_lone_email_field_is_not_a_login_page(self) -> None:
        url, result = await self.walk(TWO_STEP_LOGIN, environment())
        self.assertEqual(f"{SERVER}/authorize", url)
        self.assertEqual("server page", result.last_server_page.kind)
        self.assertFalse(result.last_server_page.facts.login_form)

    async def test_granting_module_returns_when_consent_is_recorded(self) -> None:
        url, _ = await self.walk(TWO_STEP_LOGIN, environment(**TWO_STEP_ENVIRONMENT), query="?consent-recorded")
        self.assertEqual(f"{CALLBACK}?code=granted", url)

    async def test_two_step_email_screen_is_a_login_form_in_its_capture(self) -> None:
        _, result = await self.walk(TWO_STEP_LOGIN, environment(**TWO_STEP_ENVIRONMENT))
        self.assertTrue(result.last_server_page.facts.login_form)

    async def test_two_step_refusing_module_signs_in_then_refuses_on_consent(self) -> None:
        url, _ = await self.walk(TWO_STEP_LOGIN, environment(**TWO_STEP_ENVIRONMENT),
                                 module="fapi2-security-profile-final-user-rejects-authentication")
        self.assertEqual(f"{CALLBACK}?error=access_denied", url)

    async def test_refusing_module_without_deny_or_refuse_selector_fails(self) -> None:
        variables = {key: value for key, value in TWO_STEP_ENVIRONMENT.items() if not key.startswith("CONSENT_")}
        refused = environment(**variables)
        with self.assertRaises(driver.ModuleFailure):
            await self.walk(TWO_STEP_LOGIN, refused,
                            module="fapi2-security-profile-final-user-rejects-authentication")
        self.assertEqual(0, self.verifications)

    async def test_two_step_wrong_secret_fails_after_one_attempt(self) -> None:
        variables = environment(**TWO_STEP_ENVIRONMENT, LOGIN_PASSWORD="not-the-secret")
        with self.assertRaises(driver.ModuleFailure):
            await self.walk(TWO_STEP_LOGIN, variables)
        self.assertEqual(1, self.verifications)

    async def test_two_step_without_consent_selectors_stops_on_consent_screen(self) -> None:
        # Without consent selectors the consent screen is a page of the server the visit stops on, as today
        variables = {key: value for key, value in TWO_STEP_ENVIRONMENT.items() if not key.startswith("CONSENT_")}
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            url, result = await self.walk(TWO_STEP_LOGIN, environment(**variables))
        self.assertEqual(f"{SERVER}/authorize", url)
        self.assertEqual("server page", result.last_server_page.kind)
        self.assertFalse(result.last_server_page.facts.login_form)
        self.assertIn("sign-in", output.getvalue())

    async def test_secrets_reach_neither_the_log_nor_the_screenshot_dir(self) -> None:
        with tempfile.TemporaryDirectory() as screenshots:
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                await self.walk(TWO_STEP_LOGIN, environment(**TWO_STEP_ENVIRONMENT, CONFORMANCE_TOKEN=TOKEN,
                                                            DRIVER_SCREENSHOT_DIR=screenshots))
            written = os.listdir(screenshots)
        self.assertTrue(written)
        for secret in (PASSWORD, TOKEN):
            self.assertNotIn(secret, output.getvalue())
            self.assertNotIn(secret, " ".join(written))


class SettingsTests(unittest.IsolatedAsyncioTestCase):
    async def test_suite_certificates_are_verified_by_default(self) -> None:
        api = driver.SuiteApi(settings_from(environment(CONFORMANCE_SERVER="https://www.certification.openid.net/")))
        try:
            self.assertEqual(ssl.CERT_REQUIRED, api._client._transport._pool._ssl_context.verify_mode)
        finally:
            await api.close()

    async def test_insecure_tls_skips_suite_certificate_verification(self) -> None:
        api = driver.SuiteApi(settings_from(environment(DRIVER_INSECURE_TLS="1")))
        try:
            self.assertEqual(ssl.CERT_NONE, api._client._transport._pool._ssl_context.verify_mode)
        finally:
            await api.close()

    async def test_browser_certificates_are_verified_by_default(self) -> None:
        self.assertFalse((await self.browser_context_options(environment()))["ignore_https_errors"])

    async def test_insecure_tls_accepts_any_certificate_in_the_browser(self) -> None:
        self.assertTrue((await self.browser_context_options(environment(DRIVER_INSECURE_TLS="1")))["ignore_https_errors"])

    @staticmethod
    async def browser_context_options(variables: dict[str, str]) -> dict:
        """The options a module's browser context is opened with; the module stops right there."""
        class Opened(Exception):
            pass

        class RecordingBrowser:
            options: dict = {}

            async def new_context(self, **options):
                RecordingBrowser.options = options
                raise Opened()

        try:
            await driver.ModuleDriver("fixture", settings_from(variables), api=None, browser=RecordingBrowser()).run()
        except Opened:
            pass
        return RecordingBrowser.options

    async def test_a_whole_page_screenshot_never_falls_back_to_the_viewport(self) -> None:
        class TallPage:
            """Every full-page form is over the upload limit, the viewport form well under it."""
            async def screenshot(self, **options) -> bytes:
                return b"x" * (driver.UPLOAD_SIZE_LIMIT + 1 if options["full_page"] else 10)

        module_driver = driver.ModuleDriver("fixture", settings_from(environment()), api=None, browser=None)
        facts = driver.PageFacts(login_form=False, client_logo=None, client_policy=None, client_terms=None)
        page = TallPage()
        with self.assertRaises(driver.ModuleFailure):
            await module_driver.screenshot_within_limit(page, SERVER, "sheet", facts, whole_page=True)
        shot = await module_driver.screenshot_within_limit(page, SERVER, "sheet", facts)
        self.assertTrue(shot.data_uri.startswith("data:image/jpeg;base64,"))

    def test_one_terms_selector_without_the_other_is_refused(self) -> None:
        agree_only = environment(TERMS_AGREE_SELECTOR="#agree")
        accept_only = environment(TERMS_ACCEPT_SELECTOR="#accept")
        with self.assertRaises(SystemExit):
            settings_from(agree_only)
        with self.assertRaises(SystemExit):
            settings_from(accept_only)

    def test_one_consent_selector_without_the_other_is_refused(self) -> None:
        grant_only = environment(CONSENT_GRANT_SELECTOR="[data-consent=allow]")
        refuse_only = environment(CONSENT_REFUSE_SELECTOR="[data-consent=deny]")
        with self.assertRaises(SystemExit):
            settings_from(grant_only)
        with self.assertRaises(SystemExit):
            settings_from(refuse_only)


class FailingBrowser:
    """A browser whose every context fails the module as soon as it is opened, with the given error."""

    def __init__(self, error: Exception | None = None):
        self.error = error or driver.ModuleFailure("fixture failure")

    async def new_context(self, **options):
        raise self.error


class RecordingApi:
    def __init__(self, error: Exception | None = None):
        self.cancelled: list[str] = []
        self.error = error

    async def cancel_test(self, test_id: str) -> None:
        self.cancelled.append(test_id)
        if self.error:
            raise self.error


class FailedModuleTests(unittest.IsolatedAsyncioTestCase):
    async def drive(self, api, error: Exception | None = None) -> driver.Driver:
        settings = settings_from(environment())
        runner = driver.Driver(settings)
        await runner.drive(driver.ModuleDriver("fixture", settings, api=api, browser=FailingBrowser(error)))
        return runner

    async def test_module_failed_by_an_unreachable_suite_is_stopped_on_the_suite(self) -> None:
        api = RecordingApi()
        runner = await self.drive(api, httpx.ReadTimeout("fixture timeout"))
        self.assertEqual(["fixture"], api.cancelled)
        self.assertEqual(["fixture: suite API unreachable: fixture timeout"], runner.failures)

    async def test_a_stop_the_suite_cannot_take_keeps_the_module_failure(self) -> None:
        api = RecordingApi(httpx.ConnectError("fixture down"))
        runner = await self.drive(api)
        self.assertEqual(["fixture"], api.cancelled)
        self.assertEqual(["fixture: fixture failure"], runner.failures)

    async def test_failed_module_is_stopped_on_the_suite(self) -> None:
        api = RecordingApi()
        runner = await self.drive(api)
        self.assertEqual(["fixture"], api.cancelled)
        self.assertEqual(["fixture: fixture failure"], runner.failures)

    async def test_a_refused_stop_keeps_the_module_failure(self) -> None:
        api = RecordingApi(driver.ModuleFailure("suite API could not stop module fixture"))
        runner = await self.drive(api)
        self.assertEqual(["fixture"], api.cancelled)
        self.assertEqual(["fixture: fixture failure"], runner.failures)


class CancelTestTests(unittest.IsolatedAsyncioTestCase):
    async def cancel(self, status: int) -> tuple[bool, list[httpx.Request]]:
        requests: list[httpx.Request] = []

        def answer(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            return httpx.Response(status, json={})

        api = driver.SuiteApi(settings_from(environment()))
        await api.close()
        api._client = httpx.AsyncClient(base_url=SUITE, transport=httpx.MockTransport(answer))
        try:
            stopped = await api.cancel_test("fixture")
        finally:
            await api.close()
        return stopped, requests

    async def test_cancel_deletes_the_runner_entry(self) -> None:
        stopped, requests = await self.cancel(200)
        self.assertTrue(stopped)
        self.assertEqual([("DELETE", "/api/runner/fixture")], [(r.method, r.url.path) for r in requests])

    async def test_cancel_of_an_ended_module_is_not_an_error(self) -> None:
        stopped, _ = await self.cancel(404)
        self.assertFalse(stopped)

    async def test_cancel_refused_by_the_suite_fails(self) -> None:
        with self.assertRaises(driver.ModuleFailure):
            await self.cancel(500)


if __name__ == "__main__":
    unittest.main()
