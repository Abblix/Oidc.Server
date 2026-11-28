"""Checks the driver's settings without the suite or a server under test.

Runs inside the driver's image, which carries Playwright and the driver's other dependencies:

    docker build -t abblix-oidf-browser conformance/browser
    docker run --rm -v "$PWD/conformance/browser:/src:ro" -w /src -e PYTHONDONTWRITEBYTECODE=1 \
        --entrypoint python3 abblix-oidf-browser -m unittest -v test_signin
"""

from __future__ import annotations

import os
import ssl
import unittest
from unittest import mock

import driver

SERVER = "https://server.test"
SUITE = "https://suite.test"
EMAIL = "user@example.test"
PASSWORD = "fixture-secret-7f3a"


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


if __name__ == "__main__":
    unittest.main()
