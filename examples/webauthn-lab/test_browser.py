"""Optional end-to-end test with Playwright and a virtual authenticator."""

import asyncio
from importlib.util import find_spec
import os
from pathlib import Path
import re
import shutil
import sys
import unittest


async def startup(stream):
    """Keep the one-time comparison code out of the test output."""
    url = code = None
    while line := await stream.readline():
        text = line.decode().strip()
        if match := re.fullmatch(r"Open (http://pyloros-lab\.localhost:[0-9]+/)", text):
            url = match[1]
        if match := re.fullmatch(r"Code: ([0-9]{3} [0-9]{3})", text):
            code = match[1]
        if url and code:
            return url, code
    raise RuntimeError("The lab stopped before announcing its URL and code")


class BrowserTest(unittest.IsolatedAsyncioTestCase):
    @unittest.skipUnless(find_spec("playwright") or __name__ == "__main__", "requires Playwright")
    async def test_local_approval(self):
        from playwright.async_api import async_playwright

        chrome = os.getenv("PYLOROS_CHROME") or shutil.which("google-chrome") or shutil.which("chromium")
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(executable_path=chrome, headless=True)
            try:
                for decision in ("deny", "approve", "delayed"):
                    with self.subTest(decision=decision):
                        await self.exercise(browser, decision)
            finally:
                await browser.close()

    async def exercise(self, browser, decision):
        page = await browser.new_page()
        page.set_default_timeout(10_000)
        cdp = await page.context.new_cdp_session(page)
        await cdp.send("WebAuthn.enable")
        events = []
        cdp.on("WebAuthn.credentialAdded", lambda _: events.append("created"))
        cdp.on("WebAuthn.credentialAsserted", lambda _: events.append("asserted"))
        await cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
            "protocol": "ctap2",
            "transport": "internal",
            "hasResidentKey": True,
            "hasUserVerification": True,
            "isUserVerified": True,
            "automaticPresenceSimulation": True,
        }})
        process = await asyncio.create_subprocess_exec(
            sys.executable, "-B", "-u", str(Path(__file__).with_name("lab.py")), "--timeout", "120",
            stdout=asyncio.subprocess.PIPE,
        )
        try:
            url, code = await asyncio.wait_for(startup(process.stdout), timeout=10)
            if decision == "delayed":
                await page.clock.install()

                async def delay_delivery(route):
                    # The browser clock passes its deadline with the POST in
                    # flight. The verifier still receives the assertion on time.
                    await page.clock.fast_forward(6_000)
                    await route.continue_()

                await page.route(url + "approve", delay_delivery)
            await page.goto(url)
            self.assertTrue(await page.evaluate("window.isSecureContext"))
            await page.locator("#enroll:enabled").wait_for()
            self.assertTrue(await page.locator("#code").text_content() == code, "Comparison code mismatch")
            self.assertEqual(events, [])
            if decision == "deny":
                await page.locator("#deny").click()
                expected_exit, expected_result = 1, b"DENIED"
            else:
                await page.locator("#enroll").click()
                await page.locator("#approve:enabled").wait_for()
                self.assertEqual(events, ["created"])
                self.assertFalse(await page.locator("#approve").evaluate("el => el === document.activeElement"))
                if decision == "delayed":
                    # Near the end of the session, still inside the HTTP timeout.
                    await page.clock.fast_forward(115_000)
                await page.locator("#approve").click()
                await page.locator('[data-state="verified"]').wait_for()
                expected_exit, expected_result = 0, b"VERIFIED"
            stdout, _ = await asyncio.wait_for(process.communicate(), timeout=10)
            self.assertEqual(events, [] if decision == "deny" else ["created", "asserted"])
            self.assertEqual(process.returncode, expected_exit)
            self.assertTrue(expected_result in stdout, "Missing verifier result")
        finally:
            if process.returncode is None:
                process.kill()
                await process.wait()
            await page.close()


if __name__ == "__main__":
    unittest.main()
