// Protocol v2 rehearsal: a real browser signs in at a deployed v2 broker from
// a cross-origin RP, and the broker's hosted verifier checks the result.
//
//   BROKER=https://id.dsp.fyi EMAIL=... PASSWORD=... [CODE=<emailed code>] \
//   [PIN=id.dsp.fyi=209.38.5.64] node scripts/v2-rehearsal/sign-in.mjs
//
// CODE completes a sign-up staged with POST /wsapi/stage_signin_code; leave
// it out for an account that already exists. PIN bypasses local DNS for one
// host. Writes the assertion to OUT (default ./assertion.txt).
import { createServer } from "node:http";
import { writeFileSync } from "node:fs";
import { createRequire } from "node:module";
const require = createRequire(new URL("../../e2e-tests/package.json", import.meta.url));
const { chromium } = require("@playwright/test");

const { BROKER, EMAIL, PASSWORD, CODE, PIN, OUT = "assertion.txt" } = process.env;
if (!BROKER || !EMAIL || !PASSWORD) throw new Error("BROKER, EMAIL and PASSWORD are required");
const args = PIN ? [`--host-resolver-rules=MAP ${PIN.split("=")[0]} ${PIN.split("=")[1]}`] : [];

const rp = createServer((_req, res) => {
  res.writeHead(200, { "content-type": "text/html" });
  res.end(`<!doctype html><button id="signin">Sign in</button>
<script src="${BROKER}/include.js"></script>
<script>
  window.__assertion = null;
  navigator.id.watch({ loggedInUser: null, onlogin: (a) => { window.__assertion = a; }, onlogout() {}, onready() {} });
  document.getElementById("signin").addEventListener("click", () => navigator.id.request());
</script>`);
});
await new Promise((r) => rp.listen(0, "127.0.0.1", r));
const origin = `http://127.0.0.1:${rp.address().port}`;

const browser = await chromium.launch({ args });
try {
  const context = await browser.newContext();
  // Requests are made from a page on the broker's origin, so PIN applies.
  const post = async (ctx, path, data) => {
    const p = await ctx.newPage();
    await p.goto(`${BROKER}/.well-known/browserid`);
    const out = await p.evaluate(async ([path, data]) => {
      const r = await fetch(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(data) });
      return `${r.status} ${(await r.text()).slice(0, 400)}`;
    }, [path, data]);
    await p.close();
    return out;
  };
  if (CODE) console.log("complete sign-up:", await post(context, "/wsapi/complete_signin_code", { email: EMAIL, token: CODE }));
  // The API call above signed this context in; sign-in is tested from a clean one.
  const clean = await browser.newContext();
  const page = await clean.newPage();
  await page.goto(origin);
  await page.waitForFunction(() => typeof navigator.id === "object");
  const popupPromise = clean.waitForEvent("page");
  await page.click("#signin");
  const popup = await popupPromise;
  await popup.waitForSelector("#email-screen.active", { timeout: 20000 });
  await popup.fill("#email", EMAIL);
  await popup.click('#email-form button[type="submit"]');
  // Code first for a plain mailbox; the password is one link away.
  // The dialog embeds the issuer's sign-in page for this step.
  const sf = popup.frameLocator("#signin-frame");
  await sf.locator("html[data-ready] #mcode-form:visible, html[data-ready] #login-form:visible").waitFor({ timeout: 20000 });
  if (await sf.locator("#mcode-password").isVisible()) await sf.locator("#mcode-password").click();
  await sf.locator("#password").fill(PASSWORD);
  await sf.locator("#login-btn").click();
  await page.waitForFunction(() => window.__assertion !== null, undefined, { timeout: 60000 });
  const assertion = await page.evaluate(() => window.__assertion);
  writeFileSync(OUT, assertion);
  console.log("assertion:", assertion.length, "chars,", assertion.split("~").length, "parts; audience", origin);

  console.log("hosted /verify:", await post(clean, "/verify", { presentation: assertion, audience: origin }));
} finally {
  await browser.close();
  rp.close();
}
