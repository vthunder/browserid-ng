// Protocol v2 rehearsal: a real browser signs in to a deployed mingo web app
// through a v2 broker, and posts.
//
//   APP=https://mingo-staging.dsp.fyi BROKER=https://id-staging.dsp.fyi \
//   DAEMON=https://da-staging.dsp.fyi AUDIENCE=sbo+raw://local:mingo-staging:9532/ \
//   EMAIL=... PASSWORD=... | CODE_CMD='<prints the mailed code>' \
//   [SHOTS=<dir>] [STOP=<step>] node scripts/v2-rehearsal/mingo-post.mjs
//
// The web app has production addresses built in, so the script rewrites the
// broker script address in the page and sets window.MINGO_CONFIG.
import { createRequire } from "node:module";
import { execSync } from "node:child_process";
const require = createRequire(new URL("../../e2e-tests/package.json", import.meta.url));
const { chromium } = require("@playwright/test");

const { APP, BROKER, DAEMON, AUDIENCE, EMAIL, PASSWORD, CODE_CMD, SHOTS, STOP, MODE = "email", HANDLE } = process.env;
for (const [k, v] of Object.entries({ APP, BROKER, DAEMON, AUDIENCE, EMAIL })) if (!v) throw new Error(`${k} is required`);
if (!PASSWORD && !CODE_CMD) throw new Error("PASSWORD or CODE_CMD is required");
const domain = new URL(APP).host;
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);

const browser = await chromium.launch();
const context = await browser.newContext();
let n = 0;
const shot = async (p, name) => { if (SHOTS) await p.screenshot({ path: `${SHOTS}/${String(++n).padStart(2, "0")}-${name}.png` }).catch(() => {}); };
try {
  await context.route(`${APP}/`, async (route) => {
    const res = await route.fetch();
    const body = (await res.text()).replace("https://browserid.me/include.js", `${BROKER}/include.js`);
    await route.fulfill({ response: res, body });
  });
  await context.addInitScript((cfg) => { if (location.origin === cfg.app) window.MINGO_CONFIG = cfg.mingo; },
    { app: APP, mingo: { daemon: DAEMON, broker: BROKER, domain, dbAudience: AUDIENCE } });
  context.on("page", (p) => {
    log("window:", p.url().slice(0, 100));
    p.on("framenavigated", (f) => { if (f === p.mainFrame()) log("  nav:", f.url().slice(0, 110)); });
  });
  const page = await context.newPage();
  page.on("console", (m) => { if (["error", "warning"].includes(m.type())) log("console:", m.text().slice(0, 200)); });
  page.on("pageerror", (e) => log("pageerror:", String(e).slice(0, 200)));
  context.on("response", async (r) => { if (r.status() >= 400) log("HTTP", r.status(), r.request().method(), r.url().slice(0, 110), (await r.text().catch(() => "")).slice(0, 160)); });
  await page.goto(APP);
  await page.waitForSelector("#signin", { timeout: 30000 });
  await page.waitForFunction(() => typeof navigator.id === "object");
  log("communities:", await page.locator("#community-list li").allInnerTexts());
  await shot(page, "loaded");
  if (STOP === "loaded") process.exit(0);

  // The broker's sign-in dialog.
  const dialog = async (trigger) => {
    const popupPromise = context.waitForEvent("page", { timeout: 20000 });
    await trigger();
    const popup = await popupPromise;
    await popup.waitForLoadState("domcontentloaded");
    return popup;
  };
  const popup = await dialog(() => page.click("#signin"));
  await popup.waitForSelector("#email-screen.active", { timeout: 20000 });
  const readCode = () => execSync(CODE_CMD, { env: { ...process.env, EMAIL }, encoding: "utf8" }).trim();
  const codeBefore = CODE_CMD ? readCode() : "";
  await popup.fill("#email", EMAIL);
  await popup.click('#email-form button[type="submit"]');
  // Code first for a plain mailbox; the password is one link away.
  // The dialog embeds the issuer's sign-in page for this step.
  const sf = popup.frameLocator("#signin-frame");
  await sf.locator("html[data-ready] #mcode-form:visible, html[data-ready] #login-form:visible").waitFor({ timeout: 20000 });
  if (CODE_CMD) {
    // A new user: the mailed code is all it takes. CODE_CMD prints the code
    // (staging prints it to the app log as well as mailing it:
    // EMAIL_ALSO_LOG_CODES_ON; read it with `dokku logs id-staging`).
    await sf.locator("html[data-ready] #mcode-form").waitFor({ timeout: 20000 });
    // The log still holds older codes; the mail goes out first, so the new
    // one can take a few seconds. Wait for a code that is not the old one.
    let code = "";
    for (let i = 0; i < 30 && !(/^\d{6}$/.test(code) && code !== codeBefore); i++) {
      await popup.waitForTimeout(2000);
      code = readCode();
    }
    if (!/^\d{6}$/.test(code) || code === codeBefore) throw new Error("CODE_CMD printed no new 6-digit code within 60s");
    await sf.locator("#mcode").fill(code);
    await sf.locator("#mcode-btn").click();
    // An account that already has a password must add this browser. With
    // PASSWORD, by that password; without, by resetting it under the mailbox
    // proof the code just gave (a one-address account: applied at once).
    const next = await Promise.race([
      sf.locator("#add").waitFor({ timeout: 30000 }).then(() => "add"),
      popup.waitForEvent("close", { timeout: 30000 }).then(() => "done"),
    ]).catch(() => "unknown");
    if (next === "add") {
      log("dialog: this account has a password; adding this browser");
      await sf.locator("#add-password").click();
      if (PASSWORD) {
        await sf.locator("#password").fill(PASSWORD);
        await sf.locator("#login-btn").click();
      } else {
        const fresh = `staging-${Date.now()}-pw`;
        await sf.locator("#login-forgot").click();
        await sf.locator("#newpass").fill(fresh);
        await sf.locator("#newpass2").fill(fresh);
        await sf.locator("#newpass-btn").click();
      }
    }
  } else {
    if (await sf.locator("#mcode-password").isVisible()) await sf.locator("#mcode-password").click();
    await sf.locator("#password").fill(PASSWORD);
    await sf.locator("#login-btn").click();
  }
  await Promise.race([popup.waitForEvent("close", { timeout: 60000 }), page.waitForSelector(".modal-overlay, #user-btn", { timeout: 60000 })]).catch(() => {});
  if (!popup.isClosed()) { await shot(popup, "dialog-after-password"); log("dialog still open:", await popup.locator(".active").first().getAttribute("id").catch(() => "?")); }
  await page.waitForSelector(".modal-overlay, #user-btn", { timeout: 60000 });
  await shot(page, "after-sign-in");
  log("after sign-in:", (await page.locator(".modal-overlay .h2").allInnerTexts()).join(" | ") || "signed in",
      "| toast:", await page.locator("#toast").innerText().catch(() => ""));
  if (STOP === "signin") process.exit(0);

  // New account here: appear under the email, or claim a handle.
  if (await page.locator(".modal-overlay #h-ok").count()) {
    if (MODE === "handle") {
      await page.check('input[name="idmode"][value="handle"]');
      await page.fill("#h-input", HANDLE);
    }
    await page.click("#h-ok");
  }
  await page.waitForSelector("#user-btn", { timeout: 60000 });
  log("signed in as:", await page.evaluate(() => localStorage.getItem("mingo_email")));
  await shot(page, "signed-in");

  // What the broker's registry now says about this browser's account, read
  // with the browser's own login key: each address and what it rides on.
  {
    const rp = await context.newPage();
    await rp.goto(`${BROKER}/common/js/keystore.js`);
    await rp.addScriptTag({ url: "/common/js/keystore.js" });
    await rp.addScriptTag({ url: "/common/js/registry-session.js" });
    const roster = await rp.evaluate(() => window.Registry.openStored(true)).catch((e) => `error: ${e}`);
    log("roster:", JSON.stringify(roster));
    // One browser is one device: every address's certs sit under one holder.
    const holders = await rp.evaluate(() => window.Registry.callStored("GET", "/api/v1/holders")).catch((e) => `error: ${e}`);
    log("holders:", JSON.stringify((holders && holders.namespaces || []).map((n) => ({ name: n.name, holders: (n.holders || []).length }))),
        "outside any namespace:", (holders && holders.holders_without_namespace || []).length);
    await rp.close();
  }
  if (STOP === "handle") process.exit(0);

  await page.goto(`${APP}/#/c/cooks`);
  await page.waitForSelector("#join, #newpost", { timeout: 30000 }).catch(async () => {
    await shot(page, "community-not-shown");
    log("community page not shown; reloading. page text:", (await page.locator("body").innerText()).replace(/\s+/g, " ").slice(0, 200));
    await page.reload();
    await page.waitForSelector("#join, #newpost", { timeout: 60000 });
  });
  await shot(page, "community");
  const buttons = async (p) => (await p.locator("button:visible, a.primary:visible, input[type=submit]:visible").allInnerTexts()).join(" | ");
  if (await page.locator("#join").count()) {
    await page.click("#join");
    await page.waitForSelector("#pe-go, .modal-overlay", { timeout: 20000 });
    await shot(page, "join-clicked");
    log("after join click:", (await page.locator(".modal-overlay .h2").allInnerTexts()).join(" | "));
    if (await page.locator("#pe-go").count()) {
      await page.waitForFunction(() => document.querySelector("#pe-go")?.getAttribute("aria-disabled") !== "true", undefined, { timeout: 30000 });
      log("consent link:", (await page.locator("#pe-go").getAttribute("href") || "").slice(0, 120));
      const consent = await dialog(() => page.click("#pe-go"));
      // The consent screen is embedded in the dialog; find its frame.
      let approve = null;
      for (let i = 0; i < 60 && !approve; i++) {
        for (const f of consent.frames()) {
          if (await f.locator("#pv-approve, button.approve").count().catch(() => 0)) approve = f.locator("#pv-approve, button.approve").first();
        }
        if (!approve) await consent.waitForTimeout(500);
      }
      if (!approve) for (const f of consent.frames()) log("frame", f.url().slice(0, 90), "|", await f.locator("button").evaluateAll((bs) => bs.map((b) => `${b.className}#${b.id}:${b.innerText.trim().slice(0, 30)}:${b.disabled}`).join(" ; ")).catch(() => "?"));
      if (!approve) { await shot(consent, "consent-missing"); throw new Error("no approve button in the consent dialog"); }
      await shot(consent, "consent");
      log("consent:", (await approve.innerText()).trim());
      await approve.scrollIntoViewIfNeeded();
      await consent.waitForFunction(() => true, undefined, { timeout: 1000 }).catch(() => {});
      for (let i = 0; i < 40 && await approve.isDisabled().catch(() => false); i++) await consent.waitForTimeout(500);
      await approve.click();
      await Promise.race([consent.waitForEvent("close", { timeout: 60000 }), page.waitForSelector("#pe-go", { state: "detached", timeout: 60000 })]).catch(() => {});
      if (!consent.isClosed()) await shot(consent, "consent-after-approve");
    }
    await page.waitForSelector(".modal-overlay", { state: "detached", timeout: 60000 }).catch(() => {});
    await shot(page, "after-consent");
    log("poster:", await page.evaluate(async () => (await fetch("/poster/status", { credentials: "include" })).text()).catch((e) => String(e)));
    // Joining may need the click again once writing is allowed.
    await page.waitForTimeout(1500);
    if (await page.locator("#join:not([disabled])").count()) await page.click("#join");
    await page.waitForSelector("#newpost", { timeout: 90000 });
    log("joined c/cooks");
  }
  if (STOP === "consent") process.exit(0);

  log("poster status:", await page.evaluate(async () => (await fetch("/poster/status", { credentials: "include" })).text()).catch((e) => String(e)));
  const text = `v2 rehearsal post ${new Date().toISOString()}`;
  await page.click("#newpost");
  await page.fill("#post-body", text);
  page.on("response", (r) => { if (r.request().method() === "POST") log("POST", r.status(), r.url().slice(0, 90)); });
  await page.click("#post-submit");
  page.locator("#toast").innerText({ timeout: 15000 }).then((t) => log("toast:", t), () => {});
  await page.waitForFunction((t) => document.querySelector("#posts")?.innerText.includes(t), text, { timeout: 90000 });
  await shot(page, "posted");
  log("post visible in the feed:", text);
  // Confirmed on chain: the pending marker clears.
  await page.waitForFunction((t) => {
    const row = [...document.querySelectorAll("#posts > *")].find((r) => r.innerText.includes(t));
    return row && !/pending/i.test(row.innerText);
  }, text, { timeout: 120000 }).then(() => log("post confirmed"), () => log("post still pending after 120s"));
  await shot(page, "confirmed");
} finally {
  await browser.close();
}
