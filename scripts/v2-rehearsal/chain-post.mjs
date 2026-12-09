// Protocol v2 rehearsal: provision an agent at a deployed v2 broker (a browser
// approves as the human), then post an object as that agent through an sbo
// daemon on a local chain (sbo docs/local-chain.md) whose genesis names the
// broker and the attester.
//
//   BROKER=https://id.dsp.fyi EMAIL=... PASSWORD=... \
//   DAEMON=http://127.0.0.1:7530 REPO=sbo+raw://local:rehearsal:9530/ \
//   node scripts/v2-rehearsal/chain-post.mjs
//
// Needs ../browserid-pay checked out beside this repo (for the envelope
// builder) and AGENT_PROVISIONING=1 on the broker.
import { createRequire } from "node:module";
import { requestProvision, DeviceAgent } from "../../sdk/agent/index.mjs";
import { buildEnvelope, chainKey } from "../../../browserid-pay/sdk/agreements/src/envelope.mjs";
const require = createRequire(new URL("../../e2e-tests/package.json", import.meta.url));
const { chromium } = require("@playwright/test");
const { BROKER, EMAIL, PASSWORD, DAEMON, REPO } = process.env;

const pending = await requestProvision(BROKER, {
  handle: "rehearsal", label: "Rehearsal poster", message: "Local chain rehearsal.",
  grantor: EMAIL, grants: [{ audience: REPO, scopes: ["action:post", "path:/agreements/**"] }],
});
const browser = await chromium.launch();
try {
  const page = await (await browser.newContext()).newPage();
  await page.goto(`${BROKER}/account`);
  // /account signs in through the dialog, which embeds the sign-in page.
  await page.fill("#si-email", EMAIL); await page.click("#si-btn");
  const sf = page.frameLocator("#signin-frame");
  await sf.locator("html[data-ready] #mcode-form:visible, html[data-ready] #login-form:visible").waitFor({ timeout: 20000 });
  if (await sf.locator("#mcode-password").isVisible()) await sf.locator("#mcode-password").click();
  await sf.locator("#password").fill(PASSWORD); await sf.locator("#login-btn").click();
  await page.waitForSelector("#app", { state: "visible", timeout: 20000 });
  await page.goto(pending.verificationUriComplete);
  await page.click("#pv-match");
  await page.waitForSelector("#pv-name"); await page.click("#pv-approve");
  await page.click("#pv-toperm", { timeout: 30000 });
  await page.waitForFunction(() => document.querySelector("#provision")?.textContent.includes("wants permission"));
  console.log("permission screen:", (await page.locator("#provision").innerText()).replace(/\s+/g, " ").slice(0, 300));
  await page.click("#pv-approve");
  const { credential, grants, grantsDenied } = await pending.wait();
  console.log("agent identity:", credential.identity, "grants:", grants.length, "denied:", JSON.stringify(grantsDenied ?? null));
  const agent = new DeviceAgent(credential);
  for (const g of grants) agent.addGrant(g.grant);
  const { presentation, accessKey } = await agent.assertionWithAccessKey(REPO);
  console.log("presentation:", presentation.length, "chars; access key", accessKey.publicKey.split(":")[0]);
  const id = `rehearsal-${Date.now()}`;
  const { wire } = buildEnvelope({
    action: "post", path: `/agreements/${id}/`, id: "note", schema: "note.v1", owner: credential.identity,
    payload: Buffer.from(JSON.stringify({ text: "posted on a local chain" })),
    authCert: presentation, publicKeyHex: chainKey(accessKey.publicKey), sign: (b) => accessKey.signRaw(b),
  });
  const r = await fetch(`${DAEMON}/v1/submit?repo=${encodeURIComponent(REPO)}`, { method: "POST", body: wire });
  console.log("submit:", r.status, (await r.text()).slice(0, 300));
  for (let i = 0; i < 30; i++) {
    const g = await fetch(`${DAEMON}/v1/object?${new URLSearchParams({ path: `/agreements/${id}/`, id: "note", repo: REPO })}`);
    if (g.ok) { console.log("on chain:", (await g.text()).slice(0, 400)); break; }
    await new Promise((s) => setTimeout(s, 1000));
    if (i === 29) console.log("not on chain after 30s");
  }
} finally { await browser.close(); }
