// Config lifecycle under the STAGED model: the console EDITS config.json; the
// running set of children changes only on a RESTART.
//  • add → persisted + pending "new", NOT live (no /<mount>/mcp yet);
//  • restart → the persisted enabled mount spawns and is reachable + gated;
//  • remove → persisted, but the child keeps running until restart (pending
//    "removed"); a further restart drops it.
// Proves persistence across a simulated restart via a temp GATE_HOME.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, existsSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { KeyPair } from "@browserid-ng/agent";
import { createGateway } from "../src/gateway.mjs";
import { configPath } from "../src/config.mjs";
import { listenEphemeral, localOrigin } from "./fixtures/ports.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
// Port 0 throughout: OS-assigned free ports (bean wj5t).
const broker = await listenEphemeral();
const BROKER_PORT = broker.address().port;
const BROKER = `http://localhost:${BROKER_PORT}`;
let ORIGIN; // the gateway's bound port, set at start (port 0)
const ALLOWED = "dan@example.com";
const GATEWAY = "gate@example.com";
const GRANTEE = "claude@agents.example.com";
const ADMIN = "admin@example.com";

const GATE_HOME = mkdtempSync(join(tmpdir(), "gate-home-"));
process.env.GATE_HOME = GATE_HOME;

const notesDir = mkdtempSync(join(tmpdir(), "gate-notes-"));
writeFileSync(join(notesDir, "hello.txt"), "staged and gated\n");

const b64uJson = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
const fakeJws = (c) => `${b64uJson({ alg: "EdDSA", typ: "JWT" })}.${b64uJson(c)}.sig`;
const nowS = () => Math.floor(Date.now() / 1000);
const gatewayKp = KeyPair.generate();
const credential = {
  device_key: Buffer.from(gatewayKp.seed).toString("base64url"),
  agent_device_cert: fakeJws({ typ: "browserid-device-cert-v1", iss: new URL(BROKER).host, "public-key": { algorithm: "Ed25519", publicKey: gatewayKp.publicKeyB64 }, holder: "svc.gate1", identities: [GATEWAY], iat: nowS(), exp: nowS() + 8.64e6 }),
  idp: BROKER, identity: GATEWAY,
};

broker.on("request", async (req, res) => {
  const reply = (c, o) => { res.writeHead(c, { "content-type": "application/json" }); res.end(JSON.stringify(o)); };
  let raw = ""; for await (const c of req) raw += c;
  const body = raw ? JSON.parse(raw) : {};
  if (req.url === "/verify") {
    if (body.presentation !== "pres-allowed") return reply(200, { status: "failure", reason: "no" });
    return reply(200, { status: "okay", email: ADMIN, grantee: GRANTEE, holder: "a.1", issuer: "example.com", scopes: ["tool:read_text_file", "tool:list_directory"], status_refs: [] });
  }
  if (req.url === "/status/check") return reply(200, { ok: true, revoked: false });
  reply(404, {});
});

after(() => broker.close());

const child = [process.execPath, join(HERE, "fixtures", "fs-child.mjs"), notesDir];
const newGateway = () => createGateway({ credential, adminEmail: ADMIN, broker: BROKER, ensureFunnel: localOrigin(), statusCacheS: 0, log: () => {} });

async function reachable(slug) {
  // `connection: close` avoids undici reusing a keep-alive socket to a prior
  // gateway instance across our simulated restarts.
  const H = { connection: "close" };
  try {
    const tok = await fetch(`${ORIGIN}/${slug}/token`, {
      method: "POST", headers: { ...H, "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: "pres-allowed" }),
    });
    if (tok.status !== 200) return false;
    const bearer = (await tok.json()).access_token;
    const res = await fetch(`${ORIGIN}/${slug}/mcp`, {
      method: "POST", headers: { ...H, "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${bearer}` },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "list_directory", arguments: {} } }),
    });
    if (res.status !== 200) return false;
    const body = await res.json();
    return /hello\.txt/.test(body?.result?.content?.[0]?.text || "");
  } catch {
    return false; // connection refused / reset ⇒ not reachable
  }
}

test("add is STAGED: persisted + pending, but NOT live until restart", async () => {
  const gw = newGateway();
  ORIGIN = (await gw.start({ port: 0 })).origin;
  try {
    const row = gw.addMount({ name: "Notes", mount: "notes", command: child });
    // Access comes from roles: put the grantor in the built-in Full access
    // role (also a STAGED edit — enforced only after the restart).
    gw.updateRole("full", { members: [ALLOWED] });
    assert.equal(row.running, false);
    assert.equal(row.pending, "new");
    // Persisted to disk…
    assert.ok(existsSync(configPath()), "config.json written");
    assert.match(readFileSync(configPath(), "utf8"), /"mount": "notes"/);
    assert.match(readFileSync(configPath(), "utf8"), /"Full access"/);
    // …but the endpoint is NOT mounted live.
    assert.equal(await reachable("notes"), false, "not reachable before restart");
    const state = gw.listState();
    assert.equal(state.needsRestart, true);
    assert.ok(state.pending.some((c) => c.sign === "+" && c.label === "/notes"), "staged mount add surfaced");
    assert.ok(state.pending.some((c) => c.label === "role full access" && c.desc === "members edited"), "staged role edit surfaced");
  } finally {
    await gw.close();
  }
});

test("restart applies the persisted config: the mount spawns and is gated+reachable", async () => {
  const gw = newGateway(); // fresh instance, same GATE_HOME → loads config.json
  ORIGIN = (await gw.start({ port: 0 })).origin;
  try {
    assert.ok(gw.mounts.has("notes"), "mount spawned at startup from persisted config");
    assert.equal(await reachable("notes"), true, "reachable after restart (Full-access membership enforced)");
    const state = gw.listState();
    assert.equal(state.needsRestart, false, "no pending changes right after a clean restart");
    assert.equal(state.mounts.find((m) => m.mount === "notes").running, true);
    // Tool discovery is cached into the config at startup (grantable while disabled).
    assert.ok(state.mounts.find((m) => m.mount === "notes").tools.includes("list_directory"));
    assert.match(readFileSync(configPath(), "utf8"), /"list_directory"/);
  } finally {
    await gw.close();
  }
});

test("remove is STAGED: dropped from config + pending 'removed', child keeps running until restart", async () => {
  const gw = newGateway();
  ORIGIN = (await gw.start({ port: 0 })).origin;
  try {
    const id = gw.listMounts().mounts.find((m) => m.mount === "notes").id;
    gw.removeMount(id);
    // Persisted removal…
    assert.ok(!/"mount": "notes"/.test(readFileSync(configPath(), "utf8")), "removed from config.json");
    // …but still live this run (staged): reachable + surfaced as pending removal.
    assert.equal(await reachable("notes"), true, "child keeps running until restart");
    const removed = gw.listMounts().mounts.find((m) => m.id === id);
    assert.equal(removed.pending, "removed");
    assert.equal(removed.running, true);
  } finally {
    await gw.close();
  }
});

test("a further restart drops the removed mount entirely", async () => {
  const gw = newGateway();
  ORIGIN = (await gw.start({ port: 0 })).origin;
  try {
    assert.ok(!gw.mounts.has("notes"), "removed mount not spawned");
    assert.equal(await reachable("notes"), false, "404 after the applying restart");
  } finally {
    await gw.close();
  }
});
