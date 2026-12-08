// Wallet state at rest, encrypted under the OS keychain: Electron's
// safeStorage derives its encryption key from the login keychain on macOS
// (Keychain-gated custody — the ciphertext on disk is useless without the
// user's login session). Replaces the prototype's plaintext 0600 JSON.
//
// Where safeStorage is unavailable (some Linux dev setups), we fall back to
// plaintext-with-0600 and say so loudly — never silently.
const fs = require('fs/promises');
const path = require('path');

let encFile = null;
let plainFile = null;
let encrypted = false;
let data = {};

const EMPTY = {
  pairToken: null,
  pairOrigin: null, // browser origin the token was issued to (null = native caller)
  identity: null,
  domain: null,     // access-request `domain` claim = the issuer
  mintUrl: null,
  holder: null,
  holderPrefix: null,
  deviceKey: null,
  deviceCert: null,
  configKey: null,
  configCert: null,
  warrants: {},     // audience -> signed login-warrant JWS
  warrantRefs: {},  // audience -> { uri, idx } (allocated status refs)
  signingGrants: {}, // requesting origin -> audience -> self-grant JWS (request kind 'warrant')
  bootstrappedAt: null,
};

// A pair stored by a build that kept the RSA JWK without its typed public
// key (protocol v2 until 2026-12-08): every registry proof then named the
// wrong key and the wallet never attached. The key is recoverable from the
// modulus.
function healKeys() {
  let changed = false;
  for (const name of ['deviceKey', 'configKey']) {
    const k = data[name];
    if (k && k.kty === 'RSA' && k.n && !k.x) {
      data[name] = { ...k, x: `${require('./crypto').ALGORITHM}:${k.n}` };
      changed = true;
    }
  }
  return changed;
}

async function init(userDataDir) {
  const { safeStorage } = require('electron');
  encFile = path.join(userDataDir, 'wallet-store.enc');
  plainFile = path.join(userDataDir, 'wallet-store.json');
  encrypted = safeStorage.isEncryptionAvailable();
  if (!encrypted) {
    console.warn('[wallet] OS keychain encryption UNAVAILABLE — falling back to plaintext 0600 store');
  }
  data = { ...EMPTY };
  try {
    const blob = await fs.readFile(encFile);
    data = { ...data, ...JSON.parse(safeStorage.decryptString(blob)) };
    if (healKeys()) await save();
    return;
  } catch { /* no encrypted store yet */ }
  try {
    // A plaintext store from a keychain-less run (or to upgrade): read it,
    // and if encryption is available now, re-save encrypted + remove it.
    data = { ...data, ...JSON.parse(await fs.readFile(plainFile, 'utf8')) };
    if (healKeys()) await save();
    if (encrypted) {
      await save();
      await fs.unlink(plainFile).catch(() => {});
    }
  } catch { /* first run */ }
}

async function save() {
  if (encrypted) {
    const { safeStorage } = require('electron');
    await fs.writeFile(encFile, safeStorage.encryptString(JSON.stringify(data)), { mode: 0o600 });
  } else {
    await fs.writeFile(plainFile, JSON.stringify(data, null, 2), { mode: 0o600 });
  }
}

module.exports = {
  init,
  state: () => data,
  encryptedAtRest: () => encrypted,
  set: async (patch) => { Object.assign(data, patch); await save(); },
  reset: async () => { data = { ...EMPTY }; await save(); },
};
