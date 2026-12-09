// Fallback-IdP device-authorization page (beans d0xb / 2jfh).
//
// The broker's own ceremony page for identities it vouches for
// (fallback-idp-api-v1 §3): a wallet opens this page with a URL fragment
//   #email=…&device_pubkey=…&config_pubkey=…&return_origin=…[&return_url=…]
// (never query — the fragment stays out of server logs), the user
// authenticates FIRST-PARTY with their broker password (or confirms with a
// click on a live session — never silently, bean mxcn), and the page issues
// the pair through the session-authed /device/issue core — the same
// chokepoint (authorize_mint) and wildcard rule as every broker issuance.
// Delivery follows the standard return contract:
//   return_url#device_cert=…&config_cert=…      success
//   return_url#device_error=…                   refusal
// with the postMessage lane (targetOrigin = return_origin) as the fallback
// when no return_url is given.
(function () {
  "use strict";

  var $ = function (id) { return document.getElementById(id); };

  // --- Parse + validate the fragment ---------------------------------------
  var params = new URLSearchParams((location.hash || "").replace(/^#/, ""));
  var email = (params.get("email") || "").trim().toLowerCase();
  var devicePubkey = params.get("device_pubkey") || "";
  var configPubkey = params.get("config_pubkey") || "";
  var returnUrl = params.get("return_url") || "";
  var returnOriginRaw = params.get("return_origin") || "";
  // A holder this issuer assigned the wallet before (§3.1): reused when it
  // is still on the account, else a fresh one is assigned.
  var walletHolder = params.get("holder") || "";
  // Embedded by this origin's own web wallet, the login dialog (bean wmcl;
  // the response headers allow no other framer). Results go to the parent
  // by postMessage; the frame is never navigated away.
  var embedded = window.parent !== window;
  if (embedded) document.documentElement.classList.add("embedded");
  // Only from the embedding dialog (same origin; ignored otherwise):
  //   hop=redirect          its window can only navigate, not open others
  //   handle_attestation=…  back from Bluesky by navigation: redeem this
  //   bridge_error=…        back from Google by navigation, refused
  var hopRedirect = embedded && params.get("hop") === "redirect";
  var resumeAttestation = embedded ? (params.get("handle_attestation") || "") : "";
  var resumeBridgeError = embedded ? (params.get("bridge_error") || "") : "";
  //   bridge=1              go to the provider even if the session could issue
  //   resumed=1             back from Google by navigation, attached
  //   add=1                 add this address to the account signed in here
  var adding = embedded && params.get("add") === "1";
  var forceBridge = embedded && (params.get("bridge") === "1" || adding);
  var resumed = embedded && params.get("resumed") === "1";
  // Accepted return origins (fallback-idp-api-v1 §3.1): loopback and
  // custom-scheme origins always (only code on the user's machine can
  // receive them); http(s) only if the issuer lists it in `wallet-origins`
  // (own origin included). The issuance endpoint enforces the same rule —
  // this check exists so a refused wallet fails BEFORE the user signs in.
  var returnOrigin = null;      // normalized origin string
  var returnIsWeb = false;      // http(s): needs the issuer's list
  (function () {
    var m = /^([A-Za-z][A-Za-z0-9+.-]*):\/\/([^\/?#]+)$/.exec(returnOriginRaw.trim());
    if (!m) return;
    var scheme = m[1].toLowerCase(), rest = m[2];
    if (scheme !== "http" && scheme !== "https") {
      returnOrigin = scheme + "://" + rest;  // custom scheme: return_url lane only
      return;
    }
    if (rest.indexOf("@") !== -1) return;
    try {
      var u = new URL(scheme + "://" + rest);
      returnOrigin = u.origin;
      var h = u.hostname.toLowerCase();
      returnIsWeb = !(h === "127.0.0.1" || h === "[::1]" || h === "localhost");
    } catch (e) { returnOrigin = null; }
  })();
  function sameOrigin(url) {
    if (!returnOrigin) return false;
    var m = /^([A-Za-z][A-Za-z0-9+.-]*):\/\/([^\/?#]+)/.exec(url);
    if (!m) return false;
    var scheme = m[1].toLowerCase();
    if (scheme !== "http" && scheme !== "https") return (scheme + "://" + m[2]) === returnOrigin;
    try { return new URL(url).origin === returnOrigin; } catch (e) { return false; }
  }
  // Resolves true when a web return origin is on the issuer's list.
  function originAccepted() {
    if (!returnOrigin) return Promise.resolve(false);
    if (!returnIsWeb) return Promise.resolve(true);
    if (returnOrigin === window.location.origin) return Promise.resolve(true);
    return fetch("/.well-known/browserid", { headers: { accept: "application/json" } })
      .then(function (r) { return r.json(); })
      .then(function (doc) {
        var list = (doc && doc["wallet-origins"]) || [];
        return list.some(function (o) {
          return String(o).replace(/\/+$/, "").toLowerCase() === returnOrigin.toLowerCase();
        });
      }).catch(function () { return false; });
  }
  // The certs certify the fragment's pubkeys, so the return_url delivery
  // lane must never navigate to a foreign origin: honor return_url only
  // when it is same-origin with the validated return_origin (bean 9it0).
  if (returnUrl && !sameOrigin(returnUrl)) returnUrl = "";
  if (embedded) returnUrl = "";
  // Drop the fragment from the address bar (defense in depth).
  try { history.replaceState(null, "", location.pathname + location.search); } catch (e) {}

  function post(type, extra) {
    // postMessage needs an http(s) target; a custom-scheme wallet only has
    // the return_url lane.
    if (!returnOrigin || !/^https?:/.test(returnOrigin)) return;
    // The embedding dialog is this origin and nothing else.
    var target = embedded
      ? (returnOrigin === window.location.origin ? window.parent : null)
      : window.opener;
    if (!target) return;
    var msg = { type: type };
    if (extra) for (var k in extra) msg[k] = extra[k];
    target.postMessage(msg, returnOrigin);
  }

  function fail(reason) {
    if (returnUrl) {
      try {
        var sep = returnUrl.indexOf("#") === -1 ? "#" : "&";
        location.replace(returnUrl + sep + "device_error=" + encodeURIComponent(reason) +
          "&device_pubkey=" + encodeURIComponent(devicePubkey));
        return;
      } catch (e) {}
    }
    post("browserid:device_error", { reason: reason, device_pubkey: devicePubkey });
  }

  function deliver(certs) {
    var loginPart = certs.login ? "&login=" + encodeURIComponent(certs.login) : "";
    if (returnUrl) {
      try {
        var sep = returnUrl.indexOf("#") === -1 ? "#" : "&";
        location.replace(returnUrl + sep +
          "device_cert=" + encodeURIComponent(certs.device_cert) +
          "&config_cert=" + encodeURIComponent(certs.config_cert) + loginPart);
        return;
      } catch (e) {}
    }
    post("browserid:device_certs", {
      device_cert: certs.device_cert,
      config_cert: certs.config_cert,
      login: certs.login || null,
    });
    setTimeout(function () { window.close(); }, 100);
  }

  function api(path, body) {
    var opts = { credentials: "same-origin", headers: { accept: "application/json" } };
    if (body) {
      opts.method = "POST";
      opts.headers["content-type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    return fetch(path, opts).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) {
        return { ok: r.ok, status: r.status, body: j };
      });
    });
  }

  // --- Screens --------------------------------------------------------------
  function show(id) {
    // The first step is on screen (and the stylesheet, which scripts wait
    // for, is in): what drives this page waits for this, not for markup.
    document.documentElement.setAttribute("data-ready", "1");
    ["confirm-form", "login-form", "verify-form", "bridge-form", "mcode-form", "add", "notmine", "newpass-form", "scode-form", "fatal"].forEach(function (s) {
      $(s).classList.toggle("hidden", s !== id);
    });
  }

  // A refusal the user can actually READ: show the message and only return
  // the device_error to the wallet when they dismiss it (the old
  // navigate-immediately behavior reduced every refusal to a red flash).
  var fatalReason = null;
  function fatal(msg, reason) {
    $("fatal-msg").textContent = msg;
    fatalReason = reason || null;
    show("fatal");
  }

  function showLogin(err) {
    dropApproval();
    $("title").textContent = "Sign in";
    $("subtitle").textContent = email;
    // A plain mailbox has two more ways on from here: a mailed code, or,
    // once that code is entered, a reset that reuses it.
    $("login-code").classList.toggle("hidden", !(mailbox.plain && !mailbox.proven));
    $("login-forgot").classList.toggle("hidden", !(mailbox.plain || mailbox.proven));
    $("login-btn").disabled = false;
    show("login-form");
    $("login-err").textContent = err || "";
    $("password").focus();
  }

  function showConfirm() {
    $("title").textContent = "Authorize this device?";
    $("subtitle").textContent = "A device is asking to sign in as " + email + ".";
    show("confirm-form");
  }

  // --- Issuance over the session core ---------------------------------------
  // /device/issue enforces ownership + the mint chokepoint server-side. The
  // device is the WALLET that opened this page, never this browser session
  // (fallback-idp-api-v1 §3.2): its holder is the one the wallet names from
  // an earlier issuance, or a fresh one the issuer assigns.
  function issueCerts() {
    return api("/wsapi/session_context").then(function (ctx) {
      if (!ctx.body.authenticated || !ctx.body.csrf_token) {
        var e = new Error("not signed in");
        e.step_up = true;
        throw e;
      }
      var body = {
        csrf: ctx.body.csrf_token,
        email: email,
        device_pubkey: devicePubkey,
        config_pubkey: configPubkey,
        return_origin: returnOriginRaw,
        // Co-located issuer + registry (fallback-idp-api-v1 §3.3): when what
        // this session proved meets the account's add-a-device rule, a
        // registry login token rides along and the wallet needs no second
        // ceremony. The wallet uses it only if its registry is this origin.
        want_login: true,
      };
      if (!walletHolder) return api("/device/issue", body);
      var withHolder = {};
      for (var k in body) withHolder[k] = body[k];
      withHolder.holder = walletHolder;
      return api("/device/issue", withHolder).then(function (res) {
        // Not this account's holder (the wallet last signed in to another
        // account here): a fresh one, as for a wallet that named none.
        if (!res.ok && /holder is not in this account/i.test(String(res.body.reason || ""))) {
          return api("/device/issue", body);
        }
        return res;
      });
    }).then(function (res) {
      if (res && res.ok && res.body.device_cert) return res.body;
      var reason = (res && res.body && res.body.reason) || "issuance failed";
      var err = new Error(reason);
      // 401 = the chokepoint wants the account password (step-up); a stale
      // SMTP verification (uboq) re-runs the mailbox ceremony; anything
      // else is a policy refusal the wallet should hear about.
      err.step_up = res && res.status === 401;
      err.reverify = res && res.status === 403 && /verification expired/i.test(reason);
      throw err;
    });
  }

  function issueAndDeliver() {
    return issueCerts().then(deliver).catch(function (e) {
      if (e.step_up) { showLogin(""); return; }
      if (e.reverify) { startReverify(); return; }
      // A bridge-verified identity refused for want of a live bridge proof:
      // run the bridge hop rather than giving up (defensive — the proof
      // route below normally catches this before issuance is attempted).
      if (bridge.claim && /bridge proof/i.test(String(e.message || ""))) {
        showBridge("");
        return;
      }
      // Refused at the chokepoint (wrong account, primary identity, …):
      // show the reason; the device_error returns when the user dismisses.
      fatal(String(e.message || e), "policy_refused");
    });
  }

  // --- Bridge-verified identities (Google / Bluesky) ------------------------
  // The mint bar for these is a LIVE bridge proof (fallback-idp-api-v1
  // §3.2: "bridge proof" is this page's own UX obligation) — a password
  // session is deliberately not enough. The proof runs in a popup at the
  // bridge, exactly as the login dialog does it; the button click is also
  // the consent gesture, so no separate confirm screen.
  var bridge = { proof: null, claim: null };
  // Set when a password confirm must be followed by something other than
  // direct issuance (the bridge attach leg, kts0).
  var afterLogin = null;

  function providerName() {
    return bridge.proof === "atproto" ? "Bluesky" : "Google";
  }

  function showBridge(err) {
    $("title").textContent = "Authorize this device?";
    $("subtitle").textContent = "A device is asking to sign in as " + email +
      ". Continue with " + providerName() + " to approve it.";
    $("bridge-btn").textContent = "Continue with " + providerName();
    $("bridge-btn").disabled = false;
    show("bridge-form");
    if (err) $("bridge-err").textContent = err;
  }

  function normalizeGoogleEmail(e) {
    var lower = String(e || "").toLowerCase();
    var at = lower.lastIndexOf("@");
    if (at < 0) return lower;
    var local = lower.slice(0, at);
    var domain = lower.slice(at + 1);
    if (domain === "gmail.com" || domain === "googlemail.com") {
      local = local.split("+")[0].replace(/\./g, "");
    }
    return local + "@" + domain;
  }

  // The provider's window. This page opens it when it has a click of its
  // own to open it with. Started without one (embedded, `relay`), the
  // dialog opens it instead: its window still holds the click that chose
  // the address, this frame was loaded after it. The dialog relays what
  // the window posts to its opener and says when it closes. Resolves with
  // a small handle, or null when the browser blocked the window.
  var hopSeq = 0;
  function openHop(url, name, relay) {
    if (!relay) {
      var w = window.open(url, name, "width=600,height=700");
      if (!w) return Promise.resolve(null);
      return Promise.resolve({
        onMessage: function (fn) {
          var h = function (ev) { if (ev.source === w) fn(ev.origin, ev.data || {}); };
          window.addEventListener("message", h);
          return function () { window.removeEventListener("message", h); };
        },
        onClosed: function (fn) {
          var t = setInterval(function () { if (w.closed) { clearInterval(t); fn(); } }, 500);
          return function () { clearInterval(t); };
        },
        close: function () { try { w.close(); } catch (e) {} },
      });
    }
    var id = "hop" + (++hopSeq);
    var here = window.location.origin;
    return new Promise(function (resolve) {
      var msgFns = [], closedFns = [];
      function onParent(ev) {
        if (ev.origin !== here || ev.source !== window.parent) return;
        var d = ev.data || {};
        if (d.id !== id) return;
        if (d.type === "browserid:opened") {
          if (!d.ok) { window.removeEventListener("message", onParent); return resolve(null); }
          resolve({
            onMessage: function (fn) { msgFns.push(fn); return function () { msgFns = msgFns.filter(function (f) { return f !== fn; }); }; },
            onClosed: function (fn) { closedFns.push(fn); return function () { closedFns = closedFns.filter(function (f) { return f !== fn; }); }; },
            close: function () {
              window.removeEventListener("message", onParent);
              window.parent.postMessage({ type: "browserid:close", id: id }, here);
            },
          });
        } else if (d.type === "browserid:relay") {
          msgFns.slice().forEach(function (fn) { fn(d.origin, d.data || {}); });
        } else if (d.type === "browserid:window_closed") {
          closedFns.slice().forEach(function (fn) { fn(); });
        }
      }
      window.addEventListener("message", onParent);
      window.parent.postMessage({ type: "browserid:open", id: id, url: url, name: name }, here);
    });
  }
  function blocked() {
    var e = new Error("The sign-in window was blocked.");
    e.blocked = true;
    return e;
  }

  // Google: a window to /oidc/claim (302 → Google). COOP severs the window
  // handle, so the result arrives on the same-origin BroadcastChannel from
  // the broker's resume page. Resolves with the address the broker attached
  // (its own normal form of the one asked for).
  function oidcPopup(relay) {
    return openHop(bridge.claim + "?email=" + encodeURIComponent(email), "browserid_oidc_claim", relay).then(function (win) {
      if (!win) throw blocked();
      return new Promise(function (resolve, reject) {
        var chan;
        try { chan = new BroadcastChannel("browserid:oidc_claim_resume"); }
        catch (e) { win.close(); return reject(new Error("This browser cannot complete the sign-in.")); }
        var settled = false;
        var tid = setTimeout(function () { win.close(); finish(new Error("Timed out waiting for " + providerName() + " sign-in")); }, 3 * 60 * 1000);
        function finish(err, attached) {
          if (settled) return;
          settled = true;
          clearTimeout(tid);
          try { chan.close(); } catch (e) {}
          if (err) reject(err); else resolve(attached);
        }
        chan.onmessage = function (ev) {
          var m = ev.data || {};
          if (m.type !== "browserid:oidc_claim_result") return;
          var anonymousError = !m.ok && !m.email;
          if (!anonymousError && normalizeGoogleEmail(m.email) !== normalizeGoogleEmail(email)) return;
          try { chan.postMessage({ type: "browserid:oidc_claim_ack", nonce: m.nonce }); } catch (e) {}
          if (m.ok) finish(null, m.email);
          else finish(new Error(m.reason || providerName() + " sign-in failed"));
        };
      });
    });
  }

  // Bluesky: a window to the bridge's claim page (fragment contract). The
  // attestation comes back posted to the opener, or, once the OAuth hop has
  // severed the opener, on the same-origin channel from the resume page.
  function atprotoPopup(relay) {
    var claimOrigin;
    try { claimOrigin = new URL(bridge.claim).origin; }
    catch (e) { return Promise.reject(new Error("The verification service is unavailable.")); }
    var url = bridge.claim +
      "#email=" + encodeURIComponent(email) +
      "&return_origin=" + encodeURIComponent(window.location.origin);
    return openHop(url, "browserid_handle_claim", relay).then(function (win) {
      if (!win) throw blocked();
      return new Promise(function (resolve, reject) {
        var settled = false, expectingHandoff = false, chan = null;
        var tid = setTimeout(function () { win.close(); finish(new Error("Timed out waiting for Bluesky verification")); }, 3 * 60 * 1000);
        var offMsg = win.onMessage(function (origin, d) {
          if (origin !== claimOrigin) return;
          if (d.email && String(d.email).toLowerCase() !== email) return;
          if (d.type === "browserid:handle_claim_pending") { expectingHandoff = true; return; }
          if (d.type === "browserid:handle_attestation") finish(null, d.attestation);
          else if (d.type === "browserid:handle_error") finish(new Error(d.reason || "handle verification failed"));
        });
        // A closed window is the person cancelling, unless the claim page
        // said it was leaving for the OAuth hop.
        var offClosed = win.onClosed(function () {
          if (!expectingHandoff) finish(new Error("The verification window was closed"));
        });
        try {
          chan = new BroadcastChannel("browserid:handle_claim_resume");
          chan.onmessage = function (ev) {
            var m = ev.data || {};
            if (m.type !== "browserid:handle_claim_result") return;
            if (String(m.email || "").toLowerCase() !== email) return;
            try { chan.postMessage({ type: "browserid:handle_claim_ack", nonce: m.nonce }); } catch (e) {}
            if (m.attestation) finish(null, m.attestation);
            else finish(new Error(m.reason || "handle verification failed"));
          };
        } catch (e) { /* unsupported: the opener lane only */ }
        function finish(err, attestation) {
          if (settled) return;
          settled = true;
          clearTimeout(tid);
          offMsg(); offClosed();
          if (chan) { try { chan.close(); } catch (e) {} }
          if (err) reject(err); else resolve(attestation);
        }
      });
    });
  }

  function redeemAttestation(attestation) {
    return api("/wsapi/session_context").then(function (ctx) {
      return api("/wsapi/complete_handle_claim", {
        email: email, attestation: attestation, csrf: (ctx.body.csrf_token || ""),
      });
    }).then(function (res) {
      if (!res.ok || res.body.success === false) {
        throw new Error(res.body.reason || "handle verification failed");
      }
    });
  }

  // A password-backed account links the bridge only after a password
  // confirm (kts0): collect it, then run the bridge hop again.
  function confirmPasswordThenBridge() {
    // The provider's sign-in proved the mailbox and the broker opened an
    // identity session for it, as after a mailed code: "Forgot your
    // password?" resets from that proof.
    mailbox.proven = true;
    afterLogin = embedded ? function () { runBridge(true); } : function () { showBridge(""); };
    showLogin("Confirm your password first, then continue with " + providerName() + ".");
  }

  // `auto`: started by this page (embedded, where choosing the address in
  // the wallet was the gesture), not by the button.
  function runBridge(auto) {
    $("bridge-btn").disabled = true;
    $("bridge-err").textContent = "";
    if (hopRedirect) {
      // The wallet's window can only navigate: it parks its own state, goes
      // to the provider, and embeds this page again when it is back.
      $("title").textContent = "Continue with " + providerName();
      $("subtitle").textContent = email;
      show("");
      window.parent.postMessage({ type: "browserid:bridge_redirect", proof: bridge.proof }, window.location.origin);
      return;
    }
    if (auto) {
      $("title").textContent = "Continue with " + providerName();
      $("subtitle").textContent = "Finish signing in as " + email + " in the " + providerName() + " window.";
      $("bridge-btn").textContent = "Continue with " + providerName();
      show("bridge-form");
    }
    var hop = bridge.proof === "atproto"
      ? atprotoPopup(embedded && auto).then(redeemAttestation)
      : oidcPopup(embedded && auto).then(function (attached) { if (attached) email = String(attached).toLowerCase(); });
    hop.then(function () {
      // The claim attached/created the broker session and recorded the mint
      // grant — issuance can now consume it.
      return issueAndDeliver();
    }).catch(function (e) {
      if (e.blocked) {
        // One more tap: the button's click is a gesture the browser honours.
        showBridge(auto ? "" : "The sign-in window was blocked. Allow popups for this site and try again.");
        if (auto) $("subtitle").textContent = "Your browser blocked the " + providerName() + " window. Continue to sign in as " + email + ".";
        return;
      }
      if (/password required/i.test(String(e.message || ""))) return confirmPasswordThenBridge();
      showBridge(String(e.message || e));
    });
  }

  // --- Stale verification (uboq): fresh mailbox code, then retry ------------
  function startReverify() {
    mailCodeUnderSession("It has been a while — we sent a fresh verification code to " + email + ".");
  }
  // --- Adding a mailbox to the signed-in account: the same mailed code ------
  function startAdd() {
    mailCodeUnderSession("We sent a verification code to " + email + ".");
  }
  function mailCodeUnderSession(sent) {
    api("/wsapi/session_context").then(function (ctx) {
      return api("/wsapi/stage_email", { email: email, csrf: ctx.body.csrf_token || "" });
    }).then(function (res) {
      if (!res.ok || !res.body.success) {
        throw new Error(res.body.reason || "could not send a verification code");
      }
      $("title").textContent = "Check your email";
      $("subtitle").textContent = sent;
      show("verify-form");
      $("code").focus();
    }).catch(function (e) {
      fatal(String(e.message || e), "policy_refused");
    });
  }

  // --- A plain mailbox, cold: a mailed code first (bean zjyw) ---------------
  // The code alone proves the mailbox. The server then says whether that
  // enrols this device (a new address, or an account whose add-a-device
  // rule the one proof meets). If not, nothing is issued and the person
  // adds the device another way: approval from a signed-in device, the
  // password, a reset, or moving the address to a new account. Same steps
  // as the sign-in dialog.
  var mailbox = { plain: false, proven: false, account: null, hasPassword: false };

  function passwordUsedHere() {
    try { return localStorage.getItem("browserid:pw:" + email) === "1"; } catch (e) { return false; }
  }
  function rememberPasswordUsed() {
    try { localStorage.setItem("browserid:pw:" + email, "1"); } catch (e) {}
  }
  function csrfThen(fn) {
    return api("/wsapi/session_context").then(function (ctx) { return fn(ctx.body.csrf_token || ""); });
  }
  // Leaving after a proof without adding the device: the identity session
  // the proof opened is of no further use.
  function dropProofSession() {
    if (!mailbox.proven) return Promise.resolve();
    mailbox.proven = false;
    return csrfThen(function (csrf) { return api("/wsapi/logout", { csrf: csrf }); }).catch(function () {});
  }
  function cancel() {
    dropApproval();
    dropProofSession().then(function () { fail("cancelled"); });
  }

  function startMailboxCode() {
    dropApproval();
    $("title").textContent = "Check your email";
    $("subtitle").textContent = email;
    $("mcode").value = "";
    $("mcode-err").textContent = "";
    $("mcode-btn").disabled = false;
    show("mcode-form");
    api("/wsapi/stage_mailbox_code", { email: email }).then(function (res) {
      if (!res.ok) $("mcode-err").textContent = res.body.reason || "Could not send a code. Try again in a minute.";
      $("mcode").focus();
    }).catch(function () {
      $("mcode-err").textContent = "Could not send a code. Try again in a minute.";
    });
  }

  // Approval from a device already signed in (registry-api-v1 §5.2.8).
  var approval = { id: null, timer: null, deadline: 0 };
  function dropApproval() {
    if (approval.timer) { clearTimeout(approval.timer); approval.timer = null; }
    if (approval.id) {
      fetch("/api/v1/approvals/" + encodeURIComponent(approval.id) + "/cancel", { method: "POST", credentials: "same-origin" }).catch(function () {});
      approval.id = null;
    }
  }
  function showAdd() {
    $("title").textContent = "Add this device to your account";
    $("subtitle").textContent = email;
    $("add-err").textContent = "";
    $("add-wait").classList.remove("hidden");
    $("add-code").textContent = "···-···";
    $("add-password").classList.toggle("hidden", !mailbox.hasPassword);
    show("add");
    api("/api/v1/approvals", { account: mailbox.account }).then(function (r) {
      if (!(r.ok && r.body.id && r.body.code)) {
        $("add-wait").classList.add("hidden");
        $("add-err").textContent = r.status === 403
          ? "Too many devices are waiting for this account. Try again in a few minutes."
          : "Approval by code is not available right now.";
        return;
      }
      approval.id = r.body.id;
      approval.deadline = Date.parse(r.body.expires_at) || (Date.now() + 5 * 60 * 1000);
      $("add-code").textContent = r.body.code;
      pollApproval();
    });
  }
  function pollApproval() {
    if (!approval.id) return;
    if (Date.now() > approval.deadline) { approvalOver("That code expired. Cancel and sign in again."); return; }
    api("/api/v1/approvals/" + encodeURIComponent(approval.id)).then(function (r) {
      if (!approval.id) return;
      var j = r.body || {};
      if (j.status === "approved" && j.login) {
        approval.id = null;
        admit(j.login);
        return;
      }
      if (j.status === "denied") { approvalOver("That device said no."); return; }
      if (j.status === "expired") { approvalOver("That code expired. Cancel and sign in again."); return; }
      approval.timer = setTimeout(pollApproval, 2000);
    }, function () { approval.timer = setTimeout(pollApproval, 4000); });
  }
  function approvalOver(msg) {
    if (approval.timer) { clearTimeout(approval.timer); approval.timer = null; }
    approval.id = null;
    $("add-wait").classList.add("hidden");
    $("add-err").textContent = msg;
  }
  // The add-a-device step was passed (the token): the broker releases the
  // address to this device once, and answers with a token of the same
  // method for the wallet's registry login.
  function admit(login) {
    csrfThen(function (csrf) {
      return api("/wsapi/mailbox_admit", { email: email, login: login, csrf: csrf });
    }).then(function (res) {
      if (!res.ok || !res.body.login) throw new Error(res.body.reason || "this device was not added");
      mailbox.proven = false;  // the session is now what issuance runs on
      return issueCerts().then(function (certs) {
        if (!certs.login) certs.login = res.body.login;
        deliver(certs);
      });
    }).catch(function (e) {
      fatal(String(e.message || e), "policy_refused");
    });
  }

  $("mcode-form").addEventListener("submit", function (e) {
    e.preventDefault();
    var code = $("mcode").value.trim();
    if (code.length !== 6) { $("mcode-err").textContent = "Enter the 6-digit code from the email."; return; }
    var btn = $("mcode-btn");
    btn.disabled = true;
    $("mcode-err").textContent = "";
    api("/wsapi/complete_mailbox_code", { email: email, token: code }).then(function (res) {
      if (!res.ok || !res.body.success) throw new Error(res.body.reason || "wrong or expired code");
      mailbox.proven = true;
      if (res.body.enrolled) {
        mailbox.proven = false;
        return issueAndDeliver();
      }
      mailbox.account = res.body.account || null;
      mailbox.hasPassword = !!res.body.has_password;
      showAdd();
    }).catch(function (err) {
      $("mcode-err").textContent = String(err.message || err);
      btn.disabled = false;
    });
  });
  $("mcode-password").addEventListener("click", function () { showLogin(""); });
  $("mcode-cancel").addEventListener("click", cancel);
  $("login-code").addEventListener("click", startMailboxCode);
  $("add-password").addEventListener("click", function () { showLogin(""); });
  $("add-cancel").addEventListener("click", cancel);

  // "Not your account?": move the address to a new account (registry-api-v1
  // §4.1 rule 1) under the proof just made.
  $("add-not-mine").addEventListener("click", function (e) {
    e.preventDefault();
    dropApproval();
    $("title").textContent = "Not your account?";
    $("subtitle").textContent = "";
    $("notmine-email").textContent = email;
    $("notmine-err").textContent = "";
    $("notmine-go").disabled = false;
    show("notmine");
  });
  $("notmine-back").addEventListener("click", showAdd);
  $("notmine-go").addEventListener("click", function () {
    $("notmine-go").disabled = true;
    csrfThen(function (csrf) {
      return api("/wsapi/mailbox_transfer", { email: email, csrf: csrf });
    }).then(function (res) {
      if (!res.ok || !res.body.success) throw new Error(res.body.reason || "could not set up a new account");
      mailbox.proven = false;
      return issueAndDeliver();
    }).catch(function (err) {
      $("notmine-err").textContent = String(err.message || err);
      $("notmine-go").disabled = false;
    });
  });

  // "Forgot your password?" with the mailbox already proven: the reset
  // starts from that proof, no second mail.
  // Without that proof, the chosen password is confirmed by a mailed code:
  // one flow for a new person, an account with no password, and a forgotten
  // one; the server resolves which after the code.
  var chosen = { cold: false, pass: null };
  $("login-forgot").addEventListener("click", function () {
    chosen.cold = !mailbox.proven;
    chosen.pass = null;
    $("title").textContent = chosen.cold ? "Choose a password" : "Choose a new password";
    $("subtitle").textContent = chosen.cold ? "We'll email a code to " + email + " to confirm it." : email;
    $("newpass-btn").textContent = chosen.cold ? "Email me a code" : "Reset password";
    $("newpass").value = ""; $("newpass2").value = "";
    $("newpass-err").textContent = "";
    $("newpass-btn").disabled = false;
    show("newpass-form");
    $("newpass").focus();
  });

  // The password is set (new account, first password, or reset). A reset
  // on an account with other addresses waits for more of them to be proven
  // (registry-api-v1 §5.2.7): the embedding wallet proves what it holds;
  // on its own this page has no wallet to ask.
  function afterPasswordSet(body, pass) {
    if (body.recovery) return proveMore(body.recovery, pass);
    return signInWith(pass);
  }
  function signInWith(pass) {
    return api("/wsapi/authenticate_user", { email: email, pass: pass }).then(function (auth) {
      if (!auth.ok || !auth.body.success) throw new Error(auth.body.reason || "sign-in failed");
      rememberPasswordUsed();
      return issueAndDeliver();
    });
  }
  function proveMore(recovery, pass) {
    if (!(embedded && returnOrigin === window.location.origin)) {
      fatal("This account has other addresses, and resetting its password needs one more of them proven. " +
        "Finish the reset at " + location.origin + ", then sign in here again.", "cancelled");
      return;
    }
    $("title").textContent = "Finishing the reset";
    $("subtitle").textContent = email;
    show("");
    return new Promise(function (resolve, reject) {
      function onMessage(ev) {
        if (ev.origin !== window.location.origin || ev.source !== window.parent) return;
        var d = ev.data || {};
        if (d.type !== "browserid:recovery_done" || d.id !== recovery.id) return;
        window.removeEventListener("message", onMessage);
        // Not finished: the wallet shows what is still missing and keeps
        // the attempt; this frame is done.
        if (!d.reset) return resolve();
        signInWith(pass).then(resolve, reject);
      }
      window.addEventListener("message", onMessage);
      window.parent.postMessage({ type: "browserid:recovery", recovery: recovery }, window.location.origin);
    });
  }
  $("scode-back").addEventListener("click", function () { showLogin(""); });
  $("scode-form").addEventListener("submit", function (e) {
    e.preventDefault();
    var code = $("scode").value.trim();
    if (code.length !== 6) { $("scode-err").textContent = "Enter the 6-digit code from the email."; return; }
    var btn = $("scode-btn");
    btn.disabled = true;
    $("scode-err").textContent = "";
    api("/wsapi/complete_signin_code", { email: email, token: code }).then(function (res) {
      if (!res.ok || !res.body.success) throw new Error(res.body.reason || "wrong or expired code");
      return afterPasswordSet(res.body, chosen.pass);
    }).catch(function (err) {
      $("scode-err").textContent = String(err.message || err);
      btn.disabled = false;
    });
  });
  $("newpass-back").addEventListener("click", function () { showLogin(""); });
  $("newpass-form").addEventListener("submit", function (e) {
    e.preventDefault();
    var pass = $("newpass").value;
    if (pass.length < 8) { $("newpass-err").textContent = "Password must be at least 8 characters."; return; }
    if (pass !== $("newpass2").value) { $("newpass-err").textContent = "Passwords do not match."; return; }
    var btn = $("newpass-btn");
    btn.disabled = true;
    $("newpass-err").textContent = "";
    if (chosen.cold) {
      api("/wsapi/stage_signin_code", { email: email, pass: pass }).then(function (res) {
        if (!res.ok || !res.body.success) throw new Error(res.body.reason || "could not send a code");
        chosen.pass = pass;
        $("title").textContent = "Check your email";
        $("subtitle").textContent = "We sent a 6-digit code to " + email + ".";
        $("scode").value = "";
        $("scode-err").textContent = "";
        $("scode-btn").disabled = false;
        show("scode-form");
        $("scode").focus();
      }).catch(function (err) {
        $("newpass-err").textContent = String(err.message || err);
        btn.disabled = false;
      });
      return;
    }
    csrfThen(function (csrf) {
      return api("/wsapi/mailbox_reset", { email: email, pass: pass, csrf: csrf });
    }).then(function (res) {
      if (!res.ok || !res.body.success) throw new Error(res.body.reason || "could not reset the password");
      mailbox.proven = false;  // the proof is spent
      return afterPasswordSet(res.body, pass);
    }).catch(function (err) {
      $("newpass-err").textContent = String(err.message || err);
      btn.disabled = false;
    });
  });

  // --- Preconditions --------------------------------------------------------
  if (!email || !devicePubkey || !configPubkey || !returnOrigin) {
    fatal("This sign-in link is malformed. Close this window and try again.");
    return;
  }
  $("subtitle").textContent = email;

  // A wallet this issuer does not deliver to is told so BEFORE any password
  // is typed (fallback-idp-api-v1 §3.1). There is no accepted origin to
  // return the error to, so it is shown here and nowhere else.
  originAccepted().then(function (ok) {
    if (ok) { route(); return; }
    var shown = returnOrigin;
    returnOrigin = null;  // no delivery lane at all
    returnUrl = "";
    fatal("This identity provider does not deliver sign-ins to " + shown + ". (return_origin_not_allowed)");
  });

  // Route by how the identity is verified (opaque to the wallet that opened
  // us — fallback-idp-api-v1 §3.2 makes this the page's own business):
  // bridge-verified → the bridge hop (its click is the consent gesture);
  // otherwise a live session skips the password but NEVER the human —
  // issuance needs an explicit click (bean mxcn).
  function route() {
  Promise.all([
    api("/wsapi/session_context"),
    api("/wsapi/address_info?email=" + encodeURIComponent(email))
      .catch(function () { return { ok: false, body: {} }; }),
  ]).then(function (res) {
    var ctx = res[0], info = res[1].body || {};
    if (info.proof === "oidc" || info.proof === "atproto") {
      bridge.proof = info.proof;
      bridge.claim = info.claim || null;
      // Where the provider's coverage of the domain is a guess, a mailed
      // code also works: offered beside the provider's button, and mailed
      // only when the person asks.
      $("bridge-code").classList.toggle("hidden", !(bridge.claim && info.mailed_code));
      if (bridge.claim && embedded) { embeddedBridge(ctx.body.authenticated); return; }
      if (bridge.claim) { showBridge(""); return; }
      // Bridge unavailable: fall through — issuance will refuse and the
      // reason shows readably instead of a dead button.
    }
    mailbox.plain = info.proof === "smtp";
    if (adding) {
      // Adding takes the session it is added to; without one there is
      // nothing to add to, and a cold sign-in here would open a second
      // account instead.
      if (ctx.body.authenticated) startAdd(); else fail("not_signed_in");
    } else if (ctx.body.authenticated && embedded) {
      // The dialog is the wallet and the person chose this address in it:
      // that was the gesture. A session that cannot have the address (it
      // is another account's, or proved something else) starts cold.
      issueCerts().then(deliver).catch(function (e) {
        if (e.step_up) { showLogin(""); return; }
        if (e.reverify) { startReverify(); return; }
        cold();
      });
    } else if (ctx.body.authenticated) {
      showConfirm();
    } else {
      cold();
    }
  }).catch(function () { showLogin(""); });
  }
  // A bridge-proven address, embedded: no button first (the address was
  // chosen in the wallet). Back from the provider by navigation, finish
  // what that started; with a session, issue on the grant it may still
  // hold; otherwise, or when that is refused, the provider's window.
  function embeddedBridge(authenticated) {
    if (resumeBridgeError) {
      var why = resumeBridgeError;
      resumeBridgeError = "";
      if (/password required/i.test(why)) return confirmPasswordThenBridge();
      showBridge(why);
      return;
    }
    if (resumeAttestation) {
      var attestation = resumeAttestation;
      resumeAttestation = "";
      redeemAttestation(attestation).then(issueAndDeliver).catch(function (e) { showBridge(String(e.message || e)); });
      return;
    }
    // Just back from the provider: issue on what it left, and if that is
    // refused say so (going straight back would loop).
    if (resumed) { issueAndDeliver(); return; }
    if (!authenticated || forceBridge) { runBridge(true); return; }
    issueCerts().then(deliver).catch(function () { runBridge(true); });
  }
  // Code first: a new person gets what they expect, and "I have a
  // password" is one click away. Password first only where this browser
  // has signed in to the address with one before.
  function cold() {
    if (mailbox.plain && !passwordUsedHere()) startMailboxCode();
    else showLogin("");
  }

  $("confirm-form").addEventListener("submit", function (e) {
    e.preventDefault();
    $("confirm-btn").disabled = true;
    issueAndDeliver();
  });
  $("confirm-cancel").addEventListener("click", function () { fail("cancelled"); });
  $("login-cancel").addEventListener("click", cancel);
  $("verify-cancel").addEventListener("click", function () { fail("cancelled"); });
  $("bridge-cancel").addEventListener("click", function () { fail("cancelled"); });
  $("bridge-code").addEventListener("click", function () {
    mailbox.plain = true;
    startMailboxCode();
  });
  $("bridge-form").addEventListener("submit", function (e) {
    e.preventDefault();
    runBridge(false);
  });
  $("fatal-close").addEventListener("click", function () {
    if (fatalReason) { fail(fatalReason); return; }
    try { window.close(); } catch (e) {}
  });

  $("verify-form").addEventListener("submit", function (e) {
    e.preventDefault();
    var btn = $("verify-btn");
    btn.disabled = true;
    $("verify-err").textContent = "";
    api("/wsapi/session_context").then(function (ctx) {
      return api("/wsapi/complete_email_addition", {
        email: email,
        token: $("code").value.trim(),
        csrf: ctx.body.csrf_token || "",
      });
    }).then(function (res) {
      if (!res.ok || !res.body.success) {
        throw new Error(res.body.reason || "wrong or expired code");
      }
      // Added to the account. The wallet that asked is already this
      // account's device: it gets the certs on its own login key.
      if (adding) { post("browserid:added"); return; }
      return issueAndDeliver();
    }).catch(function (err) {
      $("verify-err").textContent = String(err.message || err);
      btn.disabled = false;
    });
  });

  $("login-form").addEventListener("submit", function (e) {
    e.preventDefault();
    var btn = $("login-btn");
    btn.disabled = true;
    $("login-err").textContent = "";
    api("/wsapi/authenticate_user", { email: email, pass: $("password").value })
      .then(function (res) {
        if (!res.ok || !res.body.success) {
          throw new Error(res.body.reason || "sign-in failed");
        }
        // The password session replaces the one a mailbox proof opened.
        mailbox.proven = false;
        rememberPasswordUsed();
        if (afterLogin) {
          var next = afterLogin;
          afterLogin = null;
          next();
          return;
        }
        return issueAndDeliver();
      })
      .catch(function (err) {
        $("login-err").textContent = String(err.message || err);
        btn.disabled = false;
      });
  });
})();
