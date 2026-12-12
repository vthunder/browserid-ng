// Wire artifacts for the agent protocol, matching browserid-core exactly.
// Signing input, header, and field names per the porting spec.
import { KeyPair } from "./crypto.mjs";

const HEADER = { typ: "JWT" }; // KeyPair.jws adds the key's own `alg`
export const ASSERTION_VALIDITY_S = 5 * 60;

export const nowS = () => Math.floor(Date.now() / 1000);

// ---- assertion (signed with the access key) --------------------------------

/** A short-lived assertion for `audience`, signed by the agent key. */
export function assertion(agentKey, audience) {
  const iat = nowS();
  const exp = iat + ASSERTION_VALIDITY_S;
  return agentKey.jws(HEADER, { iat, exp, aud: audience });
}

// ---- device-cert path (the current protocol) -------------------------------

const ACCESS_REQUEST_VALIDITY_S = 10 * 60;

/** A `browserid-access-request-v1`, signed with the DEVICE key: "certify this
 *  fresh access key for this identity". The holder is copied from the device
 *  cert — the mint must not let a requester choose a different one. */
export function accessRequest(deviceKey, { domain, identity, holder, accessKey, jti, audience }) {
  const iat = nowS();
  return deviceKey.jws(HEADER, {
    typ: "browserid-access-request-v1",
    iat,
    exp: iat + ACCESS_REQUEST_VALIDITY_S,
    jti,
    domain,
    identity,
    holder,
    "access-key": accessKey, // a typed key string
    // Managed identities only (spec §4.2): callers pass `audience` iff the
    // device cert carries `managed: true`; unmanaged mints stay RP-blind.
    ...(audience ? { audience } : {}),
  });
}

/** The four-part presentation an RP verifies:
 *  `access_cert ~ assertion ~ warrant ~ config_cert`. Order matters —
 *  browserid-core's AccessPresentation parses positionally. */
export function accessPresentation({ accessCert, assertion: assn, warrant, configCert }) {
  return `${accessCert}~${assn}~${warrant}~${configCert}`;
}

/** A managed agent's seven-part presentation (protocol §5, one link):
 *  `access_cert ~ assertion ~ agent_record ~ manager_config_cert ~
 *  registration ~ manager_grant ~ owner_config_cert`. browserid-core's
 *  ChainPresentation reads it by each object's type, in this order. */
export function chainPresentation({ accessCert, assertion: assn, record, managerConfigCert, registration, grant, ownerConfigCert }) {
  return [accessCert, assn, record, managerConfigCert, registration, grant, ownerConfigCert].join("~");
}

export const TYP_DEVICE_CERT = "browserid-device-cert-v1";
export const TYP_WARRANT = "browserid-warrant-v2";
export const TYP_AGENT_RECORD = "browserid-agent-record-v1";
export const TYP_AGENT_REGISTRATION = "browserid-agent-registration-v1";
/** The reference life of an agent record: 24 hours (protocol §5). */
export const AGENT_RECORD_VALIDITY_S = 24 * 60 * 60;

/** Exact identity comparison as browserid-core does it: the local part
 *  byte-exact, the domain case-insensitive. Non-emails never compare equal. */
export function identityEq(a, b) {
  const parts = (s) => {
    if (typeof s !== "string") return null;
    const i = s.indexOf("@");
    if (i <= 0 || i === s.length - 1 || s.indexOf("@", i + 1) !== -1) return null;
    return [s.slice(0, i), s.slice(i + 1).toLowerCase()];
  };
  const [pa, pb] = [parts(a), parts(b)];
  return !!pa && !!pb && pa[0] === pb[0] && pa[1] === pb[1];
}

/** A holder matcher (`*`, `<ns>.*`, or an exact holder) against a holder. */
export function holderCovers(matcher, holder) {
  if (typeof matcher !== "string" || typeof holder !== "string") return false;
  if (matcher === "*") return true;
  if (matcher.endsWith(".*")) return holder.startsWith(matcher.slice(0, -1));
  return matcher === holder;
}

/** The one `holder` entry's matcher of a `binding` claim, or `undefined` when
 *  the claim is anything but exactly one holder entry. */
export function soleHolderMatcher(binding) {
  const entries = Array.isArray(binding) ? binding : [binding];
  const e = entries[0];
  if (entries.length !== 1 || !e || e.kind !== "holder" || typeof e.matcher !== "string" || !e.matcher) return undefined;
  return e.matcher;
}

export { KeyPair };
