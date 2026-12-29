/**
 * A warrant scope ENTRY (protocol §5): a bare scope string, or an object
 * carrying parameters — attenuations, stricter-wins. `mode` is
 * wallet-enforced (sign: scopes); `cap`, `counterparties`, `max_duration` and `min_reputation`
 * are AUDIENCE-enforced (a custodian) — never by the wallet.
 */
export type ScopeEntry =
  | string
  | {
      scope: string;
      mode?: "auto" | "prompt";
      /** Decimal `amount` (never a float), ISO 4217 `currency`, optional ISO-8601 `window` rolling from the warrant's iat. */
      cap?: { amount: string; currency: string; window?: string };
      /** Exact emails or `*@domain`. */
      counterparties?: string[];
      /** ISO-8601 duration. */
      max_duration?: string;
      /** Deal only with accounts rated at least `score` (0..100) by the one https `indexer` the grantor chose. Audience-enforced. */
      min_reputation?: { indexer: string; score: number };
    };
export function scopeName(e: ScopeEntry): string | undefined;
export function scopeEntryEq(a: ScopeEntry, b: ScopeEntry): boolean;
/** The marker a manager grant carries (protocol §5). Never passed on. */
export const MANAGE_AGENTS: "manage:agents";
/** The narrowing rule (protocol §5) for an agent record's scopes against the
 *  manager grant's: the reason it fails, or `null`. Stricter than the
 *  protocol: a parameter the parent carries must be EQUAL on the child. */
export function narrowingError(child: ScopeEntry[], parent: ScopeEntry[]): string | null;
/** `sha256:<base64url>` of a signed object's compact-JWS bytes: an agent
 *  record's `parent`. */
export function objectHash(encoded: string): string;

// Type definitions for @browserid-ng/agent

export class AgentError extends Error {}
export class RequestError extends AgentError { status: number; reason: string; }
export class WarrantExpiredError extends AgentError {}
export class WarrantDeniedError extends AgentError {}
export class NoWarrantError extends AgentError { audience: string; }
/** The agent record held for the audience has expired: get a fresh one. */
export class AgentRecordExpiredError extends AgentError { audience: string; }

// ---------------------------------------------------------------------------
// The current protocol: device certs, access certs, four-part presentations.
// ---------------------------------------------------------------------------

export interface DeviceCredential {
  /** the device key, `mldsa44:<base64url seed>` */
  device_key: string;
  /** the IdP-signed device cert certifying it */
  agent_device_cert: string;
  idp: string;
  access_mint?: string;
  identity?: string;
}

/** A held warrant, as `warrant~config_cert` — feed `grant` back to `addGrant`. */
export interface StoredGrant {
  audience: string;
  grant: string;
}

export interface GrantRequest {
  audience: string;
  scopes?: ScopeEntry[];
}

export class PendingProvision {
  /** Show these to the human — nothing proceeds until they approve. */
  verificationUri: string;
  verificationUriComplete: string;
  userCode: string;
  fingerprint: string;
  /** Poll until approved. Single delivery: persist the result immediately. */
  wait(opts?: { signal?: AbortSignal }): Promise<{ credential: DeviceCredential; grants: StoredGrant[]; grantsDenied?: string }>;
}

export class PendingWarrants {
  verificationUri: string;
  verificationUriComplete: string;
  wait(opts?: { signal?: AbortSignal }): Promise<StoredGrant[]>;
}

/** Ask a broker to provision a device identity, with grants approved in the
 *  same consent. */
export function requestProvision(
  broker: string,
  opts?: {
    /** browserid identity handle to request — NOT an RP-side account name. */
    handle?: string;
    namespace?: string;
    grants?: GrantRequest[];
    /** Suggests the agent's display NAME (the human confirms or changes it). */
    label?: string;
    /** The agent's own account of why it wants the bundled grants — quoted on
     *  the permission screen, marked unverified. */
    message?: string;
    /** Identity a write is attributed to; omit/"*" lets the approver choose;
     *  "self" pins the minted agent itself (grantor == grantee). */
    grantor?: string;
    /** Identity that acts. Omit for as-you (grantee ≡ grantor); "*" has the
     *  approver mint a distinct actor — an ON-BEHALF-OF warrant. */
    grantee?: string;
    /** Required when `grantee` names an identity the approver does not own. */
    granteeHolder?: string;
    http?: typeof fetch;
  }
): Promise<PendingProvision>;

/** A second consent round for new audiences, once already provisioned. */
export function requestWarrants(
  broker: string,
  opts: {
    deviceCert: string;
    identity: string;
    grants: GrantRequest[];
    label?: string;
    /** The agent's own account of why it wants this — quoted, unverified. */
    message?: string;
    /** Grantor pin: omit/"*" = approver chooses (agent itself or any identity
     *  they own); "self"/the agent's email or a concrete email pins it. An
     *  unsatisfiable pin rejects the request immediately. */
    grantor?: string;
    /** Where the consent page bounces the browser after resolution (the
     *  OAuth authorization-code lane). Origin-validated by the registrar
     *  against this requester; a foreign origin refuses the request. */
    returnUrl?: string;
    http?: typeof fetch;
  }
): Promise<PendingWarrants>;

export class DeviceAgent {
  constructor(credential: DeviceCredential, opts?: { http?: typeof fetch });
  /** Read from the SIGNED device cert, never from caller metadata. */
  email: string;
  holder: string;
  deviceCert: string;
  /** The device credential (an explicit read; holds the device key seed —
   *  never printed by util.inspect / JSON.stringify of the agent). */
  readonly credential: DeviceCredential;
  /** The IdP domain: the SIGNED device cert's `iss`. The agent mints only
   *  there, over https (loopback exempt); a credential `idp` / `access_mint`
   *  on another host is refused. */
  readonly idpDomain: string;
  /** Accepts `warrant~config_cert` or the two parts separately. */
  addGrant(warrantOrPair: string, configCert?: string): string;
  /**
   * Hold a managed grant (protocol §7.7): the five objects in bundle order,
   * tilde-joined, as `AgentManager.bundleFor` returns them:
   * `agent_record~manager_config_cert~registration~manager_grant~owner_config_cert`.
   * Refuses a mis-ordered bundle, a record for another identity or holder,
   * and an expired record. Returns the audience. One grant is held per
   * audience: an ordinary and a managed grant for the same audience do not
   * coexist, the most recently added wins.
   */
  addManagedGrant(bundle: string): string;
  /** When the grant held for `audience` expires (epoch seconds): for a
   *  managed grant the agent record's `exp` (24 hours from signing), for an
   *  ordinary one the warrant's. `undefined` when none is held. */
  grantExpiry(audience: string): number | undefined;
  isManagedGrant(audience: string): boolean;
  warrantedAudiences(): string[];
  /** Ordinary grants only; managed ones are in `storedManagedGrants`. */
  storedGrants(): StoredGrant[];
  /** Managed grants as the five-object string, for `addManagedGrant`. */
  storedManagedGrants(): StoredGrant[];
  /** Mint (or re-mint) an access cert over a fresh key. */
  mint(): Promise<string>;
  /** `access_cert ~ assertion ~ warrant ~ config_cert` for `audience`; under
   *  a managed grant, the seven objects `access_cert ~ assertion ~
   *  agent_record ~ manager_config_cert ~ registration ~ manager_grant ~
   *  owner_config_cert`. */
  assertionFor(audience: string): Promise<string>;
  /** The presentation plus the access key that signed it, for binding an
   *  external payload to the same cert. */
  assertionWithAccessKey(audience: string): Promise<{
    presentation: string;
    accessKey: KeyPair;
    accessCert: string;
  }>;
}

export class KeyPair {
  static generate(): KeyPair;
  static fromSeed(seed: Uint8Array | Buffer): KeyPair;
  /** From the stored form `mldsa44:<base64url seed>`; a bare (v1) value throws. */
  static fromStored(stored: string): KeyPair;
  readonly algorithm: "mldsa44";
  /** The JWS `alg` of this key ("ML-DSA-44"). */
  readonly jwsAlg: string;
  /** The typed public key, `mldsa44:<base64url>`. */
  publicKey: string;
  publicRaw: Uint8Array;
  /** The raw seed (a copy) — an explicit read; inspect and JSON never print it. */
  readonly seed: Uint8Array | undefined;
  /** The form to persist, `mldsa44:<base64url seed>` — an explicit read. */
  readonly stored: string | undefined;
  /** base64url signature over `message`. */
  sign(message: string | Uint8Array): string;
  signRaw(message: string | Uint8Array): Uint8Array;
  jws(header: object, payload: object): string;
}

export class PublicKey {
  /** Parse a typed key (`mldsa44:…` or `rsa3072-pss-sha256:…`). */
  static parse(typedKey: string): PublicKey;
  readonly algorithm: "mldsa44" | "rsa3072-pss-sha256";
  readonly jwsAlg: string;
  publicKey: string;
  publicRaw: Uint8Array;
  verify(message: string | Uint8Array, sigB64u: string): boolean;
}

// ---------------------------------------------------------------------------
// Managed agents (protocol §5, §7.7; registry-api-v1 §5.7): the manager side.
// ---------------------------------------------------------------------------

/** A manager: registers agents at owners' registries and signs their agent
 *  records under the manager grants it holds. */
export class AgentManager {
  constructor(opts: {
    /** The manager's authentication cert and its key (signs registry calls). */
    authCert: string;
    authKey: KeyPair | string;
    /** The manager's config (authorization) cert and its key (signs records). */
    configCert: string;
    configKey: KeyPair | string;
    /** Held manager grants, each `warrant~owner_config_cert`. */
    grants?: Array<string | { grant: string }>;
    /** The manager identity, when the certs name several. */
    identity?: string;
    http?: typeof fetch;
  });
  identity: string;
  holder: string;
  authCert: string;
  configCert: string;
  /** Hold a manager grant (`warrant~owner_config_cert`, or the two parts).
   *  Refuses one that cannot be passed on. */
  addGrant(warrantOrPair: string, ownerConfigCert?: string): { grantor: string; audience: string };
  grants(): Array<{ grantor: string; audience: string; grant: string }>;
  /** POST `/api/v1/agents/register` at the owner's registry; returns the
   *  registration. `grantor` picks the owner when several owners' grants are
   *  held for the audience. An agent whose registration was revoked or
   *  retired is refused (409 agent_revoked) unless `renew` is true: set it
   *  only when the owner is connecting that agent again. */
  register(registryBaseUrl: string, audience: string, agentIdentity: string, opts?: { grantor?: string; renew?: boolean }): Promise<string>;
  /** POST `/api/v1/agents/retire`. Final. */
  retire(registryBaseUrl: string, opts: { grantor: string; agent: string }): Promise<void>;
  /** Sign an agent record with the config key, after checking narrowing
   *  against the manager grant (parameters must be carried EQUAL). */
  signRecord(opts: {
    audience: string;
    agentIdentity: string;
    /** The agent's holder, or a matcher covering it. */
    holder: string;
    scopes: ScopeEntry[];
    registration: string;
    /** Default 86400 (24 hours). */
    validitySecs?: number;
  }): string;
  /** `agent_record~manager_config_cert~registration~manager_grant~owner_config_cert`. */
  bundleFor(opts: { audience: string; record: string; registration: string }): string;
}
