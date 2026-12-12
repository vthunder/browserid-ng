// Scope-entry helpers (protocol §5): an entry is a bare scope string or an
// object `{ scope, ...parameters }` carrying attenuations.

/** The scope string of an entry (`"post"` or `{ scope: "post", … }`). */
export const scopeName = (e) => (typeof e === "string" ? e : e && typeof e === "object" ? e.scope : undefined);

/** Two entries are equal iff same scope string and same parameters (a bare
 *  string equals `{ scope }` with no parameters). */
export function scopeEntryEq(a, b) {
  if (scopeName(a) !== scopeName(b)) return false;
  const pa = typeof a === "object" && a ? a : { scope: scopeName(a) };
  const pb = typeof b === "object" && b ? b : { scope: scopeName(b) };
  const keys = [...new Set([...Object.keys(pa), ...Object.keys(pb)])].filter((k) => k !== "scope").sort();
  return keys.every((k) => JSON.stringify(pa[k] ?? null) === JSON.stringify(pb[k] ?? null));
}

/** The marker a manager grant carries (protocol §5). Never passed on. */
export const MANAGE_AGENTS = "manage:agents";

const paramsOf = (e) => (typeof e === "object" && e ? e : { scope: scopeName(e) });
const jsonEq = (a, b) => JSON.stringify(canonical(a)) === JSON.stringify(canonical(b));
function canonical(v) {
  if (Array.isArray(v)) return v.map(canonical);
  if (v && typeof v === "object") return Object.fromEntries(Object.keys(v).sort().map((k) => [k, canonical(v[k])]));
  return v;
}

/**
 * The narrowing rule of protocol §5, for a manager about to sign an agent
 * record: every entry of `child` appears in `parent` by scope string, is not
 * `manage:agents`, and carries every parameter the parent's entry carries;
 * it may add parameters the parent lacks. Returns the reason it fails, or
 * `null`.
 *
 * STRICTER THAN THE PROTOCOL: a parameter the parent carries must be EQUAL
 * (JSON equality) on the child. The protocol also allows a stricter value
 * (a smaller cap, a shorter duration); this SDK has no order for the
 * parameter families, so it refuses an unequal one rather than guess. The
 * Rust crate (`browserid-agent`) evaluates the full order.
 */
export function narrowingError(child, parent) {
  for (const c of child) {
    const name = scopeName(c);
    if (typeof name !== "string" || !name) return "a scope entry has no scope string";
    if (name === MANAGE_AGENTS) return `an agent record must not carry ${MANAGE_AGENTS}`;
    const inParent = parent.filter((p) => scopeName(p) === name);
    if (!inParent.length) return `scope '${name}' is not in the manager grant`;
    const cp = paramsOf(c);
    const ok = inParent.some((p) =>
      Object.keys(paramsOf(p)).every((k) => k === "scope" || (k in cp && jsonEq(cp[k], p[k]))));
    if (!ok) {
      return `scope '${name}' does not carry the manager grant's parameters unchanged (this SDK requires equality)`;
    }
  }
  return null;
}
