//! Issuer discovery for BrowserID (protocol v2 §3).
//!
//! An issuer is a domain that publishes a `_browserid` record. The record
//! holds key hashes; it is authenticated by the real DNSSEC chain when every
//! link meets the bar, and by the attester otherwise. The issuer's keys are
//! served in its support document and count only when their hash is in the
//! authenticated record.
//!
//! This crate is the shared resolver so every verifier — the broker, the RP
//! library, downstream consumers — roots trust the same way.

pub mod dns;
pub mod names;
pub mod proof;
pub mod resolver;
#[cfg(any(test, feature = "test-util"))]
pub mod testing;

pub use dns::{
    attester_addr, attester_key_list, offline_for_tests, DnsFetcher, ATTESTER_ADDR_ENV, ATTESTER_KEYS_ENV, OFFLINE_DNS_ENV,
    REFERENCE_ATTESTER_ADDR, REFERENCE_ATTESTER_KEY,
};
pub use proof::{issuer_keys, verify_proof, Anchor, ProofError, Proven, TrustConfig};
pub use resolver::{ProofSource, Resolved, Resolver, TcpProofSource};

use browserid_core::{DnsRecord, DnssecStatus};

/// Why an issuer's record could not be resolved.
#[derive(Debug, Clone)]
pub enum ResolveError {
    /// An authenticated denial: the domain has no `_browserid` record. A
    /// verifier MUST NOT trust it as an issuer.
    NotPrimary,
    /// No authenticated answer: nothing was obtained, or what was obtained
    /// did not validate. An attack signal either way: hard reject rather
    /// than fall through (spec §3.2 step 4, audit 2026-11 D14).
    Bogus,
}

impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ResolveError::NotPrimary => write!(f, "no _browserid record (not an issuer)"),
            ResolveError::Bogus => write!(f, "no authenticated answer about the _browserid record"),
        }
    }
}

impl std::error::Error for ResolveError {}

/// Resolve an issuer's authenticated record. The caller then fetches the
/// support document from [`DnsRecord::well_known_host`] and keeps the keys
/// the record vouches for ([`issuer_keys`]).
pub async fn resolve_issuer_record(fetcher: &DnsFetcher, domain: &str) -> Result<DnsRecord, ResolveError> {
    let result = fetcher.lookup(domain).await;
    match result.dnssec_status {
        DnssecStatus::Secure => result.record.ok_or(ResolveError::NotPrimary),
        DnssecStatus::Insecure => Err(ResolveError::NotPrimary),
        DnssecStatus::Bogus => Err(ResolveError::Bogus),
    }
}
