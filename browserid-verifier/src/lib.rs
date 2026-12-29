//! The ONE BrowserID-NG verification implementation (bean kozn).
//!
//! Extracted from `browserid-broker` so the hosted `/verify` endpoint and
//! in-process RP verification (`browserid-rp`) run the SAME algorithm:
//! DNSSEC-rooted discovery (primary / trusted-fallback conformance, hosted
//! primaries via the record's `host=`), the presentation join (four objects, or
//! a managed agent's seven),
//! two-object record validation, and fail-closed revocation status — own-list
//! checks via a caller hook, foreign lists by authenticated, SSRF-guarded
//! fetch.

pub mod discovery;
pub mod error;
pub mod fetch;
pub mod lists;
#[cfg(feature = "test-util")]
pub mod testing;
pub mod verify;

pub use discovery::{Discoverer, FallbackFetcher, FallbackResult, OwnRecord};
pub use error::VerifierError;
pub use lists::StatusLists;
pub use verify::{
    check_foreign_status, check_foreign_status_fresh, fetch_foreign_status_list, resolve_conformant_key,
    ordered_status_checks, parse_presentation, validate_record_with_dns, verify_access_core,
    verify_access_with_dns, verify_chain_core, AccessVerificationResult, RecordValidationResult, StatusCtx,
};
