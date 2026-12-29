//! BrowserID-NG Core Library
//!
//! Implements the BrowserID device-cert model for email-based identity:
//! - IdPs (DNSSEC-discovered) issue device certs — authentication (mints
//!   access certs) x authorization (signs warrants) — and run the headless
//!   access-cert mint
//! - Holders present `access_cert~assertion~warrant~config_cert` to RPs
//! - Verifiers join the bundle by (identity, holder∈matcher, audience), rooted
//!   at the identity's own IdP key

pub mod admission;
pub mod keys;
pub mod assertion;
pub mod attestation;
pub mod chain;
pub mod device;
pub mod discovery;
pub mod dns;
pub mod error;
pub mod identity;
pub mod jws;
pub mod key_statement;
pub mod rp_auth;
pub mod scope;
pub mod status;
pub mod time;

pub use keys::{Algorithm, IssuerKeys, KeyPair, PublicKey, RsaKeyPair, Signer};
pub use assertion::Assertion;
pub use chain::{
    AgentRecord, AgentRegistration, ChainLink, ChainPresentation, VerifiedChain, MANAGE_AGENTS,
    MAX_CHAIN_LINKS, TYP_AGENT_RECORD, TYP_AGENT_REGISTRATION,
};
// `device::Warrant` is not re-exported at the crate root: call it
// `device::Warrant` at use sites, mirroring the wire object's home.
pub use admission::{RecordBundle, ValidatedRecord};
pub use device::{
    AccessCert, AccessPresentation, AccessRequest, Binding, BindingSet, ConnectionProtocol,
    Cap, DeviceCert, Holder, HolderMatcher, Purpose, ScopeEntry, ScopeMode, ScopeParams, MinReputation,
    VerifiedAccess,
};
pub use dns::{DnsRecord, DnssecStatus, DnsLookupResult};
pub use error::Error;
pub use rp_auth::{RpChallenge, TokenRequest, TokenResponse};
pub use scope::validate_scope_string;
pub use status::{
    STATUS_LIST_HEADROOM,
    StatusList, StatusListToken, StatusRef, STATUS_LIST_MAX_BYTES, STATUS_LIST_MAX_INDEX,
    TYP_STATUS_LIST,
};
pub use key_statement::{KeyStatement, TYP_KEY_STATEMENT};
pub use attestation::{HandleAttestation, HandleAttestationClaims, TYP_HANDLE_ATTESTATION};

/// Result type for browserid-core operations
pub type Result<T> = std::result::Result<T, Error>;
