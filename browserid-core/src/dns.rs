//! DNS TXT record parsing (protocol v2 §3).
//!
//! `_browserid.<domain>` TXT: `v=browserid2; key=<key hash>; key=<key hash>; host=<optional>`
//!
//! The record holds key hashes. The keys themselves are in the support
//! document, and count only when their hash is here.

use crate::{Error, PublicKey, Result};

/// The most `key` fields a record may carry.
pub const MAX_RECORD_KEYS: usize = 4;

/// A parsed `v=browserid2` record.
#[derive(Debug, Clone, PartialEq)]
pub struct DnsRecord {
    /// Key hashes with a known scheme (`sha256:<base64url>`), in record order.
    pub keys: Vec<String>,
    /// Optional host for the support document (defaults to the domain).
    pub host: Option<String>,
}

impl DnsRecord {
    /// Whether a TXT string claims to be a record of this version. Records
    /// with another `v` are ignored by the caller, not parsed.
    pub fn is_v2(txt: &str) -> bool {
        txt.split(';').any(|p| matches!(p.split_once('='), Some((k, v)) if k.trim() == "v" && v.trim() == "browserid2"))
    }

    /// Parses a record.
    ///
    /// - `v` must be `browserid2` and appear once.
    /// - One to four `key` fields. A `key` with an unknown hash scheme is
    ///   ignored; a record left with no usable key is rejected.
    /// - A repeated `host`, or the same key twice, is rejected: an
    ///   ambiguous record must not resolve silently.
    /// - Unknown fields are ignored.
    pub fn parse(txt: &str) -> Result<Self> {
        let bad = |m: String| Error::InvalidDnsRecord(m);
        let mut version: Option<&str> = None;
        let mut host: Option<&str> = None;
        let mut key_fields = 0usize;
        let mut keys: Vec<String> = Vec::new();

        for part in txt.split(';') {
            let part = part.trim();
            if part.is_empty() { continue; }
            let Some((key, value)) = part.split_once('=') else { continue };
            let (key, value) = (key.trim(), value.trim());
            match key {
                "v" => {
                    if version.replace(value).is_some() { return Err(bad("repeated field: v".into())); }
                }
                "host" => {
                    if host.replace(value).is_some() { return Err(bad("repeated field: host".into())); }
                }
                "key" => {
                    key_fields += 1;
                    if key_fields > MAX_RECORD_KEYS {
                        return Err(bad(format!("more than {MAX_RECORD_KEYS} key fields")));
                    }
                    if is_sha256_hash(value) {
                        if keys.iter().any(|k| k == value) { return Err(bad("repeated key".into())); }
                        keys.push(value.to_string());
                    }
                }
                _ => {}
            }
        }

        match version {
            None => return Err(bad("missing required field: v".into())),
            Some("browserid2") => {}
            Some(v) => return Err(bad(format!("unsupported version: {v}"))),
        }
        if keys.is_empty() { return Err(bad("no usable key".into())); }
        if host == Some("") { return Err(bad("empty host".into())); }
        Ok(Self { keys, host: host.map(str::to_string) })
    }

    /// Builds the record text for a set of keys.
    pub fn format(keys: &[PublicKey], host: Option<&str>) -> String {
        let mut out = String::from("v=browserid2");
        for k in keys { out.push_str("; key="); out.push_str(&k.key_hash()); }
        if let Some(h) = host { out.push_str("; host="); out.push_str(h); }
        out
    }

    /// Whether the record vouches for this key.
    pub fn contains(&self, key: &PublicKey) -> bool {
        let hash = key.key_hash();
        self.keys.iter().any(|k| *k == hash)
    }

    /// The keys from a support document that this record vouches for.
    pub fn select<'a>(&self, candidates: &'a [PublicKey]) -> Vec<&'a PublicKey> {
        candidates.iter().filter(|k| self.contains(k)).collect()
    }

    /// Get the host for .well-known lookup, defaulting to the given domain
    pub fn well_known_host<'a>(&'a self, default_domain: &'a str) -> &'a str {
        self.host.as_deref().unwrap_or(default_domain)
    }
}

/// `sha256:` followed by the unpadded base64url of 32 bytes (43 characters).
fn is_sha256_hash(value: &str) -> bool {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    match value.strip_prefix("sha256:") {
        Some(b64) => b64.len() == 43 && matches!(URL_SAFE_NO_PAD.decode(b64), Ok(d) if d.len() == 32),
        None => false,
    }
}

/// DNSSEC validation status
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnssecStatus {
    /// Response is DNSSEC-validated (AD flag set)
    Secure,
    /// Response is not DNSSEC-validated (insecure zone or no DNSSEC)
    Insecure,
    /// DNSSEC validation failed (BOGUS - indicates attack or misconfiguration)
    Bogus,
}

impl DnssecStatus {
    /// Returns true if the response is cryptographically validated
    pub fn is_secure(&self) -> bool {
        matches!(self, DnssecStatus::Secure)
    }

    /// Returns true if this status allows fallback to broker
    pub fn allows_fallback(&self) -> bool {
        matches!(self, DnssecStatus::Insecure)
    }

    /// Returns true if this status should cause hard rejection
    pub fn is_bogus(&self) -> bool {
        matches!(self, DnssecStatus::Bogus)
    }
}

/// Result of a DNS lookup for BrowserID
#[derive(Debug, Clone)]
pub struct DnsLookupResult {
    /// The parsed record, if found
    pub record: Option<DnsRecord>,
    /// DNSSEC validation status
    pub dnssec_status: DnssecStatus,
    /// Until when (UNIX time) the proof behind a secure answer is valid.
    /// `None`: not known, so the answer is for now only.
    pub expires: Option<u64>,
}

impl DnsLookupResult {
    /// Create a secure result with a record
    pub fn secure(record: DnsRecord) -> Self {
        Self {
            record: Some(record),
            dnssec_status: DnssecStatus::Secure,
            expires: None,
        }
    }

    /// Create a secure result with no record (NXDOMAIN)
    pub fn secure_nxdomain() -> Self {
        Self {
            record: None,
            dnssec_status: DnssecStatus::Secure,
            expires: None,
        }
    }

    /// Create an insecure result
    pub fn insecure() -> Self {
        Self {
            record: None,
            dnssec_status: DnssecStatus::Insecure,
            expires: None,
        }
    }

    /// Create a bogus result
    pub fn bogus() -> Self {
        Self {
            record: None,
            dnssec_status: DnssecStatus::Bogus,
            expires: None,
        }
    }

    /// The same answer, from a proof valid until `expires` (UNIX time).
    pub fn until(mut self, expires: u64) -> Self {
        self.expires = Some(expires);
        self
    }
}
