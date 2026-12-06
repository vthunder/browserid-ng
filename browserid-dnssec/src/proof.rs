//! Validating a proof of an issuer's `_browserid` record (protocol v2 §3.2,
//! §6.2). Pure: no network, no clock.
//!
//! A proof is an RFC 9102 chain. It is trusted from one of two anchors:
//!
//! - the IANA root, when every link uses an algorithm in the bar (§3.3);
//! - a pinned attester key (§3.4).

use browserid_core::{Algorithm, DnsRecord, IssuerKeys, PublicKey};
use dnssec_prover::rr::{DnsKey, Name, DS, RR};
use dnssec_prover::ser::parse_rr_stream;
use dnssec_prover::validation::{verify_rr_stream, verify_rr_stream_with_anchors};
use sha2::{Digest, Sha256};

/// DNSSEC algorithm number of ML-DSA-44.
pub const DNSSEC_ALG_MLDSA44: u8 = 18;
/// The bar of this protocol version: the DNSSEC algorithms a real chain may use.
pub const BAR: &[u8] = &[DNSSEC_ALG_MLDSA44];
/// Tolerated clock difference when checking a proof's validity window.
pub const CLOCK_SKEW_SECONDS: u64 = 300;
const TYPE_TXT: u16 = 16;

/// Which trust anchor a proof is validated against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Anchor {
    /// The real DNS root. The chain must meet the bar.
    DnsRoot,
    /// A pinned attester key.
    Attester,
}

/// The trust a verifier is configured with.
#[derive(Debug, Clone, Default)]
pub struct TrustConfig {
    attester_keys: Vec<PublicKey>,
}

impl TrustConfig {
    /// Pins a set of attester keys. Each must be `mldsa44`.
    pub fn new(attester_keys: Vec<PublicKey>) -> Result<Self, ProofError> {
        if attester_keys.iter().any(|k| k.algorithm() != Algorithm::MlDsa44) {
            return Err(ProofError::Config("an attester key must be mldsa44".into()));
        }
        Ok(Self { attester_keys })
    }

    /// Parses a comma-separated list of typed keys.
    pub fn from_key_list(list: &str) -> Result<Self, ProofError> {
        let keys = list
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| PublicKey::parse(s).map_err(|e| ProofError::Config(format!("bad attester key: {e}"))))
            .collect::<Result<Vec<_>, _>>()?;
        Self::new(keys)
    }

    pub fn attester_keys(&self) -> &[PublicKey] {
        &self.attester_keys
    }

    /// The pinned keys as DS records for the attester's zone at the root name.
    fn attester_anchors(&self) -> Vec<DS> {
        self.attester_keys.iter().map(attester_ds).collect()
    }
}

/// The DS record for an attester key: its DNSKEY (flags 257, protocol 3,
/// algorithm 18) at the root name, digest type 2.
pub fn attester_ds(key: &PublicKey) -> DS {
    let root = Name::try_from(".").expect("root name");
    let dnskey = DnsKey { name: root.clone(), flags: 257, protocol: 3, alg: DNSSEC_ALG_MLDSA44, pubkey: key.raw().to_vec() };
    let mut h = Sha256::new();
    h.update([0u8]);
    h.update(dnskey.flags.to_be_bytes());
    h.update([dnskey.protocol, dnskey.alg]);
    h.update(&dnskey.pubkey);
    DS { name: root, key_tag: dnskey.key_tag(), alg: DNSSEC_ALG_MLDSA44, digest_type: 2, digest: h.finalize().to_vec() }
}

/// Why a proof was not accepted. None of these is a denial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofError {
    /// Bad configuration.
    Config(String),
    /// The domain is not a valid DNS name.
    BadName,
    /// The proof does not parse or does not validate under the anchor.
    Invalid(&'static str),
    /// A real chain that validates but uses an algorithm outside the bar.
    BelowBar,
    /// No attester key is pinned.
    NoAttester,
    /// The reference time is outside the proof's validity window.
    OutsideWindow,
}

impl std::fmt::Display for ProofError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProofError::Config(m) => write!(f, "configuration: {m}"),
            ProofError::BadName => write!(f, "not a valid DNS name"),
            ProofError::Invalid(m) => write!(f, "invalid proof: {m}"),
            ProofError::BelowBar => write!(f, "DNSSEC chain uses an algorithm below the bar"),
            ProofError::NoAttester => write!(f, "no attester key is pinned"),
            ProofError::OutsideWindow => write!(f, "outside the proof's validity window"),
        }
    }
}

impl std::error::Error for ProofError {}

/// A validated answer about one domain.
#[derive(Debug, Clone, PartialEq)]
pub struct Proven {
    pub anchor: Anchor,
    /// The domain's record, or `None` for an authenticated denial: the
    /// domain has no issuer.
    pub record: Option<DnsRecord>,
    /// The proof is valid from this UNIX time…
    pub valid_from: u64,
    /// …until this one.
    pub expires: u64,
}

/// The owner name of a domain's record.
pub fn record_name(domain: &str) -> Result<Name, ProofError> {
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() {
        return Err(ProofError::BadName);
    }
    Name::try_from(format!("_browserid.{domain}.")).map_err(|_| ProofError::BadName)
}

/// Validates `proof` as an answer about `domain` at UNIX time `at`.
///
/// `Ok` with a record means the domain is an issuer with those key hashes.
/// `Ok` with no record is an authenticated denial. `Err` is neither: the
/// caller must reject, and must not treat it as a denial.
pub fn verify_proof(trust: &TrustConfig, domain: &str, anchor: Anchor, proof: &[u8], at: u64) -> Result<Proven, ProofError> {
    let name = record_name(domain)?;
    let rrs = parse_rr_stream(proof).map_err(|_| ProofError::Invalid("does not parse"))?;

    let verified = match anchor {
        Anchor::DnsRoot => {
            let v = verify_rr_stream(&rrs).map_err(|_| ProofError::Invalid("chain does not validate under the DNS root"))?;
            // Every link, not only the ones validation happened to use: a
            // stream is all-or-nothing.
            let below = rrs.iter().any(|rr| match rr {
                RR::RRSig(s) => !BAR.contains(&s.alg),
                RR::DnsKey(k) => !BAR.contains(&k.alg),
                RR::DS(d) => !BAR.contains(&d.alg),
                _ => false,
            });
            if below {
                return Err(ProofError::BelowBar);
            }
            v
        }
        Anchor::Attester => {
            let anchors = trust.attester_anchors();
            if anchors.is_empty() {
                return Err(ProofError::NoAttester);
            }
            verify_rr_stream_with_anchors(&rrs, &anchors)
                .map_err(|_| ProofError::Invalid("does not validate under a pinned attester key"))?
        }
    };

    if at + CLOCK_SKEW_SECONDS < verified.valid_from || at >= verified.expires {
        return Err(ProofError::OutsideWindow);
    }

    let txts: Vec<String> = verified
        .resolve_name(&name)
        .into_iter()
        .filter_map(|rr| match rr {
            RR::Txt(t) => Some(String::from_utf8_lossy(&t.data.as_vec()).into_owned()),
            _ => None,
        })
        .collect();
    let mut v2 = txts.iter().filter(|t| DnsRecord::is_v2(t));
    let record = match (v2.next(), v2.next()) {
        (Some(_), Some(_)) => return Err(ProofError::Invalid("more than one v=browserid2 record")),
        (Some(txt), None) => {
            Some(DnsRecord::parse(txt).map_err(|_| ProofError::Invalid("malformed v=browserid2 record"))?)
        }
        // A signed TXT set with no record of this version, or a signed
        // statement that the name has no TXT at all: an authenticated denial.
        (None, _) if !txts.is_empty() || verified.nsec_proves_no_data(&name, TYPE_TXT) => None,
        (None, _) => return Err(ProofError::Invalid("says nothing about the name")),
    };

    Ok(Proven { anchor, record, valid_from: verified.valid_from, expires: verified.expires })
}

/// The issuer's keys: the keys its support document serves whose hashes are
/// in the proven record (§3.2 step 5). No key kept is an error.
pub fn issuer_keys(record: &DnsRecord, served: &[PublicKey]) -> Result<IssuerKeys, browserid_core::Error> {
    IssuerKeys::new(record.select(served).into_iter().cloned().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TestAttester;
    use browserid_core::KeyPair;

    const T0: u32 = 1_800_000_000;
    const WEEK: u32 = 7 * 86400;

    fn issuer() -> PublicKey {
        KeyPair::from_seed(&[1; 32]).unwrap().public_key()
    }

    #[test]
    fn an_attested_record_is_proven() {
        let a = TestAttester::new(9);
        a.attest("example.com", &[issuer()], Some("idp.example.net"));
        let proof = a.proof_at("example.com", T0, T0 + WEEK);
        let p = verify_proof(&a.trust(), "Example.COM", Anchor::Attester, &proof, T0 as u64 + 10).unwrap();
        let record = p.record.expect("record");
        assert!(record.contains(&issuer()));
        assert_eq!(record.host.as_deref(), Some("idp.example.net"));
        assert_eq!((p.valid_from, p.expires), (T0 as u64, (T0 + WEEK) as u64));
        assert_eq!(issuer_keys(&record, &[KeyPair::generate().public_key(), issuer()]).unwrap().keys(), &[issuer()]);
        assert!(issuer_keys(&record, &[KeyPair::generate().public_key()]).is_err());
    }

    #[test]
    fn a_denial_is_proven_as_no_issuer() {
        let a = TestAttester::new(9);
        let proof = a.proof_at("example.com", T0, T0 + WEEK);
        let p = verify_proof(&a.trust(), "example.com", Anchor::Attester, &proof, T0 as u64 + 10).unwrap();
        assert_eq!(p.record, None);
        // A TXT set with no record of this version is also a denial.
        a.set_txt("example.com", vec!["v=spf1 -all".into(), "v=browserid1; public-key-algorithm=Ed25519; public-key=AAAA".into()]);
        let proof = a.proof_at("example.com", T0, T0 + WEEK);
        assert_eq!(verify_proof(&a.trust(), "example.com", Anchor::Attester, &proof, T0 as u64 + 10).unwrap().record, None);
    }

    #[test]
    fn a_proof_answers_only_for_its_own_name() {
        let a = TestAttester::new(9);
        a.attest("example.com", &[issuer()], None);
        let proof = a.proof_at("example.com", T0, T0 + WEEK);
        let denial = a.proof_at("other.example", T0, T0 + WEEK);
        let at = T0 as u64 + 10;
        // Neither a record nor a denial for one name says anything about another.
        assert!(matches!(verify_proof(&a.trust(), "example.org", Anchor::Attester, &proof, at), Err(ProofError::Invalid(_))));
        assert!(matches!(verify_proof(&a.trust(), "example.com", Anchor::Attester, &denial, at), Err(ProofError::Invalid(_))));
        assert!(matches!(verify_proof(&a.trust(), "sub.example.com", Anchor::Attester, &proof, at), Err(ProofError::Invalid(_))));
    }

    #[test]
    fn rejections_are_errors_not_denials() {
        let a = TestAttester::new(9);
        a.attest("example.com", &[issuer()], None);
        let proof = a.proof_at("example.com", T0, T0 + WEEK);
        let at = T0 as u64 + 10;
        // Another attester's key is pinned.
        let other = TestAttester::new(8).trust();
        assert!(matches!(verify_proof(&other, "example.com", Anchor::Attester, &proof, at), Err(ProofError::Invalid(_))));
        // No attester pinned.
        assert_eq!(verify_proof(&TrustConfig::default(), "example.com", Anchor::Attester, &proof, at), Err(ProofError::NoAttester));
        // An attester proof is not a real chain.
        assert!(matches!(verify_proof(&a.trust(), "example.com", Anchor::DnsRoot, &proof, at), Err(ProofError::Invalid(_))));
        // Outside the window, both sides.
        assert_eq!(verify_proof(&a.trust(), "example.com", Anchor::Attester, &proof, (T0 + WEEK) as u64), Err(ProofError::OutsideWindow));
        assert_eq!(verify_proof(&a.trust(), "example.com", Anchor::Attester, &proof, T0 as u64 - 301), Err(ProofError::OutsideWindow));
        assert!(verify_proof(&a.trust(), "example.com", Anchor::Attester, &proof, T0 as u64 - 299).is_ok());
        // Altered bytes, truncation, garbage.
        let mut bad = proof.clone();
        let i = bad.windows(11).position(|w| w == b"v=browserid").unwrap();
        bad[i + 20] ^= 1;
        assert!(matches!(verify_proof(&a.trust(), "example.com", Anchor::Attester, &bad, at), Err(ProofError::Invalid(_))));
        assert!(verify_proof(&a.trust(), "example.com", Anchor::Attester, &proof[..proof.len() / 2], at).is_err());
        assert!(verify_proof(&a.trust(), "example.com", Anchor::Attester, b"junk", at).is_err());
        assert!(verify_proof(&a.trust(), "", Anchor::Attester, &proof, at).is_err());
    }

    #[test]
    fn two_records_or_a_malformed_one_reject() {
        let a = TestAttester::new(9);
        let one = DnsRecord::format(&[issuer()], None);
        let two = DnsRecord::format(&[KeyPair::generate().public_key()], None);
        a.set_txt("example.com", vec![one.clone(), two]);
        let at = T0 as u64 + 10;
        let proof = a.proof_at("example.com", T0, T0 + WEEK);
        assert!(matches!(verify_proof(&a.trust(), "example.com", Anchor::Attester, &proof, at), Err(ProofError::Invalid(_))));
        a.set_txt("example.com", vec!["v=browserid2; key=sha256:short".into()]);
        let proof = a.proof_at("example.com", T0, T0 + WEEK);
        assert!(matches!(verify_proof(&a.trust(), "example.com", Anchor::Attester, &proof, at), Err(ProofError::Invalid(_))));
        // Unrelated TXT beside one good record is fine.
        a.set_txt("example.com", vec![one, "v=spf1 -all".into()]);
        let proof = a.proof_at("example.com", T0, T0 + WEEK);
        assert!(verify_proof(&a.trust(), "example.com", Anchor::Attester, &proof, at).unwrap().record.is_some());
    }

    #[test]
    fn attester_keys_must_be_mldsa() {
        let rsa = browserid_core::RsaKeyPair::from_pkcs8(include_bytes!("../../browserid-core/tests/fixtures/TEST-ONLY-rsa3072.pk8")).unwrap();
        use browserid_core::Signer;
        assert!(TrustConfig::new(vec![rsa.public_key()]).is_err());
        let k = issuer();
        assert_eq!(TrustConfig::from_key_list(&format!(" {k} , {k},")).unwrap().attester_keys().len(), 2);
        assert!(TrustConfig::from_key_list("nonsense").is_err());
        assert!(TrustConfig::from_key_list("").unwrap().attester_keys().is_empty());
    }
}
