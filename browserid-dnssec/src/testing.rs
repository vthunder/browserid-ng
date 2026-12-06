//! An in-process attester for tests: signs records and denials the way the
//! real one does, and serves them as a [`ProofSource`].

use std::collections::HashMap;
use std::sync::Mutex;

use browserid_core::{DnsRecord, KeyPair, PublicKey};
use dnssec_prover::rr::{DnsKey, NSec, NSecTypeMask, Name, RRSig, Txt, TxtBytes, RR};
use dnssec_prover::ser::write_rr;

use crate::proof::{record_name, TrustConfig, DNSSEC_ALG_MLDSA44};
use crate::resolver::{BoxFuture, ProofSource};

const TTL: u32 = 300;

/// A test attester with its own key.
pub struct TestAttester {
    key: KeyPair,
    /// Proof bytes by domain. A domain not listed gets a denial.
    records: Mutex<HashMap<String, Vec<String>>>,
    /// When set, every fetch fails as a transport error.
    pub down: std::sync::atomic::AtomicBool,
}

impl TestAttester {
    pub fn new(seed: u8) -> Self {
        Self {
            key: KeyPair::from_seed(&[seed; 32]).expect("seed"),
            records: Mutex::new(HashMap::new()),
            down: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub fn public_key(&self) -> PublicKey {
        self.key.public_key()
    }

    /// A trust configuration that pins this attester.
    pub fn trust(&self) -> TrustConfig {
        TrustConfig::new(vec![self.public_key()]).expect("mldsa44")
    }

    /// Attests `keys` (and an optional `host=`) for `domain`.
    pub fn attest(&self, domain: &str, keys: &[PublicKey], host: Option<&str>) {
        self.set_txt(domain, vec![DnsRecord::format(keys, host)]);
    }

    /// Sets the raw TXT strings attested at `_browserid.<domain>`.
    pub fn set_txt(&self, domain: &str, txts: Vec<String>) {
        self.records.lock().unwrap().insert(domain.to_ascii_lowercase(), txts);
    }

    /// Stops attesting `domain`: it gets a denial again.
    pub fn deny(&self, domain: &str) {
        self.records.lock().unwrap().remove(&domain.to_ascii_lowercase());
    }

    fn dnskey(&self) -> DnsKey {
        DnsKey { name: root(), flags: 257, protocol: 3, alg: DNSSEC_ALG_MLDSA44, pubkey: self.key.public_key().raw().to_vec() }
    }

    fn sign(&self, rrs: &mut Vec<RR>, ty: u16, owner: &Name, inception: u32, expiration: u32) -> RRSig {
        let key = self.dnskey();
        let mut sig = RRSig {
            name: owner.clone(), ty, alg: DNSSEC_ALG_MLDSA44, labels: owner.labels(), orig_ttl: TTL,
            expiration, inception, key_tag: key.key_tag(), key_name: root(), signature: Vec::new(),
        };
        let mut data = Vec::new();
        data.extend(ty.to_be_bytes());
        data.push(DNSSEC_ALG_MLDSA44);
        data.push(sig.labels);
        data.extend(TTL.to_be_bytes());
        data.extend(expiration.to_be_bytes());
        data.extend(inception.to_be_bytes());
        data.extend(sig.key_tag.to_be_bytes());
        data.push(0);
        rrs.sort();
        for rr in rrs.iter() { write(rr, &mut data); }
        // ML-DSA-44, pure, empty context: the same primitive as a typed key.
        sig.signature = self.key.sign(&data);
        sig
    }

    /// A proof for `domain` valid over `[inception, expiration)`: its TXT
    /// records if any are attested, a denial otherwise.
    pub fn proof_at(&self, domain: &str, inception: u32, expiration: u32) -> Vec<u8> {
        let owner = record_name(domain).expect("domain");
        let txts = self.records.lock().unwrap().get(&domain.to_ascii_lowercase()).cloned();
        let mut out = Vec::new();
        match txts {
            Some(txts) => {
                let mut rrs: Vec<RR> = txts
                    .iter()
                    .map(|t| RR::Txt(Txt { name: owner.clone(), data: TxtBytes::new(t.as_bytes()).expect("txt") }))
                    .collect();
                let sig = self.sign(&mut rrs, 16, &owner, inception, expiration);
                for rr in &rrs { write(rr, &mut out); }
                write_rr(&sig, TTL, &mut out);
            }
            None => {
                let mut next_name = b"\0.".to_vec();
                next_name.extend(owner.as_str().as_bytes());
                let mut rrs = vec![RR::NSec(NSec { name: owner.clone(), next_name, types: NSecTypeMask::from_types(&[46, 47]) })];
                let sig = self.sign(&mut rrs, 47, &owner, inception, expiration);
                write(&rrs[0], &mut out);
                write_rr(&sig, TTL, &mut out);
            }
        }
        let mut keys = vec![RR::DnsKey(self.dnskey())];
        let sig = self.sign(&mut keys, 48, &root(), inception, expiration);
        write(&keys[0], &mut out);
        write_rr(&sig, TTL, &mut out);
        out
    }

    /// A proof valid from an hour ago for seven days.
    pub fn proof(&self, domain: &str) -> Vec<u8> {
        let now = now();
        self.proof_at(domain, now - 3600, now + 7 * 86400)
    }
}

fn root() -> Name {
    Name::try_from(".").expect("root")
}

fn write(rr: &RR, out: &mut Vec<u8>) {
    match rr {
        RR::Txt(r) => write_rr(r, TTL, out),
        RR::DnsKey(r) => write_rr(r, TTL, out),
        RR::NSec(r) => write_rr(r, TTL, out),
        _ => unreachable!(),
    }
}

fn now() -> u32 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as u32
}

impl ProofSource for TestAttester {
    fn txt_proof<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move {
            if self.down.load(std::sync::atomic::Ordering::SeqCst) {
                return Err("attester is down".to_string());
            }
            Ok(self.proof(domain))
        })
    }
}
