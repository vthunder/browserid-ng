//! Resolving an issuer (protocol v2 §3.2).
//!
//! 1. If the real DNS chain for the record validates and meets the bar,
//!    its answer is authoritative.
//! 2. Otherwise the attester's answer is authoritative.
//! 3. An authenticated denial means the domain has no issuer. Any other
//!    failure is a hard reject, never a denial.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dnssec_prover::query::build_txt_proof_async;
use dnssec_prover::rr::RR;
use dnssec_prover::ser::parse_rr_stream;

use crate::proof::{record_name, verify_proof, Anchor, ProofError, Proven, TrustConfig, BAR};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Something that can fetch an RFC 9102 proof for a domain's record.
/// `Err` is a transport failure: no answer was obtained.
pub trait ProofSource: Send + Sync {
    fn txt_proof<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, Result<Vec<u8>, String>>;
}

/// How long the address of a DNS server named by host is used again.
const ADDRESS_KEPT: Duration = Duration::from_secs(60);

/// A DNS server reached over TCP: a recursive resolver for the real chain,
/// or the attester.
pub struct TcpProofSource {
    /// `ip:port`, or `host:port`.
    target: String,
    timeout: Duration,
    /// Where the host was last found.
    last: Mutex<Option<(Instant, SocketAddr)>>,
}

impl TcpProofSource {
    pub fn new(addr: SocketAddr) -> Self {
        Self { target: addr.to_string(), timeout: Duration::from_secs(5), last: Mutex::new(None) }
    }

    /// `host:port`. The name is resolved when a query needs it, so a process
    /// can start without DNS and follows the host when it moves.
    pub fn from_host(addr: &str) -> Result<Self, String> {
        let (host, port) = addr.rsplit_once(':').ok_or_else(|| format!("{addr}: expected host:port"))?;
        if host.is_empty() || port.parse::<u16>().is_err() {
            return Err(format!("{addr}: expected host:port"));
        }
        Ok(Self { target: addr.to_string(), timeout: Duration::from_secs(5), last: Mutex::new(None) })
    }

    async fn addr(&self) -> Result<SocketAddr, String> {
        if let Ok(a) = self.target.parse::<SocketAddr>() {
            return Ok(a);
        }
        let last = *self.last.lock().unwrap();
        if let Some((at, addr)) = last {
            if at.elapsed() < ADDRESS_KEPT {
                return Ok(addr);
            }
        }
        let (host, port) = self.target.rsplit_once(':').ok_or("expected host:port")?;
        let port = port.parse::<u16>().map_err(|e| e.to_string())?;
        let found = match crate::names::resolve(host).await {
            Ok(ips) => ips,
            // Where it was before is the best guess there is. Its answers
            // are signed, so a wrong address only fails.
            Err(e) => return last.map(|(_, addr)| addr).ok_or_else(|| format!("cannot resolve {}: {e}", self.target)),
        };
        let mut addrs = found.into_iter().map(|ip| SocketAddr::new(ip, port));
        let mut addr = addrs.next().ok_or_else(|| format!("{} has no address", self.target))?;
        // With several, one that takes connections.
        for other in addrs {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                break;
            }
            addr = other;
        }
        *self.last.lock().unwrap() = Some((Instant::now(), addr));
        Ok(addr)
    }

    /// A query that failed says the host may have moved.
    fn forget(&self) {
        if let Some((at, _)) = self.last.lock().unwrap().as_mut() {
            *at = at.checked_sub(ADDRESS_KEPT).unwrap_or(*at);
        }
    }
}

impl ProofSource for TcpProofSource {
    fn txt_proof<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move {
            let name = record_name(domain).map_err(|e| e.to_string())?;
            let fetch = async {
                let addr = self.addr().await?;
                build_txt_proof_async(addr, &name).await.map_err(|e| format!("{e:?}"))
            };
            let done = match tokio::time::timeout(self.timeout, fetch).await {
                Ok(Ok((proof, _ttl))) => Ok(proof),
                Ok(Err(e)) => Err(e),
                Err(_) => Err("timed out".to_string()),
            };
            if done.is_err() {
                self.forget();
            }
            done
        })
    }
}

/// Why a domain could not be resolved. Never a denial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveError {
    /// No answer could be obtained from the attester.
    Unavailable(String),
    /// An answer was obtained and did not validate.
    Invalid(ProofError),
}

impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ResolveError::Unavailable(m) => write!(f, "no authenticated answer: {m}"),
            ResolveError::Invalid(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ResolveError {}

/// A validated answer and the proof it came from.
#[derive(Debug, Clone, PartialEq)]
pub struct Resolved {
    pub proven: Proven,
    /// The RFC 9102 proof, for offline verification by others (§6.2).
    pub proof: Vec<u8>,
}

/// How long the answer to "could any real chain meet the bar?" is reused.
const ROOT_PROBE_TTL: Duration = Duration::from_secs(3600);
/// Budget within which a failed attester fetch is retried once.
pub const TRANSPORT_RETRY_BUDGET: Duration = Duration::from_secs(2);

pub struct Resolver {
    trust: TrustConfig,
    attester: Option<Arc<dyn ProofSource>>,
    real: Option<Arc<dyn ProofSource>>,
    root_meets_bar: Mutex<Option<(Instant, bool)>>,
}

impl Resolver {
    /// `attester` is where attester proofs come from; `real`, where real
    /// DNSSEC chains come from (a recursive resolver). Either may be absent.
    pub fn new(trust: TrustConfig, attester: Option<Arc<dyn ProofSource>>, real: Option<Arc<dyn ProofSource>>) -> Self {
        Self { trust, attester, real, root_meets_bar: Mutex::new(None) }
    }

    pub fn trust(&self) -> &TrustConfig {
        &self.trust
    }

    /// Records what a real proof says about the root zone. If the root
    /// publishes no key with a bar algorithm, no real chain can meet the
    /// bar, and none is fetched again for a while.
    ///
    /// This reads the proof before it is validated, on purpose. Lying here
    /// can only send the verifier to the attester, which blocking the real
    /// chain does anyway.
    fn note_root_keys(&self, proof: &[u8]) {
        let Ok(rrs) = parse_rr_stream(proof) else { return };
        let mut root_keys = rrs.iter().filter_map(|rr| match rr {
            RR::DnsKey(k) if k.name.as_str() == "." => Some(k.alg),
            _ => None,
        }).peekable();
        if root_keys.peek().is_none() { return; }
        let meets = root_keys.any(|alg| BAR.contains(&alg));
        *self.root_meets_bar.lock().unwrap() = Some((Instant::now(), meets));
    }

    fn real_chain_is_pointless(&self) -> bool {
        matches!(*self.root_meets_bar.lock().unwrap(), Some((at, false)) if at.elapsed() < ROOT_PROBE_TTL)
    }

    /// Resolves `domain` now.
    pub async fn resolve(&self, domain: &str) -> Result<Resolved, ResolveError> {
        let at = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        self.resolve_at(domain, at).await
    }

    /// Resolves `domain`, judging proofs at UNIX time `at`.
    pub async fn resolve_at(&self, domain: &str, at: u64) -> Result<Resolved, ResolveError> {
        record_name(domain).map_err(ResolveError::Invalid)?;

        if let Some(real) = &self.real {
            if !self.real_chain_is_pointless() {
                if let Ok(proof) = real.txt_proof(domain).await {
                    self.note_root_keys(&proof);
                    // A real chain that validates and meets the bar wins.
                    // Anything else falls through to the attester.
                    if let Ok(proven) = verify_proof(&self.trust, domain, Anchor::DnsRoot, &proof, at) {
                        return Ok(Resolved { proven, proof });
                    }
                }
            }
        }

        let attester = self
            .attester
            .as_ref()
            .ok_or_else(|| ResolveError::Unavailable("no attester is configured".into()))?;
        let started = Instant::now();
        let proof = match attester.txt_proof(domain).await {
            Ok(p) => p,
            Err(first) if started.elapsed() < TRANSPORT_RETRY_BUDGET => {
                tracing::debug!("attester fetch for {domain} failed ({first}); retrying once");
                attester.txt_proof(domain).await.map_err(ResolveError::Unavailable)?
            }
            Err(e) => return Err(ResolveError::Unavailable(e)),
        };
        let proven = verify_proof(&self.trust, domain, Anchor::Attester, &proof, at).map_err(ResolveError::Invalid)?;
        Ok(Resolved { proven, proof })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TestAttester;
    use browserid_core::KeyPair;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A real-DNS source that counts fetches and returns a fixed result.
    struct Real(AtomicUsize, Result<Vec<u8>, String>);
    impl ProofSource for Real {
        fn txt_proof<'a>(&'a self, _domain: &'a str) -> BoxFuture<'a, Result<Vec<u8>, String>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move { self.1.clone() })
        }
    }

    fn setup() -> (Arc<TestAttester>, browserid_core::PublicKey) {
        let a = Arc::new(TestAttester::new(9));
        let k = KeyPair::from_seed(&[1; 32]).unwrap().public_key();
        a.attest("example.com", &[k.clone()], None);
        (a, k)
    }

    #[tokio::test]
    async fn the_attester_answers_when_no_real_chain_meets_the_bar() {
        let (a, k) = setup();
        let r = Resolver::new(a.trust(), Some(a.clone()), None);
        let got = r.resolve("example.com").await.unwrap();
        assert_eq!(got.proven.anchor, Anchor::Attester);
        assert!(got.proven.record.unwrap().contains(&k));
        // The proof it returns verifies offline.
        let at = got.proven.valid_from + 10;
        assert!(verify_proof(&a.trust(), "example.com", Anchor::Attester, &got.proof, at).is_ok());
        // A domain it does not attest is denied, not an error.
        assert_eq!(r.resolve("unknown.example").await.unwrap().proven.record, None);
    }

    #[tokio::test]
    async fn an_unreachable_or_untrusted_attester_is_a_reject_not_a_denial() {
        let (a, _) = setup();
        let r = Resolver::new(a.trust(), Some(a.clone()), None);
        a.down.store(true, Ordering::SeqCst);
        assert!(matches!(r.resolve("example.com").await, Err(ResolveError::Unavailable(_))));
        assert!(matches!(r.resolve("unknown.example").await, Err(ResolveError::Unavailable(_))));
        a.down.store(false, Ordering::SeqCst);

        // Answers signed by an attester we do not pin.
        let r = Resolver::new(TestAttester::new(8).trust(), Some(a.clone()), None);
        assert!(matches!(r.resolve("example.com").await, Err(ResolveError::Invalid(_))));
        assert!(matches!(r.resolve("unknown.example").await, Err(ResolveError::Invalid(_))));

        // No attester at all.
        let r = Resolver::new(a.trust(), None, None);
        assert!(matches!(r.resolve("example.com").await, Err(ResolveError::Unavailable(_))));
    }

    #[tokio::test]
    async fn a_real_chain_below_the_bar_is_not_used_and_not_fetched_again() {
        let (a, k) = setup();
        // A "real" source that returns a chain rooted in an RSA key: it
        // shows the root has no bar-algorithm key.
        let mut below = Vec::new();
        let root_rsa = dnssec_prover::rr::DnsKey { name: ".".try_into().unwrap(), flags: 257, protocol: 3, alg: 8, pubkey: vec![1; 260] };
        dnssec_prover::ser::write_rr(&root_rsa, 300, &mut below);
        let real = Arc::new(Real(AtomicUsize::new(0), Ok(below)));
        let r = Resolver::new(a.trust(), Some(a.clone()), Some(real.clone()));
        for _ in 0..3 {
            let got = r.resolve("example.com").await.unwrap();
            assert_eq!(got.proven.anchor, Anchor::Attester);
            assert!(got.proven.record.unwrap().contains(&k));
        }
        assert_eq!(real.0.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_failing_real_source_falls_through_to_the_attester() {
        let (a, _) = setup();
        let real = Arc::new(Real(AtomicUsize::new(0), Err("no AD".into())));
        let r = Resolver::new(a.trust(), Some(a.clone()), Some(real.clone()));
        assert!(r.resolve("example.com").await.unwrap().proven.record.is_some());
        assert!(r.resolve("example.com").await.unwrap().proven.record.is_some());
        // Nothing was learned about the root, so it is asked each time.
        assert_eq!(real.0.load(Ordering::SeqCst), 2);
    }

    /// An attester proof cannot be passed off as a real chain, even though
    /// every link in it uses a bar algorithm.
    #[tokio::test]
    async fn an_attester_proof_served_as_a_real_chain_is_not_a_real_chain() {
        let (a, _) = setup();
        let rogue = TestAttester::new(7);
        rogue.attest("example.com", &[KeyPair::generate().public_key()], None);
        let real = Arc::new(Real(AtomicUsize::new(0), Ok(rogue.proof("example.com"))));
        let r = Resolver::new(a.trust(), Some(a.clone()), Some(real));
        let got = r.resolve("example.com").await.unwrap();
        assert_eq!(got.proven.anchor, Anchor::Attester);
        assert!(got.proven.record.unwrap().contains(&KeyPair::from_seed(&[1; 32]).unwrap().public_key()));
    }
}
