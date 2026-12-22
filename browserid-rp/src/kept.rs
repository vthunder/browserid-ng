//! What was found about issuers, kept for a short while
//! ([`crate::Verifier::keep_issuers`]).

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant};

use browserid_verifier::{Discoverer, FallbackResult, VerifierError};

/// The most domains kept. They are named by whoever presents something, so
/// there must be a limit; past it, a domain is looked up each time.
const MOST: usize = 1024;

struct Found {
    at: Instant,
    result: FallbackResult,
}

pub(crate) struct Issuers {
    time: Duration,
    found: RwLock<HashMap<String, Found>>,
}

impl Issuers {
    pub(crate) fn new(time: Duration) -> Self {
        Self { time, found: RwLock::default() }
    }

    /// `inner`, asked only for what is not kept.
    pub(crate) fn over<'a, D>(&'a self, inner: &'a D) -> Kept<'a, D> {
        Kept { issuers: self, inner, used: Mutex::default(), fresh: Mutex::default() }
    }

    fn good(&self, f: &Found) -> bool {
        f.at.elapsed() < self.time && f.result.expires.is_some_and(|e| (chrono::Utc::now().timestamp() as u64) < e)
    }

    fn get(&self, domain: &str) -> Option<FallbackResult> {
        self.found.read().unwrap().get(domain).filter(|f| self.good(f)).map(|f| f.result.clone())
    }

    fn put(&self, domain: &str, at: Instant, result: &FallbackResult) {
        let f = Found { at, result: result.clone() };
        if !self.good(&f) {
            return;
        }
        let mut found = self.found.write().unwrap();
        if found.len() >= MOST && !found.contains_key(domain) {
            found.retain(|_, f| self.good(f));
        }
        if found.len() < MOST || found.contains_key(domain) {
            found.insert(domain.to_string(), f);
        }
    }
}

pub(crate) struct Kept<'a, D> {
    issuers: &'a Issuers,
    inner: &'a D,
    /// The domains answered from what was kept before.
    used: Mutex<HashSet<String>>,
    /// Those looked up for this check: asking again would tell nothing new.
    fresh: Mutex<HashSet<String>>,
}

impl<D> Kept<'_, D> {
    /// Forgets what was answered from before, and says whether there was any.
    pub(crate) fn forget_used(&self) -> bool {
        let used = std::mem::take(&mut *self.used.lock().unwrap());
        let mut found = self.issuers.found.write().unwrap();
        for domain in &used {
            found.remove(domain);
        }
        !used.is_empty()
    }
}

impl<D: Discoverer + Sync> Discoverer for Kept<'_, D> {
    fn discover(&self, domain: &str) -> impl Future<Output = Result<FallbackResult, VerifierError>> + Send {
        let domain = domain.to_string();
        async move {
            if let Some(result) = self.issuers.get(&domain) {
                if !self.fresh.lock().unwrap().contains(&domain) {
                    self.used.lock().unwrap().insert(domain);
                }
                return Ok(result);
            }
            let at = Instant::now();
            let result = self.inner.discover(&domain).await?;
            self.issuers.put(&domain, at, &result);
            self.fresh.lock().unwrap().insert(domain);
            Ok(result)
        }
    }
}
