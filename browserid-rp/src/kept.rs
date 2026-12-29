//! What was found about issuers, kept for a short while
//! ([`crate::Verifier::keep_issuers`]).
//!
//! Strangers name the issuers, and each lookup is taken from an allowance
//! this host has at the attester. So what is kept is not thrown away on a
//! stranger's word, a failure is remembered for a moment, those who ask for
//! the same domain share one lookup, and issuers never seen before get only
//! so many lookups a second.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use browserid_verifier::{Discoverer, FallbackResult, OwnRecord, VerifierError};

/// The most domains kept.
const MOST: usize = 1024;
/// How soon after something did not check against it an issuer is looked up
/// for that reason once more, whoever asks.
const LOOK_AGAIN: Duration = Duration::from_secs(30);
/// How long a lookup that failed is not tried again.
const FAILED_FOR: Duration = Duration::from_secs(10);
/// Lookups of issuers never seen before: so many at once, and so many a
/// second.
const NEW_AT_ONCE: f64 = 8.0;
const NEW_PER_SECOND: f64 = 1.0;

#[derive(Clone)]
enum Answer {
    /// What `discover` answers.
    Whole(Box<FallbackResult>),
    /// Only that the domain has no issuer of its own, until then.
    NoneOwn(Option<u64>),
}

impl Answer {
    fn expires(&self) -> Option<u64> {
        match self {
            Answer::Whole(r) => r.expires,
            Answer::NoneOwn(expires) => *expires,
        }
    }

    fn own(self) -> OwnRecord {
        let expires = self.expires();
        let found = match self {
            Answer::Whole(r) if r.is_primary => Some(*r),
            _ => None,
        };
        OwnRecord { found, expires }
    }
}

struct Found {
    /// When the lookup began.
    at: Instant,
    /// When its answer came.
    done: Instant,
    /// When it was last looked up because something did not check.
    again: Option<Instant>,
    answer: Answer,
}

struct State {
    /// Also those whose time is up, until there is need of the place: they
    /// say who has been seen before.
    found: HashMap<String, Found>,
    failed: HashMap<String, (Instant, String)>,
    /// Held by whoever looks the domain up.
    looking: HashMap<String, Arc<tokio::sync::Mutex<()>>>,
    /// Lookups left for issuers never seen before, and as of when.
    new: (f64, Instant),
}

pub(crate) struct Issuers {
    time: Duration,
    failed_for: Duration,
    state: Mutex<State>,
}

impl Issuers {
    pub(crate) fn new(time: Duration) -> Self {
        let state = State { found: HashMap::new(), failed: HashMap::new(), looking: HashMap::new(), new: (NEW_AT_ONCE, Instant::now()) };
        Self { time, failed_for: FAILED_FOR, state: Mutex::new(state) }
    }

    #[cfg(test)]
    pub(crate) fn forget_failures_after(&mut self, time: Duration) {
        self.failed_for = time;
    }

    /// `inner`, asked only for what is not kept. `accepted` are the
    /// fallbacks this verifier accepts: they are never "new".
    pub(crate) fn over<'a, D>(&'a self, inner: &'a D, accepted: &'a [String]) -> Kept<'a, D> {
        Kept { issuers: self, inner, accepted, used: Mutex::default(), fresh: Mutex::default(), stale: Mutex::default() }
    }

    fn good(&self, f: &Found) -> bool {
        f.at.elapsed() < self.time && f.answer.expires().is_some_and(|e| (chrono::Utc::now().timestamp() as u64) < e)
    }

    /// What is kept about `domain`, if it answers the question.
    fn get(&self, domain: &str, whole: bool) -> Option<Answer> {
        let state = self.state.lock().unwrap();
        let f = state.found.get(domain).filter(|f| self.good(f))?;
        (!whole || matches!(f.answer, Answer::Whole(_))).then(|| f.answer.clone())
    }

    fn put(&self, domain: &str, at: Instant, answer: Answer) {
        let mut state = self.state.lock().unwrap();
        state.failed.remove(domain);
        let again = state.found.get(domain).and_then(|old| old.again);
        let f = Found { at, done: Instant::now(), again, answer };
        if !self.good(&f) {
            return;
        }
        if state.found.len() >= MOST && !state.found.contains_key(domain) {
            state.found.retain(|_, f| self.good(f));
            if state.found.len() >= MOST {
                let oldest = state.found.iter().min_by_key(|(_, f)| f.at).map(|(d, _)| d.clone());
                oldest.map(|d| state.found.remove(&d));
            }
        }
        state.found.insert(domain.to_string(), f);
    }

    fn failure(&self, domain: &str) -> Option<String> {
        self.state.lock().unwrap().failed.get(domain).filter(|(at, _)| at.elapsed() < self.failed_for).map(|(_, why)| why.clone())
    }

    fn put_failure(&self, domain: &str, why: String) {
        let mut state = self.state.lock().unwrap();
        state.failed.retain(|_, (at, _)| at.elapsed() < self.failed_for);
        if state.failed.len() < MOST {
            state.failed.insert(domain.to_string(), (Instant::now(), why));
        }
    }

    fn looking(&self, domain: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut state = self.state.lock().unwrap();
        if state.looking.len() >= MOST {
            state.looking.retain(|_, l| Arc::strong_count(l) > 1);
        }
        state.looking.entry(domain.to_string()).or_default().clone()
    }

    /// Whether `domain` may be looked up as an issuer now.
    fn may_look(&self, domain: &str) -> bool {
        let mut state = self.state.lock().unwrap();
        if state.found.get(domain).is_some_and(|f| matches!(&f.answer, Answer::Whole(r) if r.is_primary)) {
            return true;
        }
        let (left, at) = state.new;
        let left = (left + at.elapsed().as_secs_f64() * NEW_PER_SECOND).min(NEW_AT_ONCE);
        let may = left >= 1.0;
        state.new = (if may { left - 1.0 } else { left }, Instant::now());
        may
    }
}

pub(crate) struct Kept<'a, D> {
    issuers: &'a Issuers,
    inner: &'a D,
    accepted: &'a [String],
    /// The domains answered from what was kept before.
    used: Mutex<HashSet<String>>,
    /// Those looked up for this check: asking again would tell nothing new.
    fresh: Mutex<HashSet<String>>,
    /// Those to look up although they are kept.
    stale: Mutex<HashSet<String>>,
}

impl<D> Kept<'_, D> {
    /// Has what was answered from before looked up once more, except what was
    /// a moment ago for the same reason, and says whether there is any such.
    pub(crate) fn look_again(&self) -> bool {
        let used = std::mem::take(&mut *self.used.lock().unwrap());
        let mut state = self.issuers.state.lock().unwrap();
        let mut stale = self.stale.lock().unwrap();
        for domain in used {
            if let Some(f) = state.found.get_mut(&domain).filter(|f| f.again.is_none_or(|t| t.elapsed() >= LOOK_AGAIN)) {
                f.again = Some(Instant::now());
                stale.insert(domain);
            }
        }
        !stale.is_empty()
    }
}

impl<D: Discoverer> Kept<'_, D> {
    async fn ask(&self, domain: &str, whole: bool) -> Result<Answer, VerifierError> {
        let asked = Instant::now();
        let kept = self.issuers.get(domain, whole);
        let stale = self.stale.lock().unwrap().remove(domain);
        if let Some(answer) = kept.clone().filter(|_| !stale) {
            if !self.fresh.lock().unwrap().contains(domain) {
                self.used.lock().unwrap().insert(domain.to_string());
            }
            return Ok(answer);
        }

        let looking = self.issuers.looking(domain);
        let _one = looking.lock().await;
        // Another may have looked it up meanwhile.
        let since = self.issuers.state.lock().unwrap().found.get(domain).is_some_and(|f| f.done >= asked);
        if let Some(answer) = self.issuers.get(domain, whole).filter(|_| since) {
            self.fresh.lock().unwrap().insert(domain.to_string());
            return Ok(answer);
        }
        let refused = |why: String| match &kept {
            // A lookup that fails says nothing against what is kept.
            Some(answer) => Ok(answer.clone()),
            None => Err(VerifierError::Discovery(why)),
        };
        if let Some(why) = self.issuers.failure(domain) {
            return refused(why);
        }
        // That a domain has no issuer is asked only once a certificate for
        // it has been found good, so a stranger cannot have it asked.
        if whole && !self.accepted.iter().any(|a| a == domain) && !self.issuers.may_look(domain) {
            return refused("too many new issuers are being looked up".into());
        }
        let at = Instant::now();
        let found = if whole {
            self.inner.discover(domain).await.map(|r| Answer::Whole(Box::new(r)))
        } else {
            self.inner.discover_own(domain).await.map(|own| own.found.map_or(Answer::NoneOwn(own.expires), |r| Answer::Whole(Box::new(r))))
        };
        match found {
            Ok(answer) => {
                self.issuers.put(domain, at, answer.clone());
                self.fresh.lock().unwrap().insert(domain.to_string());
                Ok(answer)
            }
            Err(e) => {
                let why = match e {
                    VerifierError::Discovery(why) => why,
                    e => e.to_string(),
                };
                self.issuers.put_failure(domain, why.clone());
                refused(why)
            }
        }
    }
}

impl<D: Discoverer> Discoverer for Kept<'_, D> {
    fn discover(&self, domain: &str) -> impl Future<Output = Result<FallbackResult, VerifierError>> + Send {
        let domain = domain.to_string();
        async move {
            match self.ask(&domain, true).await? {
                Answer::Whole(r) => Ok(*r),
                Answer::NoneOwn(_) => Err(VerifierError::Discovery(format!("{domain} has no issuer"))),
            }
        }
    }

    fn discover_own(&self, domain: &str) -> impl Future<Output = Result<OwnRecord, VerifierError>> + Send {
        let domain = domain.to_string();
        async move { Ok(self.ask(&domain, false).await?.own()) }
    }
}
