//! Verified status lists, kept for a few minutes.
//!
//! Whoever presents something says which lists are read, and a list of a few
//! KB may unpack to 4 MiB. So there is a limit in bytes, and a small number
//! of lists for any one issuer.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use browserid_core::StatusListToken;

/// Ceiling on how long a foreign issuer's status list is honored, regardless
/// of the `ttl` it declares (audit M3). Matches the reference 5-minute window.
pub(crate) const MAX_TTL_SECONDS: i64 = 300;
/// Memory for all of them.
const MOST_BYTES: usize = 32 * 1024 * 1024;
const MOST_LISTS: usize = 1024;
const MOST_PER_ISSUER: usize = 4;

struct Held {
    token: Arc<StatusListToken>,
    fetched: Instant,
    bytes: usize,
}

impl Held {
    /// By the list's own date and by when it was fetched, whichever ends
    /// first: an issuer whose clock is ahead gets no more time.
    fn fresh(&self) -> bool {
        let ttl = self.token.claims().ttl.clamp(0, MAX_TTL_SECONDS) as u64;
        self.token.is_fresh_capped(0, MAX_TTL_SECONDS) && self.fetched.elapsed() <= Duration::from_secs(ttl)
    }
}

/// Status lists that were fetched and verified, by address.
#[derive(Default)]
pub struct StatusLists(Mutex<HashMap<String, Held>>);

impl StatusLists {
    pub fn new() -> Self {
        Self::default()
    }

    /// Keeps a list the caller has verified, fetched just now. Others may
    /// have to go for it, and if it is the largest it may not be kept.
    pub fn insert(&self, uri: impl Into<String>, token: impl Into<Arc<StatusListToken>>) {
        self.insert_fetched_at(uri.into(), token.into(), Instant::now());
    }

    fn insert_fetched_at(&self, uri: String, token: Arc<StatusListToken>, fetched: Instant) {
        let mut lists = self.0.lock().unwrap();
        lists.retain(|_, h| h.fresh());
        let bytes = token.footprint() + 2 * uri.len();
        lists.insert(uri, Held { token: token.clone(), fetched, bytes });
        let oldest = |lists: &HashMap<String, Held>, iss: Option<&str>| {
            lists.iter().filter(|(_, h)| iss.is_none_or(|i| h.token.claims().iss == i)).min_by_key(|(_, h)| h.fetched).map(|(uri, _)| uri.clone())
        };
        let iss = &token.claims().iss;
        while lists.values().filter(|h| h.token.claims().iss == *iss).count() > MOST_PER_ISSUER {
            let Some(uri) = oldest(&lists, Some(iss)) else { break };
            lists.remove(&uri);
        }
        while lists.len() > MOST_LISTS {
            let Some(uri) = oldest(&lists, None) else { break };
            lists.remove(&uri);
        }
        // The largest go first, so that nobody's large ones push out
        // everybody else's small ones.
        while lists.values().map(|h| h.bytes).sum::<usize>() > MOST_BYTES {
            let Some(uri) = lists.iter().max_by_key(|(_, h)| (h.bytes, std::cmp::Reverse(h.fetched))).map(|(uri, _)| uri.clone()) else { break };
            lists.remove(&uri);
        }
    }

    /// The list at `uri` while it may still be used, and when it was fetched.
    pub(crate) fn get(&self, uri: &str) -> Option<(Arc<StatusListToken>, Instant)> {
        let mut lists = self.0.lock().unwrap();
        let held = lists.get(uri)?;
        if held.fresh() {
            return Some((held.token.clone(), held.fetched));
        }
        lists.remove(uri);
        None
    }

    pub fn remove(&self, uri: &str) {
        self.0.lock().unwrap().remove(uri);
    }

    pub fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// About how many bytes of memory they take.
    pub fn bytes(&self) -> usize {
        self.0.lock().unwrap().values().map(|h| h.bytes).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use browserid_core::{KeyPair, StatusList};

    fn list(iss: &str, uri: &str, capacity: u64) -> StatusListToken {
        StatusListToken::create(iss, uri, &StatusList::from_revoked([], capacity), &KeyPair::from_seed(&[1; 32]).unwrap()).unwrap()
    }

    #[test]
    fn a_few_for_each_issuer_the_latest() {
        let lists = StatusLists::new();
        lists.insert("https://honest.test/s", list("honest.test", "https://honest.test/s", 1024));
        for i in 0..20 {
            let uri = format!("https://evil.test/{i}");
            lists.insert(uri.as_str(), list("evil.test", &uri, 1024));
        }
        assert_eq!(lists.len(), MOST_PER_ISSUER + 1);
        assert!(lists.get("https://honest.test/s").is_some());
        assert!(lists.get("https://evil.test/19").is_some() && lists.get("https://evil.test/0").is_none());
    }

    #[test]
    fn large_ones_do_not_push_out_small_ones() {
        let lists = StatusLists::new();
        lists.insert("https://honest.test/s", list("honest.test", "https://honest.test/s", 1024));
        for i in 0..20 {
            let uri = format!("https://{i}.evil.test/s");
            lists.insert(uri.as_str(), list(&format!("{i}.evil.test"), &uri, u64::MAX));
            assert!(lists.bytes() <= MOST_BYTES);
        }
        assert!(lists.len() >= 7, "{}", lists.len());
        assert!(lists.get("https://honest.test/s").is_some());
    }

    #[test]
    fn the_time_counts_from_the_fetch_when_the_issuers_clock_is_ahead() {
        let (lists, uri) = (StatusLists::new(), "https://honest.test/s");
        // Dated now, so by its own date it is fresh; fetched over 300 s ago.
        let Some(at) = Instant::now().checked_sub(Duration::from_secs(301)) else { return };
        lists.insert_fetched_at(uri.into(), list("honest.test", uri, 8).into(), at);
        assert!(lists.get(uri).is_none() && lists.is_empty());
        lists.insert(uri, list("honest.test", uri, 8));
        assert!(lists.get(uri).is_some());
    }
}
