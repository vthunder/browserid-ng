//! For other crates' tests: the production path against stand-ins on this
//! machine.

use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

static LOCAL: AtomicBool = AtomicBool::new(false);

/// From now on, in this process, addresses `127.*` are reached as public
/// hosts are, over plain HTTP and on any port. (Names ending in
/// `.silent.test` never resolve: `browserid_dnssec::names`.)
pub fn reach_local_hosts() {
    LOCAL.store(true, SeqCst);
}

pub(crate) fn local() -> bool {
    LOCAL.load(SeqCst)
}
