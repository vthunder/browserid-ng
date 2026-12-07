//! Verify a presentation from a deployed issuer exactly as a relying party
//! would: issuer keys from the reference attester, status lists fetched,
//! nothing pinned. Needs the network and a fresh presentation, so it is
//! ignored by default:
//!
//! ```text
//! LIVE_PRESENTATION_FILE=assertion.txt LIVE_AUDIENCE=http://127.0.0.1:1234 \
//! LIVE_FALLBACK=id.dsp.fyi \
//!   cargo test -p browserid-rp --test live_rehearsal -- --ignored --nocapture
//! ```
//!
//! `scripts/v2-rehearsal/sign-in.mjs` produces the file and prints the audience.

use browserid_dnssec::DnsFetcher;
use browserid_rp::Verifier;

#[tokio::test]
#[ignore = "needs the network and a fresh presentation"]
async fn a_live_presentation_verifies_through_the_attester() {
    let (Ok(file), Ok(audience)) = (std::env::var("LIVE_PRESENTATION_FILE"), std::env::var("LIVE_AUDIENCE")) else {
        eprintln!("LIVE_PRESENTATION_FILE and LIVE_AUDIENCE are not set; nothing checked");
        return;
    };
    let presentation = std::fs::read_to_string(file).expect("presentation file");
    let mut verifier = Verifier::new(audience);
    if let Ok(fallback) = std::env::var("LIVE_FALLBACK") {
        verifier = verifier.accept_fallback(fallback);
    }
    let fetcher = DnsFetcher::new().expect("fetcher");
    let who = verifier.verify_dnssec(presentation.trim(), &fetcher).await.expect("the presentation verifies");
    println!("verified: email={} issuer={} holder={:?} scopes={:?}", who.email, who.issuer, who.holder, who.scopes);
}
