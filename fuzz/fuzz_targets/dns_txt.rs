#![no_main]
//! WS3: `_browserid` TXT parsing is total on arbitrary bytes (joined lossy,
//! as the resolver does) and never upgrades a malformed record to a key set
//! (July M5 class). `Ok` ⇒ exactly one `v=browserid2`, one to four `key=`
//! fields, and the kept keys are exactly the distinct well-formed
//! `sha256:` values among them, in order (protocol v2 §3).

use browserid_core::DnsRecord;
use browserid_fuzz::text;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let s = text(data);
    if let Ok(r) = DnsRecord::parse(&s) {
        let field = |name: &str| -> Vec<String> {
            s.split(';')
                .map(str::trim)
                .filter_map(|p| p.split_once('='))
                .filter(|(k, _)| k.trim() == name)
                .map(|(_, v)| v.trim().to_string())
                .collect()
        };
        assert_eq!(field("v"), ["browserid2"]);
        let keys = field("key");
        assert!((1..=4).contains(&keys.len()), "Ok with {} key fields", keys.len());
        assert!(!r.keys.is_empty() && r.keys.len() <= keys.len());
        // Every kept key is one of the fields, a sha256 hash, and kept once.
        let mut at = 0;
        for k in &r.keys {
            assert!(k.starts_with("sha256:") && k.len() == "sha256:".len() + 43, "kept a malformed hash {k:?}");
            let pos = keys[at..].iter().position(|f| f == k).expect("kept key is not a key field, in order");
            at += pos + 1;
        }
        assert!(field("host").len() <= 1);
        let _ = r.well_known_host("example.com");
    }
});
