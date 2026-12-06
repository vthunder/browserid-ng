//! Tests for DNS TXT record parsing (protocol v2 §3)

use browserid_core::{DnsRecord, KeyPair, PublicKey};

fn key() -> PublicKey {
    KeyPair::generate().public_key()
}

mod dns_record_parsing {
    use super::*;

    #[test]
    fn test_parse_minimal_record() {
        let k = key();
        let record = DnsRecord::parse(&format!("v=browserid2; key={}", k.key_hash())).unwrap();
        assert_eq!(record.keys, vec![k.key_hash()]);
        assert!(record.contains(&k));
        assert!(!record.contains(&key()));
        assert!(record.host.is_none());
    }

    #[test]
    fn test_format_round_trips() {
        let (a, b) = (key(), key());
        let txt = DnsRecord::format(&[a.clone(), b.clone()], Some("idp.example.com"));
        let record = DnsRecord::parse(&txt).unwrap();
        assert!(record.contains(&a) && record.contains(&b));
        assert_eq!(record.host.as_deref(), Some("idp.example.com"));
        // One key and a host fits one 255-byte TXT string; so do four keys.
        assert!(DnsRecord::format(&[a.clone()], Some("idp.example.com")).len() < 255);
        assert!(DnsRecord::format(&[a, b, key(), key()], None).len() < 255);
    }

    #[test]
    fn test_whitespace_order_and_unknown_fields() {
        let k = key();
        let h = k.key_hash();
        for txt in [
            format!("  v=browserid2 ;  key={h} "),
            format!("key={h}; host=idp.example.com; v=browserid2"),
            format!("v=browserid2; key={h}; future-field=value; x=1; x=2"),
        ] {
            assert!(DnsRecord::parse(&txt).unwrap().contains(&k), "{txt}");
        }
    }

    #[test]
    fn test_one_to_four_keys() {
        let hashes: Vec<String> = (0..5).map(|_| format!("key={}", key().key_hash())).collect();
        assert_eq!(DnsRecord::parse(&format!("v=browserid2; {}", hashes[..4].join("; "))).unwrap().keys.len(), 4);
        assert!(DnsRecord::parse(&format!("v=browserid2; {}", hashes.join("; "))).is_err());
        assert!(DnsRecord::parse("v=browserid2").is_err());
        assert!(DnsRecord::parse("v=browserid2; host=idp.example.com").is_err());
    }

    #[test]
    fn test_unknown_hash_scheme_is_ignored() {
        let k = key();
        let record = DnsRecord::parse(&format!("v=browserid2; key=sha3-256:AAAA; key={}", k.key_hash())).unwrap();
        assert_eq!(record.keys, vec![k.key_hash()]);
        // A record left with no usable key is rejected.
        assert!(DnsRecord::parse("v=browserid2; key=sha3-256:AAAA").is_err());
        // An unknown-scheme key still counts toward the limit of four.
        let junk = "key=x:1; key=x:2; key=x:3; key=x:4";
        assert!(DnsRecord::parse(&format!("v=browserid2; {junk}; key={}", k.key_hash())).is_err());
    }

    #[test]
    fn test_malformed_hashes_are_not_usable() {
        let h = key().key_hash();
        for bad in [
            h[..h.len() - 1].to_string(),                // too short
            format!("{h}A"),                             // too long
            format!("{}=", h),                           // padded
            h.replace("sha256:", ""),                    // bare
            "sha256:not-valid-base64!!!".to_string(),
            "sha256:".to_string(),
        ] {
            assert!(DnsRecord::parse(&format!("v=browserid2; key={bad}")).is_err(), "{bad}");
        }
    }

    /// An ambiguous record must not resolve silently (audit 2026-11 W2-6).
    #[test]
    fn test_repeated_fields_reject() {
        let h = key().key_hash();
        for txt in [
            format!("v=browserid2; v=browserid2; key={h}"),
            format!("v=browserid2; key={h}; key={h}"),
            format!("v=browserid2; key={h}; host=x.example; host=y.example"),
        ] {
            assert!(DnsRecord::parse(&txt).is_err(), "{txt}");
        }
    }

    #[test]
    fn test_version() {
        let k = key();
        let h = k.key_hash();
        assert!(DnsRecord::parse(&format!("key={h}")).is_err());
        assert!(DnsRecord::parse(&format!("v=browserid3; key={h}")).is_err());
        // The v1 record is not a v2 record, and a v1-shaped body under v2 has no key.
        let v1 = "v=browserid1; public-key-algorithm=Ed25519; public-key=7UkoxijRwsbq6QM4kFmVYSlZJzpcY_k2NsFGFKyHN9E";
        assert!(DnsRecord::parse(v1).is_err());
        assert!(!DnsRecord::is_v2(v1));
        assert!(DnsRecord::is_v2(&format!("v=browserid2; key={h}")));
        assert!(DnsRecord::parse("v=browserid2; public-key-algorithm=Ed25519; public-key=AAAA").is_err());
    }

    #[test]
    fn test_select_keeps_only_vouched_keys() {
        let (a, b, c) = (key(), key(), key());
        let record = DnsRecord::parse(&DnsRecord::format(&[a.clone(), b.clone()], None)).unwrap();
        let served = [c.clone(), b.clone()];
        assert_eq!(record.select(&served), vec![&b]);
    }

    #[test]
    fn test_well_known_host() {
        let k = key();
        let with = DnsRecord::parse(&DnsRecord::format(&[k.clone()], Some("idp.example.com"))).unwrap();
        assert_eq!(with.well_known_host("example.com"), "idp.example.com");
        let without = DnsRecord::parse(&DnsRecord::format(&[k], None)).unwrap();
        assert_eq!(without.well_known_host("example.com"), "example.com");
        assert!(DnsRecord::parse(&format!("v=browserid2; key={}; host=", key().key_hash())).is_err());
    }
}

mod dnssec_status {
    use browserid_core::{DnssecStatus, DnsLookupResult, KeyPair, DnsRecord};

    #[test]
    fn test_secure_is_secure() {
        assert!(DnssecStatus::Secure.is_secure());
        assert!(!DnssecStatus::Insecure.is_secure());
        assert!(!DnssecStatus::Bogus.is_secure());
    }

    #[test]
    fn test_insecure_allows_fallback() {
        assert!(!DnssecStatus::Secure.allows_fallback());
        assert!(DnssecStatus::Insecure.allows_fallback());
        assert!(!DnssecStatus::Bogus.allows_fallback());
    }

    #[test]
    fn test_bogus_is_bogus() {
        assert!(!DnssecStatus::Secure.is_bogus());
        assert!(!DnssecStatus::Insecure.is_bogus());
        assert!(DnssecStatus::Bogus.is_bogus());
    }

    #[test]
    fn test_lookup_result_constructors() {
        let key = KeyPair::generate();
        let txt = DnsRecord::format(&[key.public_key()], None);
        let record = DnsRecord::parse(&txt).unwrap();

        let secure = DnsLookupResult::secure(record);
        assert!(secure.record.is_some());
        assert_eq!(secure.dnssec_status, DnssecStatus::Secure);

        let nxdomain = DnsLookupResult::secure_nxdomain();
        assert!(nxdomain.record.is_none());
        assert_eq!(nxdomain.dnssec_status, DnssecStatus::Secure);

        let insecure = DnsLookupResult::insecure();
        assert!(insecure.record.is_none());
        assert_eq!(insecure.dnssec_status, DnssecStatus::Insecure);

        let bogus = DnsLookupResult::bogus();
        assert!(bogus.record.is_none());
        assert_eq!(bogus.dnssec_status, DnssecStatus::Bogus);
    }
}
