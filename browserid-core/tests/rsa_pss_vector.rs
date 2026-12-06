//! A frozen RSA-PSS signature made by WebCrypto (what a browser key
//! produces) verifies here, and one with another salt length does not.
//! Protocol v2 §2. The agent SDK checks the same file.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use browserid_core::{Algorithm, PublicKey};

#[test]
fn webcrypto_rsa_pss_signature_verifies() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../test-vectors/rsa-pss-webcrypto-v2.json")).unwrap();
    let key = PublicKey::parse(v["key"].as_str().unwrap()).unwrap();
    assert_eq!(key.algorithm(), Algorithm::Rsa3072PssSha256);

    let split = |jws: &str| -> (String, Vec<u8>) {
        let (msg, sig) = jws.rsplit_once('.').unwrap();
        (msg.to_string(), URL_SAFE_NO_PAD.decode(sig).unwrap())
    };
    let (msg, sig) = split(v["jws"].as_str().unwrap());
    key.verify(msg.as_bytes(), &sig).unwrap();
    assert!(key.verify(format!("{msg}x").as_bytes(), &sig).is_err());

    let (msg, sig) = split(v["reject"]["wrong_salt_length"].as_str().unwrap());
    assert!(key.verify(msg.as_bytes(), &sig).is_err(), "a 20-byte salt must not verify");
}
