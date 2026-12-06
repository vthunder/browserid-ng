//! Minimal JWS helpers (three base64url parts), shared by every signed
//! object. Protocol v2 §2: the verifier is given the key, and rejects the
//! object unless its `alg` header is that key's algorithm. It never chooses
//! a key or an algorithm from `alg`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{de::DeserializeOwned, Serialize};

use crate::keys::Signer;
use crate::{Error, PublicKey, Result};

pub(crate) fn invalid(what: &str, msg: impl std::fmt::Display) -> Error {
    Error::InvalidProvisioning(format!("{what}: {msg}"))
}

fn sign_with_header<C: Serialize>(header: &serde_json::Value, claims: &C, key: &dyn Signer) -> Result<String> {
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_string(header)?);
    let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_string(claims)?);
    let message = format!("{}.{}", header_b64, claims_b64);
    let sig_b64 = URL_SAFE_NO_PAD.encode(key.sign(message.as_bytes()));
    Ok(format!("{}.{}", message, sig_b64))
}

/// Signs with a device, config or access key: `{"alg","typ"}`.
pub(crate) fn jws_sign<C: Serialize>(claims: &C, key: &dyn Signer) -> Result<String> {
    let alg = key.public_key().algorithm().jws_alg();
    sign_with_header(&serde_json::json!({ "alg": alg, "typ": "JWT" }), claims, key)
}

/// Signs with an issuer key: the header also carries `kid`.
pub(crate) fn jws_sign_issuer<C: Serialize>(claims: &C, key: &dyn Signer) -> Result<String> {
    let pk = key.public_key();
    if !pk.algorithm().allowed_for_issuer() {
        return Err(Error::UnsupportedAlgorithm(format!(
            "{} is not allowed for an issuer key",
            pk.algorithm().name()
        )));
    }
    let header = serde_json::json!({ "alg": pk.algorithm().jws_alg(), "kid": pk.key_id(), "typ": "JWT" });
    sign_with_header(&header, claims, key)
}

fn header(encoded: &str, what: &str) -> Result<serde_json::Value> {
    let part = encoded.split('.').next().unwrap_or("");
    let bytes = URL_SAFE_NO_PAD
        .decode(part)
        .map_err(|e| invalid(what, format!("bad header b64: {e}")))?;
    serde_json::from_slice(&bytes).map_err(|e| invalid(what, format!("bad header: {e}")))
}

/// The `kid` in a JWS header, if any. Unauthenticated: use it only to pick
/// which trusted key to verify under.
pub fn jws_kid(encoded: &str) -> Result<Option<String>> {
    match header(encoded, "jws")?.get("kid") {
        None => Ok(None),
        Some(serde_json::Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(invalid("jws", "kid is not a string")),
    }
}

pub(crate) fn jws_decode<C: DeserializeOwned>(encoded: &str, what: &str) -> Result<C> {
    let parts: Vec<&str> = encoded.split('.').collect();
    if parts.len() != 3 {
        return Err(invalid(what, "expected 3 JWT parts"));
    }
    let bytes = URL_SAFE_NO_PAD.decode(parts[1])?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// Verifies under `key`. The header's `alg` must be the key's algorithm,
/// and a `kid`, if present, must name the key.
pub(crate) fn jws_verify(encoded: &str, key: &PublicKey, what: &str) -> Result<()> {
    let parts: Vec<&str> = encoded.split('.').collect();
    if parts.len() != 3 {
        return Err(invalid(what, "expected 3 JWT parts"));
    }
    let header = header(encoded, what)?;
    if header.get("alg").and_then(|a| a.as_str()) != Some(key.algorithm().jws_alg()) {
        return Err(invalid(what, "JWS alg does not match the key's algorithm"));
    }
    if let Some(kid) = header.get("kid") {
        if kid.as_str() != Some(key.key_id().as_str()) {
            return Err(invalid(what, "kid does not name the key"));
        }
    }
    let message = format!("{}.{}", parts[0], parts[1]);
    let signature = URL_SAFE_NO_PAD.decode(parts[2])?;
    key.verify(message.as_bytes(), &signature)
}

/// Verifies an issuer-signed object: as [`jws_verify`], and the key must be
/// allowed for an issuer and named by a `kid`.
pub(crate) fn jws_verify_issuer(encoded: &str, key: &PublicKey, what: &str) -> Result<()> {
    if !key.algorithm().allowed_for_issuer() {
        return Err(invalid(what, "key algorithm is not allowed for an issuer"));
    }
    if jws_kid(encoded)?.is_none() {
        return Err(invalid(what, "issuer-signed object has no kid"));
    }
    jws_verify(encoded, key, what)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::RsaKeyPair;
    use crate::KeyPair;
    use serde::Deserialize;

    #[derive(Serialize, Deserialize)]
    struct Claim {
        v: u32,
    }

    fn rsa() -> RsaKeyPair {
        RsaKeyPair::from_pkcs8(include_bytes!("../tests/fixtures/TEST-ONLY-rsa3072.pk8")).unwrap()
    }

    fn resign(token: &str, header: &str, key: &dyn Signer) -> String {
        let claims = token.split('.').nth(1).unwrap();
        let msg = format!("{}.{}", URL_SAFE_NO_PAD.encode(header), claims);
        format!("{}.{}", msg, URL_SAFE_NO_PAD.encode(key.sign(msg.as_bytes())))
    }

    #[test]
    fn round_trips_with_both_algorithms() {
        let kp = KeyPair::generate();
        let token = jws_sign(&Claim { v: 7 }, &kp).unwrap();
        jws_verify(&token, &kp.public_key(), "test").unwrap();
        assert_eq!(jws_decode::<Claim>(&token, "test").unwrap().v, 7);
        assert_eq!(jws_kid(&token).unwrap(), None);

        let r = rsa();
        let token = jws_sign(&Claim { v: 8 }, &r).unwrap();
        assert!(token.starts_with(&URL_SAFE_NO_PAD.encode(r#"{"alg":"PS256","typ":"JWT"}"#)));
        jws_verify(&token, &r.public_key(), "test").unwrap();
    }

    #[test]
    fn alg_must_match_the_key_even_when_the_signature_is_good() {
        let kp = KeyPair::generate();
        let token = jws_sign(&Claim { v: 7 }, &kp).unwrap();
        for bad in [r#"{"alg":"none","typ":"JWT"}"#, r#"{"alg":"PS256","typ":"JWT"}"#, r#"{"alg":"EdDSA","typ":"JWT"}"#, r#"{"typ":"JWT"}"#] {
            assert!(jws_verify(&resign(&token, bad, &kp), &kp.public_key(), "test").is_err(), "{bad}");
        }
    }

    #[test]
    fn issuer_objects_carry_a_kid_that_names_the_key() {
        let kp = KeyPair::generate();
        let token = jws_sign_issuer(&Claim { v: 1 }, &kp).unwrap();
        assert_eq!(jws_kid(&token).unwrap(), Some(kp.public_key().key_id()));
        jws_verify_issuer(&token, &kp.public_key(), "test").unwrap();

        // No kid: fine for a device key, refused for an issuer.
        let plain = jws_sign(&Claim { v: 1 }, &kp).unwrap();
        assert!(jws_verify_issuer(&plain, &kp.public_key(), "test").is_err());

        // A kid naming another key is refused even under a good signature.
        let wrong = resign(&token, r#"{"alg":"ML-DSA-44","kid":"0000000000000000","typ":"JWT"}"#, &kp);
        assert!(jws_verify_issuer(&wrong, &kp.public_key(), "test").is_err());

        // RSA keys cannot be issuer keys.
        assert!(jws_sign_issuer(&Claim { v: 1 }, &rsa()).is_err());
    }
}
