//! Typed keys (protocol v2 §2).
//!
//! A public key is the string `<algorithm>:<base64url>`. The algorithm is
//! part of the key: whoever vouches for the key vouches for the algorithm,
//! and a verifier never picks one from a signature's `alg` header.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ml_dsa::{KeyExport, Keypair, MlDsa44, SignatureEncoding, Signer as _};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{Error, Result};

const MLDSA44_KEY_LEN: usize = 1312;
const MLDSA44_SIG_LEN: usize = 2420;
const RSA3072_LEN: usize = 384;

/// A signature algorithm. A verifier rejects anything not listed here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// ML-DSA-44 (FIPS 204), pure, empty context.
    MlDsa44,
    /// RSASSA-PSS, SHA-256, MGF1-SHA-256, 32-byte salt, 3072-bit modulus,
    /// exponent 65537. The key is the modulus, big-endian.
    Rsa3072PssSha256,
}

impl Algorithm {
    /// The name used as a typed key's prefix.
    pub fn name(self) -> &'static str {
        match self {
            Algorithm::MlDsa44 => "mldsa44",
            Algorithm::Rsa3072PssSha256 => "rsa3072-pss-sha256",
        }
    }

    /// The JWS `alg` header value.
    pub fn jws_alg(self) -> &'static str {
        match self {
            Algorithm::MlDsa44 => "ML-DSA-44",
            Algorithm::Rsa3072PssSha256 => "PS256",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "mldsa44" => Some(Algorithm::MlDsa44),
            "rsa3072-pss-sha256" => Some(Algorithm::Rsa3072PssSha256),
            _ => None,
        }
    }

    /// Whether an issuer key may use this algorithm.
    pub fn allowed_for_issuer(self) -> bool {
        self == Algorithm::MlDsa44
    }
}

/// A typed public key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PublicKey {
    alg: Algorithm,
    raw: Vec<u8>,
}

impl PublicKey {
    /// Builds a key from an algorithm and raw key bytes, checking the length
    /// the algorithm fixes.
    pub fn new(alg: Algorithm, raw: &[u8]) -> Result<Self> {
        match alg {
            Algorithm::MlDsa44 => {
                if raw.len() != MLDSA44_KEY_LEN {
                    return Err(Error::InvalidKey("mldsa44 key must be 1312 bytes".into()));
                }
            }
            Algorithm::Rsa3072PssSha256 => {
                // Exactly 3072 bits: 384 bytes with the top bit set. An even
                // modulus is never a valid RSA key.
                if raw.len() != RSA3072_LEN || raw[0] & 0x80 == 0 || raw[RSA3072_LEN - 1] & 1 == 0 {
                    return Err(Error::InvalidKey("rsa modulus must be exactly 3072 bits".into()));
                }
            }
        }
        Ok(Self { alg, raw: raw.to_vec() })
    }

    /// Parses `<algorithm>:<base64url>`. A bare key is invalid.
    pub fn parse(typed: &str) -> Result<Self> {
        let (name, b64) = typed
            .split_once(':')
            .ok_or_else(|| Error::InvalidKey("key has no algorithm name".into()))?;
        let alg = Algorithm::from_name(name)
            .ok_or_else(|| Error::UnsupportedAlgorithm(name.to_string()))?;
        let raw = URL_SAFE_NO_PAD.decode(b64)?;
        let key = Self::new(alg, &raw)?;
        // One spelling per key, so one hash per key.
        if key.to_typed() != typed {
            return Err(Error::InvalidKey("key is not in canonical base64url".into()));
        }
        Ok(key)
    }

    /// The typed key string.
    pub fn to_typed(&self) -> String {
        format!("{}:{}", self.alg.name(), URL_SAFE_NO_PAD.encode(&self.raw))
    }

    /// The on-chain form, `<algorithm>:<hex>`.
    pub fn to_chain(&self) -> String {
        let hex: String = self.raw.iter().map(|b| format!("{b:02x}")).collect();
        format!("{}:{}", self.alg.name(), hex)
    }

    pub fn algorithm(&self) -> Algorithm {
        self.alg
    }

    /// The raw key bytes.
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.to_typed().as_bytes()).into()
    }

    /// The key hash published in DNS: `sha256:<base64url>` of the typed key.
    pub fn key_hash(&self) -> String {
        format!("sha256:{}", URL_SAFE_NO_PAD.encode(self.digest()))
    }

    /// The key id carried as `kid`: the first 8 bytes of the hash, in hex.
    pub fn key_id(&self) -> String {
        self.digest()[..8].iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The name registry-api-v1 §4.4 gives a key: the full hash, base64url.
    /// Unlike [`Self::key_id`] it is collision-resistant.
    pub fn kid(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.digest())
    }

    /// Verifies a signature with this key's algorithm.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        let ok = match self.alg {
            Algorithm::MlDsa44 => {
                if signature.len() != MLDSA44_SIG_LEN {
                    return Err(Error::SignatureVerificationFailed);
                }
                let enc: &ml_dsa::EncodedVerifyingKey<MlDsa44> = self.raw[..]
                    .try_into()
                    .map_err(|_| Error::SignatureVerificationFailed)?;
                let vk = ml_dsa::VerifyingKey::<MlDsa44>::decode(enc);
                match ml_dsa::Signature::<MlDsa44>::try_from(signature) {
                    Ok(sig) => vk.verify_with_context(message, &[], &sig),
                    Err(_) => false,
                }
            }
            Algorithm::Rsa3072PssSha256 => {
                if signature.len() != RSA3072_LEN {
                    return Err(Error::SignatureVerificationFailed);
                }
                // ring's PSS verification fixes the salt length to the hash
                // length (32) and MGF1 to the same hash.
                ring::signature::RsaPublicKeyComponents { n: &self.raw[..], e: &[1u8, 0, 1][..] }
                    .verify(&ring::signature::RSA_PSS_2048_8192_SHA256, message, signature)
                    .is_ok()
            }
        };
        if ok { Ok(()) } else { Err(Error::SignatureVerificationFailed) }
    }
}

impl std::fmt::Display for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_typed())
    }
}

impl std::str::FromStr for PublicKey {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl Serialize for PublicKey {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_typed())
    }
}

impl<'de> Deserialize<'de> for PublicKey {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        PublicKey::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Anything that can sign with a typed key: a key held in memory, or one
/// held elsewhere (a keystore, a hardware token).
pub trait Signer {
    fn public_key(&self) -> PublicKey;
    fn sign(&self, message: &[u8]) -> Vec<u8>;
}

impl<T: Signer + ?Sized> Signer for &T {
    fn public_key(&self) -> PublicKey {
        (**self).public_key()
    }
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        (**self).sign(message)
    }
}

/// An ML-DSA-44 keypair held in memory, stored as its 32-byte seed.
pub struct KeyPair {
    seed: [u8; 32],
    sk: Box<ml_dsa::SigningKey<MlDsa44>>,
    public: PublicKey,
}

impl KeyPair {
    /// Generates a new random keypair.
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        Self::derive(seed)
    }

    /// Derives the keypair from its 32-byte seed.
    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        let seed: [u8; 32] = seed
            .try_into()
            .map_err(|_| Error::InvalidKey("seed must be 32 bytes".into()))?;
        Ok(Self::derive(seed))
    }

    fn derive(seed: [u8; 32]) -> Self {
        let sk = ml_dsa::SigningKey::<MlDsa44>::from_seed(&seed.into());
        let raw = sk.verifying_key().to_bytes();
        let public = PublicKey { alg: Algorithm::MlDsa44, raw: raw.to_vec() };
        Self { seed, sk: Box::new(sk), public }
    }

    pub fn public_key(&self) -> PublicKey {
        self.public.clone()
    }

    /// Signs a message. Deterministic: the same key and message give the
    /// same signature.
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.sk.sign(message).to_bytes().to_vec()
    }

    /// The seed, for storage.
    pub fn secret_bytes(&self) -> &[u8; 32] {
        &self.seed
    }
}

impl Clone for KeyPair {
    fn clone(&self) -> Self {
        Self::derive(self.seed)
    }
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KeyPair({})", self.public.key_id())
    }
}

impl Signer for KeyPair {
    fn public_key(&self) -> PublicKey {
        KeyPair::public_key(self)
    }
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        KeyPair::sign(self, message)
    }
}

/// An RSA-PSS 3072 keypair held in memory. Browsers hold such keys in
/// WebCrypto; this type exists for native holders and for tests.
pub struct RsaKeyPair {
    inner: ring::signature::RsaKeyPair,
    public: PublicKey,
}

impl RsaKeyPair {
    /// Loads a PKCS#8 private key. The modulus must be exactly 3072 bits
    /// and the exponent 65537.
    pub fn from_pkcs8(der: &[u8]) -> Result<Self> {
        let inner = ring::signature::RsaKeyPair::from_pkcs8(der)
            .map_err(|e| Error::InvalidKey(format!("bad RSA key: {e}")))?;
        let parts: ring::rsa::PublicKeyComponents<Vec<u8>> = inner.public().into();
        if parts.e != [1u8, 0, 1] {
            return Err(Error::InvalidKey("rsa exponent must be 65537".into()));
        }
        let public = PublicKey::new(Algorithm::Rsa3072PssSha256, &parts.n)?;
        Ok(Self { inner, public })
    }
}

impl Signer for RsaKeyPair {
    fn public_key(&self) -> PublicKey {
        self.public.clone()
    }
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let mut sig = vec![0u8; self.inner.public().modulus_len()];
        self.inner
            .sign(&ring::signature::RSA_PSS_SHA256, &ring::rand::SystemRandom::new(), message, &mut sig)
            .expect("RSA signing with a loaded key and the system RNG");
        sig
    }
}

/// An issuer's keys: the typed keys from its support document whose hashes
/// are in its authenticated `_browserid` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuerKeys(Vec<PublicKey>);

impl IssuerKeys {
    /// Every key must be allowed for an issuer. One to four keys.
    pub fn new(keys: Vec<PublicKey>) -> Result<Self> {
        if keys.is_empty() || keys.len() > 4 {
            return Err(Error::InvalidKey("an issuer has one to four keys".into()));
        }
        if let Some(k) = keys.iter().find(|k| !k.algorithm().allowed_for_issuer()) {
            return Err(Error::UnsupportedAlgorithm(format!(
                "{} is not allowed for an issuer key",
                k.algorithm().name()
            )));
        }
        Ok(Self(keys))
    }

    pub fn single(key: PublicKey) -> Result<Self> {
        Self::new(vec![key])
    }

    pub fn keys(&self) -> &[PublicKey] {
        &self.0
    }

    /// The key a `kid` names.
    pub fn by_kid(&self, kid: &str) -> Option<&PublicKey> {
        self.0.iter().find(|k| k.key_id() == kid)
    }

    /// The key that signed an issuer-signed JWS, chosen by its `kid`. The
    /// caller still verifies the signature under the returned key.
    pub fn select(&self, jws: &str) -> Result<&PublicKey> {
        let kid = crate::jws::jws_kid(jws)?
            .ok_or_else(|| Error::InvalidKey("issuer-signed object has no kid".into()))?;
        self.by_kid(&kid)
            .ok_or_else(|| Error::InvalidKey(format!("no issuer key with kid {kid}")))
    }
}

/// One key as a key set, for callers that hold exactly one. Unlike
/// [`IssuerKeys::new`] this does not check the algorithm; verifying an
/// issuer-signed object under the key still does.
impl From<PublicKey> for IssuerKeys {
    fn from(key: PublicKey) -> Self {
        Self(vec![key])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A seed derives the same key here and in Node (`node:crypto`, seed-only
    /// PKCS#8): the agent SDK stores seeds, so the two must agree.
    #[test]
    fn seed_derivation_matches_node() {
        use sha2::{Digest, Sha256};
        let kp = KeyPair::from_seed(&[7u8; 32]).unwrap();
        let h = Sha256::digest(kp.public_key().raw());
        assert_eq!(h[..8], [0x86, 0xc7, 0x69, 0xd3, 0xb4, 0x68, 0xde, 0x48]);
    }

    pub(crate) fn rsa() -> RsaKeyPair {
        RsaKeyPair::from_pkcs8(include_bytes!("../tests/fixtures/TEST-ONLY-rsa3072.pk8")).unwrap()
    }

    #[test]
    fn mldsa_round_trip_and_sizes() {
        let kp = KeyPair::generate();
        let sig = kp.sign(b"hello");
        assert_eq!(sig.len(), 2420);
        assert_eq!(kp.public_key().raw().len(), 1312);
        kp.public_key().verify(b"hello", &sig).unwrap();
        assert!(kp.public_key().verify(b"hellp", &sig).is_err());
        assert!(KeyPair::generate().public_key().verify(b"hello", &sig).is_err());
    }

    #[test]
    fn seed_is_the_whole_key() {
        let a = KeyPair::from_seed(&[3; 32]).unwrap();
        let b = KeyPair::from_seed(a.secret_bytes()).unwrap();
        assert_eq!(a.public_key(), b.public_key());
        assert_eq!(a.sign(b"m"), b.clone().sign(b"m"));
        assert!(KeyPair::from_seed(&[3; 31]).is_err());
    }

    #[test]
    fn rsa_round_trip() {
        let kp = rsa();
        let pk = kp.public_key();
        assert_eq!(pk.algorithm(), Algorithm::Rsa3072PssSha256);
        assert_eq!(pk.raw().len(), 384);
        let sig = Signer::sign(&kp, b"hello");
        pk.verify(b"hello", &sig).unwrap();
        assert!(pk.verify(b"hellp", &sig).is_err());
    }

    #[test]
    fn typed_string_round_trips_and_serializes_as_a_string() {
        for pk in [KeyPair::generate().public_key(), rsa().public_key()] {
            let typed = pk.to_typed();
            assert_eq!(PublicKey::parse(&typed).unwrap(), pk);
            let json = serde_json::to_string(&pk).unwrap();
            assert_eq!(json, format!("\"{typed}\""));
            assert_eq!(serde_json::from_str::<PublicKey>(&json).unwrap(), pk);
        }
    }

    #[test]
    fn rejects_bare_unknown_and_wrong_length_keys() {
        let pk = KeyPair::generate().public_key();
        let b64 = pk.to_typed().split_once(':').unwrap().1.to_string();
        assert!(PublicKey::parse(&b64).is_err());
        assert!(matches!(PublicKey::parse(&format!("ed25519:{b64}")), Err(Error::UnsupportedAlgorithm(_))));
        assert!(PublicKey::parse(&format!("rsa3072-pss-sha256:{b64}")).is_err());
        assert!(PublicKey::parse("mldsa44:AAAA").is_err());
        assert!(PublicKey::parse(&format!("{}=", pk.to_typed())).is_err());
        // The old object form is not a key.
        assert!(serde_json::from_str::<PublicKey>(r#"{"algorithm":"Ed25519","publicKey":"AAAA"}"#).is_err());
    }

    #[test]
    fn rsa_modulus_must_be_exactly_3072_bits() {
        let mut n = rsa().public_key().raw().to_vec();
        assert!(PublicKey::new(Algorithm::Rsa3072PssSha256, &n[1..]).is_err());
        n[0] &= 0x7f;
        assert!(PublicKey::new(Algorithm::Rsa3072PssSha256, &n).is_err());
    }

    #[test]
    fn a_signature_does_not_verify_under_the_other_algorithm() {
        let ml = KeyPair::generate();
        let r = rsa();
        assert!(r.public_key().verify(b"m", &ml.sign(b"m")).is_err());
        assert!(ml.public_key().verify(b"m", &Signer::sign(&r, b"m")).is_err());
    }

    #[test]
    fn hash_and_id_derive_from_the_typed_string() {
        let pk = KeyPair::from_seed(&[1; 32]).unwrap().public_key();
        let d = Sha256::digest(pk.to_typed().as_bytes());
        assert_eq!(pk.key_hash(), format!("sha256:{}", URL_SAFE_NO_PAD.encode(d)));
        assert_eq!(pk.key_id().len(), 16);
        assert!(pk.to_chain().starts_with("mldsa44:"));
    }

    #[test]
    fn issuer_keys_are_mldsa_only_and_selected_by_kid() {
        assert!(IssuerKeys::single(rsa().public_key()).is_err());
        assert!(IssuerKeys::new(vec![]).is_err());
        let (a, b) = (KeyPair::generate().public_key(), KeyPair::generate().public_key());
        let keys = IssuerKeys::new(vec![a.clone(), b.clone()]).unwrap();
        assert_eq!(keys.by_kid(&b.key_id()), Some(&b));
        assert_eq!(keys.by_kid("0000000000000000"), None);
    }

    /// During a rotation overlap, a cert signed by either key verifies, and
    /// one signed by a key outside the set does not.
    #[test]
    fn certs_verify_under_the_key_their_kid_names() {
        use crate::device::{DeviceCert, Holder, Purpose};
        let (old, new, rogue) = (KeyPair::generate(), KeyPair::generate(), KeyPair::generate());
        let set = IssuerKeys::new(vec![old.public_key(), new.public_key()]).unwrap();
        let device = KeyPair::generate().public_key();
        let cert = |k: &KeyPair| DeviceCert::create(
            "example.com", &device, Purpose::Authorization, Holder::new("br.main").unwrap(),
            vec!["user@example.com".into()], chrono::Duration::days(1), k, None,
        ).unwrap();
        cert(&old).verify_issuer(&set).unwrap();
        cert(&new).verify_issuer(&set).unwrap();
        assert!(cert(&rogue).verify_issuer(&set).is_err());
        assert!(cert(&old).verify_issuer(&IssuerKeys::single(new.public_key()).unwrap()).is_err());
    }
}
