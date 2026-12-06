//! Key statements (protocol v2 §3.5).
//!
//! When an issuer changes its key set, a key already vouched for signs a
//! statement listing the complete new set. The attester accepts such a
//! change at once; without one it denies the domain for 72 hours.

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::dns::DnsRecord;
use crate::jws::{jws_decode, jws_sign_issuer, jws_verify_issuer};
use crate::keys::Signer;
use crate::{Error, PublicKey, Result};

/// The `typ` claim of a key statement.
pub const TYP_KEY_STATEMENT: &str = "browserid-key-statement-v1";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeyStatementClaims {
    pub typ: String,
    /// The issuer domain.
    pub iss: String,
    pub iat: i64,
    /// The complete new set of key hashes.
    pub keys: Vec<String>,
}

/// A signed key statement.
#[derive(Debug, Clone)]
pub struct KeyStatement {
    encoded: String,
    claims: KeyStatementClaims,
}

fn bad(msg: impl Into<String>) -> Error {
    Error::InvalidKeyStatement(msg.into())
}

fn same_set(a: &[String], b: &[String]) -> bool {
    a.len() == b.len() && a.iter().all(|x| b.contains(x)) && b.iter().all(|x| a.contains(x))
}

impl KeyStatement {
    /// Signs a statement that `new_keys` is the issuer's complete key set.
    pub fn create(issuer: &str, new_keys: &[PublicKey], signing_key: &dyn Signer) -> Result<Self> {
        let claims = KeyStatementClaims {
            typ: TYP_KEY_STATEMENT.to_string(),
            iss: issuer.to_ascii_lowercase(),
            iat: Utc::now().timestamp(),
            keys: new_keys.iter().map(PublicKey::key_hash).collect(),
        };
        Ok(Self { encoded: jws_sign_issuer(&claims, signing_key)?, claims })
    }

    pub fn parse(encoded: &str) -> Result<Self> {
        let claims: KeyStatementClaims = jws_decode(encoded, "key statement")?;
        if claims.typ != TYP_KEY_STATEMENT {
            return Err(bad("wrong typ"));
        }
        Ok(Self { encoded: encoded.to_string(), claims })
    }

    pub fn encoded(&self) -> &str {
        &self.encoded
    }

    pub fn claims(&self) -> &KeyStatementClaims {
        &self.claims
    }

    /// Checks that this statement authorizes a change from `previous` to
    /// the key set in `record`, for `issuer`:
    ///
    /// - it is for this issuer;
    /// - it lists exactly the record's key hashes;
    /// - it is signed by a key in `previous`, named by its `kid`;
    /// - it was issued at or after `not_before` (when `previous` was last
    ///   seen) and not in the future.
    ///
    /// The lower bound stops an old statement being replayed to roll the
    /// key set back.
    pub fn verify(
        &self,
        issuer: &str,
        previous: &[PublicKey],
        record: &DnsRecord,
        not_before: i64,
        now: i64,
    ) -> Result<()> {
        if self.claims.iss != issuer.to_ascii_lowercase() {
            return Err(bad("statement is for another issuer"));
        }
        if !same_set(&self.claims.keys, &record.keys) {
            return Err(bad("statement does not list the record's keys"));
        }
        if self.claims.iat < not_before {
            return Err(bad("statement predates the key set it replaces"));
        }
        if self.claims.iat > now + crate::time::CLOCK_SKEW_SECONDS {
            return Err(bad("statement is from the future"));
        }
        let kid = crate::jws::jws_kid(&self.encoded)?.ok_or_else(|| bad("no kid"))?;
        let signer = previous
            .iter()
            .find(|k| k.key_id() == kid)
            .ok_or_else(|| bad("not signed by a previously vouched-for key"))?;
        jws_verify_issuer(&self.encoded, signer, "key statement")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::KeyPair;

    fn record(keys: &[PublicKey]) -> DnsRecord {
        DnsRecord::parse(&DnsRecord::format(keys, None)).unwrap()
    }

    #[test]
    fn a_previous_key_can_introduce_a_new_set() {
        let (old, new) = (KeyPair::generate(), KeyPair::generate());
        let set = [old.public_key(), new.public_key()];
        let st = KeyStatement::create("Example.com", &set, &old).unwrap();
        let st = KeyStatement::parse(st.encoded()).unwrap();
        let now = st.claims().iat;
        st.verify("example.com", &[old.public_key()], &record(&set), now - 10, now).unwrap();
        // Order in the record does not matter.
        st.verify("example.com", &[old.public_key()], &record(&[new.public_key(), old.public_key()]), now - 10, now).unwrap();
    }

    #[test]
    fn refusals() {
        let (old, new, other) = (KeyPair::generate(), KeyPair::generate(), KeyPair::generate());
        let set = [new.public_key()];
        let st = KeyStatement::create("example.com", &set, &old).unwrap();
        let now = st.claims().iat;
        let prev = [old.public_key()];
        // Another issuer.
        assert!(st.verify("other.example", &prev, &record(&set), 0, now).is_err());
        // A record with different keys.
        assert!(st.verify("example.com", &prev, &record(&[other.public_key()]), 0, now).is_err());
        assert!(st.verify("example.com", &prev, &record(&[new.public_key(), other.public_key()]), 0, now).is_err());
        // Signed by a key that was never vouched for (here: the new key itself).
        let self_signed = KeyStatement::create("example.com", &set, &new).unwrap();
        assert!(self_signed.verify("example.com", &prev, &record(&set), 0, now).is_err());
        // Older than the key set it replaces: a replayed statement.
        assert!(st.verify("example.com", &prev, &record(&set), now + 1, now + 2).is_err());
        // From the future.
        assert!(st.verify("example.com", &prev, &record(&set), 0, now - 3600).is_err());
        // Wrong typ.
        let wrong = crate::jws::jws_sign_issuer(&serde_json::json!({"typ":"x","iss":"example.com","iat":now,"keys":[]}), &old).unwrap();
        assert!(KeyStatement::parse(&wrong).is_err());
    }
}
