//! Configuration for the broker

use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use browserid_core::KeyPair;
use serde::{Deserialize, Serialize};

/// Broker configuration
#[derive(Debug, Clone)]
pub struct Config {
    /// HTTP port to listen on
    pub port: u16,
    /// Broker domain (e.g., "localhost:3000")
    pub domain: String,
    /// Path to keypair file
    pub key_file: String,
    /// Path to SQLite database file
    pub database_path: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            port: 3000,
            domain: "localhost:3000".to_string(),
            key_file: "broker-key.json".to_string(),
            database_path: "browserid.db".to_string(),
        }
    }
}

impl Config {
    /// Create config from environment variables
    pub fn from_env() -> Self {
        let port = std::env::var("BROKER_PORT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(3000);

        let domain = std::env::var("BROKER_DOMAIN")
            .unwrap_or_else(|_| format!("localhost:{}", port));

        let key_file = std::env::var("BROKER_KEY_FILE")
            .unwrap_or_else(|_| "broker-key.json".to_string());

        let database_path = std::env::var("DATABASE_PATH")
            .unwrap_or_else(|_| "browserid.db".to_string());

        Self {
            port,
            domain,
            key_file,
            database_path,
        }
    }
}

/// Serializable keypair for storage
#[derive(Serialize, Deserialize)]
struct StoredKeypair {
    /// The key's algorithm. A file without it is a protocol v1 (Ed25519)
    /// key and is never loaded: v2 issuers start from a new key.
    #[serde(default)]
    algorithm: Option<String>,
    secret_key: String,
}

const KEY_ALGORITHM: &str = "mldsa44";

/// Load or generate a keypair. Precedence:
/// 1. `BROKER_KEY_SECRET` env (`mldsa44:<base64url seed>`) — for platforms where a config
///    var is easier than a mounted key file (e.g. a second dokku fallback app).
/// 2. the key file at `path` if it exists.
/// 3. otherwise generate one and save it to `path`.
pub fn load_or_generate_keypair(path: &str) -> Result<KeyPair> {
    if let Ok(secret) = std::env::var("BROKER_KEY_SECRET") {
        let secret = secret.trim();
        if !secret.is_empty() {
            let secret = secret.strip_prefix("mldsa44:").ok_or_else(|| {
                anyhow::anyhow!("BROKER_KEY_SECRET must be mldsa44:<seed>; a bare value is a protocol v1 key and must be replaced, not reused")
            })?;
            let seed = base64::Engine::decode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                secret,
            )
            .with_context(|| "Failed to decode BROKER_KEY_SECRET")?;
            tracing::info!("Loaded signing key from BROKER_KEY_SECRET");
            return KeyPair::from_seed(&seed)
                .map_err(|e| anyhow::anyhow!("Failed to create keypair from BROKER_KEY_SECRET: {}", e));
        }
    }
    if Path::new(path).exists() {
        load_keypair(path)
    } else {
        let keypair = KeyPair::generate();
        save_keypair(path, &keypair)?;
        tracing::info!("Generated new keypair and saved to {}", path);
        Ok(keypair)
    }
}

fn load_keypair(path: &str) -> Result<KeyPair> {
    let contents = fs::read_to_string(path)
        .with_context(|| format!("Failed to read keypair from {}", path))?;

    let stored: StoredKeypair = serde_json::from_str(&contents)
        .with_context(|| "Failed to parse keypair JSON")?;
    if stored.algorithm.as_deref() != Some(KEY_ALGORITHM) {
        anyhow::bail!(
            "{path} is not an {KEY_ALGORITHM} key file (a protocol v1 key?). Move it aside; a new key is generated on the next start"
        );
    }

    let mut secret_bytes = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        &stored.secret_key,
    )
    .with_context(|| "Failed to decode secret key")?;

    let keypair = KeyPair::from_seed(&secret_bytes)
        .map_err(|e| anyhow::anyhow!("Failed to create keypair: {}", e));
    // Wipe the transient seed copy (audit zeroize item; the file itself is
    // the at-rest form, 0600 per M8).
    zeroize::Zeroize::zeroize(&mut secret_bytes);
    keypair
}

fn save_keypair(path: &str, keypair: &KeyPair) -> Result<()> {
    let secret_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        keypair.secret_bytes(),
    );

    let mut stored = StoredKeypair {
        algorithm: Some(KEY_ALGORITHM.to_string()),
        secret_key: secret_b64,
    };

    let mut json = serde_json::to_string_pretty(&stored)?;
    let write_result = fs::write(path, &json)
        .with_context(|| format!("Failed to write keypair to {}", path));
    // Wipe the transient encodings of the seed (audit zeroize item).
    zeroize::Zeroize::zeroize(&mut json);
    zeroize::Zeroize::zeroize(&mut stored.secret_key);
    write_result?;

    // The file holds the broker's root signing seed — restrict it to the owner
    // (audit M8). `fs::write` above creates it 0644 by default, so tighten after.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("Failed to chmod keypair {}", path))?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_keypair_roundtrip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test-key.json");
        let path_str = path.to_str().unwrap();

        // Generate and save
        let kp1 = load_or_generate_keypair(path_str).unwrap();

        // Load again
        let kp2 = load_or_generate_keypair(path_str).unwrap();

        // Should be the same key
        assert_eq!(kp1.public_key(), kp2.public_key());
    }
}
