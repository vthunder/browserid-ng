//! SQLite-based storage implementation

use std::sync::Mutex;

use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use uuid::Uuid;

use super::{
    AgentRegistration,
    LoginApproval, LoginCert, LoginToken, RecoveryAttempt, RegistrySession, SuspendedIdentity,
    DeviceCertRecord, Email, EmailType, ManagementPolicy, Namespace, PendingVerification, ProofMethod, RosterEntry, RosterService,
    RosterState, Session, SessionId, SessionLevel, SessionStore, StoreResult, Tenant, TenantStatus, User, UserId,
    UserStore, VerificationType, WarrantRecord, WarrantRequestRecord, WarrantRequestStatus,
};
use crate::error::BrokerError;
use std::collections::HashMap;

/// Current schema version
const SCHEMA_VERSION: i32 = 51;

/// SQLite-based store implementing both UserStore and SessionStore
pub struct SqliteStore {
    conn: Mutex<Connection>,
}

impl SqliteStore {
    /// Protocol v2 cutover: a tenant row written by protocol v1 holds an
    /// untyped Ed25519 key. Keys are replaced, not converted, so each such
    /// row gets a new key from `make` (public typed key, sealed secret) and
    /// goes back to waiting for DNS: the domain's record still names the old
    /// key. Returns the domains changed. Rows with a typed key are left alone,
    /// so this runs on every start.
    pub fn replace_v1_tenant_keys(
        &self,
        mut make: impl FnMut(&str) -> Result<(String, String), String>,
    ) -> StoreResult<Vec<String>> {
        let conn = self.conn.lock().unwrap();
        let domains: Vec<String> = {
            let mut stmt = conn
                .prepare("SELECT domain FROM tenants WHERE instr(public_key, ':') = 0")
                .map_err(|e| BrokerError::Internal(e.to_string()))?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(|e| BrokerError::Internal(e.to_string()))?;
            rows.collect::<Result<_, _>>().map_err(|e| BrokerError::Internal(e.to_string()))?
        };
        for domain in &domains {
            let (public, sealed) = make(domain).map_err(BrokerError::Internal)?;
            conn.execute(
                "UPDATE tenants SET public_key = ?1, private_key_sealed = ?2, status = 'pending_dns' WHERE domain = ?3",
                params![public, sealed, domain],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        }
        Ok(domains)
    }

    /// Open or create a SQLite database at the given path
    pub fn open(path: &str) -> Result<Self, BrokerError> {
        let conn = Connection::open(path).map_err(|e| BrokerError::Internal(e.to_string()))?;

        // Enable WAL mode for better concurrency
        conn.execute_batch("PRAGMA journal_mode = WAL;")
            .map_err(|e| BrokerError::Internal(e.to_string()))?;

        // Enable foreign keys
        conn.execute_batch("PRAGMA foreign_keys = ON;")
            .map_err(|e| BrokerError::Internal(e.to_string()))?;

        // Set busy timeout to wait for locks instead of failing immediately
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|e| BrokerError::Internal(e.to_string()))?;

        // Run migrations
        Self::migrate(&conn)?;

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Run database migrations
    fn migrate(conn: &Connection) -> Result<(), BrokerError> {
        // Check current schema version
        let current_version = Self::get_schema_version(conn)?;

        if current_version < SCHEMA_VERSION {
            tracing::info!(
                current = current_version,
                target = SCHEMA_VERSION,
                "Running database migrations"
            );

            if current_version < 1 {
                Self::migrate_v1(conn)?;
            }

            if current_version < 2 {
                Self::migrate_v2(conn)?;
            }

            if current_version < 3 {
                Self::migrate_v3(conn)?;
            }

            if current_version < 4 {
                Self::migrate_v4(conn)?;
            }

            if current_version < 5 {
                Self::migrate_v5(conn)?;
            }
            if current_version < 6 {
                Self::migrate_v6(conn)?;
            }
            if current_version < 7 {
                Self::migrate_v7(conn)?;
            }
            if current_version < 8 {
                Self::migrate_v8(conn)?;
            }
            if current_version < 9 {
                Self::migrate_v9(conn)?;
            }
            if current_version < 10 {
                Self::migrate_v10(conn)?;
            }
            if current_version < 11 {
                Self::migrate_v11(conn)?;
            }
            if current_version < 12 {
                Self::migrate_v12(conn)?;
            }
            if current_version < 13 {
                Self::migrate_v13(conn)?;
            }
            if current_version < 14 {
                Self::migrate_v14(conn)?;
            }
            if current_version < 15 {
                Self::migrate_v15(conn)?;
            }
            if current_version < 16 {
                Self::migrate_v16(conn)?;
            }
            if current_version < 17 {
                Self::migrate_v17(conn)?;
            }
            if current_version < 18 {
                Self::migrate_v18(conn)?;
            }
            if current_version < 19 {
                Self::migrate_v19(conn)?;
            }
            if current_version < 20 {
                Self::migrate_v20(conn)?;
            }
            if current_version < 21 {
                Self::migrate_v21(conn)?;
            }
            if current_version < 22 {
                Self::migrate_v22(conn)?;
            }
            if current_version < 23 {
                Self::migrate_v23(conn)?;
            }
            if current_version < 24 {
                Self::migrate_v24(conn)?;
            }
            if current_version < 25 {
                Self::migrate_v25(conn)?;
            }
            if current_version < 26 {
                Self::migrate_v26(conn)?;
            }
            if current_version < 27 {
                Self::migrate_v27(conn)?;
            }
            if current_version < 28 {
                Self::migrate_v28(conn)?;
            }
            if current_version < 29 {
                Self::migrate_v29(conn)?;
            }
            if current_version < 30 {
                Self::migrate_v30(conn)?;
            }
            if current_version < 31 {
                Self::migrate_v31(conn)?;
            }
            if current_version < 32 {
                Self::migrate_v32(conn)?;
            }
            if current_version < 33 {
                Self::migrate_v33(conn)?;
            }
            if current_version < 34 {
                Self::migrate_v34(conn)?;
            }
            if current_version < 35 {
                Self::migrate_v35(conn)?;
            }
            if current_version < 36 {
                Self::migrate_v36(conn)?;
            }
            if current_version < 37 {
                Self::migrate_v37(conn)?;
            }
            if current_version < 38 {
                Self::migrate_v38(conn)?;
            }
            if current_version < 39 {
                Self::migrate_v39(conn)?;
            }
            if current_version < 40 {
                Self::migrate_v40(conn)?;
            }
            if current_version < 41 {
                Self::migrate_v41(conn)?;
            }
            if current_version < 42 {
                Self::migrate_v42(conn)?;
            }
            if current_version < 43 {
                Self::migrate_v43(conn)?;
            }
            if current_version < 44 {
                Self::migrate_v44(conn)?;
            }
            if current_version < 45 {
                Self::migrate_v45(conn)?;
            }
            if current_version < 46 {
                Self::migrate_v46(conn)?;
            }
            if current_version < 47 {
                Self::migrate_v47(conn)?;
            }
            if current_version < 48 {
                Self::migrate_v48(conn)?;
            }
            if current_version < 49 {
                Self::migrate_v49(conn)?;
            }
            if current_version < 50 {
                Self::migrate_v50(conn)?;
            }
            if current_version < 51 {
                Self::migrate_v51(conn)?;
            }

            // Update schema version
            conn.execute(
                "INSERT OR REPLACE INTO schema_version (version) VALUES (?1)",
                params![SCHEMA_VERSION],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;

            tracing::info!("Database migrations complete");
        }

        Ok(())
    }

    /// Get current schema version (0 if no schema exists)
    fn get_schema_version(conn: &Connection) -> Result<i32, BrokerError> {
        // Check if schema_version table exists
        let table_exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_version')",
                [],
                |row| row.get(0),
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;

        if !table_exists {
            return Ok(0);
        }

        conn.query_row("SELECT MAX(version) FROM schema_version", [], |row| {
            row.get::<_, Option<i32>>(0).map(|v| v.unwrap_or(0))
        })
        .map_err(|e| BrokerError::Internal(e.to_string()))
    }

    /// Migration to version 1: initial schema
    fn migrate_v1(conn: &Connection) -> Result<(), BrokerError> {
        conn.execute_batch(
            r#"
            -- Schema version tracking
            CREATE TABLE IF NOT EXISTS schema_version (
                version INTEGER PRIMARY KEY
            );

            -- Users table
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            -- Emails table (multiple per user)
            CREATE TABLE IF NOT EXISTS emails (
                email TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                verified INTEGER NOT NULL DEFAULT 0,
                verified_at TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_emails_user_id ON emails(user_id);

            -- Pending verifications
            CREATE TABLE IF NOT EXISTS pending_verifications (
                secret TEXT NOT NULL,
                email TEXT NOT NULL,
                user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
                password_hash TEXT,
                verification_type TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_pending_email ON pending_verifications(email);

            -- Sessions
            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                csrf_token TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;

        Ok(())
    }

    /// Migration to version 2: add email type tracking for primary IdP support
    fn migrate_v2(conn: &Connection) -> Result<(), BrokerError> {
        conn.execute_batch(
            r#"
            -- Add type column (primary or secondary)
            ALTER TABLE emails ADD COLUMN email_type TEXT NOT NULL DEFAULT 'secondary';

            -- Add last_used_as column (tracks type at last use for transitions)
            ALTER TABLE emails ADD COLUMN last_used_as TEXT NOT NULL DEFAULT 'secondary';
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;

        Ok(())
    }

    fn migrate_v3(conn: &Connection) -> Result<(), BrokerError> {
        // Parent email for subordinate/derived identities (mingo-cm8z). Nullable;
        // references another email in the same account. Private account metadata.
        conn.execute_batch("ALTER TABLE emails ADD COLUMN parent_email TEXT;")
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v4(conn: &Connection) -> Result<(), BrokerError> {
        // Per-user API keys for headless agent provisioning (l8lw). Only the
        // SHA-256 of the secret is stored; parent_email is the attribution
        // root for identities minted with the key.
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS api_keys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                key_hash TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                parent_email TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_used_at TEXT,
                revoked_at TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_api_keys_user ON api_keys(user_id);
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v5(conn: &Connection) -> Result<(), BrokerError> {
        // Registered provisioning certificates (tdxf, spec v0.2). Replaces the
        // v4 bearer-key scheme: the broker holds only public delegation data,
        // never a secret. The dead `api_keys` table (v4) is left in place —
        // it never carried real users, and a DROP is riskier than an unused
        // table.
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS provisioning_certs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                delegator_email TEXT NOT NULL,
                provisioning_pub TEXT NOT NULL UNIQUE,
                bundle TEXT NOT NULL,
                label TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_endorsed_at TEXT,
                revoked_at TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_prov_certs_user ON provisioning_certs(user_id);
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v6(conn: &Connection) -> Result<(), BrokerError> {
        // Warrant consent requests (agent spec §6, v0.4). Short-lived rows:
        // deleted on delivery (privacy: the broker keeps no record of where
        // warrants apply) and swept when expired. Scopes stored as a JSON
        // array string.
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS warrant_requests (
                code TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                delegator_email TEXT NOT NULL,
                agent_email TEXT NOT NULL,
                label TEXT NOT NULL,
                audience TEXT NOT NULL,
                scopes TEXT NOT NULL,
                status TEXT NOT NULL,
                warrant TEXT,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                last_polled_at TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_warrant_requests_user ON warrant_requests(user_id);
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v7(conn: &Connection) -> Result<(), BrokerError> {
        // Batch consent (g0ba): a request now carries N grants and N signed
        // warrants. Rows are 15-minute ephemera, so drop-and-recreate is
        // safe — no data worth migrating can exist.
        conn.execute_batch(
            r#"
            DROP TABLE IF EXISTS warrant_requests;
            CREATE TABLE warrant_requests (
                code TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                delegator_email TEXT NOT NULL,
                agent_email TEXT NOT NULL,
                label TEXT NOT NULL,
                grants TEXT NOT NULL,
                status TEXT NOT NULL,
                warrants TEXT,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                last_polled_at TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_warrant_requests_user ON warrant_requests(user_id);
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v8(conn: &Connection) -> Result<(), BrokerError> {
        // Warrant registry (jipx): the delegator's own record of issued
        // warrants — reviewable cross-browser, upserted per
        // (user, agent, audience) so reissues replace their predecessor.
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS warrants (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                delegator_email TEXT NOT NULL,
                agent_email TEXT NOT NULL,
                audience TEXT NOT NULL,
                scopes TEXT NOT NULL,
                warrant TEXT NOT NULL,
                signed_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                UNIQUE(user_id, agent_email, audience)
            );
            CREATE INDEX IF NOT EXISTS idx_warrants_user ON warrants(user_id);
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v9(conn: &Connection) -> Result<(), BrokerError> {
        // Status entries (egr7): the revocation bitmap's index space. One
        // stable index per (kind, subject) — identity emails and warrant
        // grants — so a single bit covers every outstanding credential for
        // its subject. Also: warrants learn their status index.
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS status_entries (
                idx INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,
                subject TEXT NOT NULL,
                revoked_at TEXT,
                UNIQUE(kind, subject)
            );
            ALTER TABLE warrants ADD COLUMN status_idx INTEGER;
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v10(conn: &Connection) -> Result<(), BrokerError> {
        // e85i: a grant's identity is (audience, scopes), not audience alone
        // — the same agent may hold two warrants at one audience differing
        // only in scopes. Rebuild the warrants UNIQUE key with an opaque
        // scope fingerprint (the broker hashes scopes, never interprets
        // them), backfilling existing rows.
        conn.execute_batch(
            r#"
            BEGIN IMMEDIATE;
            ALTER TABLE warrants RENAME TO warrants_v9;
            CREATE TABLE warrants (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                delegator_email TEXT NOT NULL,
                agent_email TEXT NOT NULL,
                audience TEXT NOT NULL,
                scopes TEXT NOT NULL,
                scope_hash TEXT NOT NULL DEFAULT '',
                warrant TEXT NOT NULL,
                signed_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                status_idx INTEGER,
                UNIQUE(user_id, agent_email, audience, scope_hash)
            );
            INSERT INTO warrants (id, user_id, delegator_email, agent_email, audience, scopes, warrant, signed_at, expires_at, status_idx)
                SELECT id, user_id, delegator_email, agent_email, audience, scopes, warrant, signed_at, expires_at, status_idx FROM warrants_v9;
            DROP TABLE warrants_v9;
            CREATE INDEX IF NOT EXISTS idx_warrants_user ON warrants(user_id);
            COMMIT;
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;

        // Backfill the fingerprint from each row's scopes JSON.
        let mut stmt = conn
            .prepare("SELECT id, scopes FROM warrants")
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        let rows: Vec<(i64, String)> = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(|e| BrokerError::Internal(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        drop(stmt);
        for (id, scopes_json) in rows {
            let scopes: Vec<String> = serde_json::from_str(&scopes_json).unwrap_or_default();
            conn.execute(
                "UPDATE warrants SET scope_hash = ?1 WHERE id = ?2",
                params![browserid_registrar::scope_fingerprint(&scopes), id],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        }
        Ok(())
    }

    fn migrate_v11(conn: &Connection) -> Result<(), BrokerError> {
        // External warrant requests (§6.6): the pending row records whether
        // it was raised by a foreign-IdP service (redirect-tied, excluded
        // from the inbox, rate-limited per delegator).
        conn.execute_batch(
            "ALTER TABLE warrant_requests ADD COLUMN external INTEGER NOT NULL DEFAULT 0;",
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v12(conn: &Connection) -> Result<(), BrokerError> {
        // Device-cert model (DC Phase 3/4): the durable, revocable record of
        // IdP-signed device/config certs, plus device-model columns on the
        // warrant registry. `status_entries.kind` gains 'device'/'access'/
        // 'config' usage (free-text — no schema change).
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS device_certs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                identities TEXT NOT NULL,
                purpose TEXT NOT NULL,
                subject TEXT NOT NULL,
                pubkey TEXT NOT NULL UNIQUE,
                iss TEXT NOT NULL,
                issued_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                revoked_at TEXT,
                status_idx INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_device_certs_user ON device_certs(user_id);
            ALTER TABLE warrants ADD COLUMN subject TEXT;
            ALTER TABLE warrants ADD COLUMN config_cert TEXT;
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v13(conn: &Connection) -> Result<(), BrokerError> {
        // Retire the legacy delegation chain (device-cert model replaces it):
        // drop the provisioning-cert registry and the long-dead api_keys table.
        // Irreversible under the clean cutover — in-flight agent delegations are
        // orphaned server-side, which is intended.
        conn.execute_batch(
            r#"
            DROP TABLE IF EXISTS provisioning_certs;
            DROP TABLE IF EXISTS api_keys;
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v14(conn: &Connection) -> Result<(), BrokerError> {
        // Holder-authorization model: the device-cert `subject` axis
        // (user|agent) becomes an opaque broker-assigned `holder`, and warrants
        // carry a holder matcher instead of a subject. Rename the columns in
        // place, and add the per-user namespace registry that stores the random
        // prefix each holder id is minted under (persisted so re-categorize can
        // rotate it later).
        conn.execute_batch(
            r#"
            ALTER TABLE device_certs RENAME COLUMN subject TO holder;
            ALTER TABLE warrants RENAME COLUMN subject TO holder;
            CREATE TABLE IF NOT EXISTS namespaces (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                prefix TEXT NOT NULL,
                label TEXT NOT NULL,
                UNIQUE(user_id, name)
            );
            CREATE INDEX IF NOT EXISTS idx_namespaces_user ON namespaces(user_id);
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v15(conn: &Connection) -> Result<(), BrokerError> {
        // Holder-authorization model, account UI (stage 2b): friendly labels for
        // opaque holder ids — the logical-slot name ("Main Laptop"). The holder
        // id itself lives on device_certs; this is a pure display-name side table.
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS holder_labels (
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                holder_id TEXT NOT NULL,
                label TEXT NOT NULL,
                UNIQUE(user_id, holder_id)
            );
            CREATE INDEX IF NOT EXISTS idx_holder_labels_user ON holder_labels(user_id);
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v16(conn: &Connection) -> Result<(), BrokerError> {
        // Holder-authorization model (stage 3): a warrant request carries the
        // requesting agent's opaque holder (from its device cert) so the consent
        // page can bind the signed warrant to it (`<id>`) or its `<ns>.*` prefix.
        conn.execute(
            "ALTER TABLE warrant_requests ADD COLUMN holder TEXT NOT NULL DEFAULT '';",
            [],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v17(conn: &Connection) -> Result<(), BrokerError> {
        // Holder-authorization model: drop pre-migration device-cert / warrant
        // rows whose `holder` is the old subject value (`user`/`agent`, renamed
        // in place by migrate_v14). Their stored JWS still carries the removed
        // `subject` field, so they are unverifiable against the new core and only
        // clutter the account "Devices & holders" view. Real holders are always a
        // dotted `<prefix>.<rand>`, so this can never match a live holder.
        conn.execute_batch(
            r#"
            DELETE FROM device_certs WHERE holder IN ('user', 'agent');
            DELETE FROM warrants WHERE holder IN ('user', 'agent');
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v18(conn: &Connection) -> Result<(), BrokerError> {
        // Holder moves (account-driven re-organization): a PERMANENT redirect
        // `old_holder -> new_holder` recorded when the user moves a device to
        // another namespace. The move revokes the old holder's certs up front;
        // the device re-issues under the target next time it's online, and any
        // stale client supplying the old holder is redirected at issuance.
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS holder_moves (
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                old_holder TEXT NOT NULL,
                new_holder TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(user_id, old_holder)
            );
            CREATE INDEX IF NOT EXISTS idx_holder_moves_user ON holder_moves(user_id);
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v19(conn: &Connection) -> Result<(), BrokerError> {
        // Grantor pin on warrant requests (t1jp): `*` = the approver chooses
        // (the consent page's on-behalf dropdown); a concrete email = pinned,
        // approve/deny only. Pre-existing rows carry no pin.
        conn.execute(
            "ALTER TABLE warrant_requests ADD COLUMN grantor TEXT NOT NULL DEFAULT '*';",
            [],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v20(conn: &Connection) -> Result<(), BrokerError> {
        // Agent flows v2 (eywc): the USER-CHOSEN display name on an agent
        // identity (Flow I step 2 — what permission cards open with), and the
        // agent's unverified free-text message on a warrant request.
        conn.execute_batch(
            r#"
            ALTER TABLE emails ADD COLUMN display_name TEXT;
            ALTER TABLE warrant_requests ADD COLUMN message TEXT;
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v21(conn: &Connection) -> Result<(), BrokerError> {
        // Public byline (bean tmk8): distinct from display_name, which was
        // consented as an internal label. Deliberately NOT backfilled from
        // display_name — existing names were never consented as public.
        conn.execute_batch("ALTER TABLE emails ADD COLUMN public_name TEXT;")
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v22(conn: &Connection) -> Result<(), BrokerError> {
        // Proof method (browserid-ng-tsqk): how the broker verified a
        // secondary identity. Existing rows are grandfathered as 'smtp' —
        // confirmed accurate for production by the 2026-07-30 pre-flight
        // (no verified domain resolves as an atproto handle).
        conn.execute_batch(
            "ALTER TABLE emails ADD COLUMN proof TEXT NOT NULL DEFAULT 'smtp';
             ALTER TABLE emails ADD COLUMN proof_subject TEXT;",
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v23(conn: &Connection) -> Result<(), BrokerError> {
        // Hosted-primary tenants (bean g5qt): custodial per-tenant signing
        // keys (private half sealed by tenant_keys), admin identities, the
        // admin-managed roster, and a per-tenant revocation index space
        // (separate from status_entries, whose idx is a table-wide sequence —
        // tenant lists need dense per-tenant indices; 0 is never allocated).
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS tenants (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL UNIQUE,
                public_key TEXT NOT NULL,
                private_key_sealed TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending_dns',
                self_claim INTEGER NOT NULL DEFAULT 0,
                created_by TEXT NOT NULL,
                created_at TEXT NOT NULL,
                activated_at TEXT
            );
            CREATE TABLE IF NOT EXISTS tenant_admins (
                tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                identity TEXT NOT NULL,
                added_by TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (tenant_id, identity)
            );
            CREATE TABLE IF NOT EXISTS tenant_roster (
                tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                local_part TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                state TEXT NOT NULL DEFAULT 'active',
                must_change_password INTEGER NOT NULL DEFAULT 1,
                created_by TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_login_at TEXT,
                PRIMARY KEY (tenant_id, local_part)
            );
            CREATE TABLE IF NOT EXISTS tenant_status (
                tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                subject TEXT NOT NULL,
                idx INTEGER NOT NULL,
                revoked_at TEXT,
                PRIMARY KEY (tenant_id, subject),
                UNIQUE (tenant_id, idx)
            );
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v24(conn: &Connection) -> Result<(), BrokerError> {
        // Owner account link (bean g5qt): the account that onboarded a tenant
        // retains console access even when the admin-of-record is a
        // domain-local email not yet on that account.
        conn.execute_batch("ALTER TABLE tenants ADD COLUMN owner_user_id INTEGER;")
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v25(conn: &Connection) -> Result<(), BrokerError> {
        // Managed-identity policy (spec §4.7, bean 4vu7): one JSON blob so the
        // vocabulary can evolve without further migrations.
        conn.execute_batch("ALTER TABLE tenants ADD COLUMN management TEXT;")
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v26(conn: &Connection) -> Result<(), BrokerError> {
        // Which revocation authority a cert record's status_idx indexes into
        // (bean pbzn): without the URI, forget/revoke flips a bit on the
        // broker's own list even for tenant-/foreign-issued certs.
        conn.execute_batch("ALTER TABLE device_certs ADD COLUMN status_uri TEXT;")
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v27(conn: &Connection) -> Result<(), BrokerError> {
        // Consent-flow return_url (MCP gateway M1, bean b6pp): where the
        // consent page bounces the browser after approval. Origin-validated
        // by the registrar at request time.
        conn.execute_batch("ALTER TABLE warrant_requests ADD COLUMN return_url TEXT;")
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v28(conn: &Connection) -> Result<(), BrokerError> {
        // Admission-record flows (spec §7.5, bean qmvw): a pending request
        // now carries its flow kind ("agent" | "connection" | "authoring")
        // and, for the record kinds, a JSON meta blob (audience-proof
        // challenge state, client descriptor, binding.id).
        conn.execute_batch(
            r#"
            ALTER TABLE warrant_requests ADD COLUMN kind TEXT NOT NULL DEFAULT 'agent';
            ALTER TABLE warrant_requests ADD COLUMN record_meta TEXT;
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v29(conn: &Connection) -> Result<(), BrokerError> {
        // Record requests (spec §7.5) are UNCLAIMED at creation — user_id 0
        // until the approving account binds at consent render — which the
        // users(id) foreign key rejects under PRAGMA foreign_keys=ON (bit
        // prod on the first live connection request; the in-memory test
        // store had no FK). Rows are 15-minute ephemera (v7 precedent), so
        // drop-and-recreate without the FK; expiry sweep is the cleanup.
        conn.execute_batch(
            r#"
            DROP TABLE IF EXISTS warrant_requests;
            CREATE TABLE warrant_requests (
                code TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                delegator_email TEXT NOT NULL,
                agent_email TEXT NOT NULL,
                label TEXT NOT NULL,
                grants TEXT NOT NULL,
                status TEXT NOT NULL,
                warrants TEXT,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                last_polled_at TEXT,
                external INTEGER NOT NULL DEFAULT 0,
                holder TEXT NOT NULL DEFAULT '',
                grantor TEXT NOT NULL DEFAULT '*',
                message TEXT,
                return_url TEXT,
                kind TEXT NOT NULL DEFAULT 'agent',
                record_meta TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_warrant_requests_user ON warrant_requests(user_id);
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v30(conn: &Connection) -> Result<(), BrokerError> {
        // Session levels (browserid-ng-ca29, epic shyj): sessions now carry
        // how they were established — 'full' (password) vs 'lightweight'
        // (E1/E2 proof). Pre-level rows can't be trusted at either level, and
        // the owner decided rollout must force re-auth, so wipe the table
        // (30-day ephemera) rather than guess. The DEFAULT is only the ALTER
        // scaffold — every insert states its level explicitly — and is the
        // least-privileged value in case a row ever lands without one.
        conn.execute_batch(
            r#"
            DELETE FROM sessions;
            ALTER TABLE sessions ADD COLUMN level TEXT NOT NULL DEFAULT 'lightweight';
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v31(conn: &Connection) -> Result<(), BrokerError> {
        // Bridge ceremony visibility (browserid-ng-lrhe): when a VISIBLE
        // Google/bridge ceremony last proved each address. NULL (all existing
        // rows) = never — the policy forces one visible confirm at the next
        // re-proof, then routine renewals stay silent until the stamp ages.
        conn.execute_batch(
            "ALTER TABLE emails ADD COLUMN last_interactive_proof_at TEXT;",
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v32(conn: &Connection) -> Result<(), BrokerError> {
        // Registry provenance class (browserid-ng-x5c3): each cert row
        // records the proof class it was issued under, so a provenance change
        // can revoke the EXACT stale set (auth + config, all browsers) and
        // the account UI stays honest. 'smtp' is historically true for every
        // pre-column row.
        conn.execute_batch(
            "ALTER TABLE device_certs ADD COLUMN prov TEXT NOT NULL DEFAULT 'smtp';",
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v33(conn: &Connection) -> Result<(), BrokerError> {
        // Registry API tokens (registry-api-v1 §3.1, bean bw9q): the opaque
        // sender-constrained tokens minted by POST /api/v1/token. Only the
        // token's hash is stored. No FK to users: rows are short-lived and
        // expiry-swept, and a deleted account's tokens die at the owner-scoped
        // lookups anyway.
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS api_tokens (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                proof_key TEXT NOT NULL,
                cert_status_uri TEXT,
                cert_status_idx INTEGER,
                scope TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_api_tokens_expires ON api_tokens(expires_at);
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v34(conn: &Connection) -> Result<(), BrokerError> {
        // Membership hold (registry-api-v1 §4.1 rule 3, bean 0c49 step 1).
        // An identity that leaves an account is remembered there for the
        // hold; derived agent rows stay put, marked suspended; status bits
        // set by a suspension are stamped so a return clears only those.
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS suspended_identities (
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                email TEXT NOT NULL,
                suspended_at TEXT NOT NULL,
                hold_until TEXT NOT NULL,
                reason TEXT NOT NULL,
                PRIMARY KEY (user_id, email)
            );
            CREATE INDEX IF NOT EXISTS idx_suspended_identities_email ON suspended_identities(email);
            CREATE INDEX IF NOT EXISTS idx_suspended_identities_hold ON suspended_identities(hold_until);
            ALTER TABLE emails ADD COLUMN suspended_at TEXT;
            ALTER TABLE emails ADD COLUMN hold_until TEXT;
            ALTER TABLE status_entries ADD COLUMN suspended_by TEXT;
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v35(conn: &Connection) -> Result<(), BrokerError> {
        // Registry sessions (registry-api-v1 §4.5, bean 0c49 step 2): a
        // token names a SET of recorded certs. Public account ids (§3):
        // opaque, minted on first use, never the row id.
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS registry_sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                members TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_registry_sessions_expires ON registry_sessions(expires_at);
            CREATE INDEX IF NOT EXISTS idx_registry_sessions_user ON registry_sessions(user_id);
            CREATE TABLE IF NOT EXISTS account_ids (
                user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                public_id TEXT NOT NULL UNIQUE
            );
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }
}

fn registry_session_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RegistrySession> {
    let user_id: i64 = row.get(1)?;
    let members: String = row.get(2)?;
    let login_key_id: Option<i64> = row.get(5)?;
    Ok(RegistrySession {
        token_hash: row.get(0)?,
        user_id: UserId(user_id as u64),
        member_cert_ids: serde_json::from_str(&members).unwrap_or_default(),
        created_at: parse_ts_opt(row.get(3)?).unwrap_or_else(Utc::now),
        expires_at: parse_ts_opt(row.get(4)?).unwrap_or_else(Utc::now),
        login_key_id: login_key_id.map(|i| i as u64),
    })
}

fn login_cert_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<LoginCert> {
    let id: i64 = row.get(0)?;
    let user_id: i64 = row.get(1)?;
    let status_idx: Option<i64> = row.get(9)?;
    Ok(LoginCert {
        id: id as u64,
        user_id: UserId(user_id as u64),
        kid: row.get(2)?,
        pubkey: row.get(3)?,
        label: row.get(4)?,
        cert: row.get(5)?,
        issued_at: parse_ts_opt(row.get(6)?).unwrap_or_else(Utc::now),
        expires_at: parse_ts_opt(row.get(7)?).unwrap_or_else(Utc::now),
        revoked_at: parse_ts_opt(row.get(8)?),
        status_idx: status_idx.map(|i| i as u64),
        holder: row.get(10)?,
        enrolled_by: row.get::<_, Option<String>>(11)?.unwrap_or_else(|| "password".into()),
        enrolled_with: row.get(12)?,
    })
}
const LOGIN_CERT_COLUMNS: &str = "id, user_id, kid, pubkey, label, cert, issued_at, expires_at, revoked_at, status_idx, holder, enrolled_by, enrolled_with";

fn login_approval_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<LoginApproval> {
    let user_id: i64 = row.get(1)?;
    let approved_by: Option<i64> = row.get(6)?;
    let denied: i64 = row.get(7)?;
    Ok(LoginApproval {
        id: row.get(0)?,
        user_id: UserId(user_id as u64),
        code: row.get(2)?,
        label: row.get(3)?,
        created_at: parse_ts_opt(row.get(4)?).unwrap_or_else(Utc::now),
        expires_at: parse_ts_opt(row.get(5)?).unwrap_or_else(Utc::now),
        approved_by: approved_by.map(|i| i as u64),
        denied: denied != 0,
        token: row.get(8)?,
    })
}
const LOGIN_APPROVAL_COLUMNS: &str = "id, user_id, code, label, created_at, expires_at, approved_by, denied, token";

impl SqliteStore {
    fn migrate_v36(conn: &Connection) -> Result<(), BrokerError> {
        // Guard tokens (registry-api-v1 §4.2, bean 0c49 step 5).
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS guard_tokens (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                identity TEXT NOT NULL,
                kids TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_guard_tokens_expires ON guard_tokens(expires_at);
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }
}

impl SqliteStore {
    fn migrate_v37(conn: &Connection) -> Result<(), BrokerError> {
        // Warrant records are keyed by (account, grantor, grantee, audience,
        // scopes) (registry-api-v1 §5.4): fold the grantor into the upsert
        // hash, as binding ids already are.
        conn.execute_batch(
            "UPDATE warrants SET scope_hash = scope_hash || ':g=' || LOWER(delegator_email);",
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }
}

impl SqliteStore {
    fn migrate_v39(conn: &Connection) -> Result<(), BrokerError> {
        // Login certs and login-page tokens replace guard tokens
        // (registry-api-v1 §4.2, the login model); sessions remember the
        // login key that opened them.
        conn.execute_batch(
            r#"
            DROP TABLE IF EXISTS guard_tokens;
            CREATE TABLE IF NOT EXISTS login_certs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                kid TEXT NOT NULL UNIQUE,
                pubkey TEXT NOT NULL,
                label TEXT,
                cert TEXT NOT NULL,
                issued_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                revoked_at TEXT,
                status_idx INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_login_certs_user ON login_certs(user_id);
            CREATE TABLE IF NOT EXISTS login_tokens (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                expires_at TEXT NOT NULL
            );
            ALTER TABLE registry_sessions ADD COLUMN login_key_id INTEGER;
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v51(conn: &Connection) -> Result<(), BrokerError> {
        // Services on a hosted domain's roster (bean 97xh): a registered key
        // in place of a password. Columns may be there already (a database
        // stepped back a version), and an old test database has no roster.
        let count = |sql: &str| -> Result<i64, BrokerError> {
            conn.query_row(sql, [], |r| r.get(0)).map_err(|e| BrokerError::Internal(e.to_string()))
        };
        if count("SELECT COUNT(*) FROM pragma_table_info('tenant_roster')")? == 0 {
            return Ok(());
        }
        for col in ["service_key", "service_config_key", "service_holder"] {
            let has = count(&format!("SELECT COUNT(*) FROM pragma_table_info('tenant_roster') WHERE name = '{col}'"))?;
            if has == 0 {
                conn.execute_batch(&format!("ALTER TABLE tenant_roster ADD COLUMN {col} TEXT;"))
                    .map_err(|e| BrokerError::Internal(e.to_string()))?;
            }
        }
        Ok(())
    }

    fn migrate_v50(conn: &Connection) -> Result<(), BrokerError> {
        // A hosted domain's opt-in to the deployment's staging broker. The
        // column may be there already (a database stepped back a version).
        let count = |sql: &str| -> Result<i64, BrokerError> {
            conn.query_row(sql, [], |r| r.get(0)).map_err(|e| BrokerError::Internal(e.to_string()))
        };
        let table = count("SELECT COUNT(*) FROM pragma_table_info('tenants')")?;
        let has = count("SELECT COUNT(*) FROM pragma_table_info('tenants') WHERE name = 'allow_staging'")?;
        if table > 0 && has == 0 {
            conn.execute_batch("ALTER TABLE tenants ADD COLUMN allow_staging INTEGER NOT NULL DEFAULT 0;")
                .map_err(|e| BrokerError::Internal(e.to_string()))?;
        }
        Ok(())
    }

    fn migrate_v49(conn: &Connection) -> Result<(), BrokerError> {
        // Managed agents (registry-api-v1 §5.7): one registration per
        // (grantor, manager, agent), each with a bit on a status list. The
        // key names no grant and no account, so a registration outlives a
        // re-issued grant. Rows are never deleted and ids never reused: a
        // set bit is final for the key.
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS agent_registrations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                grantor TEXT NOT NULL,
                manager TEXT NOT NULL,
                agent TEXT NOT NULL,
                status_uri TEXT NOT NULL,
                status_idx INTEGER NOT NULL,
                registration TEXT NOT NULL,
                registered_at TEXT NOT NULL,
                UNIQUE (grantor, manager, agent)
            );
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        // A manager names its grant by the warrant; the registry finds the
        // record by the warrant's status index, across accounts.
        let has_status_idx: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('warrants') WHERE name = 'status_idx')",
                [],
                |r| r.get(0),
            )
            .unwrap_or(false);
        if has_status_idx {
            conn.execute_batch("CREATE INDEX IF NOT EXISTS idx_warrants_status_idx ON warrants(status_idx);")
                .map_err(|e| BrokerError::Internal(e.to_string()))?;
        }
        Ok(())
    }

    fn migrate_v48(conn: &Connection) -> Result<(), BrokerError> {
        // The six-digit code was the table's primary key, so a code that
        // happened to match any other row, live or long abandoned, failed
        // the request that staged it. A code is only ever looked up under
        // its address and kind, so nothing needs it unique. The table is
        // rebuilt without the key; rows older than a day (codes last 15
        // minutes) are not carried over.
        let old: bool = conn
            .query_row(
                "SELECT sql LIKE '%secret TEXT PRIMARY KEY%' FROM sqlite_master WHERE name = 'pending_verifications'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(false);
        if !old {
            return Ok(());
        }
        let cutoff = (Utc::now() - chrono::Duration::days(1)).to_rfc3339();
        conn.execute_batch(
            r#"
            ALTER TABLE pending_verifications RENAME TO pending_verifications_v47;
            DROP INDEX IF EXISTS idx_pending_email;
            CREATE TABLE pending_verifications (
                secret TEXT NOT NULL,
                email TEXT NOT NULL,
                user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
                password_hash TEXT,
                verification_type TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX idx_pending_email ON pending_verifications(email);
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        conn.execute(
            "INSERT INTO pending_verifications (secret, email, user_id, password_hash, verification_type, created_at)
             SELECT secret, email, user_id, password_hash, verification_type, created_at
             FROM pending_verifications_v47 WHERE created_at >= ?1",
            params![cutoff],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        conn.execute_batch("DROP TABLE pending_verifications_v47;")
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v47(conn: &Connection) -> Result<(), BrokerError> {
        // Cookie-session admission (bean 160l): a session records the
        // identities it proved and the registry login key it is bound to;
        // the account-wide cookie endpoints answer only bound sessions.
        // Sessions from before carry neither, so they are ended — the next
        // sign-in opens one that does.
        conn.execute_batch(
            r#"
            DELETE FROM sessions;
            ALTER TABLE sessions ADD COLUMN proved_emails TEXT NOT NULL DEFAULT '[]';
            ALTER TABLE sessions ADD COLUMN login_key_id INTEGER;
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v46(conn: &Connection) -> Result<(), BrokerError> {
        // Password recovery attempts (bean yz4y): a reset that needs more
        // than the mailbox code waits here until the proofs are in.
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS recovery_attempts (
                id TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                email TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                proven TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v45(conn: &Connection) -> Result<(), BrokerError> {
        // Device approvals (registry-api-v1 §5.2.8, bean puo8).
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS login_approvals (
                id TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                code TEXT NOT NULL,
                label TEXT,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                approved_by INTEGER,
                denied INTEGER NOT NULL DEFAULT 0,
                token TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_login_approvals_user ON login_approvals(user_id);
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v44(conn: &Connection) -> Result<(), BrokerError> {
        // Login-key provenance + the account authentication policy (bean
        // noqd, registry-api-v1 §4.2). Every key enrolled so far passed the
        // password page: `enrolled_by = 'password'`.
        conn.execute_batch(
            r#"
            ALTER TABLE login_certs ADD COLUMN enrolled_by TEXT NOT NULL DEFAULT 'password';
            ALTER TABLE login_certs ADD COLUMN enrolled_with TEXT;
            ALTER TABLE login_tokens ADD COLUMN method TEXT NOT NULL DEFAULT 'password';
            ALTER TABLE login_tokens ADD COLUMN detail TEXT;
            CREATE TABLE IF NOT EXISTS account_policies (
                user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                policy TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v43(conn: &Connection) -> Result<(), BrokerError> {
        // Holder moves are gone (registry-api-v1: the three namespaces are
        // fixed, holders do not move); the table with them.
        conn.execute_batch("DROP TABLE IF EXISTS holder_moves;")
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v42(conn: &Connection) -> Result<(), BrokerError> {
        // Browser cert rows recorded before login keys and never attached
        // under one have no device to belong to: drop them (Dan, 2026-09-09).
        // The certs themselves expire on their own; agents' and services'
        // rows (other namespaces) are untouched.
        let has_namespaces: bool = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'namespaces'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n > 0)
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        if !has_namespaces {
            return Ok(()); // a schema too old to have namespaces has no browser rows to wipe
        }
        conn.execute_batch(
            r#"
            DELETE FROM device_certs
            WHERE login_key_id IS NULL
              AND EXISTS (SELECT 1 FROM namespaces n
                          WHERE n.user_id = device_certs.user_id AND n.name = 'browsers'
                            AND device_certs.holder LIKE n.prefix || '.%');
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v41(conn: &Connection) -> Result<(), BrokerError> {
        // A device is a login key and the certs attached under it
        // (registry-api-v1 §5.2.4). Backfill from the holder the key recorded.
        conn.execute_batch(
            r#"
            ALTER TABLE device_certs ADD COLUMN login_key_id INTEGER;
            UPDATE device_certs SET login_key_id = (
                SELECT lc.id FROM login_certs lc
                WHERE lc.user_id = device_certs.user_id AND lc.holder = device_certs.holder
                ORDER BY lc.revoked_at IS NOT NULL, lc.id LIMIT 1)
            WHERE login_key_id IS NULL;
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v40(conn: &Connection) -> Result<(), BrokerError> {
        // A session is a device's login key (registry-api-v1 §4.2, §4.5):
        // the key remembers its device's holder so forgetting the device
        // logs it out. Sessions from before (no login key) stop
        // authenticating on their own.
        conn.execute_batch(
            r#"
            ALTER TABLE login_certs ADD COLUMN holder TEXT;
            DELETE FROM registry_sessions WHERE login_key_id IS NULL;
            "#,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn migrate_v38(conn: &Connection) -> Result<(), BrokerError> {
        // The presentation→token exchange is gone (registry-api-v1 sessions
        // replaced it, bean 0c49 step 13); its rows with it.
        conn.execute_batch("DROP TABLE IF EXISTS api_tokens;")
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }
}

fn parse_ts_opt(s: Option<String>) -> Option<DateTime<Utc>> {
    s.and_then(|s| DateTime::parse_from_rfc3339(&s).map(|dt| dt.with_timezone(&Utc)).ok())
}

fn suspended_identity_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SuspendedIdentity> {
    let user_id: i64 = row.get(0)?;
    Ok(SuspendedIdentity {
        user_id: UserId(user_id as u64),
        email: row.get(1)?,
        suspended_at: parse_ts_opt(row.get(2)?).unwrap_or_else(Utc::now),
        hold_until: parse_ts_opt(row.get(3)?).unwrap_or_else(Utc::now),
        reason: row.get(4)?,
    })
}

// Row → DeviceCertRecord mapping (DC Phase 3/4)
fn device_cert_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<DeviceCertRecord> {
    let parse_ts = |s: String| {
        DateTime::parse_from_rfc3339(&s)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now())
    };
    let parse_ts_opt = |s: Option<String>| {
        s.and_then(|s| {
            DateTime::parse_from_rfc3339(&s)
                .map(|dt| dt.with_timezone(&Utc))
                .ok()
        })
    };
    let id: i64 = row.get(0)?;
    let user_id: i64 = row.get(1)?;
    let identities_json: String = row.get(2)?;
    let status_idx: Option<i64> = row.get(10)?;
    let login_key_id: Option<i64> = row.get(13)?;
    Ok(DeviceCertRecord {
        id: id as u64,
        user_id: UserId(user_id as u64),
        identities: serde_json::from_str(&identities_json).unwrap_or_default(),
        purpose: row.get(3)?,
        holder: row.get(4)?,
        pubkey: row.get(5)?,
        iss: row.get(6)?,
        issued_at: parse_ts(row.get(7)?),
        expires_at: parse_ts(row.get(8)?),
        revoked_at: parse_ts_opt(row.get(9)?),
        status_uri: row.get(11)?,
        status_idx: status_idx.map(|i| i as u64),
        prov: row.get(12)?,
        login_key_id: login_key_id.map(|i| i as u64),
    })
}

const DEVICE_CERT_COLUMNS: &str =
    "id, user_id, identities, purpose, holder, pubkey, iss, issued_at, expires_at, revoked_at, status_idx, status_uri, prov, login_key_id";

// Row → WarrantRecord mapping (jipx registry)
fn warrant_record_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<WarrantRecord> {
    let parse_ts = |s: String| {
        DateTime::parse_from_rfc3339(&s)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now())
    };
    let id: i64 = row.get(0)?;
    let user_id: i64 = row.get(1)?;
    let scopes_json: String = row.get(5)?;
    let status_idx: Option<i64> = row.get(9)?;
    // Connection rows: the binding.id lives inside the stored record JWS
    // (no separate column) — recovered here so registry consumers can key
    // the pairing without re-parsing.
    let warrant_jws: String = row.get(6)?;
    let binding_id = browserid_core::device::Warrant::parse(&warrant_jws)
        .ok()
        .and_then(|w| match w.claims().binding_set().connection().cloned() {
            Some(browserid_core::device::Binding::Connection { id, .. }) => Some(id),
            _ => None,
        });
    Ok(WarrantRecord {
        id: id as u64,
        user_id: UserId(user_id as u64),
        delegator_email: row.get(2)?,
        agent_email: row.get(3)?,
        audience: row.get(4)?,
        scopes: serde_json::from_str(&scopes_json).unwrap_or_default(),
        warrant: row.get(6)?,
        status_idx: status_idx.map(|i| i as u64),
        holder: row.get(10)?,
        config_cert: row.get(11)?,
        binding_id,
        signed_at: parse_ts(row.get(7)?),
        expires_at: parse_ts(row.get(8)?),
    })
}

const AGENT_REGISTRATION_COLUMNS: &str =
    "id, grantor, manager, agent, status_uri, status_idx, registration, registered_at";

fn agent_registration_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AgentRegistration> {
    let registered_at: String = row.get(7)?;
    Ok(AgentRegistration {
        id: row.get::<_, i64>(0)? as u64,
        grantor: row.get(1)?,
        manager: row.get(2)?,
        agent: row.get(3)?,
        status_uri: row.get(4)?,
        status_idx: row.get::<_, i64>(5)? as u64,
        registration: row.get(6)?,
        registered_at: DateTime::parse_from_rfc3339(&registered_at)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now()),
    })
}

const WARRANT_COLUMNS: &str =
    "id, user_id, delegator_email, agent_email, audience, scopes, warrant, signed_at, expires_at, status_idx, holder, config_cert";

// Row → WarrantRequestRecord mapping
fn warrant_request_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<WarrantRequestRecord> {
    let parse_ts_opt = |s: Option<String>| {
        s.and_then(|s| {
            DateTime::parse_from_rfc3339(&s)
                .map(|dt| dt.with_timezone(&Utc))
                .ok()
        })
    };
    let parse_ts = |s: String| {
        DateTime::parse_from_rfc3339(&s)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now())
    };
    let user_id: i64 = row.get(1)?;
    let grants_json: String = row.get(5)?;
    let status_str: String = row.get(6)?;
    let warrants_json: Option<String> = row.get(7)?;
    Ok(WarrantRequestRecord {
        code: row.get(0)?,
        user_id: UserId(user_id as u64),
        delegator_email: row.get(2)?,
        agent_email: row.get(3)?,
        label: row.get(4)?,
        grants: serde_json::from_str(&grants_json).unwrap_or_default(),
        status: WarrantRequestStatus::from_str(&status_str)
            .unwrap_or(WarrantRequestStatus::Pending),
        warrants: warrants_json.and_then(|w| serde_json::from_str(&w).ok()),
        external: row.get::<_, i64>(11)? != 0,
        holder: row.get(12)?,
        grantor: row.get(13)?,
        message: row.get(14)?,
        return_url: row.get(15)?,
        kind: row.get::<_, Option<String>>(16)?.unwrap_or_else(|| "agent".into()),
        meta: row.get(17)?,
        created_at: parse_ts(row.get(8)?),
        expires_at: parse_ts(row.get(9)?),
        last_polled_at: parse_ts_opt(row.get(10)?),
    })
}

const WARRANT_REQ_COLUMNS: &str = "code, user_id, delegator_email, agent_email, label, grants, status, warrants, created_at, expires_at, last_polled_at, external, holder, grantor, message, return_url, kind, record_meta";

// Helper to convert VerificationType to/from string
impl VerificationType {
    fn as_str(&self) -> &'static str {
        match self {
            VerificationType::NewAccount => "new_account",
            VerificationType::AddEmail => "add_email",
            VerificationType::PasswordReset => "password_reset",
            VerificationType::SigninCode => "signin_code",
            VerificationType::MailboxProof => "mailbox_proof",
        }
    }

    fn from_str(s: &str) -> Option<Self> {
        match s {
            "new_account" => Some(VerificationType::NewAccount),
            "add_email" => Some(VerificationType::AddEmail),
            "password_reset" => Some(VerificationType::PasswordReset),
            "signin_code" => Some(VerificationType::SigninCode),
            "mailbox_proof" => Some(VerificationType::MailboxProof),
            _ => None,
        }
    }
}

impl UserStore for SqliteStore {
    fn create_user(&self, password_hash: &str) -> StoreResult<UserId> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().to_rfc3339();

        conn.execute(
            "INSERT INTO users (password_hash, created_at) VALUES (?1, ?2)",
            params![password_hash, now],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;

        let id = conn.last_insert_rowid() as u64;
        Ok(UserId(id))
    }

    fn create_user_no_password(&self) -> StoreResult<UserId> {
        // Use empty string as sentinel for "no password"
        self.create_user("")
    }

    fn get_user(&self, user_id: UserId) -> StoreResult<Option<User>> {
        let conn = self.conn.lock().unwrap();

        conn.query_row(
            "SELECT id, password_hash, created_at FROM users WHERE id = ?1",
            params![user_id.0 as i64],
            |row| {
                let id: i64 = row.get(0)?;
                let password_hash: String = row.get(1)?;
                let created_at: String = row.get(2)?;
                Ok(User {
                    id: UserId(id as u64),
                    password_hash,
                    created_at: DateTime::parse_from_rfc3339(&created_at)
                        .map(|dt| dt.with_timezone(&Utc))
                        .unwrap_or_else(|_| Utc::now()),
                })
            },
        )
        .optional()
        .map_err(|e| BrokerError::Internal(e.to_string()))
    }

    fn get_user_by_email(&self, email: &str) -> StoreResult<Option<User>> {
        let normalized = email.to_lowercase();
        let conn = self.conn.lock().unwrap();

        let user_id: Option<i64> = conn
            .query_row(
                "SELECT user_id FROM emails WHERE email = ?1",
                params![normalized],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| BrokerError::Internal(e.to_string()))?;

        drop(conn); // Release lock before calling get_user

        match user_id {
            Some(id) => self.get_user(UserId(id as u64)),
            None => Ok(None),
        }
    }

    fn add_email(&self, user_id: UserId, email: &str, verified: bool) -> StoreResult<()> {
        // Default to secondary type for backwards compatibility
        self.add_email_with_type(user_id, email, verified, EmailType::Secondary)
    }

    fn add_email_with_type(
        &self,
        user_id: UserId,
        email: &str,
        verified: bool,
        email_type: EmailType,
    ) -> StoreResult<()> {
        let normalized = email.to_lowercase();
        let conn = self.conn.lock().unwrap();
        let verified_at = if verified {
            Some(Utc::now().to_rfc3339())
        } else {
            None
        };
        let type_str = email_type.as_str();

        conn.execute(
            "INSERT INTO emails (email, user_id, verified, verified_at, email_type, last_used_as) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![normalized, user_id.0 as i64, verified as i32, verified_at, type_str, type_str],
        )
        .map_err(|e| {
            if let rusqlite::Error::SqliteFailure(ref err, _) = e {
                if err.code == rusqlite::ErrorCode::ConstraintViolation {
                    return BrokerError::EmailAlreadyExists;
                }
            }
            BrokerError::Internal(e.to_string())
        })?;

        Ok(())
    }

    fn list_emails(&self, user_id: UserId) -> StoreResult<Vec<Email>> {
        let conn = self.conn.lock().unwrap();

        let mut stmt = conn
            .prepare("SELECT email, user_id, verified, verified_at, email_type, last_used_as, parent_email, display_name, public_name, proof, proof_subject, suspended_at, hold_until FROM emails WHERE user_id = ?1")
            .map_err(|e| BrokerError::Internal(e.to_string()))?;

        let emails = stmt
            .query_map(params![user_id.0 as i64], |row| {
                let email: String = row.get(0)?;
                let uid: i64 = row.get(1)?;
                let verified: i32 = row.get(2)?;
                let verified_at: Option<String> = row.get(3)?;
                let email_type_str: String = row.get(4)?;
                let last_used_as_str: String = row.get(5)?;
                Ok(Email {
                    email,
                    user_id: UserId(uid as u64),
                    verified: verified != 0,
                    verified_at: verified_at.and_then(|s| {
                        DateTime::parse_from_rfc3339(&s)
                            .map(|dt| dt.with_timezone(&Utc))
                            .ok()
                    }),
                    email_type: EmailType::from_str(&email_type_str)
                        .unwrap_or(EmailType::Secondary),
                    last_used_as: EmailType::from_str(&last_used_as_str)
                        .unwrap_or(EmailType::Secondary),
                    parent_email: row.get::<_, Option<String>>(6)?,
                    display_name: row.get::<_, Option<String>>(7)?,
                    public_name: row.get::<_, Option<String>>(8)?,
                    proof: ProofMethod::from_str(&row.get::<_, String>(9)?)
                        .unwrap_or(ProofMethod::Smtp),
                    proof_subject: row.get::<_, Option<String>>(10)?,
                    suspended_at: parse_ts_opt(row.get::<_, Option<String>>(11)?),
                    hold_until: parse_ts_opt(row.get::<_, Option<String>>(12)?),
                })
            })
            .map_err(|e| BrokerError::Internal(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| BrokerError::Internal(e.to_string()))?;

        Ok(emails)
    }

    fn verify_email(&self, email: &str) -> StoreResult<()> {
        let normalized = email.to_lowercase();
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().to_rfc3339();

        let rows_affected = conn
            .execute(
                "UPDATE emails SET verified = 1, verified_at = ?1 WHERE email = ?2",
                params![now, normalized],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;

        if rows_affected == 0 {
            return Err(BrokerError::EmailNotFound);
        }

        Ok(())
    }

    fn set_email_verified_at(
        &self,
        email: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> StoreResult<()> {
        let normalized = email.to_lowercase();
        let conn = self.conn.lock().unwrap();
        let rows_affected = conn
            .execute(
                "UPDATE emails SET verified_at = ?1 WHERE email = ?2",
                params![at.to_rfc3339(), normalized],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        if rows_affected == 0 {
            return Err(BrokerError::EmailNotFound);
        }
        Ok(())
    }

    fn remove_email(&self, user_id: UserId, email: &str) -> StoreResult<()> {
        let normalized = email.to_lowercase();
        let conn = self.conn.lock().unwrap();

        let rows_affected = conn
            .execute(
                "DELETE FROM emails WHERE email = ?1 AND user_id = ?2",
                params![normalized, user_id.0 as i64],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;

        if rows_affected == 0 {
            return Err(BrokerError::EmailNotFound);
        }

        Ok(())
    }

    fn transfer_email(&self, email: &str, to_user_id: UserId) -> StoreResult<()> {
        let normalized = email.to_lowercase();
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "UPDATE emails SET user_id = ?1 WHERE email = ?2",
                params![to_user_id.0 as i64, normalized],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        if rows == 0 {
            return Err(BrokerError::EmailNotFound);
        }
        Ok(())
    }

    fn set_parent_email(&self, email: &str, parent_email: Option<&str>) -> StoreResult<()> {
        let normalized = email.to_lowercase();
        let parent = parent_email.map(|p| p.to_lowercase());
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "UPDATE emails SET parent_email = ?1 WHERE email = ?2",
                params![parent, normalized],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        if rows == 0 {
            return Err(BrokerError::EmailNotFound);
        }
        Ok(())
    }

    fn set_email_public_name(&self, email: &str, public_name: Option<&str>) -> StoreResult<()> {
        let normalized = email.to_lowercase();
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "UPDATE emails SET public_name = ?1 WHERE email = ?2",
                params![public_name, normalized],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        if rows == 0 {
            return Err(BrokerError::EmailNotFound);
        }
        Ok(())
    }

    fn set_email_proof(
        &self,
        email: &str,
        proof: ProofMethod,
        subject: Option<&str>,
    ) -> StoreResult<()> {
        let normalized = email.to_lowercase();
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "UPDATE emails SET proof = ?1, proof_subject = ?2 WHERE email = ?3",
                params![proof.as_str(), subject, normalized],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        if rows == 0 {
            return Err(BrokerError::EmailNotFound);
        }
        Ok(())
    }

    fn set_email_display_name(&self, email: &str, display_name: Option<&str>) -> StoreResult<()> {
        let normalized = email.to_lowercase();
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "UPDATE emails SET display_name = ?1 WHERE email = ?2",
                params![display_name, normalized],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        if rows == 0 {
            return Err(BrokerError::EmailNotFound);
        }
        Ok(())
    }

    fn create_pending(&self, pending: PendingVerification) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();

        // The newest code is the only one: see the trait.
        conn.execute(
            "DELETE FROM pending_verifications WHERE LOWER(email) = ?1 AND verification_type = ?2",
            params![pending.email.to_lowercase(), pending.verification_type.as_str()],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        // Codes nobody used are not left to pile up: a day is far past any
        // code's life.
        conn.execute(
            "DELETE FROM pending_verifications WHERE created_at < ?1",
            params![(Utc::now() - chrono::Duration::days(1)).to_rfc3339()],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;

        conn.execute(
            "INSERT INTO pending_verifications (secret, email, user_id, password_hash, verification_type, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                pending.secret,
                pending.email,
                pending.user_id.map(|id| id.0 as i64),
                pending.password_hash,
                pending.verification_type.as_str(),
                pending.created_at.to_rfc3339(),
            ],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;

        Ok(())
    }

    fn delete_pending(&self, pending: &PendingVerification) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();

        conn.execute(
            "DELETE FROM pending_verifications
             WHERE LOWER(email) = ?1 AND verification_type = ?2 AND secret = ?3",
            params![pending.email.to_lowercase(), pending.verification_type.as_str(), pending.secret],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;

        Ok(())
    }

    fn cleanup_expired_pending(&self, max_age_minutes: i64) -> StoreResult<u64> {
        let conn = self.conn.lock().unwrap();
        let cutoff = (Utc::now() - chrono::Duration::minutes(max_age_minutes)).to_rfc3339();

        let rows_deleted = conn
            .execute(
                "DELETE FROM pending_verifications WHERE created_at < ?1",
                params![cutoff],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;

        Ok(rows_deleted as u64)
    }

    fn update_password(&self, user_id: UserId, password_hash: &str) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();

        let rows_affected = conn
            .execute(
                "UPDATE users SET password_hash = ?1 WHERE id = ?2",
                params![password_hash, user_id.0 as i64],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;

        if rows_affected == 0 {
            return Err(BrokerError::UserNotFound);
        }

        Ok(())
    }

    fn delete_user(&self, user_id: UserId) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();

        // Foreign keys with ON DELETE CASCADE will handle emails and sessions
        conn.execute("DELETE FROM users WHERE id = ?1", params![user_id.0 as i64])
            .map_err(|e| BrokerError::Internal(e.to_string()))?;

        // Also clean up pending verifications for this user
        conn.execute(
            "DELETE FROM pending_verifications WHERE user_id = ?1",
            params![user_id.0 as i64],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;

        Ok(())
    }

    fn get_pending_by_email(
        &self,
        email: &str,
        verification_type: VerificationType,
    ) -> StoreResult<Option<PendingVerification>> {
        let normalized = email.to_lowercase();
        let conn = self.conn.lock().unwrap();

        conn.query_row(
            "SELECT secret, email, user_id, password_hash, verification_type, created_at
             FROM pending_verifications
             WHERE LOWER(email) = ?1 AND verification_type = ?2
             ORDER BY created_at DESC, rowid DESC LIMIT 1",
            params![normalized, verification_type.as_str()],
            |row| {
                let secret: String = row.get(0)?;
                let email: String = row.get(1)?;
                let user_id: Option<i64> = row.get(2)?;
                let password_hash: Option<String> = row.get(3)?;
                let vtype: String = row.get(4)?;
                let created_at: String = row.get(5)?;
                Ok(PendingVerification {
                    secret,
                    email,
                    user_id: user_id.map(|id| UserId(id as u64)),
                    password_hash,
                    verification_type: VerificationType::from_str(&vtype)
                        .unwrap_or(VerificationType::NewAccount),
                    created_at: DateTime::parse_from_rfc3339(&created_at)
                        .map(|dt| dt.with_timezone(&Utc))
                        .unwrap_or_else(|_| Utc::now()),
                })
            },
        )
        .optional()
        .map_err(|e| BrokerError::Internal(e.to_string()))
    }

    fn update_email_last_used(&self, email: &str, email_type: EmailType) -> StoreResult<()> {
        let normalized = email.to_lowercase();
        let conn = self.conn.lock().unwrap();

        let rows_affected = conn
            .execute(
                "UPDATE emails SET last_used_as = ?1 WHERE email = ?2",
                params![email_type.as_str(), normalized],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;

        if rows_affected == 0 {
            return Err(BrokerError::EmailNotFound);
        }

        Ok(())
    }

    fn get_email(&self, email: &str) -> StoreResult<Option<Email>> {
        let normalized = email.to_lowercase();
        let conn = self.conn.lock().unwrap();

        conn.query_row(
            "SELECT email, user_id, verified, verified_at, email_type, last_used_as, parent_email, display_name, public_name, proof, proof_subject, suspended_at, hold_until FROM emails WHERE email = ?1",
            params![normalized],
            |row| {
                let email: String = row.get(0)?;
                let uid: i64 = row.get(1)?;
                let verified: i32 = row.get(2)?;
                let verified_at: Option<String> = row.get(3)?;
                let email_type_str: String = row.get(4)?;
                let last_used_as_str: String = row.get(5)?;
                Ok(Email {
                    email,
                    user_id: UserId(uid as u64),
                    verified: verified != 0,
                    verified_at: verified_at.and_then(|s| {
                        DateTime::parse_from_rfc3339(&s)
                            .map(|dt| dt.with_timezone(&Utc))
                            .ok()
                    }),
                    email_type: EmailType::from_str(&email_type_str)
                        .unwrap_or(EmailType::Secondary),
                    last_used_as: EmailType::from_str(&last_used_as_str)
                        .unwrap_or(EmailType::Secondary),
                    parent_email: row.get::<_, Option<String>>(6)?,
                    display_name: row.get::<_, Option<String>>(7)?,
                    public_name: row.get::<_, Option<String>>(8)?,
                    proof: ProofMethod::from_str(&row.get::<_, String>(9)?)
                        .unwrap_or(ProofMethod::Smtp),
                    proof_subject: row.get::<_, Option<String>>(10)?,
                    suspended_at: parse_ts_opt(row.get::<_, Option<String>>(11)?),
                    hold_until: parse_ts_opt(row.get::<_, Option<String>>(12)?),
                })
            },
        )
        .optional()
        .map_err(|e| BrokerError::Internal(e.to_string()))
    }

    fn has_password(&self, user_id: UserId) -> StoreResult<bool> {
        let conn = self.conn.lock().unwrap();

        let password_hash: Option<String> = conn
            .query_row(
                "SELECT password_hash FROM users WHERE id = ?1",
                params![user_id.0 as i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| BrokerError::Internal(e.to_string()))?;

        // User has a password if password_hash exists and is non-empty
        Ok(password_hash.map(|h| !h.is_empty()).unwrap_or(false))
    }

    fn set_password(&self, user_id: UserId, password_hash: &str) -> StoreResult<()> {
        // Delegate to update_password which has the same behavior
        self.update_password(user_id, password_hash)
    }

    fn unverify_email(&self, email: &str) -> StoreResult<()> {
        let normalized = email.to_lowercase();
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "UPDATE emails SET verified = 0, verified_at = NULL WHERE email = ?1",
                params![normalized],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        if rows == 0 {
            return Err(BrokerError::EmailNotFound);
        }
        Ok(())
    }

    fn set_email_interactive_proof_now(&self, email: &str) -> StoreResult<()> {
        let normalized = email.to_lowercase();
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "UPDATE emails SET last_interactive_proof_at = ?1 WHERE email = ?2",
                params![Utc::now().to_rfc3339(), normalized],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        if rows == 0 {
            return Err(BrokerError::EmailNotFound);
        }
        Ok(())
    }

    fn email_interactive_proof_at(
        &self,
        email: &str,
    ) -> StoreResult<Option<DateTime<Utc>>> {
        let normalized = email.to_lowercase();
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT last_interactive_proof_at FROM emails WHERE email = ?1",
            params![normalized],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()
        .map_err(|e| BrokerError::Internal(e.to_string()))
        .map(|opt| {
            opt.flatten().and_then(|s| {
                DateTime::parse_from_rfc3339(&s)
                    .ok()
                    .map(|dt| dt.with_timezone(&Utc))
            })
        })
    }

    fn create_warrant_request(&self, req: WarrantRequestRecord) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO warrant_requests (code, user_id, delegator_email, agent_email, label, grants, status, warrants, created_at, expires_at, external, holder, grantor, message, return_url, kind, record_meta)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            params![
                req.code,
                req.user_id.0 as i64,
                req.delegator_email,
                req.agent_email,
                req.label,
                serde_json::to_string(&req.grants).unwrap_or_else(|_| "[]".into()),
                req.status.as_str(),
                req.warrants.as_ref().map(|w| serde_json::to_string(w).unwrap_or_else(|_| "[]".into())),
                req.created_at.to_rfc3339(),
                req.expires_at.to_rfc3339(),
                req.external as i64,
                req.holder,
                req.grantor,
                req.message,
                req.return_url,
                req.kind,
                req.meta,
            ],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn get_warrant_request(&self, code: &str) -> StoreResult<Option<WarrantRequestRecord>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            &format!("SELECT {WARRANT_REQ_COLUMNS} FROM warrant_requests WHERE code = ?1"),
            params![code],
            warrant_request_from_row,
        )
        .optional()
        .map_err(|e| BrokerError::Internal(e.to_string()))
    }

    fn list_pending_warrant_requests(
        &self,
        user_id: UserId,
    ) -> StoreResult<Vec<WarrantRequestRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {WARRANT_REQ_COLUMNS} FROM warrant_requests
                 WHERE user_id = ?1 AND status = 'pending' AND expires_at > ?2
                 ORDER BY created_at"
            ))
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        let reqs = stmt
            .query_map(
                params![user_id.0 as i64, Utc::now().to_rfc3339()],
                warrant_request_from_row,
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(reqs)
    }

    fn respond_warrant_request(
        &self,
        user_id: UserId,
        code: &str,
        warrants: Option<&[String]>,
    ) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();
        let (status, warrants_val) = match warrants {
            Some(w) => (
                "approved",
                Some(serde_json::to_string(w).unwrap_or_else(|_| "[]".into())),
            ),
            None => ("denied", None),
        };
        let rows = conn
            .execute(
                "UPDATE warrant_requests SET status = ?1, warrants = ?2
                 WHERE code = ?3 AND user_id = ?4 AND status = 'pending' AND expires_at > ?5",
                params![status, warrants_val, code, user_id.0 as i64, Utc::now().to_rfc3339()],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        if rows == 0 {
            return Err(BrokerError::WarrantRequestNotFound);
        }
        Ok(())
    }

    fn touch_warrant_poll(&self, code: &str) -> StoreResult<Option<DateTime<Utc>>> {
        let conn = self.conn.lock().unwrap();
        let prev: Option<Option<String>> = conn
            .query_row(
                "SELECT last_polled_at FROM warrant_requests WHERE code = ?1",
                params![code],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        let Some(prev) = prev else {
            return Err(BrokerError::WarrantRequestNotFound);
        };
        conn.execute(
            "UPDATE warrant_requests SET last_polled_at = ?1 WHERE code = ?2",
            params![Utc::now().to_rfc3339(), code],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(prev.and_then(|s| {
            DateTime::parse_from_rfc3339(&s)
                .map(|dt| dt.with_timezone(&Utc))
                .ok()
        }))
    }

    fn update_warrant_request(&self, rec: &WarrantRequestRecord) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "UPDATE warrant_requests SET user_id = ?1, delegator_email = ?2, grants = ?3, record_meta = ?4
                 WHERE code = ?5 AND status = 'pending'",
                params![
                    rec.user_id.0 as i64,
                    rec.delegator_email,
                    serde_json::to_string(&rec.grants).unwrap_or_else(|_| "[]".into()),
                    rec.meta,
                    rec.code,
                ],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        if rows == 0 {
            return Err(BrokerError::WarrantRequestNotFound);
        }
        Ok(())
    }

    fn delete_warrant_request(&self, code: &str) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM warrant_requests WHERE code = ?1", params![code])
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn cleanup_expired_warrant_requests(&self) -> StoreResult<u64> {
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "DELETE FROM warrant_requests WHERE expires_at <= ?1",
                params![Utc::now().to_rfc3339()],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(rows as u64)
    }

    fn upsert_warrant(&self, record: WarrantRecord) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO warrants (user_id, delegator_email, agent_email, audience, scopes, scope_hash, warrant, signed_at, expires_at, status_idx, holder, config_cert)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(user_id, agent_email, audience, scope_hash) DO UPDATE SET
               delegator_email = excluded.delegator_email,
               scopes = excluded.scopes,
               warrant = excluded.warrant,
               signed_at = excluded.signed_at,
               expires_at = excluded.expires_at,
               status_idx = excluded.status_idx,
               holder = excluded.holder,
               config_cert = excluded.config_cert",
            params![
                record.user_id.0 as i64,
                record.delegator_email,
                record.agent_email,
                record.audience,
                serde_json::to_string(&record.scopes).unwrap_or_else(|_| "[]".into()),
                // The upsert key is (user, agent, audience, scope_hash); a
                // connection record folds its binding.id into the hash so two
                // connections to the same audience stay distinct rows and a
                // re-consent of the SAME connection replaces its row.
                format!(
                    "{}:g={}",
                    match &record.binding_id {
                        Some(id) => format!("{}:{id}", browserid_registrar::scope_fingerprint(&record.scopes)),
                        None => browserid_registrar::scope_fingerprint(&record.scopes),
                    },
                    record.delegator_email.to_lowercase()
                ),
                record.warrant,
                record.signed_at.to_rfc3339(),
                record.expires_at.to_rfc3339(),
                record.status_idx.map(|i| i as i64),
                record.holder,
                record.config_cert,
            ],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn list_warrants(&self, user_id: UserId) -> StoreResult<Vec<WarrantRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {WARRANT_COLUMNS} FROM warrants WHERE user_id = ?1 ORDER BY signed_at DESC"
            ))
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        let records = stmt
            .query_map(params![user_id.0 as i64], warrant_record_from_row)
            .map_err(|e| BrokerError::Internal(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(records)
    }

    fn delete_warrant(&self, user_id: UserId, warrant_id: u64) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "DELETE FROM warrants WHERE id = ?1 AND user_id = ?2",
                params![warrant_id as i64, user_id.0 as i64],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        if rows == 0 {
            return Err(BrokerError::WarrantRequestNotFound);
        }
        Ok(())
    }

    fn warrants_by_status_idx(&self, idx: u64) -> StoreResult<Vec<WarrantRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(&format!("SELECT {WARRANT_COLUMNS} FROM warrants WHERE status_idx = ?1"))
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        let records = stmt
            .query_map(params![idx as i64], warrant_record_from_row)
            .map_err(|e| BrokerError::Internal(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(records)
    }

    fn insert_agent_registration(&self, rec: AgentRegistration) -> StoreResult<AgentRegistration> {
        let conn = self.conn.lock().unwrap();
        // One row per key: a second insert leaves the first untouched.
        conn.execute(
            "INSERT OR IGNORE INTO agent_registrations (grantor, manager, agent, status_uri, status_idx, registration, registered_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                rec.grantor,
                rec.manager,
                rec.agent,
                rec.status_uri,
                rec.status_idx as i64,
                rec.registration,
                rec.registered_at.to_rfc3339(),
            ],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        conn.query_row(
            &format!(
                "SELECT {AGENT_REGISTRATION_COLUMNS} FROM agent_registrations
                 WHERE grantor = ?1 AND manager = ?2 AND agent = ?3"
            ),
            params![rec.grantor, rec.manager, rec.agent],
            agent_registration_from_row,
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))
    }

    fn get_agent_registration(
        &self,
        grantor: &str,
        manager: &str,
        agent: &str,
    ) -> StoreResult<Option<AgentRegistration>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            &format!(
                "SELECT {AGENT_REGISTRATION_COLUMNS} FROM agent_registrations
                 WHERE grantor = ?1 AND manager = ?2 AND agent = ?3"
            ),
            params![grantor, manager, agent],
            agent_registration_from_row,
        )
        .optional()
        .map_err(|e| BrokerError::Internal(e.to_string()))
    }

    fn get_agent_registration_by_id(&self, id: u64) -> StoreResult<Option<AgentRegistration>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            &format!("SELECT {AGENT_REGISTRATION_COLUMNS} FROM agent_registrations WHERE id = ?1"),
            params![id as i64],
            agent_registration_from_row,
        )
        .optional()
        .map_err(|e| BrokerError::Internal(e.to_string()))
    }

    fn list_agent_registrations(&self, grantor: &str, manager: &str) -> StoreResult<Vec<AgentRegistration>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {AGENT_REGISTRATION_COLUMNS} FROM agent_registrations
                 WHERE grantor = ?1 AND manager = ?2 ORDER BY id"
            ))
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        let rows = stmt
            .query_map(params![grantor, manager], agent_registration_from_row)
            .map_err(|e| BrokerError::Internal(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(rows)
    }

    fn set_agent_registration_jws(&self, id: u64, registration: &str) -> StoreResult<bool> {
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "UPDATE agent_registrations SET registration = ?1 WHERE id = ?2",
                params![registration, id as i64],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(rows > 0)
    }

    fn renew_agent_registration(&self, id: u64, status_uri: &str, status_idx: u64, registration: &str, registered_at: chrono::DateTime<chrono::Utc>) -> StoreResult<bool> {
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "UPDATE agent_registrations SET status_uri = ?1, status_idx = ?2, registration = ?3, registered_at = ?4 WHERE id = ?5",
                params![status_uri, status_idx as i64, registration, registered_at.to_rfc3339(), id as i64],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(rows > 0)
    }

    fn get_or_allocate_status(&self, kind: &str, subject: &str) -> StoreResult<u64> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO status_entries (kind, subject) VALUES (?1, ?2)",
            params![kind, subject],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        let idx: i64 = conn
            .query_row(
                "SELECT idx FROM status_entries WHERE kind = ?1 AND subject = ?2",
                params![kind, subject],
                |r| r.get(0),
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(idx as u64)
    }

    fn create_registry_session(&self, rec: RegistrySession) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO registry_sessions (token_hash, user_id, members, created_at, expires_at, login_key_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                rec.token_hash,
                rec.user_id.0 as i64,
                serde_json::to_string(&rec.member_cert_ids).unwrap_or_else(|_| "[]".into()),
                rec.created_at.to_rfc3339(),
                rec.expires_at.to_rfc3339(),
                rec.login_key_id.map(|i| i as i64),
            ],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn get_registry_session(&self, token_hash: &str) -> StoreResult<Option<RegistrySession>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT token_hash, user_id, members, created_at, expires_at, login_key_id FROM registry_sessions WHERE token_hash = ?1",
            params![token_hash],
            registry_session_from_row,
        )
        .optional()
        .map_err(|e| BrokerError::Internal(e.to_string()))
    }

    fn delete_registry_session(&self, token_hash: &str) -> StoreResult<bool> {
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute("DELETE FROM registry_sessions WHERE token_hash = ?1", params![token_hash])
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(rows > 0)
    }

    fn cleanup_expired_registry_sessions(&self) -> StoreResult<u64> {
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "DELETE FROM registry_sessions WHERE expires_at < ?1",
                params![Utc::now().to_rfc3339()],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(rows as u64)
    }

    fn insert_login_cert(&self, rec: LoginCert) -> StoreResult<u64> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO login_certs (user_id, kid, pubkey, label, cert, issued_at, expires_at, revoked_at, status_idx, holder, enrolled_by, enrolled_with)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(kid) DO UPDATE SET
               user_id = excluded.user_id, pubkey = excluded.pubkey, label = excluded.label,
               cert = excluded.cert, issued_at = excluded.issued_at, expires_at = excluded.expires_at,
               revoked_at = excluded.revoked_at, status_idx = excluded.status_idx, holder = excluded.holder,
               enrolled_by = excluded.enrolled_by, enrolled_with = excluded.enrolled_with",
            params![
                rec.user_id.0 as i64, rec.kid, rec.pubkey, rec.label, rec.cert,
                rec.issued_at.to_rfc3339(), rec.expires_at.to_rfc3339(),
                rec.revoked_at.map(|t| t.to_rfc3339()), rec.status_idx.map(|i| i as i64), rec.holder,
                rec.enrolled_by, rec.enrolled_with,
            ],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        let id: i64 = conn
            .query_row("SELECT id FROM login_certs WHERE kid = ?1", params![rec.kid], |r| r.get(0))
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(id as u64)
    }

    fn list_login_certs(&self, user_id: UserId) -> StoreResult<Vec<LoginCert>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(&format!("SELECT {LOGIN_CERT_COLUMNS} FROM login_certs WHERE user_id = ?1 ORDER BY id"))
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        let rows = stmt
            .query_map(params![user_id.0 as i64], login_cert_from_row)
            .map_err(|e| BrokerError::Internal(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(rows)
    }

    fn get_login_cert_by_kid(&self, kid: &str) -> StoreResult<Option<LoginCert>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            &format!("SELECT {LOGIN_CERT_COLUMNS} FROM login_certs WHERE kid = ?1"),
            params![kid],
            login_cert_from_row,
        )
        .optional()
        .map_err(|e| BrokerError::Internal(e.to_string()))
    }

    fn revoke_login_cert(&self, user_id: UserId, id: u64) -> StoreResult<bool> {
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "UPDATE login_certs SET revoked_at = COALESCE(revoked_at, ?1) WHERE id = ?2 AND user_id = ?3",
                params![Utc::now().to_rfc3339(), id as i64, user_id.0 as i64],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(rows > 0)
    }

    fn end_sessions_on_login_key(&self, user_id: UserId, id: u64) -> StoreResult<u64> {
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "DELETE FROM registry_sessions WHERE user_id = ?1 AND login_key_id = ?2",
                params![user_id.0 as i64, id as i64],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(rows as u64)
    }

    fn set_login_cert_label(&self, user_id: UserId, id: u64, label: &str) -> StoreResult<bool> {
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "UPDATE login_certs SET label = ?1 WHERE id = ?2 AND user_id = ?3",
                params![label, id as i64, user_id.0 as i64],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(rows > 0)
    }

    fn set_login_cert_holder(&self, user_id: UserId, id: u64, holder: &str) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE login_certs SET holder = ?1 WHERE id = ?2 AND user_id = ?3",
            params![holder, id as i64, user_id.0 as i64],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn revoke_login_certs_for_holder(&self, user_id: UserId, holder: &str) -> StoreResult<Vec<u64>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT id FROM login_certs WHERE user_id = ?1 AND holder = ?2 AND revoked_at IS NULL")
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        let ids: Vec<i64> = stmt
            .query_map(params![user_id.0 as i64, holder], |r| r.get(0))
            .map_err(|e| BrokerError::Internal(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        drop(stmt);
        conn.execute(
            "UPDATE login_certs SET revoked_at = ?1 WHERE user_id = ?2 AND holder = ?3 AND revoked_at IS NULL",
            params![Utc::now().to_rfc3339(), user_id.0 as i64, holder],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(ids.into_iter().map(|i| i as u64).collect())
    }

    fn create_login_token(&self, rec: LoginToken) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO login_tokens (token_hash, user_id, expires_at, method, detail) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![rec.token_hash, rec.user_id.0 as i64, rec.expires_at.to_rfc3339(), rec.method, rec.detail],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        conn.execute("DELETE FROM login_tokens WHERE expires_at < ?1", params![Utc::now().to_rfc3339()]).ok();
        Ok(())
    }

    fn take_login_token(&self, token_hash: &str) -> StoreResult<Option<LoginToken>> {
        let conn = self.conn.lock().unwrap();
        let rec = conn
            .query_row(
                "SELECT token_hash, user_id, expires_at, method, detail FROM login_tokens WHERE token_hash = ?1",
                params![token_hash],
                |r| {
                    let uid: i64 = r.get(1)?;
                    Ok(LoginToken {
                        token_hash: r.get(0)?,
                        user_id: UserId(uid as u64),
                        expires_at: parse_ts_opt(r.get(2)?).unwrap_or_else(Utc::now),
                        method: r.get::<_, Option<String>>(3)?.unwrap_or_else(|| "password".into()),
                        detail: r.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        if rec.is_some() {
            conn.execute("DELETE FROM login_tokens WHERE token_hash = ?1", params![token_hash])
                .map_err(|e| BrokerError::Internal(e.to_string()))?;
        }
        Ok(rec)
    }

    fn create_login_approval(&self, rec: LoginApproval) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO login_approvals (id, user_id, code, label, created_at, expires_at, approved_by, denied, token)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                rec.id, rec.user_id.0 as i64, rec.code, rec.label, rec.created_at.to_rfc3339(), rec.expires_at.to_rfc3339(),
                rec.approved_by.map(|i| i as i64), rec.denied as i64, rec.token,
            ],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        // Sweep what is long past: answered or not, a day-old approval is noise.
        conn.execute(
            "DELETE FROM login_approvals WHERE expires_at < ?1",
            params![(Utc::now() - chrono::Duration::days(1)).to_rfc3339()],
        )
        .ok();
        Ok(())
    }

    fn get_login_approval(&self, id: &str) -> StoreResult<Option<LoginApproval>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            &format!("SELECT {LOGIN_APPROVAL_COLUMNS} FROM login_approvals WHERE id = ?1"),
            params![id],
            login_approval_from_row,
        )
        .optional()
        .map_err(|e| BrokerError::Internal(e.to_string()))
    }

    fn list_pending_login_approvals(&self, user_id: UserId) -> StoreResult<Vec<LoginApproval>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {LOGIN_APPROVAL_COLUMNS} FROM login_approvals
                 WHERE user_id = ?1 AND approved_by IS NULL AND denied = 0 AND expires_at > ?2 ORDER BY created_at"
            ))
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        let rows = stmt
            .query_map(params![user_id.0 as i64, Utc::now().to_rfc3339()], login_approval_from_row)
            .map_err(|e| BrokerError::Internal(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(rows)
    }

    fn resolve_login_approval(&self, id: &str, approved_by: Option<u64>, token: Option<&str>) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();
        match approved_by {
            Some(k) => conn.execute(
                "UPDATE login_approvals SET approved_by = ?1, token = ?2 WHERE id = ?3",
                params![k as i64, token, id],
            ),
            None => conn.execute("UPDATE login_approvals SET denied = 1 WHERE id = ?1", params![id]),
        }
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn take_login_approval_token(&self, id: &str) -> StoreResult<Option<String>> {
        let conn = self.conn.lock().unwrap();
        let token: Option<String> = conn
            .query_row("SELECT token FROM login_approvals WHERE id = ?1", params![id], |r| r.get(0))
            .optional()
            .map_err(|e| BrokerError::Internal(e.to_string()))?
            .flatten();
        if token.is_some() {
            conn.execute("UPDATE login_approvals SET token = NULL WHERE id = ?1", params![id])
                .map_err(|e| BrokerError::Internal(e.to_string()))?;
        }
        Ok(token)
    }

    fn create_recovery(&self, rec: RecoveryAttempt) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO recovery_attempts (id, user_id, email, password_hash, proven, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![rec.id, rec.user_id.0 as i64, rec.email, rec.password_hash, serde_json::to_string(&rec.proven).unwrap_or_else(|_| "[]".into()), rec.created_at.to_rfc3339(), rec.expires_at.to_rfc3339()],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        conn.execute("DELETE FROM recovery_attempts WHERE expires_at < ?1", params![Utc::now().to_rfc3339()]).ok();
        Ok(())
    }

    fn get_recovery(&self, id: &str) -> StoreResult<Option<RecoveryAttempt>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, user_id, email, password_hash, proven, created_at, expires_at FROM recovery_attempts WHERE id = ?1",
            params![id],
            |r| {
                let uid: i64 = r.get(1)?;
                let proven: String = r.get(4)?;
                Ok(RecoveryAttempt {
                    id: r.get(0)?,
                    user_id: UserId(uid as u64),
                    email: r.get(2)?,
                    password_hash: r.get(3)?,
                    proven: serde_json::from_str(&proven).unwrap_or_default(),
                    created_at: parse_ts_opt(r.get(5)?).unwrap_or_else(Utc::now),
                    expires_at: parse_ts_opt(r.get(6)?).unwrap_or_else(Utc::now),
                })
            },
        )
        .optional()
        .map_err(|e| BrokerError::Internal(e.to_string()))
    }

    fn set_recovery_proven(&self, id: &str, proven: &[String]) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE recovery_attempts SET proven = ?1 WHERE id = ?2",
            params![serde_json::to_string(proven).unwrap_or_else(|_| "[]".into()), id],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn delete_recovery(&self, id: &str) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM recovery_attempts WHERE id = ?1", params![id])
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn get_account_policy(&self, user_id: UserId) -> StoreResult<Option<String>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT policy FROM account_policies WHERE user_id = ?1",
            params![user_id.0 as i64],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| BrokerError::Internal(e.to_string()))
    }

    fn set_account_policy(&self, user_id: UserId, policy_json: &str) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO account_policies (user_id, policy, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(user_id) DO UPDATE SET policy = excluded.policy, updated_at = excluded.updated_at",
            params![user_id.0 as i64, policy_json, Utc::now().to_rfc3339()],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn account_public_id(&self, user_id: UserId) -> StoreResult<String> {
        let conn = self.conn.lock().unwrap();
        if let Some(id) = conn
            .query_row(
                "SELECT public_id FROM account_ids WHERE user_id = ?1",
                params![user_id.0 as i64],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| BrokerError::Internal(e.to_string()))?
        {
            return Ok(id);
        }
        let id = crate::crypto::generate_salt_b64();
        conn.execute(
            "INSERT OR IGNORE INTO account_ids (user_id, public_id) VALUES (?1, ?2)",
            params![user_id.0 as i64, id],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        conn.query_row(
            "SELECT public_id FROM account_ids WHERE user_id = ?1",
            params![user_id.0 as i64],
            |r| r.get::<_, String>(0),
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))
    }

    fn user_for_public_id(&self, public_id: &str) -> StoreResult<Option<UserId>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT user_id FROM account_ids WHERE public_id = ?1",
            params![public_id],
            |r| r.get::<_, i64>(0),
        )
        .optional()
        .map(|o| o.map(|i| UserId(i as u64)))
        .map_err(|e| BrokerError::Internal(e.to_string()))
    }

    fn set_email_suspension(
        &self,
        email: &str,
        until: Option<(DateTime<Utc>, DateTime<Utc>)>,
    ) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "UPDATE emails SET suspended_at = ?1, hold_until = ?2 WHERE email = ?3",
                params![
                    until.map(|u| u.0.to_rfc3339()),
                    until.map(|u| u.1.to_rfc3339()),
                    email.to_lowercase()
                ],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        if rows == 0 {
            return Err(BrokerError::EmailNotFound);
        }
        Ok(())
    }

    fn insert_suspended_identity(&self, rec: SuspendedIdentity) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO suspended_identities (user_id, email, suspended_at, hold_until, reason) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                rec.user_id.0 as i64,
                rec.email.to_lowercase(),
                rec.suspended_at.to_rfc3339(),
                rec.hold_until.to_rfc3339(),
                rec.reason
            ],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn get_suspended_identity(&self, user_id: UserId, email: &str) -> StoreResult<Option<SuspendedIdentity>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT user_id, email, suspended_at, hold_until, reason FROM suspended_identities WHERE user_id = ?1 AND email = ?2",
            params![user_id.0 as i64, email.to_lowercase()],
            suspended_identity_from_row,
        )
        .optional()
        .map_err(|e| BrokerError::Internal(e.to_string()))
    }

    fn list_suspended_identities(&self, user_id: UserId) -> StoreResult<Vec<SuspendedIdentity>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT user_id, email, suspended_at, hold_until, reason FROM suspended_identities WHERE user_id = ?1")
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        let rows = stmt
            .query_map(params![user_id.0 as i64], suspended_identity_from_row)
            .map_err(|e| BrokerError::Internal(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(rows)
    }

    fn suspended_holders_of(&self, email: &str) -> StoreResult<Vec<SuspendedIdentity>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT user_id, email, suspended_at, hold_until, reason FROM suspended_identities WHERE email = ?1")
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        let rows = stmt
            .query_map(params![email.to_lowercase()], suspended_identity_from_row)
            .map_err(|e| BrokerError::Internal(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(rows)
    }

    fn delete_suspended_identity(&self, user_id: UserId, email: &str) -> StoreResult<bool> {
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "DELETE FROM suspended_identities WHERE user_id = ?1 AND email = ?2",
                params![user_id.0 as i64, email.to_lowercase()],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(rows > 0)
    }

    fn list_expired_holds(&self, now: DateTime<Utc>) -> StoreResult<Vec<SuspendedIdentity>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT user_id, email, suspended_at, hold_until, reason FROM suspended_identities WHERE hold_until < ?1")
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        let rows = stmt
            .query_map(params![now.to_rfc3339()], suspended_identity_from_row)
            .map_err(|e| BrokerError::Internal(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(rows)
    }

    fn mark_status_suspended_idx(&self, idx: u64, by: &str) -> StoreResult<bool> {
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "UPDATE status_entries SET revoked_at = ?1, suspended_by = ?2 WHERE idx = ?3 AND revoked_at IS NULL",
                params![Utc::now().to_rfc3339(), by, idx as i64],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(rows > 0)
    }

    fn clear_status_suspended_by(&self, by: &str) -> StoreResult<u64> {
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "UPDATE status_entries SET revoked_at = NULL, suspended_by = NULL WHERE suspended_by = ?1",
                params![by],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(rows as u64)
    }

    fn delete_warrants_by_grantor(&self, user_id: UserId, grantor: &str) -> StoreResult<u64> {
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "DELETE FROM warrants WHERE user_id = ?1 AND LOWER(delegator_email) = ?2",
                params![user_id.0 as i64, grantor.to_lowercase()],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(rows as u64)
    }

    fn delete_device_cert(&self, user_id: UserId, cert_id: u64) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "DELETE FROM device_certs WHERE id = ?1 AND user_id = ?2",
                params![cert_id as i64, user_id.0 as i64],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        if rows == 0 {
            return Err(BrokerError::DeviceCertNotFound);
        }
        Ok(())
    }

    fn delete_warrant_requests_for_user(&self, user_id: UserId) -> StoreResult<u64> {
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute("DELETE FROM warrant_requests WHERE user_id = ?1", params![user_id.0 as i64])
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(rows as u64)
    }

    fn set_status_revoked(&self, kind: &str, subject: &str) -> StoreResult<bool> {
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "UPDATE status_entries SET revoked_at = COALESCE(revoked_at, ?1), suspended_by = NULL WHERE kind = ?2 AND subject = ?3",
                params![Utc::now().to_rfc3339(), kind, subject],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(rows > 0)
    }

    fn set_status_revoked_idx(&self, idx: u64) -> StoreResult<bool> {
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "UPDATE status_entries SET revoked_at = COALESCE(revoked_at, ?1), suspended_by = NULL WHERE idx = ?2",
                params![Utc::now().to_rfc3339(), idx as i64],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(rows > 0)
    }

    fn set_status_active_idx(&self, idx: u64) -> StoreResult<bool> {
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "UPDATE status_entries SET revoked_at = NULL, suspended_by = NULL WHERE idx = ?1",
                params![idx as i64],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(rows > 0)
    }

    fn is_status_revoked_idx(&self, idx: u64) -> StoreResult<bool> {
        let conn = self.conn.lock().unwrap();
        let revoked: Option<Option<String>> = conn
            .query_row(
                "SELECT revoked_at FROM status_entries WHERE idx = ?1",
                params![idx as i64],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(matches!(revoked, Some(Some(_))))
    }

    fn revoked_status_indices(&self) -> StoreResult<(Vec<u64>, u64)> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT idx FROM status_entries WHERE revoked_at IS NOT NULL")
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        let revoked = stmt
            .query_map([], |r| r.get::<_, i64>(0))
            .map_err(|e| BrokerError::Internal(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| BrokerError::Internal(e.to_string()))?
            .into_iter()
            .map(|i| i as u64)
            .collect();
        let max: i64 = conn
            .query_row("SELECT COALESCE(MAX(idx), 0) FROM status_entries", [], |r| r.get(0))
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok((revoked, max as u64))
    }

    fn insert_device_cert(&self, mut rec: DeviceCertRecord) -> StoreResult<u64> {
        let conn = self.conn.lock().unwrap();
        // Upsert on pubkey: the row is the registry entry for the LATEST cert
        // certifying this key, so every field — including `user_id` (D11,
        // audit 2026-11: the row moves whole with the recording account, as
        // the memory store does; the registrar refuses a foreign active key
        // unless its identity is moving) and `revoked_at` —
        // reflects the incoming record. Clearing a stale revoked_at here is
        // safe because recording only happens after the presented cert passes
        // fail-closed verification (a revoked cert can never reach this code
        // to resurrect its row); without it, a browser whose certs were swept
        // (e.g. revoke-on-enable of managed identities) stayed "inactive" in
        // the account view forever, since device keys are long-lived and every
        // reissued cert upserts onto the old revoked row.
        conn.execute(
            "INSERT INTO device_certs (user_id, identities, purpose, holder, pubkey, iss, issued_at, expires_at, revoked_at, status_idx, status_uri, prov, login_key_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(pubkey) DO UPDATE SET
               user_id = excluded.user_id,
               identities = excluded.identities,
               purpose = excluded.purpose,
               holder = excluded.holder,
               iss = excluded.iss,
               issued_at = excluded.issued_at,
               expires_at = excluded.expires_at,
               revoked_at = excluded.revoked_at,
               status_idx = excluded.status_idx,
               status_uri = excluded.status_uri,
               prov = excluded.prov,
               login_key_id = COALESCE(excluded.login_key_id, device_certs.login_key_id)",
            params![
                rec.user_id.0 as i64,
                serde_json::to_string(&rec.identities).unwrap_or_else(|_| "[]".into()),
                rec.purpose,
                rec.holder,
                rec.pubkey,
                rec.iss,
                rec.issued_at.to_rfc3339(),
                rec.expires_at.to_rfc3339(),
                rec.revoked_at.map(|t| t.to_rfc3339()),
                rec.status_idx.map(|i| i as i64),
                rec.status_uri,
                rec.prov,
                rec.login_key_id.map(|i| i as i64),
            ],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        let id: i64 = conn
            .query_row(
                "SELECT id FROM device_certs WHERE pubkey = ?1",
                params![rec.pubkey],
                |r| r.get(0),
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        rec.id = id as u64;
        Ok(rec.id)
    }

    fn get_device_cert_by_pubkey(&self, pubkey: &str) -> StoreResult<Option<DeviceCertRecord>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            &format!("SELECT {DEVICE_CERT_COLUMNS} FROM device_certs WHERE pubkey = ?1"),
            params![pubkey],
            device_cert_from_row,
        )
        .optional()
        .map_err(|e| BrokerError::Internal(e.to_string()))
    }

    fn list_device_certs(&self, user_id: UserId) -> StoreResult<Vec<DeviceCertRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {DEVICE_CERT_COLUMNS} FROM device_certs WHERE user_id = ?1 ORDER BY id"
            ))
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        let certs = stmt
            .query_map(params![user_id.0 as i64], device_cert_from_row)
            .map_err(|e| BrokerError::Internal(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(certs)
    }

    fn revoke_device_cert(&self, user_id: UserId, cert_id: u64) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "UPDATE device_certs SET revoked_at = COALESCE(revoked_at, ?1) WHERE id = ?2 AND user_id = ?3",
                params![Utc::now().to_rfc3339(), cert_id as i64, user_id.0 as i64],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        if rows == 0 {
            return Err(BrokerError::DeviceCertNotFound);
        }
        Ok(())
    }

    fn forget_holder(&self, user_id: UserId, holder: &str) -> StoreResult<u64> {
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "DELETE FROM device_certs WHERE user_id = ?1 AND holder = ?2",
                params![user_id.0 as i64, holder],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        conn.execute(
            "DELETE FROM holder_labels WHERE user_id = ?1 AND holder_id = ?2",
            params![user_id.0 as i64, holder],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(rows as u64)
    }




    fn get_or_create_namespace(&self, user_id: UserId, name: &str) -> StoreResult<String> {
        let conn = self.conn.lock().unwrap();
        // Insert a fresh prefix on first use; ignore on conflict so concurrent
        // callers converge on one row, then read the stored prefix back.
        let label = title_case(name);
        conn.execute(
            "INSERT OR IGNORE INTO namespaces (user_id, name, prefix, label) VALUES (?1, ?2, ?3, ?4)",
            params![
                user_id.0 as i64,
                name,
                crate::crypto::generate_namespace_prefix(),
                label,
            ],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        conn.query_row(
            "SELECT prefix FROM namespaces WHERE user_id = ?1 AND name = ?2",
            params![user_id.0 as i64, name],
            |row| row.get(0),
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))
    }

    fn adopt_namespace_prefix(
        &self,
        user_id: UserId,
        name: &str,
        new_prefix: &str,
    ) -> StoreResult<bool> {
        let conn = self.conn.lock().unwrap();
        // Ensure the row exists (same converge-on-one-row insert as get_or_create).
        conn.execute(
            "INSERT OR IGNORE INTO namespaces (user_id, name, prefix, label) VALUES (?1, ?2, ?3, ?4)",
            params![
                user_id.0 as i64,
                name,
                crate::crypto::generate_namespace_prefix(),
                title_case(name),
            ],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        let current: String = conn
            .query_row(
                "SELECT prefix FROM namespaces WHERE user_id = ?1 AND name = ?2",
                params![user_id.0 as i64, name],
                |row| row.get(0),
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        if current == new_prefix {
            return Ok(true);
        }
        // Only adopt while the namespace is unused — no recorded cert carries
        // its current prefix (a fresh account's first cold login). Otherwise
        // existing holders/warrants under the current prefix would orphan.
        let in_use: i64 = conn
            .query_row(
                // `current` is our own generated base32 prefix — no LIKE metachars.
                "SELECT COUNT(*) FROM device_certs WHERE user_id = ?1 AND holder LIKE ?2",
                params![user_id.0 as i64, format!("{current}.%")],
                |row| row.get(0),
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        if in_use > 0 {
            return Ok(false);
        }
        conn.execute(
            "UPDATE namespaces SET prefix = ?3 WHERE user_id = ?1 AND name = ?2",
            params![user_id.0 as i64, name, new_prefix],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(true)
    }

    fn list_namespaces(&self, user_id: UserId) -> StoreResult<Vec<Namespace>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT name, prefix, label FROM namespaces WHERE user_id = ?1 ORDER BY name")
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        let rows = stmt
            .query_map(params![user_id.0 as i64], |row| {
                Ok(Namespace { name: row.get(0)?, prefix: row.get(1)?, label: row.get(2)? })
            })
            .map_err(|e| BrokerError::Internal(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(rows)
    }

    fn set_namespace_label(&self, user_id: UserId, name: &str, label: &str) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "UPDATE namespaces SET label = ?1 WHERE user_id = ?2 AND name = ?3",
                params![label, user_id.0 as i64, name],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        if rows == 0 {
            return Err(BrokerError::PolicyRefused("no such namespace".into()));
        }
        Ok(())
    }

    fn create_namespace(&self, user_id: UserId, name: &str, label: &str) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO namespaces (user_id, name, prefix, label) VALUES (?1, ?2, ?3, ?4)",
            params![
                user_id.0 as i64,
                name,
                crate::crypto::generate_namespace_prefix(),
                label,
            ],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn delete_namespace(&self, user_id: UserId, name: &str) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();
        // Block if non-empty: any device-cert holder living under this prefix.
        let prefix: Option<String> = conn
            .query_row(
                "SELECT prefix FROM namespaces WHERE user_id = ?1 AND name = ?2",
                params![user_id.0 as i64, name],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        let Some(prefix) = prefix else {
            return Err(BrokerError::PolicyRefused("no such namespace".into()));
        };
        // Prefixes are base32 (no SQL-LIKE metacharacters), so a plain LIKE is safe.
        let like = format!("{prefix}.%");
        let in_use: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM device_certs WHERE user_id = ?1 AND holder LIKE ?2",
                params![user_id.0 as i64, like],
                |row| row.get(0),
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        if in_use > 0 {
            return Err(BrokerError::PolicyRefused(
                "namespace is not empty — revoke its holders first".into(),
            ));
        }
        conn.execute(
            "DELETE FROM namespaces WHERE user_id = ?1 AND name = ?2",
            params![user_id.0 as i64, name],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn set_holder_label(&self, user_id: UserId, holder_id: &str, label: &str) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO holder_labels (user_id, holder_id, label) VALUES (?1, ?2, ?3)
             ON CONFLICT(user_id, holder_id) DO UPDATE SET label = excluded.label",
            params![user_id.0 as i64, holder_id, label],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn get_holder_labels(&self, user_id: UserId) -> StoreResult<HashMap<String, String>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT holder_id, label FROM holder_labels WHERE user_id = ?1")
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        let rows = stmt
            .query_map(params![user_id.0 as i64], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| BrokerError::Internal(e.to_string()))?
            .collect::<Result<HashMap<_, _>, _>>()
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(rows)
    }

    // --- Hosted-primary tenants (bean g5qt) ---

    fn create_tenant(
        &self,
        domain: &str,
        public_key: &str,
        private_key_sealed: &str,
        owner_user_id: Option<UserId>,
        created_by: &str,
    ) -> StoreResult<Tenant> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now();
        let n = conn
            .execute(
                "INSERT OR IGNORE INTO tenants
                 (domain, public_key, private_key_sealed, status, self_claim, owner_user_id, created_by, created_at)
                 VALUES (?1, ?2, ?3, 'pending_dns', 0, ?4, ?5, ?6)",
                params![
                    domain,
                    public_key,
                    private_key_sealed,
                    owner_user_id.map(|u| u.0 as i64),
                    created_by,
                    now.to_rfc3339()
                ],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        if n == 0 {
            return Err(BrokerError::TenantExists);
        }
        drop(conn);
        self.get_tenant(domain)?.ok_or(BrokerError::TenantNotFound)
    }

    fn get_tenant(&self, domain: &str) -> StoreResult<Option<Tenant>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, domain, public_key, private_key_sealed, status, self_claim,
                    created_by, created_at, activated_at, owner_user_id, management, allow_staging
             FROM tenants WHERE domain = ?1",
            params![domain],
            tenant_from_row,
        )
        .optional()
        .map_err(|e| BrokerError::Internal(e.to_string()))
    }

    fn list_tenants_for(&self, identity: &str) -> StoreResult<Vec<Tenant>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT DISTINCT t.id, t.domain, t.public_key, t.private_key_sealed, t.status,
                        t.self_claim, t.created_by, t.created_at, t.activated_at, t.owner_user_id,
                        t.management, t.allow_staging
                 FROM tenants t
                 LEFT JOIN tenant_admins a ON a.tenant_id = t.id
                 WHERE t.created_by = ?1 OR a.identity = ?1
                 ORDER BY t.created_at",
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        let rows = stmt
            .query_map(params![identity], tenant_from_row)
            .map_err(|e| BrokerError::Internal(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(rows)
    }

    fn set_tenant_status(&self, domain: &str, status: TenantStatus) -> StoreResult<()> {
        let tenant = self.get_tenant(domain)?.ok_or(BrokerError::TenantNotFound)?;
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().to_rfc3339();
        if status == TenantStatus::Active {
            conn.execute(
                "UPDATE tenants SET status = 'active',
                        activated_at = COALESCE(activated_at, ?1) WHERE domain = ?2",
                params![now, domain],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
            // First activation seats the onboarder as admin.
            conn.execute(
                "INSERT OR IGNORE INTO tenant_admins (tenant_id, identity, added_by, created_at)
                 VALUES (?1, ?2, ?2, ?3)",
                params![tenant.id as i64, tenant.created_by, now],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        } else {
            conn.execute(
                "UPDATE tenants SET status = ?1 WHERE domain = ?2",
                params![status.as_str(), domain],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        }
        Ok(())
    }

    fn set_tenant_allow_staging(&self, domain: &str, allow: bool) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();
        let n = conn
            .execute(
                "UPDATE tenants SET allow_staging = ?1 WHERE domain = ?2",
                params![allow as i64, domain],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        if n == 0 {
            return Err(BrokerError::TenantNotFound);
        }
        Ok(())
    }

    fn set_tenant_management(&self, domain: &str, policy: &ManagementPolicy) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();
        let json = serde_json::to_string(policy).map_err(|e| BrokerError::Internal(e.to_string()))?;
        let n = conn
            .execute(
                "UPDATE tenants SET management = ?1 WHERE domain = ?2",
                params![json, domain],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        if n == 0 {
            return Err(BrokerError::TenantNotFound);
        }
        Ok(())
    }

    fn tenant_status_revoke_all(&self, tenant_id: u64) -> StoreResult<u64> {
        let conn = self.conn.lock().unwrap();
        let n = conn
            .execute(
                "UPDATE tenant_status SET revoked_at = ?1
                 WHERE tenant_id = ?2 AND revoked_at IS NULL",
                params![Utc::now().to_rfc3339(), tenant_id as i64],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(n as u64)
    }

    fn tenant_status_revoke_idx(&self, tenant_id: u64, idx: u64) -> StoreResult<bool> {
        let conn = self.conn.lock().unwrap();
        let n = conn
            .execute(
                "UPDATE tenant_status SET revoked_at = COALESCE(revoked_at, ?1)
                 WHERE tenant_id = ?2 AND idx = ?3",
                params![Utc::now().to_rfc3339(), tenant_id as i64, idx as i64],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(n > 0)
    }

    fn delete_tenant(&self, domain: &str) -> StoreResult<()> {
        let Some(tenant) = self.get_tenant(domain)? else {
            return Ok(());
        };
        let conn = self.conn.lock().unwrap();
        // Explicit child deletes (not relying on the FK cascade) so the intent
        // is visible and correct even if PRAGMA foreign_keys is ever off.
        let tid = tenant.id as i64;
        for sql in [
            "DELETE FROM tenant_status WHERE tenant_id = ?1",
            "DELETE FROM tenant_roster WHERE tenant_id = ?1",
            "DELETE FROM tenant_admins WHERE tenant_id = ?1",
            "DELETE FROM tenants WHERE id = ?1",
        ] {
            conn.execute(sql, params![tid])
                .map_err(|e| BrokerError::Internal(e.to_string()))?;
        }
        Ok(())
    }

    fn revoke_domain_device_certs(&self, domain: &str) -> StoreResult<u64> {
        let suffix = format!("@{}", domain.to_lowercase());
        let conn = self.conn.lock().unwrap();
        // Scan active device certs, match identities client-side (identities is
        // a JSON array), flip each match's status bit and stamp revoked_at. The
        // set is small (one deployment's fallback certs); a scan is fine.
        let rows: Vec<(i64, String, Option<i64>)> = {
            let mut stmt = conn
                .prepare("SELECT id, identities, status_idx FROM device_certs WHERE revoked_at IS NULL")
                .map_err(|e| BrokerError::Internal(e.to_string()))?;
            let mapped = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<i64>>(2)?,
                    ))
                })
                .map_err(|e| BrokerError::Internal(e.to_string()))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| BrokerError::Internal(e.to_string()))?;
            mapped
        };
        let now = Utc::now().to_rfc3339();
        let mut count = 0u64;
        for (id, identities_json, status_idx) in rows {
            let identities: Vec<String> =
                serde_json::from_str(&identities_json).unwrap_or_default();
            let hit = identities
                .iter()
                .any(|i| i.to_lowercase().ends_with(&suffix));
            if !hit {
                continue;
            }
            if let Some(idx) = status_idx {
                conn.execute(
                    "UPDATE status_entries SET revoked_at = COALESCE(revoked_at, ?1), suspended_by = NULL WHERE idx = ?2",
                    params![now, idx],
                )
                .map_err(|e| BrokerError::Internal(e.to_string()))?;
            }
            conn.execute(
                "UPDATE device_certs SET revoked_at = COALESCE(revoked_at, ?1) WHERE id = ?2",
                params![now, id],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
            count += 1;
        }
        Ok(count)
    }

    fn revoke_domain_stale_certs(&self, domain: &str, issuer: &str, keep_class: Option<&str>) -> StoreResult<u64> {
        let suffix = format!("@{}", domain.to_lowercase());
        let conn = self.conn.lock().unwrap();
        // Same scan shape as revoke_domain_device_certs, keyed on who issued
        // the cert and the class it was issued under.
        let rows: Vec<(i64, String, Option<i64>, String)> = {
            let mut stmt = conn
                .prepare("SELECT id, identities, status_idx, prov FROM device_certs WHERE revoked_at IS NULL AND iss = ?1")
                .map_err(|e| BrokerError::Internal(e.to_string()))?;
            let mapped = stmt
                .query_map(params![issuer], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<i64>>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                })
                .map_err(|e| BrokerError::Internal(e.to_string()))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| BrokerError::Internal(e.to_string()))?;
            mapped
        };
        let now = Utc::now().to_rfc3339();
        let mut count = 0u64;
        for (id, identities_json, status_idx, prov) in rows {
            if keep_class == Some(prov.as_str()) {
                continue;
            }
            let identities: Vec<String> = serde_json::from_str(&identities_json).unwrap_or_default();
            if !identities.iter().any(|i| i.to_lowercase().ends_with(&suffix)) {
                continue;
            }
            if let Some(idx) = status_idx {
                conn.execute(
                    "UPDATE status_entries SET revoked_at = COALESCE(revoked_at, ?1), suspended_by = NULL WHERE idx = ?2",
                    params![now, idx],
                )
                .map_err(|e| BrokerError::Internal(e.to_string()))?;
            }
            conn.execute(
                "UPDATE device_certs SET revoked_at = COALESCE(revoked_at, ?1) WHERE id = ?2",
                params![now, id],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
            count += 1;
        }
        Ok(count)
    }

    fn revoke_user_stale_class_certs(
        &self,
        user_id: UserId,
        email: &str,
        current_class: &str,
    ) -> StoreResult<u64> {
        let target = email.to_lowercase();
        let conn = self.conn.lock().unwrap();
        // Same scan shape as revoke_user_certs_for_email, additionally keyed
        // on the row's recorded issuance class (x5c3): only certs issued
        // under a DIFFERENT class than the record's current one die.
        let rows: Vec<(i64, String, Option<i64>, String)> = {
            let mut stmt = conn
                .prepare("SELECT id, identities, status_idx, prov FROM device_certs WHERE user_id = ?1 AND revoked_at IS NULL")
                .map_err(|e| BrokerError::Internal(e.to_string()))?;
            let mapped = stmt
                .query_map(params![user_id.0 as i64], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<i64>>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                })
                .map_err(|e| BrokerError::Internal(e.to_string()))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| BrokerError::Internal(e.to_string()))?;
            mapped
        };
        let now = Utc::now().to_rfc3339();
        let mut count = 0u64;
        for (id, identities_json, status_idx, prov) in rows {
            if prov == current_class {
                continue;
            }
            let identities: Vec<String> =
                serde_json::from_str(&identities_json).unwrap_or_default();
            if !identities.iter().any(|i| i.to_lowercase() == target) {
                continue;
            }
            if let Some(idx) = status_idx {
                conn.execute(
                    "UPDATE status_entries SET revoked_at = COALESCE(revoked_at, ?1), suspended_by = NULL WHERE idx = ?2",
                    params![now, idx],
                )
                .map_err(|e| BrokerError::Internal(e.to_string()))?;
            }
            conn.execute(
                "UPDATE device_certs SET revoked_at = COALESCE(revoked_at, ?1) WHERE id = ?2",
                params![now, id],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
            count += 1;
        }
        Ok(count)
    }

    fn revoke_user_certs_for_email(&self, user_id: UserId, email: &str) -> StoreResult<u64> {
        let target = email.to_lowercase();
        let conn = self.conn.lock().unwrap();
        // Same shape as revoke_domain_device_certs: scan the user's active
        // certs, match the identity client-side (identities is a JSON array),
        // flip each match's status bit and stamp revoked_at.
        let rows: Vec<(i64, String, Option<i64>)> = {
            let mut stmt = conn
                .prepare("SELECT id, identities, status_idx FROM device_certs WHERE user_id = ?1 AND revoked_at IS NULL")
                .map_err(|e| BrokerError::Internal(e.to_string()))?;
            let mapped = stmt
                .query_map(params![user_id.0 as i64], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<i64>>(2)?,
                    ))
                })
                .map_err(|e| BrokerError::Internal(e.to_string()))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| BrokerError::Internal(e.to_string()))?;
            mapped
        };
        let now = Utc::now().to_rfc3339();
        let mut count = 0u64;
        for (id, identities_json, status_idx) in rows {
            let identities: Vec<String> =
                serde_json::from_str(&identities_json).unwrap_or_default();
            if !identities.iter().any(|i| i.to_lowercase() == target) {
                continue;
            }
            if let Some(idx) = status_idx {
                conn.execute(
                    "UPDATE status_entries SET revoked_at = COALESCE(revoked_at, ?1), suspended_by = NULL WHERE idx = ?2",
                    params![now, idx],
                )
                .map_err(|e| BrokerError::Internal(e.to_string()))?;
            }
            conn.execute(
                "UPDATE device_certs SET revoked_at = COALESCE(revoked_at, ?1) WHERE id = ?2",
                params![now, id],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
            count += 1;
        }
        Ok(count)
    }

    fn is_tenant_admin(&self, domain: &str, identity: &str) -> StoreResult<bool> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM tenant_admins a JOIN tenants t ON t.id = a.tenant_id
                WHERE t.domain = ?1 AND a.identity = ?2)",
            params![domain, identity],
            |row| row.get(0),
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))
    }

    fn add_tenant_admin(&self, domain: &str, identity: &str, added_by: &str) -> StoreResult<()> {
        let tenant = self.get_tenant(domain)?.ok_or(BrokerError::TenantNotFound)?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO tenant_admins (tenant_id, identity, added_by, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![tenant.id as i64, identity, added_by, Utc::now().to_rfc3339()],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn remove_tenant_admin(&self, domain: &str, identity: &str) -> StoreResult<bool> {
        let tenant = self.get_tenant(domain)?.ok_or(BrokerError::TenantNotFound)?;
        let conn = self.conn.lock().unwrap();
        let n = conn
            .execute(
                "DELETE FROM tenant_admins WHERE tenant_id = ?1 AND identity = ?2",
                params![tenant.id as i64, identity],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(n > 0)
    }

    fn list_tenant_admins(&self, domain: &str) -> StoreResult<Vec<String>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT a.identity FROM tenant_admins a JOIN tenants t ON t.id = a.tenant_id
                 WHERE t.domain = ?1 ORDER BY a.created_at",
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        let rows = stmt
            .query_map(params![domain], |row| row.get::<_, String>(0))
            .map_err(|e| BrokerError::Internal(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(rows)
    }

    fn create_roster_entry(
        &self,
        tenant_id: u64,
        local_part: &str,
        password_hash: &str,
        must_change: bool,
        created_by: &str,
    ) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();
        let n = conn
            .execute(
                "INSERT OR IGNORE INTO tenant_roster
                 (tenant_id, local_part, password_hash, state, must_change_password, created_by, created_at)
                 VALUES (?1, ?2, ?3, 'active', ?4, ?5, ?6)",
                params![tenant_id as i64, local_part, password_hash, must_change as i64, created_by, Utc::now().to_rfc3339()],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        if n == 0 {
            return Err(BrokerError::RosterEntryExists);
        }
        Ok(())
    }

    fn put_roster_service(
        &self,
        tenant_id: u64,
        local_part: &str,
        service: &RosterService,
        created_by: &str,
    ) -> StoreResult<Option<RosterService>> {
        let before = self.get_roster_entry(tenant_id, local_part)?;
        let conn = self.conn.lock().unwrap();
        match before {
            Some(entry) => {
                let Some(was) = entry.service else {
                    return Err(BrokerError::RosterEntryExists);
                };
                conn.execute(
                    "UPDATE tenant_roster SET service_key = ?1, service_config_key = ?2, service_holder = ?3
                     WHERE tenant_id = ?4 AND local_part = ?5",
                    params![service.key, service.config_key, service.holder, tenant_id as i64, local_part],
                )
                .map_err(|e| BrokerError::Internal(e.to_string()))?;
                Ok(Some(was))
            }
            None => {
                conn.execute(
                    "INSERT INTO tenant_roster
                     (tenant_id, local_part, password_hash, state, must_change_password, created_by, created_at,
                      service_key, service_config_key, service_holder)
                     VALUES (?1, ?2, '', 'active', 0, ?3, ?4, ?5, ?6, ?7)",
                    params![tenant_id as i64, local_part, created_by, Utc::now().to_rfc3339(),
                            service.key, service.config_key, service.holder],
                )
                .map_err(|e| BrokerError::Internal(e.to_string()))?;
                Ok(None)
            }
        }
    }

    fn get_roster_entry(&self, tenant_id: u64, local_part: &str) -> StoreResult<Option<RosterEntry>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT tenant_id, local_part, password_hash, state, must_change_password,
                    created_by, created_at, last_login_at,
                    service_key, service_config_key, service_holder
             FROM tenant_roster WHERE tenant_id = ?1 AND local_part = ?2",
            params![tenant_id as i64, local_part],
            roster_from_row,
        )
        .optional()
        .map_err(|e| BrokerError::Internal(e.to_string()))
    }

    fn list_roster(&self, tenant_id: u64) -> StoreResult<Vec<RosterEntry>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT tenant_id, local_part, password_hash, state, must_change_password,
                        created_by, created_at, last_login_at,
                    service_key, service_config_key, service_holder
                 FROM tenant_roster WHERE tenant_id = ?1 ORDER BY local_part",
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        let rows = stmt
            .query_map(params![tenant_id as i64], roster_from_row)
            .map_err(|e| BrokerError::Internal(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(rows)
    }

    fn set_roster_state(&self, tenant_id: u64, local_part: &str, state: RosterState) -> StoreResult<bool> {
        let conn = self.conn.lock().unwrap();
        let n = conn
            .execute(
                "UPDATE tenant_roster SET state = ?1 WHERE tenant_id = ?2 AND local_part = ?3",
                params![state.as_str(), tenant_id as i64, local_part],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(n > 0)
    }

    fn set_roster_password(
        &self,
        tenant_id: u64,
        local_part: &str,
        password_hash: &str,
        must_change: bool,
    ) -> StoreResult<bool> {
        let conn = self.conn.lock().unwrap();
        let n = conn
            .execute(
                "UPDATE tenant_roster SET password_hash = ?1, must_change_password = ?2
                 WHERE tenant_id = ?3 AND local_part = ?4",
                params![password_hash, must_change as i64, tenant_id as i64, local_part],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(n > 0)
    }

    fn touch_roster_login(&self, tenant_id: u64, local_part: &str) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE tenant_roster SET last_login_at = ?1 WHERE tenant_id = ?2 AND local_part = ?3",
            params![Utc::now().to_rfc3339(), tenant_id as i64, local_part],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn tenant_status_allocate(&self, tenant_id: u64, subject: &str) -> StoreResult<u64> {
        let conn = self.conn.lock().unwrap();
        // Allocate MAX(idx)+1 within the tenant, starting at 1. The INSERT and
        // the MAX read run under the store's connection mutex, so the
        // read-compute-write is not racy.
        conn.execute(
            "INSERT OR IGNORE INTO tenant_status (tenant_id, subject, idx)
             VALUES (?1, ?2, (SELECT COALESCE(MAX(idx), 0) + 1 FROM tenant_status WHERE tenant_id = ?1))",
            params![tenant_id as i64, subject],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        conn.query_row(
            "SELECT idx FROM tenant_status WHERE tenant_id = ?1 AND subject = ?2",
            params![tenant_id as i64, subject],
            |row| row.get::<_, i64>(0),
        )
        .map(|v| v as u64)
        .map_err(|e| BrokerError::Internal(e.to_string()))
    }

    fn tenant_status_revoke(&self, tenant_id: u64, subject: &str) -> StoreResult<bool> {
        let conn = self.conn.lock().unwrap();
        let n = conn
            .execute(
                "UPDATE tenant_status SET revoked_at = COALESCE(revoked_at, ?1)
                 WHERE tenant_id = ?2 AND subject = ?3",
                params![Utc::now().to_rfc3339(), tenant_id as i64, subject],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(n > 0)
    }

    fn tenant_status_is_revoked(&self, tenant_id: u64, idx: u64) -> StoreResult<bool> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT revoked_at IS NOT NULL FROM tenant_status WHERE tenant_id = ?1 AND idx = ?2",
            params![tenant_id as i64, idx as i64],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| BrokerError::Internal(e.to_string()))
        .map(|v| v.unwrap_or(false))
    }

    fn tenant_status_snapshot(&self, tenant_id: u64) -> StoreResult<(Vec<u64>, u64)> {
        let conn = self.conn.lock().unwrap();
        let max: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(idx), 0) FROM tenant_status WHERE tenant_id = ?1",
                params![tenant_id as i64],
                |row| row.get(0),
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT idx FROM tenant_status WHERE tenant_id = ?1 AND revoked_at IS NOT NULL",
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        let revoked = stmt
            .query_map(params![tenant_id as i64], |row| row.get::<_, i64>(0))
            .map_err(|e| BrokerError::Internal(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| BrokerError::Internal(e.to_string()))?
            .into_iter()
            .map(|v| v as u64)
            .collect();
        Ok((revoked, max as u64))
    }
}

// Row → Tenant mapping (bean g5qt)
fn tenant_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Tenant> {
    let parse_ts = |s: String| {
        DateTime::parse_from_rfc3339(&s)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now())
    };
    Ok(Tenant {
        id: row.get::<_, i64>(0)? as u64,
        domain: row.get(1)?,
        public_key: row.get(2)?,
        private_key_sealed: row.get(3)?,
        status: TenantStatus::parse(&row.get::<_, String>(4)?).unwrap_or(TenantStatus::Suspended),
        self_claim: row.get::<_, i64>(5)? != 0,
        created_by: row.get(6)?,
        created_at: parse_ts(row.get(7)?),
        activated_at: row.get::<_, Option<String>>(8)?.map(parse_ts),
        owner_user_id: row.get::<_, Option<i64>>(9)?.map(|v| UserId(v as u64)),
        management: row
            .get::<_, Option<String>>(10)?
            .and_then(|j| serde_json::from_str(&j).ok()),
        allow_staging: row.get::<_, i64>(11)? != 0,
    })
}

// Row → RosterEntry mapping (bean g5qt)
fn roster_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RosterEntry> {
    let parse_ts = |s: String| {
        DateTime::parse_from_rfc3339(&s)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now())
    };
    Ok(RosterEntry {
        tenant_id: row.get::<_, i64>(0)? as u64,
        local_part: row.get(1)?,
        password_hash: row.get(2)?,
        state: RosterState::parse(&row.get::<_, String>(3)?).unwrap_or(RosterState::Disabled),
        must_change_password: row.get::<_, i64>(4)? != 0,
        created_by: row.get(5)?,
        created_at: parse_ts(row.get(6)?),
        last_login_at: row.get::<_, Option<String>>(7)?.map(parse_ts),
        service: row.get::<_, Option<String>>(8)?.map(|key| -> rusqlite::Result<RosterService> {
            Ok(RosterService {
                key,
                config_key: row.get(9)?,
                holder: row.get::<_, Option<String>>(10)?.unwrap_or_default(),
            })
        }).transpose()?,
    })
}

/// Title-case a namespace name for its default label ("browsers" → "Browsers").
fn title_case(name: &str) -> String {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

impl SessionStore for SqliteStore {
    fn create(
        &self,
        user_id: UserId,
        level: SessionLevel,
        proved_emails: Vec<String>,
    ) -> StoreResult<Session> {
        let conn = self.conn.lock().unwrap();
        let session = Session {
            id: SessionId(Uuid::new_v4().to_string()),
            user_id,
            csrf_token: Uuid::new_v4().to_string(),
            created_at: Utc::now(),
            level,
            proved_emails,
            login_key_id: None,
        };

        conn.execute(
            "INSERT INTO sessions (id, user_id, csrf_token, created_at, level, proved_emails) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                session.id.0,
                session.user_id.0 as i64,
                session.csrf_token,
                session.created_at.to_rfc3339(),
                session.level.as_str(),
                serde_json::to_string(&session.proved_emails).unwrap_or_else(|_| "[]".into()),
            ],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;

        Ok(session)
    }

    fn get(&self, session_id: &SessionId) -> StoreResult<Option<Session>> {
        let conn = self.conn.lock().unwrap();

        conn.query_row(
            "SELECT id, user_id, csrf_token, created_at, level, proved_emails, login_key_id FROM sessions WHERE id = ?1",
            params![session_id.0],
            |row| {
                let id: String = row.get(0)?;
                let user_id: i64 = row.get(1)?;
                let csrf_token: String = row.get(2)?;
                let created_at: String = row.get(3)?;
                let level: String = row.get(4)?;
                let proved: String = row.get(5)?;
                let login_key_id: Option<i64> = row.get(6)?;
                Ok(Session {
                    id: SessionId(id),
                    user_id: UserId(user_id as u64),
                    csrf_token,
                    created_at: DateTime::parse_from_rfc3339(&created_at)
                        .map(|dt| dt.with_timezone(&Utc))
                        .unwrap_or_else(|_| Utc::now()),
                    // Unknown tokens parse to Lightweight (least privilege).
                    level: SessionLevel::parse(&level),
                    // A bad row proves nothing (least privilege).
                    proved_emails: serde_json::from_str(&proved).unwrap_or_default(),
                    login_key_id: login_key_id.map(|v| v as u64),
                })
            },
        )
        .optional()
        .map_err(|e| BrokerError::Internal(e.to_string()))
    }

    fn add_proved_email(&self, session_id: &SessionId, email: &str) -> StoreResult<()> {
        let Some(mut session) = self.get(session_id)? else { return Ok(()) };
        if session.proved(email) {
            return Ok(());
        }
        session.proved_emails.push(email.to_lowercase());
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE sessions SET proved_emails = ?1 WHERE id = ?2",
            params![
                serde_json::to_string(&session.proved_emails).unwrap_or_else(|_| "[]".into()),
                session_id.0
            ],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn bind_login_key(&self, session_id: &SessionId, login_key_id: u64) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE sessions SET login_key_id = ?1 WHERE id = ?2",
            params![login_key_id as i64, session_id.0],
        )
        .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(())
    }

    fn unbind_login_key(&self, user_id: UserId, login_key_id: u64) -> StoreResult<u64> {
        let conn = self.conn.lock().unwrap();
        let n = conn
            .execute(
                "UPDATE sessions SET login_key_id = NULL WHERE user_id = ?1 AND login_key_id = ?2",
                params![user_id.0 as i64, login_key_id as i64],
            )
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(n as u64)
    }

    fn delete(&self, session_id: &SessionId) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();

        conn.execute("DELETE FROM sessions WHERE id = ?1", params![session_id.0])
            .map_err(|e| BrokerError::Internal(e.to_string()))?;

        Ok(())
    }

    fn delete_by_user(&self, user_id: UserId) -> StoreResult<u64> {
        let conn = self.conn.lock().unwrap();
        let n = conn
            .execute("DELETE FROM sessions WHERE user_id = ?1", params![user_id.0])
            .map_err(|e| BrokerError::Internal(e.to_string()))?;
        Ok(n as u64)
    }
}

// Implement traits for Arc<SqliteStore> so the same store can be used for both UserStore and SessionStore
impl UserStore for std::sync::Arc<SqliteStore> {
    fn create_user(&self, password_hash: &str) -> StoreResult<UserId> {
        (**self).create_user(password_hash)
    }

    fn get_user(&self, user_id: UserId) -> StoreResult<Option<User>> {
        (**self).get_user(user_id)
    }

    fn get_user_by_email(&self, email: &str) -> StoreResult<Option<User>> {
        (**self).get_user_by_email(email)
    }

    fn add_email(&self, user_id: UserId, email: &str, verified: bool) -> StoreResult<()> {
        (**self).add_email(user_id, email, verified)
    }

    fn list_emails(&self, user_id: UserId) -> StoreResult<Vec<Email>> {
        (**self).list_emails(user_id)
    }

    fn verify_email(&self, email: &str) -> StoreResult<()> {
        (**self).verify_email(email)
    }

    fn set_email_verified_at(
        &self,
        email: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> StoreResult<()> {
        (**self).set_email_verified_at(email, at)
    }

    fn remove_email(&self, user_id: UserId, email: &str) -> StoreResult<()> {
        (**self).remove_email(user_id, email)
    }

    fn transfer_email(&self, email: &str, to_user_id: UserId) -> StoreResult<()> {
        (**self).transfer_email(email, to_user_id)
    }

    fn set_parent_email(&self, email: &str, parent_email: Option<&str>) -> StoreResult<()> {
        (**self).set_parent_email(email, parent_email)
    }

    fn set_email_display_name(&self, email: &str, display_name: Option<&str>) -> StoreResult<()> {
        (**self).set_email_display_name(email, display_name)
    }

    fn set_email_public_name(&self, email: &str, public_name: Option<&str>) -> StoreResult<()> {
        (**self).set_email_public_name(email, public_name)
    }

    fn set_email_proof(
        &self,
        email: &str,
        proof: ProofMethod,
        subject: Option<&str>,
    ) -> StoreResult<()> {
        (**self).set_email_proof(email, proof, subject)
    }

    fn create_pending(&self, pending: PendingVerification) -> StoreResult<()> {
        (**self).create_pending(pending)
    }

    fn delete_pending(&self, pending: &PendingVerification) -> StoreResult<()> {
        (**self).delete_pending(pending)
    }

    fn cleanup_expired_pending(&self, max_age_minutes: i64) -> StoreResult<u64> {
        (**self).cleanup_expired_pending(max_age_minutes)
    }

    fn update_password(&self, user_id: UserId, password_hash: &str) -> StoreResult<()> {
        (**self).update_password(user_id, password_hash)
    }


    fn delete_user(&self, user_id: UserId) -> StoreResult<()> {
        (**self).delete_user(user_id)
    }

    fn get_pending_by_email(
        &self,
        email: &str,
        verification_type: VerificationType,
    ) -> StoreResult<Option<PendingVerification>> {
        (**self).get_pending_by_email(email, verification_type)
    }

    fn create_user_no_password(&self) -> StoreResult<UserId> {
        (**self).create_user_no_password()
    }

    fn add_email_with_type(
        &self,
        user_id: UserId,
        email: &str,
        verified: bool,
        email_type: EmailType,
    ) -> StoreResult<()> {
        (**self).add_email_with_type(user_id, email, verified, email_type)
    }

    fn update_email_last_used(&self, email: &str, email_type: EmailType) -> StoreResult<()> {
        (**self).update_email_last_used(email, email_type)
    }

    fn get_email(&self, email: &str) -> StoreResult<Option<Email>> {
        (**self).get_email(email)
    }

    fn has_password(&self, user_id: UserId) -> StoreResult<bool> {
        (**self).has_password(user_id)
    }

    fn set_password(&self, user_id: UserId, password_hash: &str) -> StoreResult<()> {
        (**self).set_password(user_id, password_hash)
    }

    fn unverify_email(&self, email: &str) -> StoreResult<()> {
        (**self).unverify_email(email)
    }

    fn set_email_interactive_proof_now(&self, email: &str) -> StoreResult<()> {
        (**self).set_email_interactive_proof_now(email)
    }

    fn email_interactive_proof_at(
        &self,
        email: &str,
    ) -> StoreResult<Option<DateTime<Utc>>> {
        (**self).email_interactive_proof_at(email)
    }

    fn create_warrant_request(&self, req: WarrantRequestRecord) -> StoreResult<()> {
        (**self).create_warrant_request(req)
    }

    fn get_warrant_request(&self, code: &str) -> StoreResult<Option<WarrantRequestRecord>> {
        (**self).get_warrant_request(code)
    }

    fn list_pending_warrant_requests(
        &self,
        user_id: UserId,
    ) -> StoreResult<Vec<WarrantRequestRecord>> {
        (**self).list_pending_warrant_requests(user_id)
    }

    fn respond_warrant_request(
        &self,
        user_id: UserId,
        code: &str,
        warrants: Option<&[String]>,
    ) -> StoreResult<()> {
        (**self).respond_warrant_request(user_id, code, warrants)
    }

    fn touch_warrant_poll(&self, code: &str) -> StoreResult<Option<DateTime<Utc>>> {
        (**self).touch_warrant_poll(code)
    }

    fn update_warrant_request(&self, rec: &WarrantRequestRecord) -> StoreResult<()> {
        (**self).update_warrant_request(rec)
    }

    fn delete_warrant_request(&self, code: &str) -> StoreResult<()> {
        (**self).delete_warrant_request(code)
    }

    fn cleanup_expired_warrant_requests(&self) -> StoreResult<u64> {
        (**self).cleanup_expired_warrant_requests()
    }

    fn upsert_warrant(&self, record: WarrantRecord) -> StoreResult<()> {
        (**self).upsert_warrant(record)
    }

    fn list_warrants(&self, user_id: UserId) -> StoreResult<Vec<WarrantRecord>> {
        (**self).list_warrants(user_id)
    }

    fn delete_warrant(&self, user_id: UserId, warrant_id: u64) -> StoreResult<()> {
        (**self).delete_warrant(user_id, warrant_id)
    }

    fn warrants_by_status_idx(&self, idx: u64) -> StoreResult<Vec<WarrantRecord>> {
        (**self).warrants_by_status_idx(idx)
    }

    fn insert_agent_registration(&self, rec: AgentRegistration) -> StoreResult<AgentRegistration> {
        (**self).insert_agent_registration(rec)
    }

    fn get_agent_registration(
        &self,
        grantor: &str,
        manager: &str,
        agent: &str,
    ) -> StoreResult<Option<AgentRegistration>> {
        (**self).get_agent_registration(grantor, manager, agent)
    }

    fn get_agent_registration_by_id(&self, id: u64) -> StoreResult<Option<AgentRegistration>> {
        (**self).get_agent_registration_by_id(id)
    }

    fn list_agent_registrations(&self, grantor: &str, manager: &str) -> StoreResult<Vec<AgentRegistration>> {
        (**self).list_agent_registrations(grantor, manager)
    }

    fn set_agent_registration_jws(&self, id: u64, registration: &str) -> StoreResult<bool> {
        (**self).set_agent_registration_jws(id, registration)
    }

    fn renew_agent_registration(&self, id: u64, status_uri: &str, status_idx: u64, registration: &str, registered_at: chrono::DateTime<chrono::Utc>) -> StoreResult<bool> {
        (**self).renew_agent_registration(id, status_uri, status_idx, registration, registered_at)
    }

    fn get_or_allocate_status(&self, kind: &str, subject: &str) -> StoreResult<u64> {
        (**self).get_or_allocate_status(kind, subject)
    }

    fn set_status_revoked(&self, kind: &str, subject: &str) -> StoreResult<bool> {
        (**self).set_status_revoked(kind, subject)
    }

    fn set_status_revoked_idx(&self, idx: u64) -> StoreResult<bool> {
        (**self).set_status_revoked_idx(idx)
    }

    fn set_status_active_idx(&self, idx: u64) -> StoreResult<bool> {
        (**self).set_status_active_idx(idx)
    }

    fn is_status_revoked_idx(&self, idx: u64) -> StoreResult<bool> {
        (**self).is_status_revoked_idx(idx)
    }

    fn revoked_status_indices(&self) -> StoreResult<(Vec<u64>, u64)> {
        (**self).revoked_status_indices()
    }

    fn create_registry_session(&self, rec: RegistrySession) -> StoreResult<()> {
        (**self).create_registry_session(rec)
    }
    fn get_registry_session(&self, token_hash: &str) -> StoreResult<Option<RegistrySession>> {
        (**self).get_registry_session(token_hash)
    }
    fn delete_registry_session(&self, token_hash: &str) -> StoreResult<bool> {
        (**self).delete_registry_session(token_hash)
    }
    fn cleanup_expired_registry_sessions(&self) -> StoreResult<u64> {
        (**self).cleanup_expired_registry_sessions()
    }
    fn insert_login_cert(&self, rec: LoginCert) -> StoreResult<u64> {
        (**self).insert_login_cert(rec)
    }
    fn list_login_certs(&self, user_id: UserId) -> StoreResult<Vec<LoginCert>> {
        (**self).list_login_certs(user_id)
    }
    fn get_login_cert_by_kid(&self, kid: &str) -> StoreResult<Option<LoginCert>> {
        (**self).get_login_cert_by_kid(kid)
    }
    fn revoke_login_cert(&self, user_id: UserId, id: u64) -> StoreResult<bool> {
        (**self).revoke_login_cert(user_id, id)
    }
    fn end_sessions_on_login_key(&self, user_id: UserId, id: u64) -> StoreResult<u64> {
        (**self).end_sessions_on_login_key(user_id, id)
    }
    fn set_login_cert_holder(&self, user_id: UserId, id: u64, holder: &str) -> StoreResult<()> {
        (**self).set_login_cert_holder(user_id, id, holder)
    }
    fn set_login_cert_label(&self, user_id: UserId, id: u64, label: &str) -> StoreResult<bool> {
        (**self).set_login_cert_label(user_id, id, label)
    }
    fn revoke_login_certs_for_holder(&self, user_id: UserId, holder: &str) -> StoreResult<Vec<u64>> {
        (**self).revoke_login_certs_for_holder(user_id, holder)
    }
    fn create_login_token(&self, rec: LoginToken) -> StoreResult<()> {
        (**self).create_login_token(rec)
    }
    fn take_login_token(&self, token_hash: &str) -> StoreResult<Option<LoginToken>> {
        (**self).take_login_token(token_hash)
    }
    fn account_public_id(&self, user_id: UserId) -> StoreResult<String> {
        (**self).account_public_id(user_id)
    }
    fn get_account_policy(&self, user_id: UserId) -> StoreResult<Option<String>> {
        (**self).get_account_policy(user_id)
    }
    fn create_login_approval(&self, rec: LoginApproval) -> StoreResult<()> {
        (**self).create_login_approval(rec)
    }
    fn get_login_approval(&self, id: &str) -> StoreResult<Option<LoginApproval>> {
        (**self).get_login_approval(id)
    }
    fn list_pending_login_approvals(&self, user_id: UserId) -> StoreResult<Vec<LoginApproval>> {
        (**self).list_pending_login_approvals(user_id)
    }
    fn resolve_login_approval(&self, id: &str, approved_by: Option<u64>, token: Option<&str>) -> StoreResult<()> {
        (**self).resolve_login_approval(id, approved_by, token)
    }
    fn take_login_approval_token(&self, id: &str) -> StoreResult<Option<String>> {
        (**self).take_login_approval_token(id)
    }
    fn create_recovery(&self, rec: RecoveryAttempt) -> StoreResult<()> {
        (**self).create_recovery(rec)
    }
    fn get_recovery(&self, id: &str) -> StoreResult<Option<RecoveryAttempt>> {
        (**self).get_recovery(id)
    }
    fn set_recovery_proven(&self, id: &str, proven: &[String]) -> StoreResult<()> {
        (**self).set_recovery_proven(id, proven)
    }
    fn delete_recovery(&self, id: &str) -> StoreResult<()> {
        (**self).delete_recovery(id)
    }
    fn set_account_policy(&self, user_id: UserId, policy_json: &str) -> StoreResult<()> {
        (**self).set_account_policy(user_id, policy_json)
    }
    fn user_for_public_id(&self, public_id: &str) -> StoreResult<Option<UserId>> {
        (**self).user_for_public_id(public_id)
    }
    fn set_email_suspension(&self, email: &str, until: Option<(DateTime<Utc>, DateTime<Utc>)>) -> StoreResult<()> {
        (**self).set_email_suspension(email, until)
    }
    fn insert_suspended_identity(&self, rec: SuspendedIdentity) -> StoreResult<()> {
        (**self).insert_suspended_identity(rec)
    }
    fn get_suspended_identity(&self, user_id: UserId, email: &str) -> StoreResult<Option<SuspendedIdentity>> {
        (**self).get_suspended_identity(user_id, email)
    }
    fn list_suspended_identities(&self, user_id: UserId) -> StoreResult<Vec<SuspendedIdentity>> {
        (**self).list_suspended_identities(user_id)
    }
    fn suspended_holders_of(&self, email: &str) -> StoreResult<Vec<SuspendedIdentity>> {
        (**self).suspended_holders_of(email)
    }
    fn delete_suspended_identity(&self, user_id: UserId, email: &str) -> StoreResult<bool> {
        (**self).delete_suspended_identity(user_id, email)
    }
    fn list_expired_holds(&self, now: DateTime<Utc>) -> StoreResult<Vec<SuspendedIdentity>> {
        (**self).list_expired_holds(now)
    }
    fn mark_status_suspended_idx(&self, idx: u64, by: &str) -> StoreResult<bool> {
        (**self).mark_status_suspended_idx(idx, by)
    }
    fn clear_status_suspended_by(&self, by: &str) -> StoreResult<u64> {
        (**self).clear_status_suspended_by(by)
    }
    fn delete_warrants_by_grantor(&self, user_id: UserId, grantor: &str) -> StoreResult<u64> {
        (**self).delete_warrants_by_grantor(user_id, grantor)
    }
    fn delete_device_cert(&self, user_id: UserId, cert_id: u64) -> StoreResult<()> {
        (**self).delete_device_cert(user_id, cert_id)
    }
    fn delete_warrant_requests_for_user(&self, user_id: UserId) -> StoreResult<u64> {
        (**self).delete_warrant_requests_for_user(user_id)
    }

    fn insert_device_cert(&self, rec: DeviceCertRecord) -> StoreResult<u64> {
        (**self).insert_device_cert(rec)
    }

    fn get_device_cert_by_pubkey(&self, pubkey: &str) -> StoreResult<Option<DeviceCertRecord>> {
        (**self).get_device_cert_by_pubkey(pubkey)
    }

    fn list_device_certs(&self, user_id: UserId) -> StoreResult<Vec<DeviceCertRecord>> {
        (**self).list_device_certs(user_id)
    }

    fn revoke_device_cert(&self, user_id: UserId, cert_id: u64) -> StoreResult<()> {
        (**self).revoke_device_cert(user_id, cert_id)
    }

    fn revoke_user_certs_for_email(&self, user_id: UserId, email: &str) -> StoreResult<u64> {
        (**self).revoke_user_certs_for_email(user_id, email)
    }

    fn revoke_user_stale_class_certs(
        &self,
        user_id: UserId,
        email: &str,
        current_class: &str,
    ) -> StoreResult<u64> {
        (**self).revoke_user_stale_class_certs(user_id, email, current_class)
    }

    fn forget_holder(&self, user_id: UserId, holder: &str) -> StoreResult<u64> {
        (**self).forget_holder(user_id, holder)
    }




    fn get_or_create_namespace(&self, user_id: UserId, name: &str) -> StoreResult<String> {
        (**self).get_or_create_namespace(user_id, name)
    }

    fn adopt_namespace_prefix(
        &self,
        user_id: UserId,
        name: &str,
        new_prefix: &str,
    ) -> StoreResult<bool> {
        (**self).adopt_namespace_prefix(user_id, name, new_prefix)
    }

    fn list_namespaces(&self, user_id: UserId) -> StoreResult<Vec<Namespace>> {
        (**self).list_namespaces(user_id)
    }

    fn set_namespace_label(&self, user_id: UserId, name: &str, label: &str) -> StoreResult<()> {
        (**self).set_namespace_label(user_id, name, label)
    }

    fn create_namespace(&self, user_id: UserId, name: &str, label: &str) -> StoreResult<()> {
        (**self).create_namespace(user_id, name, label)
    }

    fn delete_namespace(&self, user_id: UserId, name: &str) -> StoreResult<()> {
        (**self).delete_namespace(user_id, name)
    }

    fn set_holder_label(&self, user_id: UserId, holder_id: &str, label: &str) -> StoreResult<()> {
        (**self).set_holder_label(user_id, holder_id, label)
    }

    fn get_holder_labels(&self, user_id: UserId) -> StoreResult<HashMap<String, String>> {
        (**self).get_holder_labels(user_id)
    }

    fn create_tenant(
        &self,
        domain: &str,
        public_key: &str,
        private_key_sealed: &str,
        owner_user_id: Option<UserId>,
        created_by: &str,
    ) -> StoreResult<Tenant> {
        (**self).create_tenant(domain, public_key, private_key_sealed, owner_user_id, created_by)
    }

    fn get_tenant(&self, domain: &str) -> StoreResult<Option<Tenant>> {
        (**self).get_tenant(domain)
    }

    fn list_tenants_for(&self, identity: &str) -> StoreResult<Vec<Tenant>> {
        (**self).list_tenants_for(identity)
    }

    fn set_tenant_status(&self, domain: &str, status: TenantStatus) -> StoreResult<()> {
        (**self).set_tenant_status(domain, status)
    }
    fn set_tenant_management(&self, domain: &str, policy: &ManagementPolicy) -> StoreResult<()> {
        (**self).set_tenant_management(domain, policy)
    }
    fn set_tenant_allow_staging(&self, domain: &str, allow: bool) -> StoreResult<()> {
        (**self).set_tenant_allow_staging(domain, allow)
    }
    fn tenant_status_revoke_all(&self, tenant_id: u64) -> StoreResult<u64> {
        (**self).tenant_status_revoke_all(tenant_id)
    }
    fn tenant_status_revoke_idx(&self, tenant_id: u64, idx: u64) -> StoreResult<bool> {
        (**self).tenant_status_revoke_idx(tenant_id, idx)
    }

    fn delete_tenant(&self, domain: &str) -> StoreResult<()> {
        (**self).delete_tenant(domain)
    }

    fn revoke_domain_device_certs(&self, domain: &str) -> StoreResult<u64> {
        (**self).revoke_domain_device_certs(domain)
    }

    fn revoke_domain_stale_certs(&self, domain: &str, issuer: &str, keep_class: Option<&str>) -> StoreResult<u64> {
        (**self).revoke_domain_stale_certs(domain, issuer, keep_class)
    }

    fn is_tenant_admin(&self, domain: &str, identity: &str) -> StoreResult<bool> {
        (**self).is_tenant_admin(domain, identity)
    }

    fn add_tenant_admin(&self, domain: &str, identity: &str, added_by: &str) -> StoreResult<()> {
        (**self).add_tenant_admin(domain, identity, added_by)
    }

    fn remove_tenant_admin(&self, domain: &str, identity: &str) -> StoreResult<bool> {
        (**self).remove_tenant_admin(domain, identity)
    }

    fn list_tenant_admins(&self, domain: &str) -> StoreResult<Vec<String>> {
        (**self).list_tenant_admins(domain)
    }

    fn create_roster_entry(
        &self,
        tenant_id: u64,
        local_part: &str,
        password_hash: &str,
        must_change: bool,
        created_by: &str,
    ) -> StoreResult<()> {
        (**self).create_roster_entry(tenant_id, local_part, password_hash, must_change, created_by)
    }

    fn put_roster_service(
        &self,
        tenant_id: u64,
        local_part: &str,
        service: &RosterService,
        created_by: &str,
    ) -> StoreResult<Option<RosterService>> {
        (**self).put_roster_service(tenant_id, local_part, service, created_by)
    }

    fn get_roster_entry(&self, tenant_id: u64, local_part: &str) -> StoreResult<Option<RosterEntry>> {
        (**self).get_roster_entry(tenant_id, local_part)
    }

    fn list_roster(&self, tenant_id: u64) -> StoreResult<Vec<RosterEntry>> {
        (**self).list_roster(tenant_id)
    }

    fn set_roster_state(&self, tenant_id: u64, local_part: &str, state: RosterState) -> StoreResult<bool> {
        (**self).set_roster_state(tenant_id, local_part, state)
    }

    fn set_roster_password(
        &self,
        tenant_id: u64,
        local_part: &str,
        password_hash: &str,
        must_change: bool,
    ) -> StoreResult<bool> {
        (**self).set_roster_password(tenant_id, local_part, password_hash, must_change)
    }

    fn touch_roster_login(&self, tenant_id: u64, local_part: &str) -> StoreResult<()> {
        (**self).touch_roster_login(tenant_id, local_part)
    }

    fn tenant_status_allocate(&self, tenant_id: u64, subject: &str) -> StoreResult<u64> {
        (**self).tenant_status_allocate(tenant_id, subject)
    }

    fn tenant_status_revoke(&self, tenant_id: u64, subject: &str) -> StoreResult<bool> {
        (**self).tenant_status_revoke(tenant_id, subject)
    }

    fn tenant_status_is_revoked(&self, tenant_id: u64, idx: u64) -> StoreResult<bool> {
        (**self).tenant_status_is_revoked(tenant_id, idx)
    }

    fn tenant_status_snapshot(&self, tenant_id: u64) -> StoreResult<(Vec<u64>, u64)> {
        (**self).tenant_status_snapshot(tenant_id)
    }
}

impl SessionStore for std::sync::Arc<SqliteStore> {
    fn create(
        &self,
        user_id: UserId,
        level: SessionLevel,
        proved_emails: Vec<String>,
    ) -> StoreResult<Session> {
        (**self).create(user_id, level, proved_emails)
    }

    fn add_proved_email(&self, session_id: &SessionId, email: &str) -> StoreResult<()> {
        (**self).add_proved_email(session_id, email)
    }

    fn bind_login_key(&self, session_id: &SessionId, login_key_id: u64) -> StoreResult<()> {
        (**self).bind_login_key(session_id, login_key_id)
    }

    fn unbind_login_key(&self, user_id: UserId, login_key_id: u64) -> StoreResult<u64> {
        (**self).unbind_login_key(user_id, login_key_id)
    }

    fn get(&self, session_id: &SessionId) -> StoreResult<Option<Session>> {
        (**self).get(session_id)
    }

    fn delete(&self, session_id: &SessionId) -> StoreResult<()> {
        (**self).delete(session_id)
    }

    fn delete_by_user(&self, user_id: UserId) -> StoreResult<u64> {
        (**self).delete_by_user(user_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn create_test_store() -> (SqliteStore, TempDir) {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.db");
        let store = SqliteStore::open(path.to_str().unwrap()).unwrap();
        (store, dir) // Return dir to keep it alive
    }

    /// Managed-agent registrations (registry-api-v1 §5.7, schema v49): one
    /// row per (grantor, manager, agent), the first insert wins, ids are
    /// never reused, and the table arrives on an upgrade from v48.
    #[test]
    fn agent_registrations_are_one_per_key_and_survive_an_upgrade() {
        let (store, dir) = create_test_store();
        let reg = |agent: &str, idx: u64, jws: &str| AgentRegistration {
            id: 0,
            grantor: "owner@example.com".into(),
            manager: "manager@svc.example".into(),
            agent: agent.into(),
            status_uri: "https://broker.test/.well-known/browserid-status".into(),
            status_idx: idx,
            registration: jws.into(),
            registered_at: Utc::now(),
        };
        let a = store.insert_agent_registration(reg("a@svc.example", 7, "jws-a")).unwrap();
        let b = store.insert_agent_registration(reg("b@svc.example", 8, "jws-b")).unwrap();
        assert!(a.id > 0 && b.id > a.id);
        assert_eq!((a.status_idx, a.registration.as_str()), (7, "jws-a"));

        // The key is unique: a second insert returns the stored row, unchanged.
        let again = store.insert_agent_registration(reg("a@svc.example", 99, "jws-other")).unwrap();
        assert_eq!((again.id, again.status_idx, again.registration.as_str()), (a.id, 7, "jws-a"));
        // The local part is exact: another case is another agent.
        let upper = store.insert_agent_registration(reg("A@svc.example", 9, "jws-A")).unwrap();
        assert_ne!(upper.id, a.id);

        let got = store
            .get_agent_registration("owner@example.com", "manager@svc.example", "b@svc.example")
            .unwrap()
            .unwrap();
        assert_eq!(got.id, b.id);
        assert!((got.registered_at - b.registered_at).num_seconds().abs() <= 1);
        assert!(store.get_agent_registration("owner@example.com", "other@svc.example", "b@svc.example").unwrap().is_none());
        assert_eq!(store.get_agent_registration_by_id(b.id).unwrap().unwrap().agent, "b@svc.example");
        assert!(store.get_agent_registration_by_id(9_999).unwrap().is_none());

        // Listed per (grantor, manager), oldest first.
        let mut other = reg("a@svc.example", 10, "jws-o");
        other.grantor = "someone@example.com".into();
        store.insert_agent_registration(other).unwrap();
        let ids: Vec<u64> = store
            .list_agent_registrations("owner@example.com", "manager@svc.example")
            .unwrap()
            .iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(ids, vec![a.id, b.id, upper.id]);
        assert!(store.list_agent_registrations("owner@example.com", "nobody@svc.example").unwrap().is_empty());

        // A re-signed registration replaces the object and nothing else.
        assert!(store.set_agent_registration_jws(a.id, "jws-a2").unwrap());
        assert!(!store.set_agent_registration_jws(9_999, "x").unwrap());
        let a2 = store.get_agent_registration_by_id(a.id).unwrap().unwrap();
        assert_eq!((a2.registration.as_str(), a2.status_idx), ("jws-a2", 7));

        // Registered again after a revocation: a new ref and object, same row and key.
        let at = Utc::now();
        assert!(store.renew_agent_registration(a.id, "https://list.example/two", 9, "jws-a3", at).unwrap());
        assert!(!store.renew_agent_registration(9_999, "u", 1, "x", at).unwrap());
        let a3 = store.get_agent_registration(&a.grantor, &a.manager, &a.agent).unwrap().unwrap();
        assert_eq!((a3.id, a3.status_uri.as_str(), a3.status_idx, a3.registration.as_str()), (a.id, "https://list.example/two", 9, "jws-a3"));
        assert_eq!(a3.registered_at.timestamp(), at.timestamp());

        // A warrant is found by its status index, whoever holds it.
        let user = store.create_user_no_password().unwrap();
        let idx = store.get_or_allocate_status("warrant", "k").unwrap();
        store
            .upsert_warrant(WarrantRecord {
                id: 0,
                user_id: user,
                delegator_email: "owner@example.com".into(),
                agent_email: "manager@svc.example".into(),
                audience: "https://rp.example".into(),
                scopes: vec!["manage:agents".into(), "post".into()],
                warrant: "warrant-jws".into(),
                status_idx: Some(idx),
                holder: Some("svc.1".into()),
                config_cert: None,
                binding_id: None,
                signed_at: Utc::now(),
                expires_at: Utc::now() + chrono::Duration::days(30),
            })
            .unwrap();
        let found = store.warrants_by_status_idx(idx).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].user_id, found[0].warrant.as_str()), (user, "warrant-jws"));
        assert!(store.warrants_by_status_idx(idx + 1_000).unwrap().is_empty());

        // An upgrade from v48: the table is created, and ids carry on.
        let path = dir.path().join("test.db");
        drop(store);
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "DROP TABLE agent_registrations; DROP INDEX idx_warrants_status_idx;
                 DELETE FROM schema_version; INSERT INTO schema_version (version) VALUES (48);",
            )
            .unwrap();
        }
        let store = SqliteStore::open(path.to_str().unwrap()).unwrap();
        assert!(store.list_agent_registrations("owner@example.com", "manager@svc.example").unwrap().is_empty());
        let c = store.insert_agent_registration(reg("c@svc.example", 11, "jws-c")).unwrap();
        assert_eq!(store.get_agent_registration_by_id(c.id).unwrap().unwrap().registration, "jws-c");
        assert_eq!(store.warrants_by_status_idx(idx).unwrap().len(), 1);
    }

    /// The sweep for a domain whose addresses are now proved another way:
    /// this issuer's certs for the domain die, status bit included, except
    /// those of the class kept; other domains and other issuers are left.
    #[test]
    fn a_domain_sweep_revokes_this_issuers_certs_under_another_class() {
        let (store, _dir) = create_test_store();
        let user = store.create_user_no_password().unwrap();
        let add = |key: &str, email: &str, iss: &str, prov: &str| -> u64 {
            let idx = store.get_or_allocate_status("device", key).unwrap();
            store
                .insert_device_cert(DeviceCertRecord {
                    id: 0,
                    user_id: user,
                    identities: vec![email.to_string()],
                    purpose: "authentication".into(),
                    holder: "h.1".into(),
                    pubkey: key.into(),
                    iss: iss.into(),
                    issued_at: Utc::now(),
                    expires_at: Utc::now() + chrono::Duration::days(90),
                    revoked_at: None,
                    status_uri: None,
                    status_idx: Some(idx),
                    prov: prov.into(),
                    login_key_id: None,
                })
                .unwrap();
            idx
        };
        let mail = add("k1", "a@gmail.com", "broker.test", "smtp");
        let agent = add("k2", "A+bot@Gmail.com", "broker.test", "smtp");
        let google = add("k3", "a@gmail.com", "broker.test", "oidc");
        let elsewhere = add("k4", "a@notgmail.com", "broker.test", "smtp");
        let foreign = add("k5", "a@gmail.com", "other.test", "smtp");

        assert_eq!(store.revoke_domain_stale_certs("gmail.com", "broker.test", Some("oidc")).unwrap(), 2);
        let dead = |i: u64| store.is_status_revoked_idx(i).unwrap();
        assert!(dead(mail) && dead(agent));
        assert!(!dead(google) && !dead(elsewhere) && !dead(foreign));
        assert!(store.get_device_cert_by_pubkey("k1").unwrap().unwrap().revoked_at.is_some());
        // Again: nothing left to do.
        assert_eq!(store.revoke_domain_stale_certs("gmail.com", "broker.test", Some("oidc")).unwrap(), 0);
        // The domain's own issuer comes online: nothing of this issuer's stays.
        assert_eq!(store.revoke_domain_stale_certs("gmail.com", "broker.test", None).unwrap(), 1);
        assert!(dead(google) && !dead(foreign));
    }

    /// Audit 2026-11 W4-30: a pending tenant row is replaced by deleting it
    /// and creating afresh (the squat path in `tenant_create`); the sqlite
    /// row, its roster and admins go with it and the new row gets its own id.
    #[test]
    fn a_v1_tenant_key_is_replaced_and_the_domain_waits_for_dns_again() {
        let (store, _dir) = create_test_store();
        let owner = store.create_user("hash").unwrap();
        // A protocol v1 row: an untyped key, active.
        store.create_tenant("old.example.com", "EzZwk1X_untyped", "sealed-v1", Some(owner), "a@example.com").unwrap();
        store.set_tenant_status("old.example.com", TenantStatus::Active).unwrap();
        store.create_tenant("new.example.com", "mldsa44:AAAA", "sealed-v2", Some(owner), "a@example.com").unwrap();
        store.set_tenant_status("new.example.com", TenantStatus::Active).unwrap();

        let changed = store
            .replace_v1_tenant_keys(|d| Ok((format!("mldsa44:for-{d}"), "sealed-new".into())))
            .unwrap();
        assert_eq!(changed, vec!["old.example.com".to_string()]);
        let old = store.get_tenant("old.example.com").unwrap().unwrap();
        assert_eq!(old.public_key, "mldsa44:for-old.example.com");
        assert_eq!(old.private_key_sealed, "sealed-new");
        assert_eq!(old.status, TenantStatus::PendingDns);
        let new = store.get_tenant("new.example.com").unwrap().unwrap();
        assert_eq!((new.public_key.as_str(), new.status), ("mldsa44:AAAA", TenantStatus::Active));
        // A second start changes nothing.
        assert!(store.replace_v1_tenant_keys(|_| Err("must not be called".into())).unwrap().is_empty());
    }

    #[test]
    fn pending_tenant_row_can_be_replaced() {
        let (store, _dir) = create_test_store();
        let squatter = store.create_user("hash").unwrap();
        let owner = store.create_user("hash").unwrap();
        let first = store
            .create_tenant("victim.example", "pk-squat", "sealed-squat", Some(squatter), "squatter@example.com")
            .unwrap();
        store.create_roster_entry(first.id, "admin", "hash", false, "squatter@example.com").unwrap();
        assert!(matches!(
            store.create_tenant("victim.example", "pk-owner", "sealed-owner", Some(owner), "owner@example.net"),
            Err(BrokerError::TenantExists)
        ));
        store.delete_tenant("victim.example").unwrap();
        let second = store
            .create_tenant("victim.example", "pk-owner", "sealed-owner", Some(owner), "owner@example.net")
            .unwrap();
        assert_ne!(first.id, second.id);
        assert_eq!(second.owner_user_id, Some(owner));
        assert_eq!(second.public_key, "pk-owner");
        assert!(store.get_roster_entry(second.id, "admin").unwrap().is_none(), "old roster must not carry over");
        assert!(store.get_roster_entry(first.id, "admin").unwrap().is_none());
    }

    #[test]
    fn test_create_user_and_email() {
        let (store, _dir) = create_test_store();

        let user_id = store.create_user("hashed_password").unwrap();
        store.add_email(user_id, "test@example.com", false).unwrap();

        let user = store.get_user_by_email("test@example.com").unwrap();
        assert!(user.is_some());
        assert_eq!(user.unwrap().id, user_id);
    }

    #[test]
    fn test_email_case_insensitive() {
        let (store, _dir) = create_test_store();

        let user_id = store.create_user("hashed_password").unwrap();
        store.add_email(user_id, "Test@Example.COM", false).unwrap();

        let user = store.get_user_by_email("test@example.com").unwrap();
        assert!(user.is_some());

        let user = store.get_user_by_email("TEST@EXAMPLE.COM").unwrap();
        assert!(user.is_some());
    }

    #[test]
    fn test_transfer_email_moves_ownership() {
        let (store, _dir) = create_test_store();

        // Two separate accounts, each with its own email (the U1/U2 split from
        // mingo-1c6v): a sandmill.org email and a mingo.place email.
        let u1 = store.create_user("pw1").unwrap();
        store.add_email(u1, "danmills@sandmill.org", true).unwrap();
        let u2 = store.create_user("pw2").unwrap();
        store.add_email(u2, "dan@mingo.place", true).unwrap();

        // Prove the sandmill.org email under u2's session → transfer it onto u2.
        store.transfer_email("danmills@sandmill.org", u2).unwrap();

        // Ownership moved to u2; both emails now list under u2; u1 is empty.
        assert_eq!(
            store.get_email("danmills@sandmill.org").unwrap().unwrap().user_id,
            u2
        );
        let u2_emails: Vec<String> =
            store.list_emails(u2).unwrap().into_iter().map(|e| e.email).collect();
        assert!(u2_emails.contains(&"danmills@sandmill.org".to_string()));
        assert!(u2_emails.contains(&"dan@mingo.place".to_string()));
        assert!(store.list_emails(u1).unwrap().is_empty());

        // Transferring an unknown email errors (EmailNotFound).
        assert!(store.transfer_email("nope@nowhere.test", u2).is_err());
    }

    #[test]
    fn set_parent_email_records_and_clears() {
        let (store, _dir) = create_test_store();
        let u = store.create_user("pw").unwrap();
        store.add_email(u, "danmills@sandmill.org", true).unwrap();
        store.add_email(u, "dan@mingo.place", true).unwrap();

        // No parent initially.
        assert_eq!(store.get_email("dan@mingo.place").unwrap().unwrap().parent_email, None);

        // Set + read back (normalized).
        store.set_parent_email("dan@mingo.place", Some("danmills@sandmill.org")).unwrap();
        assert_eq!(
            store.get_email("dan@mingo.place").unwrap().unwrap().parent_email.as_deref(),
            Some("danmills@sandmill.org")
        );
        // Also visible via list_emails.
        let listed = store.list_emails(u).unwrap();
        let child = listed.iter().find(|e| e.email == "dan@mingo.place").unwrap();
        assert_eq!(child.parent_email.as_deref(), Some("danmills@sandmill.org"));

        // Clearing works; unknown email errors.
        store.set_parent_email("dan@mingo.place", None).unwrap();
        assert_eq!(store.get_email("dan@mingo.place").unwrap().unwrap().parent_email, None);
        assert!(store.set_parent_email("nope@nowhere.test", Some("x@y.z")).is_err());
    }

    #[test]
    fn test_verify_email() {
        let (store, _dir) = create_test_store();

        let user_id = store.create_user("hashed_password").unwrap();
        store.add_email(user_id, "test@example.com", false).unwrap();

        let emails = store.list_emails(user_id).unwrap();
        assert!(!emails[0].verified);

        store.verify_email("test@example.com").unwrap();

        let emails = store.list_emails(user_id).unwrap();
        assert!(emails[0].verified);
        assert!(emails[0].verified_at.is_some());
    }

    #[test]
    fn test_pending_verification() {
        let (store, _dir) = create_test_store();

        let pending = PendingVerification {
            secret: "123456".to_string(),
            email: "test@example.com".to_string(),
            user_id: None,
            password_hash: Some("hashed".to_string()),
            verification_type: VerificationType::NewAccount,
            created_at: Utc::now(),
        };

        store.create_pending(pending.clone()).unwrap();

        let by = |s: &SqliteStore| s.get_pending_by_email("test@example.com", VerificationType::NewAccount).unwrap();
        assert_eq!(by(&store).unwrap().secret, "123456");

        store.delete_pending(&pending).unwrap();
        assert!(by(&store).is_none());
    }

    /// Two addresses can be mailed the same six digits: each code lives
    /// under its own address, and using one leaves the other alone.
    #[test]
    fn two_addresses_may_hold_the_same_code() {
        let (store, _dir) = create_test_store();
        let pending = |email: &str| PendingVerification {
            secret: "123456".to_string(),
            email: email.to_string(),
            user_id: None,
            password_hash: None,
            verification_type: VerificationType::MailboxProof,
            created_at: Utc::now(),
        };
        store.create_pending(pending("a@example.com")).unwrap();
        store.create_pending(pending("b@example.com")).unwrap();
        store.delete_pending(&pending("a@example.com")).unwrap();
        assert!(store.get_pending_by_email("a@example.com", VerificationType::MailboxProof).unwrap().is_none());
        assert!(store.get_pending_by_email("b@example.com", VerificationType::MailboxProof).unwrap().is_some());
    }

    #[test]
    fn test_session_lifecycle() {
        let (store, _dir) = create_test_store();

        let user_id = store.create_user("hashed_password").unwrap();
        let session = store.create(user_id, SessionLevel::Full, vec![]).unwrap();

        assert!(store.get(&session.id).unwrap().is_some());

        store.delete(&session.id).unwrap();
        assert!(store.get(&session.id).unwrap().is_none());
    }

    /// The admission columns round-trip through SQLite (bean 160l; the
    /// memory store never sees the schema).
    #[test]
    fn session_admission_columns_round_trip() {
        let (store, _dir) = create_test_store();
        let user_id = store.create_user("pw").unwrap();
        let other = store.create_user("pw").unwrap();

        let s = store
            .create(user_id, SessionLevel::Lightweight, vec!["Me@Example.com".into()])
            .unwrap();
        let got = store.get(&s.id).unwrap().unwrap();
        assert_eq!(got.proved_emails, vec!["Me@Example.com".to_string()]);
        assert!(got.proved("me@example.com"));
        assert!(!got.admitted());
        assert_eq!(got.login_key_id, None);

        store.add_proved_email(&s.id, "Two@example.com").unwrap();
        store.add_proved_email(&s.id, "two@EXAMPLE.com").unwrap(); // idempotent
        let got = store.get(&s.id).unwrap().unwrap();
        assert_eq!(got.proved_emails.len(), 2);
        assert!(got.proved("two@example.com"));

        store.bind_login_key(&s.id, 7).unwrap();
        let got = store.get(&s.id).unwrap().unwrap();
        assert!(got.admitted());
        assert_eq!(got.login_key_id, Some(7));

        // Another account's session on the "same" key id is untouched.
        let o = store.create(other, SessionLevel::Full, vec![]).unwrap();
        store.bind_login_key(&o.id, 7).unwrap();
        assert_eq!(store.unbind_login_key(user_id, 7).unwrap(), 1);
        assert!(!store.get(&s.id).unwrap().unwrap().admitted());
        assert!(store.get(&o.id).unwrap().unwrap().admitted());
    }

    #[test]
    fn test_delete_user_cascades() {
        let (store, _dir) = create_test_store();

        let user_id = store.create_user("hashed_password").unwrap();
        store.add_email(user_id, "test@example.com", true).unwrap();
        let session = store.create(user_id, SessionLevel::Full, vec![]).unwrap();

        // Delete user
        store.delete_user(user_id).unwrap();

        // User should be gone
        assert!(store.get_user(user_id).unwrap().is_none());

        // Email should be gone
        assert!(store.get_user_by_email("test@example.com").unwrap().is_none());

        // Session should be gone
        assert!(store.get(&session.id).unwrap().is_none());
    }

    #[test]
    fn unverify_email_clears_verification() {
        let (store, _dir) = create_test_store();
        let u = store.create_user("pw").unwrap();
        store
            .add_email_with_type(u, "bot@localhost:3000", true, EmailType::Agent)
            .unwrap();

        store.unverify_email("bot@localhost:3000").unwrap();
        let rec = store.get_email("bot@localhost:3000").unwrap().unwrap();
        assert!(!rec.verified);
        assert!(rec.verified_at.is_none());
        assert_eq!(rec.email_type, EmailType::Agent);

        assert!(store.unverify_email("missing@x.y").is_err());
    }

    #[test]
    fn a_service_on_the_roster_is_kept_and_its_keys_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.db");
        let store = SqliteStore::open(path.to_str().unwrap()).unwrap();
        let tenant = store.create_tenant("tenant.example", "mldsa44:k", "sealed", None, "admin@example.org").unwrap();
        let first = RosterService { key: "ed25519:a".into(), config_key: None, holder: "svc.pay".into() };
        assert_eq!(store.put_roster_service(tenant.id, "pay", &first, "admin@example.org").unwrap(), None);
        let entry = store.get_roster_entry(tenant.id, "pay").unwrap().unwrap();
        assert_eq!(entry.service, Some(first.clone()));
        assert!(entry.password_hash.is_empty() && !entry.must_change_password);
        let second = RosterService { key: "ed25519:b".into(), config_key: Some("ed25519:c".into()), holder: "svc.pay".into() };
        assert_eq!(store.put_roster_service(tenant.id, "pay", &second, "admin@example.org").unwrap(), Some(first));
        assert_eq!(store.list_roster(tenant.id).unwrap()[0].service, Some(second.clone()));
        // A person stays a person.
        store.create_roster_entry(tenant.id, "dana", "hash", false, "admin@example.org").unwrap();
        assert!(matches!(
            store.put_roster_service(tenant.id, "dana", &second, "admin@example.org"),
            Err(BrokerError::RosterEntryExists)
        ));
        assert_eq!(store.get_roster_entry(tenant.id, "dana").unwrap().unwrap().service, None);
    }

    #[test]
    fn a_tenants_staging_opt_in_is_kept_and_off_by_default() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.db");
        let store = SqliteStore::open(path.to_str().unwrap()).unwrap();
        store.create_tenant("tenant.example", "mldsa44:k", "sealed", None, "admin@example.org").unwrap();
        assert!(!store.get_tenant("tenant.example").unwrap().unwrap().allow_staging);
        store.set_tenant_allow_staging("tenant.example", true).unwrap();
        assert!(store.get_tenant("tenant.example").unwrap().unwrap().allow_staging);
        assert!(store.list_tenants_for("admin@example.org").unwrap()[0].allow_staging);
        store.set_tenant_allow_staging("tenant.example", false).unwrap();
        assert!(!store.get_tenant("tenant.example").unwrap().unwrap().allow_staging);
        assert!(store.set_tenant_allow_staging("other.example", true).is_err());
    }

    #[test]
    fn test_duplicate_email_rejected() {
        let (store, _dir) = create_test_store();

        let user_id = store.create_user("hashed_password").unwrap();
        store.add_email(user_id, "test@example.com", false).unwrap();

        let result = store.add_email(user_id, "test@example.com", false);
        assert!(matches!(result, Err(BrokerError::EmailAlreadyExists)));
    }
}
