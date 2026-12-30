use std::{
    collections::{BTreeMap, HashMap},
    fs::OpenOptions,
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{AuditEntry, AuditSink, DeadboltError};

const DOMAIN: &[u8] = b"deadbolt.session-handoff.v1\0";
const MAX_NONCES: usize = 100_000;
const INITIAL_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub struct NodeSigner {
    node_id: String,
    signing_key: SigningKey,
    verifier: Option<HandoffVerifier>,
}

pub struct LineageSession {
    pub session_id: Uuid,
    pub agent_id: String,
    source_node_id: String,
    sequence: u64,
    hash: String,
    pinned_tool_schemas: BTreeMap<String, String>,
}

impl LineageSession {
    pub fn source_node_id(&self) -> &str {
        &self.source_node_id
    }

    /// Pin a tool's schema digest, rejecting any change to an existing pin.
    pub fn pin_tool_schema(&mut self, tool_name: &str, digest: &str) -> Result<(), DeadboltError> {
        if tool_name.trim().is_empty()
            || digest.len() != 64
            || !digest
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        {
            return Err(DeadboltError::McpProtocol(
                "invalid tool schema pin".to_owned(),
            ));
        }
        if self.pinned_tool_schemas.contains_key(tool_name) {
            return self.verify_tool_schema(tool_name, digest);
        }
        self.pinned_tool_schemas
            .insert(tool_name.to_owned(), digest.to_owned());
        Ok(())
    }

    /// Verify a digest against an existing pin; missing pins are rejected.
    pub fn verify_tool_schema(&self, tool_name: &str, digest: &str) -> Result<(), DeadboltError> {
        match self.pinned_tool_schemas.get(tool_name) {
            Some(pinned) if pinned == digest => Ok(()),
            Some(_) => Err(DeadboltError::McpProtocol(format!(
                "tool schema changed for {tool_name}"
            ))),
            None => Err(DeadboltError::McpProtocol(format!(
                "tool schema is not pinned for {tool_name}"
            ))),
        }
    }

    pub fn pinned_schema_hash(&self, tool_name: &str) -> Option<&str> {
        self.pinned_tool_schemas.get(tool_name).map(String::as_str)
    }

    pub fn pinned_tool_schemas(&self) -> &BTreeMap<String, String> {
        &self.pinned_tool_schemas
    }
}

impl NodeSigner {
    pub fn new(
        node_id: String,
        signing_key: SigningKey,
        mut trusted_keys: HashMap<String, VerifyingKey>,
        quota_lock_path: impl AsRef<Path>,
        nonce_path: impl AsRef<Path>,
    ) -> Result<Self, DeadboltError> {
        let public_key = signing_key.verifying_key();
        if trusted_keys
            .get(&node_id)
            .is_some_and(|key| key != &public_key)
        {
            return Err(invalid(
                "configured local public key does not match signing key",
            ));
        }
        trusted_keys.insert(node_id.clone(), public_key);
        let verifier =
            HandoffVerifier::new(node_id.clone(), trusted_keys, quota_lock_path, nonce_path)?;
        Ok(Self {
            node_id,
            signing_key,
            verifier: Some(verifier),
        })
    }

    /// Constructs a signer for read-only inventory operations without creating state files.
    pub fn for_inventory(node_id: String, signing_key: SigningKey) -> Result<Self, DeadboltError> {
        if node_id.trim().is_empty() {
            return Err(invalid("local node ID is empty"));
        }
        Ok(Self {
            node_id,
            signing_key,
            verifier: None,
        })
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    pub fn public_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Signs the exact canonical inventory bytes.
    pub fn sign_inventory(&self, inventory: &[u8]) -> Signature {
        self.signing_key.sign(inventory)
    }

    pub async fn begin(
        &self,
        token: Option<SessionHandoffToken>,
        audit: &dyn AuditSink,
        protocol: &str,
    ) -> Result<LineageSession, DeadboltError> {
        let verifier = self
            .verifier
            .as_ref()
            .ok_or_else(|| invalid("inventory signer cannot manage sessions"))?;
        if let Some(token) = token {
            verifier.verify_and_consume(&token)?;
            let migrating = token.source_node_id != self.node_id;
            let mut session = LineageSession {
                session_id: token.session_id,
                agent_id: token.agent_id,
                source_node_id: token.source_node_id,
                sequence: token.last_session_seq,
                hash: token.last_event_hash,
                pinned_tool_schemas: token.pinned_tool_schemas,
            };
            let action = if migrating {
                "SESSION_MIGRATED"
            } else {
                "SESSION_RESUMED"
            };
            self.record(&mut session, audit, lifecycle_entry(protocol, action))
                .await?;
            Ok(session)
        } else {
            let mut session = LineageSession {
                session_id: Uuid::now_v7(),
                agent_id: Uuid::now_v7().to_string(),
                source_node_id: self.node_id.clone(),
                sequence: 0,
                hash: INITIAL_HASH.to_owned(),
                pinned_tool_schemas: BTreeMap::new(),
            };
            self.record(
                &mut session,
                audit,
                lifecycle_entry(protocol, "SESSION_STARTED"),
            )
            .await?;
            Ok(session)
        }
    }

    pub async fn record(
        &self,
        session: &mut LineageSession,
        audit: &dyn AuditSink,
        entry: AuditEntry,
    ) -> Result<(), DeadboltError> {
        let (sequence, entry) = self.prepare_entry(session, entry)?;
        let hash = audit.record_lineage(entry).await?;
        session.sequence = sequence;
        session.hash = hash;
        Ok(())
    }

    /// Record an event and return the persisted lineage-enriched audit entry.
    pub async fn record_entry(
        &self,
        session: &mut LineageSession,
        audit: &dyn AuditSink,
        entry: AuditEntry,
    ) -> Result<AuditEntry, DeadboltError> {
        let (sequence, entry) = self.prepare_entry(session, entry)?;
        let (hash, entry) = audit.record_lineage_entry(entry).await?;
        session.sequence = sequence;
        session.hash = hash;
        Ok(entry)
    }

    fn prepare_entry(
        &self,
        session: &LineageSession,
        mut entry: AuditEntry,
    ) -> Result<(u64, AuditEntry), DeadboltError> {
        let sequence = session
            .sequence
            .checked_add(1)
            .ok_or_else(|| invalid("session sequence overflow"))?;
        entry.node_id = Some(self.node_id.clone());
        entry.agent_id = Some(session.agent_id.clone());
        entry.session_id = Some(session.session_id);
        entry.session_seq = Some(sequence);
        entry.prev_session_hash = Some(session.hash.clone());
        entry.pid = Some(std::process::id());
        Ok((sequence, entry))
    }

    pub fn issue(&self, session: &LineageSession) -> Result<SessionHandoffToken, DeadboltError> {
        if self.verifier.is_none() {
            return Err(invalid("inventory signer cannot issue session handoffs"));
        }
        let now = Utc::now();
        let mut token = SessionHandoffToken {
            jti: Uuid::now_v7(),
            session_id: session.session_id,
            agent_id: session.agent_id.clone(),
            last_session_seq: session.sequence,
            last_event_hash: session.hash.clone(),
            pinned_tool_schemas: session.pinned_tool_schemas.clone(),
            source_node_id: self.node_id.clone(),
            target_node_id: None,
            issued_at: now,
            expires_at: now + Duration::seconds(30),
            signature_hex: String::new(),
        };
        token.sign(&self.signing_key)?;
        Ok(token)
    }
}

fn lifecycle_entry(protocol: &str, action: &str) -> AuditEntry {
    AuditEntry {
        timestamp: Utc::now(),
        request_id: Uuid::now_v7(),
        actor: "deadbolt".to_owned(),
        protocol: protocol.to_owned(),
        tool_name: None,
        action: action.to_owned(),
        resource: String::new(),
        decision: "allow".to_owned(),
        rule_id: None,
        schema_version: Some("0.1.0".to_owned()),
        reason: None,
        raw_context_hash: None,
        risk_signal_status: None,
        risk_signal_key_id: None,
        risk_signal_digest: None,
        child_target_path: None,
        child_target_sha256: None,
        child_lockfile_path: None,
        child_lockfile_sha256: None,
        child_resolution_status: None,
        child_executable: None,
        child_arg_count: None,
        shadow_telemetry: None,
        node_id: None,
        node_seq_num: None,
        node_prev_hash: None,
        agent_id: None,
        session_id: None,
        session_seq: None,
        prev_session_hash: None,
        pid: None,
        response_redactions_count: None,
        redacted_categories: None,
        injection_markers_stripped: None,
        sanitized_tools_count: None,
        quarantined_tools: None,
        window_call_count: None,
        window_mutation_count: None,
        cumulative_session_bytes: None,
        cooldown_active: None,
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SessionHandoffToken {
    pub jti: Uuid,
    pub session_id: Uuid,
    pub agent_id: String,
    pub last_session_seq: u64,
    pub last_event_hash: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pinned_tool_schemas: BTreeMap<String, String>,
    pub source_node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_node_id: Option<String>,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub signature_hex: String,
}

#[derive(Serialize)]
struct SignedClaims<'a> {
    jti: Uuid,
    session_id: Uuid,
    agent_id: &'a str,
    last_session_seq: u64,
    last_event_hash: &'a str,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pinned_tool_schemas: &'a BTreeMap<String, String>,
    source_node_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_node_id: Option<&'a str>,
    issued_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}

impl SessionHandoffToken {
    pub fn sign(&mut self, key: &SigningKey) -> Result<(), DeadboltError> {
        self.signature_hex = hex::encode(key.sign(&self.signing_bytes()?).to_bytes());
        Ok(())
    }

    fn signing_bytes(&self) -> Result<Vec<u8>, DeadboltError> {
        let claims = SignedClaims {
            jti: self.jti,
            session_id: self.session_id,
            agent_id: &self.agent_id,
            last_session_seq: self.last_session_seq,
            last_event_hash: &self.last_event_hash,
            pinned_tool_schemas: &self.pinned_tool_schemas,
            source_node_id: &self.source_node_id,
            target_node_id: self.target_node_id.as_deref(),
            issued_at: self.issued_at,
            expires_at: self.expires_at,
        };
        let mut bytes = DOMAIN.to_vec();
        bytes.extend(serde_json::to_vec(&claims).map_err(invalid)?);
        Ok(bytes)
    }
}

pub struct HandoffVerifier {
    local_node_id: String,
    trusted_keys: HashMap<String, VerifyingKey>,
    quota_lock_path: PathBuf,
    nonce_path: PathBuf,
}

impl HandoffVerifier {
    pub fn new(
        local_node_id: String,
        trusted_keys: HashMap<String, VerifyingKey>,
        quota_lock_path: impl AsRef<Path>,
        nonce_path: impl AsRef<Path>,
    ) -> Result<Self, DeadboltError> {
        if local_node_id.trim().is_empty() {
            return Err(invalid("local node ID is empty"));
        }
        let quota_lock_path = quota_lock_path.as_ref().to_path_buf();
        let nonce_path = nonce_path.as_ref().to_path_buf();
        let canonical_lock = std::fs::canonicalize(&quota_lock_path).map_err(invalid)?;
        match std::fs::canonicalize(&nonce_path) {
            Ok(path) if path == canonical_lock => {
                return Err(invalid("nonce file cannot be the quota lock file"));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(invalid(error)),
        }
        Ok(Self {
            local_node_id,
            trusted_keys,
            quota_lock_path,
            nonce_path,
        })
    }

    pub fn verify_and_consume(&self, token: &SessionHandoffToken) -> Result<(), DeadboltError> {
        self.verify_at(token, Utc::now())
    }

    fn verify_at(
        &self,
        token: &SessionHandoffToken,
        now: DateTime<Utc>,
    ) -> Result<(), DeadboltError> {
        if token.jti.get_version_num() != 7 || token.session_id.get_version_num() != 7 {
            return Err(invalid("nonce and session ID must be UUIDv7"));
        }
        if token.last_session_seq == u64::MAX {
            return Err(invalid("session sequence cannot be advanced"));
        }
        if token.agent_id.trim().is_empty()
            || token.source_node_id.trim().is_empty()
            || token.agent_id.len() > 512
            || token.source_node_id.len() > 512
        {
            return Err(invalid("invalid agent or source node ID"));
        }
        if token.last_event_hash.len() != 64
            || !token
                .last_event_hash
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        {
            return Err(invalid("last event hash must be lowercase SHA-256 hex"));
        }
        if token.pinned_tool_schemas.iter().any(|(name, digest)| {
            name.trim().is_empty()
                || digest.len() != 64
                || !digest
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        }) {
            return Err(invalid("invalid tool schema pin"));
        }
        if token.issued_at > now
            || now > token.expires_at
            || token.expires_at <= token.issued_at
            || token.expires_at - token.issued_at > Duration::seconds(30)
        {
            return Err(invalid(
                "token is expired, not yet valid, or exceeds the 30-second lifetime",
            ));
        }
        if token
            .target_node_id
            .as_ref()
            .is_some_and(|target| target != &self.local_node_id)
        {
            return Err(invalid("token targets a different node"));
        }
        let key = self
            .trusted_keys
            .get(&token.source_node_id)
            .ok_or_else(|| invalid("source node is not trusted"))?;
        let signature_bytes = hex::decode(&token.signature_hex).map_err(invalid)?;
        let signature = Signature::from_slice(&signature_bytes).map_err(invalid)?;
        key.verify_strict(&token.signing_bytes()?, &signature)
            .map_err(invalid)?;
        self.consume_nonce(token.jti, token.expires_at, now)
    }

    fn consume_nonce(
        &self,
        jti: Uuid,
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<(), DeadboltError> {
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.quota_lock_path)
            .map_err(|error| invalid(format!("could not open nonce lock: {error}")))?;
        lock.lock()
            .map_err(|error| invalid(format!("could not lock nonce state: {error}")))?;
        let mut nonces: BTreeMap<Uuid, DateTime<Utc>> = match std::fs::File::open(&self.nonce_path)
        {
            Ok(mut file) => {
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes).map_err(invalid)?;
                serde_json::from_slice(&bytes).map_err(invalid)?
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => return Err(invalid(error)),
        };
        nonces.retain(|_, expiry| *expiry >= now);
        if nonces.contains_key(&jti) {
            return Err(DeadboltError::HandoffReplayDetected(jti.to_string()));
        }
        if nonces.len() >= MAX_NONCES {
            return Err(invalid("nonce cache is full"));
        }
        nonces.insert(jti, expires_at);
        let bytes = serde_json::to_vec(&nonces).map_err(invalid)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&self.nonce_path)
            .map_err(invalid)?;
        file.seek(SeekFrom::Start(0)).map_err(invalid)?;
        file.set_len(0).map_err(invalid)?;
        file.write_all(&bytes).map_err(invalid)?;
        file.sync_data().map_err(invalid)?;
        Ok(())
    }
}

fn invalid(error: impl std::fmt::Display) -> DeadboltError {
    DeadboltError::InvalidSessionToken(error.to_string())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use chrono::{Duration, Utc};
    use ed25519_dalek::SigningKey;
    use uuid::Uuid;

    use super::{HandoffVerifier, NodeSigner, SessionHandoffToken};
    use crate::{DeadboltError, JsonlHashChainSink, QuotaManager, QuotaMode, verify_audit_logs};

    #[tokio::test]
    async fn node_signer_migrates_a_session_between_audit_chains()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        let qa = QuotaManager::open(a.join("ce_usage.json"), QuotaMode::Community)?;
        let qb = QuotaManager::open(b.join("ce_usage.json"), QuotaMode::Community)?;
        let ka = SigningKey::from_bytes(&[1; 32]);
        let kb = SigningKey::from_bytes(&[2; 32]);
        let signer_a = NodeSigner::new(
            "a".to_owned(),
            ka.clone(),
            HashMap::new(),
            qa.state_path(),
            a.join("nonces.json"),
        )?;
        let signer_b = NodeSigner::new(
            "b".to_owned(),
            kb,
            HashMap::from([("a".to_owned(), ka.verifying_key())]),
            qb.state_path(),
            b.join("nonces.json"),
        )?;
        let log_a = a.join("audit.jsonl");
        let log_b = b.join("audit.jsonl");
        let sink_a = JsonlHashChainSink::open(&log_a).await?;
        let sink_b = JsonlHashChainSink::open(&log_b).await?;
        let mut session = signer_a.begin(None, &sink_a, "http").await?;
        let digest = "a".repeat(64);
        session.pin_tool_schema("read_file", &digest)?;
        let inventory_signer = NodeSigner::for_inventory("inventory".to_owned(), ka.clone())?;
        assert!(inventory_signer.begin(None, &sink_a, "http").await.is_err());
        assert!(inventory_signer.issue(&session).is_err());
        let token = signer_a.issue(&session)?;
        assert_eq!(token.pinned_tool_schemas.get("read_file"), Some(&digest));
        let mut tampered = token.clone();
        tampered
            .pinned_tool_schemas
            .insert("read_file".into(), "b".repeat(64));
        assert!(
            signer_b
                .begin(Some(tampered), &sink_b, "http")
                .await
                .is_err()
        );
        let mut removed = token.clone();
        removed.pinned_tool_schemas.clear();
        assert!(
            signer_b
                .begin(Some(removed), &sink_b, "http")
                .await
                .is_err()
        );
        let migrated = signer_b.begin(Some(token.clone()), &sink_b, "http").await?;
        assert_eq!(migrated.session_id, session.session_id);
        assert_eq!(
            migrated.pinned_schema_hash("read_file"),
            Some(digest.as_str())
        );
        assert!(
            migrated
                .verify_tool_schema("read_file", &"b".repeat(64))
                .is_err()
        );
        assert!(matches!(
            signer_b.begin(Some(token), &sink_b, "http").await,
            Err(DeadboltError::HandoffReplayDetected(_))
        ));
        verify_audit_logs(&[log_a, log_b]).await?;
        Ok(())
    }

    #[tokio::test]
    async fn tool_schema_pins_reject_changes_and_missing_pins()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let quota = QuotaManager::open(dir.path().join("usage.json"), QuotaMode::Community)?;
        let signer = NodeSigner::new(
            "node".to_owned(),
            SigningKey::from_bytes(&[3; 32]),
            HashMap::new(),
            quota.state_path(),
            dir.path().join("nonces.json"),
        )?;
        let sink = JsonlHashChainSink::open(dir.path().join("audit.jsonl")).await?;
        let mut session = signer.begin(None, &sink, "mcp").await?;
        let digest = "a".repeat(64);
        assert!(session.verify_tool_schema("tool", &digest).is_err());
        assert!(session.pin_tool_schema("tool", "invalid").is_err());
        session.pin_tool_schema("tool", &digest)?;
        session.pin_tool_schema("tool", &digest)?;
        assert!(session.pin_tool_schema("tool", &"b".repeat(64)).is_err());
        assert_eq!(session.pinned_schema_hash("tool"), Some(digest.as_str()));
        Ok(())
    }

    #[test]
    fn verifies_signatures_ttl_target_and_persistent_replay()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let lock_path = dir.path().join("ce_usage.json");
        let _quota = QuotaManager::open(&lock_path, QuotaMode::Community)?;
        let key = SigningKey::from_bytes(&[7; 32]);
        let now = Utc::now();
        let mut token = SessionHandoffToken {
            jti: Uuid::now_v7(),
            session_id: Uuid::now_v7(),
            agent_id: "agent".to_owned(),
            last_session_seq: 42,
            last_event_hash: "0".repeat(64),
            pinned_tool_schemas: Default::default(),
            source_node_id: "source".to_owned(),
            target_node_id: Some("destination".to_owned()),
            issued_at: now,
            expires_at: now + Duration::seconds(30),
            signature_hex: String::new(),
        };
        token.sign(&key)?;
        let verifier = HandoffVerifier::new(
            "destination".to_owned(),
            HashMap::from([("source".to_owned(), key.verifying_key())]),
            &lock_path,
            dir.path().join("nonces.json"),
        )?;
        let mut tampered = token.clone();
        tampered.agent_id = "other".to_owned();
        assert!(matches!(
            verifier.verify_at(&tampered, now),
            Err(DeadboltError::InvalidSessionToken(_))
        ));
        let legacy_json = serde_json::to_value(&token)?;
        assert!(legacy_json.get("pinned_tool_schemas").is_none());
        let legacy: SessionHandoffToken = serde_json::from_value(legacy_json)?;
        assert!(legacy.pinned_tool_schemas.is_empty());
        let mut malformed_pin = token.clone();
        malformed_pin
            .pinned_tool_schemas
            .insert("tool".to_owned(), "not-a-digest".to_owned());
        malformed_pin.sign(&key)?;
        assert!(matches!(
            verifier.verify_at(&malformed_pin, now),
            Err(DeadboltError::InvalidSessionToken(_))
        ));
        assert!(matches!(
            verifier.verify_at(&token, now + Duration::seconds(31)),
            Err(DeadboltError::InvalidSessionToken(_))
        ));
        let mut wrong_target = token.clone();
        wrong_target.target_node_id = Some("other".to_owned());
        wrong_target.sign(&key)?;
        assert!(matches!(
            verifier.verify_at(&wrong_target, now),
            Err(DeadboltError::InvalidSessionToken(_))
        ));
        let mut long_lived = token.clone();
        long_lived.expires_at = now + Duration::seconds(31);
        long_lived.sign(&key)?;
        assert!(matches!(
            verifier.verify_at(&long_lived, now),
            Err(DeadboltError::InvalidSessionToken(_))
        ));
        verifier.verify_and_consume(&token)?;
        assert!(matches!(
            verifier.verify_at(&token, now),
            Err(DeadboltError::HandoffReplayDetected(_))
        ));
        let restarted = HandoffVerifier::new(
            "destination".to_owned(),
            HashMap::from([("source".to_owned(), key.verifying_key())]),
            &lock_path,
            dir.path().join("nonces.json"),
        )?;
        assert!(matches!(
            restarted.verify_at(&token, now),
            Err(DeadboltError::HandoffReplayDetected(_))
        ));
        Ok(())
    }
}
