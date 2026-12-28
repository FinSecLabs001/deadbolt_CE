use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::{Path, PathBuf},
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::{
    fs::OpenOptions,
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    sync::Mutex,
};
use uuid::Uuid;

use crate::error::DeadboltError;

const INITIAL_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const AUDIT_SCHEMA_VERSION: &str = "0.1.0";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AuditEntry {
    pub timestamp: DateTime<Utc>,
    pub request_id: Uuid,
    pub actor: String,
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    pub action: String,
    pub resource: String,
    pub decision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_context_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_signal_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_signal_key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_signal_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_target_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_target_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_lockfile_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_lockfile_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_resolution_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_executable: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_arg_count: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_telemetry"
    )]
    pub shadow_telemetry: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_seq_num: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_prev_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_session_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_redactions_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redacted_categories: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub injection_markers_stripped: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sanitized_tools_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantined_tools: Option<Vec<serde_json::Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_call_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_mutation_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cumulative_session_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cooldown_active: Option<bool>,
}

impl AuditEntry {
    /// Remove the caller credential if it is echoed into an audit field by policy or input.
    pub fn redact_caller_auth(&mut self, header: Option<&str>) {
        let Some(header) = header.filter(|value| !value.is_empty()) else {
            return;
        };
        let token = header
            .split_once(' ')
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
            .map(|(_, token)| token.trim_start_matches(' '))
            .filter(|token| !token.is_empty());
        let redact = |value: &mut String| {
            *value = value.replace(header, "[REDACTED]");
            if let Some(token) = token {
                *value = value.replace(token, "[REDACTED]");
            }
        };
        for value in [
            &mut self.actor,
            &mut self.protocol,
            &mut self.action,
            &mut self.resource,
            &mut self.decision,
        ] {
            redact(value);
        }
        for value in [
            &mut self.tool_name,
            &mut self.rule_id,
            &mut self.schema_version,
            &mut self.reason,
            &mut self.raw_context_hash,
            &mut self.risk_signal_status,
            &mut self.risk_signal_key_id,
            &mut self.risk_signal_digest,
            &mut self.child_target_path,
            &mut self.child_target_sha256,
            &mut self.child_lockfile_path,
            &mut self.child_lockfile_sha256,
            &mut self.child_resolution_status,
            &mut self.child_executable,
            &mut self.node_id,
            &mut self.node_prev_hash,
            &mut self.agent_id,
            &mut self.prev_session_hash,
        ]
        .into_iter()
        .flatten()
        {
            redact(value);
        }
        fn redact_json(value: &mut serde_json::Value, redact: &impl Fn(&mut String)) {
            match value {
                serde_json::Value::String(value) => redact(value),
                serde_json::Value::Array(values) => {
                    for value in values {
                        redact_json(value, redact);
                    }
                }
                serde_json::Value::Object(values) => {
                    for (mut key, mut value) in std::mem::take(values) {
                        redact(&mut key);
                        redact_json(&mut value, redact);
                        values.insert(key, value);
                    }
                }
                _ => {}
            }
        }
        if let Some(value) = &mut self.shadow_telemetry {
            redact_json(value, &redact);
        }
        if let Some(values) = &mut self.quarantined_tools {
            for value in values {
                redact_json(value, &redact);
            }
        }
        if let Some(values) = &mut self.redacted_categories {
            for value in values {
                redact(value);
            }
        }
    }
}

fn deserialize_telemetry<'de, D>(deserializer: D) -> Result<Option<serde_json::Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    serde_json::Value::deserialize(deserializer).map(Some)
}

#[async_trait]
pub trait AuditSink: Send + Sync {
    async fn record(&self, entry: AuditEntry) -> Result<(), DeadboltError>;

    async fn record_lineage(&self, _entry: AuditEntry) -> Result<String, DeadboltError> {
        Err(DeadboltError::AuditChainIntegrity(
            "audit sink does not support session lineage".to_owned(),
        ))
    }

    async fn record_lineage_entry(
        &self,
        _entry: AuditEntry,
    ) -> Result<(String, AuditEntry), DeadboltError> {
        Err(DeadboltError::AuditChainIntegrity(
            "audit sink cannot return persisted lineage entries".to_owned(),
        ))
    }
}

pub struct JsonlHashChainSink {
    path: PathBuf,
    state: Mutex<SinkState>,
}

struct SinkState {
    file: tokio::fs::File,
    next_sequence: u64,
    previous_hash: String,
    failed: Option<String>,
    session_tails: HashMap<Uuid, SessionTail>,
    node_id: Option<String>,
}

struct SessionTail {
    sequence: u64,
    hash: String,
    agent_id: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AuditLogLine {
    sequence: u64,
    timestamp: DateTime<Utc>,
    request_id: Uuid,
    actor: String,
    protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tool_name: Option<String>,
    action: String,
    resource: String,
    decision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    schema_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    raw_context_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    risk_signal_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    risk_signal_key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    risk_signal_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    child_target_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    child_target_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    child_lockfile_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    child_lockfile_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    child_resolution_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    child_executable: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    child_arg_count: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_telemetry"
    )]
    shadow_telemetry: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    node_seq_num: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    node_prev_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prev_session_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    response_redactions_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    redacted_categories: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    injection_markers_stripped: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sanitized_tools_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    quarantined_tools: Option<Vec<serde_json::Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    window_call_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    window_mutation_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cumulative_session_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cooldown_active: Option<bool>,
    prev_hash: String,
    entry_hash: String,
}

#[derive(Serialize)]
struct HashMaterial<'a> {
    sequence: u64,
    timestamp: &'a DateTime<Utc>,
    request_id: Uuid,
    actor: &'a str,
    protocol: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool_name: Option<&'a str>,
    action: &'a str,
    resource: &'a str,
    decision: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    schema_version: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    raw_context_hash: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    risk_signal_status: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    risk_signal_key_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    risk_signal_digest: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    child_target_path: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    child_target_sha256: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    child_lockfile_path: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    child_lockfile_sha256: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    child_resolution_status: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    child_executable: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    child_arg_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    shadow_telemetry: Option<&'a serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    node_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    node_seq_num: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    node_prev_hash: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    prev_session_hash: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_redactions_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    redacted_categories: Option<&'a [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    injection_markers_stripped: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sanitized_tools_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quarantined_tools: Option<&'a [serde_json::Value]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    window_call_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    window_mutation_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cumulative_session_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cooldown_active: Option<bool>,
    prev_hash: &'a str,
}

#[derive(Clone, Debug)]
struct ChainTail {
    sequence: u64,
    entry_hash: String,
}

impl JsonlHashChainSink {
    pub async fn open(path: impl AsRef<Path>) -> Result<Self, DeadboltError> {
        let path = path.as_ref().to_path_buf();
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .read(true)
            .open(&path)
            .await
            .map_err(|error| {
                DeadboltError::AuditChainIntegrity(format!(
                    "could not open audit log {}: {error}",
                    path.display()
                ))
            })?;

        let log = validate_audit_log(&path, true).await?;
        let mut session_tails = HashMap::new();
        for line in log.lines {
            if let (Some(id), Some(sequence), Some(agent_id)) =
                (line.session_id, line.session_seq, line.agent_id)
            {
                if session_tails
                    .get(&id)
                    .is_some_and(|tail: &SessionTail| sequence <= tail.sequence)
                {
                    return Err(DeadboltError::AuditChainIntegrity(
                        "session sequence is not increasing in local audit log".to_owned(),
                    ));
                }
                session_tails.insert(
                    id,
                    SessionTail {
                        sequence,
                        hash: line.entry_hash,
                        agent_id,
                    },
                );
            }
        }
        let tail = log.tail;
        let (next_sequence, previous_hash) = match tail {
            Some(tail) => {
                let next_sequence = tail.sequence.checked_add(1).ok_or_else(|| {
                    DeadboltError::AuditChainIntegrity(
                        "audit sequence number cannot be advanced".to_owned(),
                    )
                })?;
                (next_sequence, tail.entry_hash)
            }
            None => (0, INITIAL_HASH.to_owned()),
        };

        Ok(Self {
            path,
            state: Mutex::new(SinkState {
                file,
                next_sequence,
                previous_hash,
                failed: None,
                session_tails,
                node_id: log.node_id,
            }),
        })
    }

    pub async fn record_hashed(&self, entry: AuditEntry) -> Result<String, DeadboltError> {
        self.append(entry, false).await.map(|(hash, _)| hash)
    }
}

#[async_trait]
impl AuditSink for JsonlHashChainSink {
    async fn record(&self, entry: AuditEntry) -> Result<(), DeadboltError> {
        self.append(entry, false).await.map(|_| ())
    }

    async fn record_lineage(&self, entry: AuditEntry) -> Result<String, DeadboltError> {
        self.append(entry, true).await.map(|(hash, _)| hash)
    }

    async fn record_lineage_entry(
        &self,
        entry: AuditEntry,
    ) -> Result<(String, AuditEntry), DeadboltError> {
        self.append(entry, true).await
    }
}

impl JsonlHashChainSink {
    async fn append(
        &self,
        mut entry: AuditEntry,
        enforce_lineage: bool,
    ) -> Result<(String, AuditEntry), DeadboltError> {
        let mut state = self.state.lock().await;
        if let Some(reason) = state.failed.as_ref() {
            return Err(DeadboltError::AuditChainIntegrity(format!(
                "audit sink for {} is unavailable after a write failure: {reason}",
                self.path.display()
            )));
        }
        validate_schema_version(entry.schema_version.as_deref()).map_err(|version| {
            DeadboltError::AuditChainIntegrity(format!(
                "unsupported audit schema version: {version}"
            ))
        })?;

        let next_sequence = state.next_sequence.checked_add(1).ok_or_else(|| {
            DeadboltError::AuditChainIntegrity(
                "audit sequence number cannot be advanced".to_owned(),
            )
        })?;

        if enforce_lineage {
            let node = entry
                .node_id
                .as_ref()
                .filter(|node| !node.trim().is_empty())
                .ok_or_else(|| DeadboltError::AuditChainIntegrity("missing node ID".to_owned()))?;
            if state
                .node_id
                .as_ref()
                .is_some_and(|existing| existing != node)
            {
                return Err(DeadboltError::AuditChainIntegrity(
                    "node ID differs from audit log".to_owned(),
                ));
            }
            let session_id = entry.session_id.ok_or_else(|| {
                DeadboltError::AuditChainIntegrity("missing session ID".to_owned())
            })?;
            let sequence = entry.session_seq.ok_or_else(|| {
                DeadboltError::AuditChainIntegrity("missing session sequence".to_owned())
            })?;
            let previous = entry.prev_session_hash.as_deref().ok_or_else(|| {
                DeadboltError::AuditChainIntegrity("missing session hash".to_owned())
            })?;
            let agent = entry
                .agent_id
                .as_deref()
                .ok_or_else(|| DeadboltError::AuditChainIntegrity("missing agent ID".to_owned()))?;
            match state.session_tails.get(&session_id) {
                Some(tail) => {
                    if tail.agent_id != agent
                        || sequence <= tail.sequence
                        || (entry.action != "SESSION_MIGRATED"
                            && (tail.sequence.checked_add(1) != Some(sequence)
                                || previous != tail.hash))
                    {
                        return Err(DeadboltError::AuditChainIntegrity(
                            "session continuation conflicts with local history".to_owned(),
                        ));
                    }
                }
                None if entry.action == "SESSION_MIGRATED" && sequence > 1 => {}
                None if sequence == 1 && previous == INITIAL_HASH => {}
                None => {
                    return Err(DeadboltError::AuditChainIntegrity(
                        "session has no local predecessor".to_owned(),
                    ));
                }
            }
            entry.node_seq_num = Some(state.next_sequence);
            entry.node_prev_hash = Some(state.previous_hash.clone());
        }

        let persisted_entry = entry.clone();
        let mut line = AuditLogLine {
            sequence: state.next_sequence,
            timestamp: entry.timestamp,
            request_id: entry.request_id,
            actor: entry.actor,
            protocol: entry.protocol,
            tool_name: entry.tool_name,
            action: entry.action,
            resource: entry.resource,
            decision: entry.decision,
            rule_id: entry.rule_id,
            schema_version: entry.schema_version,
            reason: entry.reason,
            raw_context_hash: entry.raw_context_hash,
            risk_signal_status: entry.risk_signal_status,
            risk_signal_key_id: entry.risk_signal_key_id,
            risk_signal_digest: entry.risk_signal_digest,
            child_target_path: entry.child_target_path,
            child_target_sha256: entry.child_target_sha256,
            child_lockfile_path: entry.child_lockfile_path,
            child_lockfile_sha256: entry.child_lockfile_sha256,
            child_resolution_status: entry.child_resolution_status,
            child_executable: entry.child_executable,
            child_arg_count: entry.child_arg_count,
            shadow_telemetry: entry.shadow_telemetry,
            node_id: entry.node_id,
            node_seq_num: entry.node_seq_num,
            node_prev_hash: entry.node_prev_hash,
            agent_id: entry.agent_id,
            session_id: entry.session_id,
            session_seq: entry.session_seq,
            prev_session_hash: entry.prev_session_hash,
            pid: entry.pid,
            response_redactions_count: entry.response_redactions_count,
            redacted_categories: entry.redacted_categories,
            injection_markers_stripped: entry.injection_markers_stripped,
            sanitized_tools_count: entry.sanitized_tools_count,
            quarantined_tools: entry.quarantined_tools,
            window_call_count: entry.window_call_count,
            window_mutation_count: entry.window_mutation_count,
            cumulative_session_bytes: entry.cumulative_session_bytes,
            cooldown_active: entry.cooldown_active,
            prev_hash: state.previous_hash.clone(),
            entry_hash: String::new(),
        };
        validate_lineage_fields(&line).map_err(|error| {
            DeadboltError::AuditChainIntegrity(format!("invalid audit lineage: {error}"))
        })?;
        line.entry_hash = calculate_hash(&line)?;

        let mut jsonl = serde_json::to_vec(&line).map_err(|error| {
            DeadboltError::AuditChainIntegrity(format!(
                "could not serialize audit entry {}: {error}",
                line.sequence
            ))
        })?;
        jsonl.push(b'\n');

        if let Err(error) = state.file.write_all(&jsonl).await {
            let reason = format!("write failed for entry {}: {error}", line.sequence);
            state.failed = Some(reason.clone());
            return Err(DeadboltError::AuditChainIntegrity(reason));
        }
        if let Err(error) = state.file.flush().await {
            let reason = format!("flush failed for entry {}: {error}", line.sequence);
            state.failed = Some(reason.clone());
            return Err(DeadboltError::AuditChainIntegrity(reason));
        }

        state.next_sequence = next_sequence;
        state.previous_hash = line.entry_hash.clone();
        if let (Some(session_id), Some(sequence), Some(agent_id)) =
            (line.session_id, line.session_seq, line.agent_id)
        {
            state.session_tails.insert(
                session_id,
                SessionTail {
                    sequence,
                    hash: line.entry_hash.clone(),
                    agent_id,
                },
            );
        }
        if let Some(node) = line.node_id {
            state.node_id = Some(node);
        }
        Ok((line.entry_hash, persisted_entry))
    }
}

pub async fn verify_audit_log(path: impl AsRef<Path>) -> Result<(), DeadboltError> {
    validate_audit_log(path.as_ref(), false).await.map(|_| ())
}

pub fn sanitize_policy_reason(reason: &str) -> String {
    const SAFE_REASONS: [&str; 5] = [
        "allow rule is undefined for this input",
        "policy evaluation returned false",
        "allow rule did not evaluate to a boolean",
        "allow query produced more than one expression",
        "allow query produced more than one value",
    ];

    if SAFE_REASONS.contains(&reason) {
        return reason.to_owned();
    }
    if reason.starts_with("policy could not be loaded: ") {
        return "policy could not be loaded".to_owned();
    }
    if reason.starts_with("policy evaluation failed: ") {
        return "policy evaluation failed".to_owned();
    }
    "policy denied (reason redacted)".to_owned()
}

#[cfg(test)]
mod reason_tests {
    use super::sanitize_policy_reason;

    #[test]
    fn redacts_unrecognized_and_dynamic_reason_details() {
        assert_eq!(
            sanitize_policy_reason("policy evaluation returned false"),
            "policy evaluation returned false"
        );
        assert_eq!(
            sanitize_policy_reason("policy evaluation failed: token=credential"),
            "policy evaluation failed"
        );
        assert_eq!(
            sanitize_policy_reason("credential value was secret"),
            "policy denied (reason redacted)"
        );
    }
}

struct ValidatedLog {
    tail: Option<ChainTail>,
    lines: Vec<AuditLogLine>,
    node_id: Option<String>,
}

pub async fn verify_audit_logs(paths: &[PathBuf]) -> Result<(), DeadboltError> {
    if paths.is_empty() {
        return Err(DeadboltError::AuditChainIntegrity(
            "at least one audit log is required".to_owned(),
        ));
    }
    let mut nodes = HashSet::new();
    let mut sessions: HashMap<Uuid, BTreeMap<u64, AuditLogLine>> = HashMap::new();
    for path in paths {
        let log = validate_audit_log(path, true).await.map_err(|error| {
            DeadboltError::AuditChainIntegrity(format!("{}: {error}", path.display()))
        })?;
        if let Some(node) = log.node_id
            && !nodes.insert(node)
        {
            return Err(DeadboltError::AuditChainIntegrity(
                "duplicate node ID across audit logs".to_owned(),
            ));
        }
        for line in log.lines {
            if let (Some(session_id), Some(sequence)) = (line.session_id, line.session_seq)
                && sessions
                    .entry(session_id)
                    .or_default()
                    .insert(sequence, line)
                    .is_some()
            {
                return Err(DeadboltError::AuditChainIntegrity(format!(
                    "duplicate session sequence {sequence} for {session_id}"
                )));
            }
        }
    }
    for (session_id, events) in sessions {
        let first = events.keys().next().copied().ok_or_else(|| {
            DeadboltError::AuditChainIntegrity("empty session timeline".to_owned())
        })?;
        if first > 1 {
            return Err(DeadboltError::AuditChainIntegrity(format!(
                "session {session_id} is missing its first step"
            )));
        }
        let mut expected = first;
        let mut previous_hash = INITIAL_HASH;
        let mut agent: Option<&str> = None;
        let mut previous_node: Option<&str> = None;
        for (sequence, line) in &events {
            if *sequence != expected || line.prev_session_hash.as_deref() != Some(previous_hash) {
                return Err(DeadboltError::AuditChainIntegrity(format!(
                    "session {session_id} has a missing or invalid step at sequence {expected}"
                )));
            }
            let current_agent = line.agent_id.as_deref();
            if agent.is_some() && agent != current_agent {
                return Err(DeadboltError::AuditChainIntegrity(format!(
                    "session {session_id} changed agent ID"
                )));
            }
            if previous_node.is_some()
                && previous_node != line.node_id.as_deref()
                && line.action != "SESSION_MIGRATED"
            {
                return Err(DeadboltError::AuditChainIntegrity(format!(
                    "session {session_id} changed node without migration"
                )));
            }
            agent = current_agent;
            previous_node = line.node_id.as_deref();
            previous_hash = &line.entry_hash;
            expected = expected.checked_add(1).ok_or_else(|| {
                DeadboltError::AuditChainIntegrity("session sequence overflow".to_owned())
            })?;
        }
    }
    Ok(())
}

async fn validate_audit_log(
    path: &Path,
    collect_sessions: bool,
) -> Result<ValidatedLog, DeadboltError> {
    let file = tokio::fs::File::open(path).await.map_err(|error| {
        DeadboltError::AuditChainIntegrity(format!(
            "could not read audit log {}: {error}",
            path.display()
        ))
    })?;
    let mut reader = BufReader::new(file);
    let mut buffer = Vec::new();
    let mut line_number = 0_u64;
    let mut expected_sequence = 0_u64;
    let mut expected_previous_hash = INITIAL_HASH.to_owned();
    let mut tail = None;
    let mut lines = Vec::new();
    let mut node_id: Option<String> = None;

    loop {
        buffer.clear();
        let bytes_read = reader
            .read_until(b'\n', &mut buffer)
            .await
            .map_err(|error| {
                DeadboltError::AuditChainIntegrity(format!(
                    "could not read audit log at line {}: {error}",
                    line_number.saturating_add(1)
                ))
            })?;
        if bytes_read == 0 {
            break;
        }
        line_number = line_number.saturating_add(1);

        if buffer.last() != Some(&b'\n') {
            return Err(line_error(
                line_number,
                "truncated JSONL entry (missing newline)",
            ));
        }
        buffer.pop();
        if buffer.is_empty() {
            return Err(line_error(line_number, "empty JSONL entry"));
        }

        let line: AuditLogLine = serde_json::from_slice(&buffer)
            .map_err(|error| line_error(line_number, format!("invalid JSON entry: {error}")))?;
        validate_schema_version(line.schema_version.as_deref()).map_err(|version| {
            line_error(
                line_number,
                format!("unsupported schema version: {version}"),
            )
        })?;
        if line.sequence != expected_sequence {
            return Err(line_error(
                line_number,
                format!(
                    "unexpected sequence {}, expected {expected_sequence}",
                    line.sequence
                ),
            ));
        }
        if line.prev_hash != expected_previous_hash {
            return Err(line_error(
                line_number,
                "previous hash does not match the chain",
            ));
        }
        validate_lineage_fields(&line).map_err(|error| line_error(line_number, error))?;
        if let Some(current_node) = &line.node_id {
            if node_id.as_ref().is_some_and(|node| node != current_node) {
                return Err(line_error(line_number, "node ID changed within audit log"));
            }
            node_id = Some(current_node.clone());
        }

        let computed_hash = calculate_hash(&line)
            .map_err(|error| line_error(line_number, format!("could not hash entry: {error}")))?;
        if line.entry_hash != computed_hash {
            return Err(line_error(
                line_number,
                "entry hash does not match its contents",
            ));
        }

        expected_sequence = expected_sequence
            .checked_add(1)
            .ok_or_else(|| line_error(line_number, "sequence number overflow"))?;
        expected_previous_hash.clone_from(&line.entry_hash);
        tail = Some(ChainTail {
            sequence: line.sequence,
            entry_hash: line.entry_hash.clone(),
        });
        if collect_sessions && line.session_id.is_some() {
            lines.push(line);
        }
    }

    Ok(ValidatedLog {
        tail,
        lines,
        node_id,
    })
}

fn validate_schema_version(version: Option<&str>) -> Result<(), &str> {
    match version {
        None | Some(AUDIT_SCHEMA_VERSION) => Ok(()),
        Some(version) => Err(version),
    }
}

fn validate_lineage_fields(line: &AuditLogLine) -> Result<(), &'static str> {
    let node_count = [
        line.node_id.is_some(),
        line.node_seq_num.is_some(),
        line.node_prev_hash.is_some(),
    ]
    .iter()
    .filter(|present| **present)
    .count();
    if node_count != 0 && node_count != 3 {
        return Err("incomplete node lineage");
    }
    if node_count == 3
        && (line.node_seq_num != Some(line.sequence)
            || line.node_prev_hash.as_deref() != Some(&line.prev_hash)
            || line
                .node_id
                .as_ref()
                .is_some_and(|node| node.trim().is_empty()))
    {
        return Err("node lineage does not match local chain");
    }
    let session_count = [
        line.agent_id.is_some(),
        line.session_id.is_some(),
        line.session_seq.is_some(),
        line.prev_session_hash.is_some(),
    ]
    .iter()
    .filter(|present| **present)
    .count();
    if session_count != 0 && (session_count != 4 || node_count != 3) {
        return Err("incomplete session lineage");
    }
    if session_count == 0 && line.pid.is_some() {
        return Err("PID without session lineage");
    }
    if line
        .agent_id
        .as_ref()
        .is_some_and(|agent| agent.trim().is_empty())
    {
        return Err("empty agent ID");
    }
    Ok(())
}

fn calculate_hash(line: &AuditLogLine) -> Result<String, DeadboltError> {
    let material = HashMaterial {
        sequence: line.sequence,
        timestamp: &line.timestamp,
        request_id: line.request_id,
        actor: &line.actor,
        protocol: &line.protocol,
        tool_name: line.tool_name.as_deref(),
        action: &line.action,
        resource: &line.resource,
        decision: &line.decision,
        rule_id: line.rule_id.as_deref(),
        schema_version: line.schema_version.as_deref(),
        reason: line.reason.as_deref(),
        raw_context_hash: line.raw_context_hash.as_deref(),
        risk_signal_status: line.risk_signal_status.as_deref(),
        risk_signal_key_id: line.risk_signal_key_id.as_deref(),
        risk_signal_digest: line.risk_signal_digest.as_deref(),
        child_target_path: line.child_target_path.as_deref(),
        child_target_sha256: line.child_target_sha256.as_deref(),
        child_lockfile_path: line.child_lockfile_path.as_deref(),
        child_lockfile_sha256: line.child_lockfile_sha256.as_deref(),
        child_resolution_status: line.child_resolution_status.as_deref(),
        child_executable: line.child_executable.as_deref(),
        child_arg_count: line.child_arg_count,
        shadow_telemetry: line.shadow_telemetry.as_ref(),
        node_id: line.node_id.as_deref(),
        node_seq_num: line.node_seq_num,
        node_prev_hash: line.node_prev_hash.as_deref(),
        agent_id: line.agent_id.as_deref(),
        session_id: line.session_id,
        session_seq: line.session_seq,
        prev_session_hash: line.prev_session_hash.as_deref(),
        pid: line.pid,
        response_redactions_count: line.response_redactions_count,
        redacted_categories: line.redacted_categories.as_deref(),
        injection_markers_stripped: line.injection_markers_stripped,
        sanitized_tools_count: line.sanitized_tools_count,
        quarantined_tools: line.quarantined_tools.as_deref(),
        window_call_count: line.window_call_count,
        window_mutation_count: line.window_mutation_count,
        cumulative_session_bytes: line.cumulative_session_bytes,
        cooldown_active: line.cooldown_active,
        prev_hash: &line.prev_hash,
    };
    let canonical_json = serde_json::to_vec(&material).map_err(|error| {
        DeadboltError::AuditChainIntegrity(format!(
            "could not serialize canonical audit entry: {error}"
        ))
    })?;
    Ok(hex::encode(Sha256::digest(canonical_json)))
}

fn line_error(line_number: u64, message: impl std::fmt::Display) -> DeadboltError {
    DeadboltError::AuditChainIntegrity(format!("line {line_number}: {message}"))
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use tempfile::tempdir;
    use uuid::Uuid;

    use super::{
        AUDIT_SCHEMA_VERSION, AuditEntry, AuditSink, INITIAL_HASH, JsonlHashChainSink,
        verify_audit_log, verify_audit_logs,
    };
    use crate::error::DeadboltError;

    fn entry(actor: &str) -> AuditEntry {
        AuditEntry {
            timestamp: Utc::now(),
            request_id: Uuid::new_v4(),
            actor: actor.to_owned(),
            protocol: "test".to_owned(),
            tool_name: None,
            action: "read".to_owned(),
            resource: "data/file".to_owned(),
            decision: "allow".to_owned(),
            rule_id: None,
            schema_version: Some(AUDIT_SCHEMA_VERSION.to_owned()),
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

    #[tokio::test]
    async fn caller_credential_is_redacted_before_jsonl_persistence()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempdir()?;
        let path = directory.path().join("audit.jsonl");
        let sink = JsonlHashChainSink::open(&path).await?;
        let mut event = entry("test");
        event.rule_id = Some("caller-token".to_owned());
        event.reason = Some("Bearer caller-token".to_owned());
        event.shadow_telemetry = Some(serde_json::json!({"caller-token": "caller-token"}));
        event.redact_caller_auth(Some("Bearer   caller-token"));
        sink.record(event).await?;
        let contents = tokio::fs::read_to_string(&path).await?;
        assert!(!contents.contains("caller-token"));
        assert!(!contents.contains("caller_auth_header"));
        verify_audit_log(path).await?;
        Ok(())
    }

    fn lineage_entry(node: &str, session_id: Uuid, seq: u64, previous: &str) -> AuditEntry {
        let mut event = entry("agent");
        event.node_id = Some(node.to_owned());
        event.node_seq_num = Some(0);
        event.node_prev_hash = Some(INITIAL_HASH.to_owned());
        event.agent_id = Some("agent".to_owned());
        event.session_id = Some(session_id);
        event.session_seq = Some(seq);
        event.prev_session_hash = Some(previous.to_owned());
        event
    }

    #[tokio::test]
    async fn stitches_node_chains_and_rejects_missing_or_tampered_steps()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempdir()?;
        let first = directory.path().join("first.jsonl");
        let second = directory.path().join("second.jsonl");
        let session = Uuid::now_v7();
        let source = JsonlHashChainSink::open(&first).await?;
        let last_hash = source
            .record_hashed(lineage_entry("node-a", session, 0, INITIAL_HASH))
            .await?;
        let destination = JsonlHashChainSink::open(&second).await?;
        let mut migrated = lineage_entry("node-b", session, 1, &last_hash);
        migrated.action = "SESSION_MIGRATED".to_owned();
        destination.record_hashed(migrated).await?;
        drop(source);
        drop(destination);
        verify_audit_logs(&[second.clone(), first.clone()]).await?;
        assert!(
            verify_audit_logs(std::slice::from_ref(&second))
                .await
                .is_err()
        );
        let contents = tokio::fs::read_to_string(&second).await?;
        tokio::fs::write(
            &second,
            contents.replace("SESSION_MIGRATED", "SESSION_TAMPERED"),
        )
        .await?;
        assert!(verify_audit_logs(&[first, second]).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn appends_reopens_verifies_and_detects_tampering()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempdir()?;
        let path = directory.path().join("audit.jsonl");

        {
            let sink = JsonlHashChainSink::open(&path).await?;
            sink.record(entry("actor-first")).await?;
            sink.record(entry("actor-middle")).await?;
        }
        {
            let sink = JsonlHashChainSink::open(&path).await?;
            sink.record(entry("actor-last")).await?;
        }

        verify_audit_log(&path).await?;
        let contents = tokio::fs::read(&path).await?;
        let marker = b"actor-middle";
        let position = contents
            .windows(marker.len())
            .position(|window| window == marker)
            .ok_or("middle audit entry was not written")?;
        let changed_byte = contents
            .get(position)
            .copied()
            .ok_or("tamper position is outside the audit log")?;
        let replacement = if changed_byte == b'X' { b'Y' } else { b'X' };
        let mut tampered = contents;
        let tamper_target = tampered
            .get_mut(position)
            .ok_or("tamper position is outside the audit log")?;
        *tamper_target = replacement;
        tokio::fs::write(&path, tampered).await?;

        let verification = verify_audit_log(&path).await;
        assert!(matches!(
            verification,
            Err(DeadboltError::AuditChainIntegrity(message)) if message.contains("line 2")
        ));
        Ok(())
    }

    #[tokio::test]
    async fn reports_the_line_number_of_a_truncated_entry() -> Result<(), Box<dyn std::error::Error>>
    {
        let directory = tempdir()?;
        let path = directory.path().join("truncated.jsonl");
        tokio::fs::write(&path, br#"{"sequence":0"#).await?;

        let verification = verify_audit_log(&path).await;
        assert!(matches!(
            verification,
            Err(DeadboltError::AuditChainIntegrity(message)) if message.contains("line 1")
        ));
        Ok(())
    }

    #[tokio::test]
    async fn telemetry_is_optional_and_protected_by_the_chain()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempdir()?;
        let path = directory.path().join("telemetry.jsonl");
        let sink = JsonlHashChainSink::open(&path).await?;
        sink.record(entry("legacy")).await?;
        let mut enriched = entry("shadow");
        enriched.shadow_telemetry = Some(serde_json::json!({"bytes": 12}));
        sink.record(enriched).await?;
        let mut null = entry("null");
        null.shadow_telemetry = Some(serde_json::Value::Null);
        sink.record(null).await?;
        drop(sink);
        let contents = tokio::fs::read_to_string(&path).await?;
        let lines: Vec<serde_json::Value> = contents
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<_, _>>()?;
        assert!(lines[0].get("shadow_telemetry").is_none());
        assert_eq!(lines[1]["shadow_telemetry"]["bytes"], 12);
        assert_eq!(
            lines[2].get("shadow_telemetry"),
            Some(&serde_json::Value::Null)
        );
        verify_audit_log(&path).await?;
        let sink = JsonlHashChainSink::open(&path).await?;
        sink.record(entry("after-reopen")).await?;
        drop(sink);
        let contents = tokio::fs::read_to_string(&path).await?;
        tokio::fs::write(&path, contents.replace("\"bytes\":12", "\"bytes\":13")).await?;
        assert!(verify_audit_log(&path).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn legacy_entry_bytes_and_hash_remain_unchanged() -> Result<(), Box<dyn std::error::Error>>
    {
        let directory = tempdir()?;
        let path = directory.path().join("legacy.jsonl");
        let mut legacy = entry("legacy");
        legacy.schema_version = None;
        legacy.timestamp = "2020-01-01T00:00:00Z".parse()?;
        legacy.request_id = Uuid::nil();
        let expected = concat!(
            "{\"sequence\":0,\"timestamp\":\"2020-01-01T00:00:00Z\",",
            "\"request_id\":\"00000000-0000-0000-0000-000000000000\",",
            "\"actor\":\"legacy\",\"protocol\":\"test\",\"action\":\"read\",",
            "\"resource\":\"data/file\",\"decision\":\"allow\",",
            "\"prev_hash\":\"0000000000000000000000000000000000000000000000000000000000000000\",",
            "\"entry_hash\":\"39c2b73dc1518e5c421fc8f6042a0c0013162d51305eeccbf8eb05c1b91e55bf\"}\n",
        );
        let sink = JsonlHashChainSink::open(&path).await?;
        sink.record(legacy).await?;
        drop(sink);
        assert_eq!(tokio::fs::read_to_string(&path).await?, expected);
        let sink = JsonlHashChainSink::open(&path).await?;
        sink.record(entry("new")).await?;
        drop(sink);
        verify_audit_log(&path).await?;
        Ok(())
    }

    #[tokio::test]
    async fn mixed_log_with_and_without_rule_id_verifies() -> Result<(), Box<dyn std::error::Error>>
    {
        let directory = tempdir()?;
        let path = directory.path().join("mixed.jsonl");

        {
            let sink = JsonlHashChainSink::open(&path).await?;
            sink.record(entry("legacy-first")).await?;
            sink.record(entry("legacy-second")).await?;
        }
        {
            let sink = JsonlHashChainSink::open(&path).await?;
            let mut denied = entry("ruled-deny");
            denied.decision = "deny".to_owned();
            denied.rule_id = Some("default_deny".to_owned());
            sink.record(denied).await?;
            let mut allowed = entry("ruled-allow");
            allowed.rule_id = Some("deadbolt.authz.allow".to_owned());
            sink.record(allowed).await?;
        }

        let contents = tokio::fs::read_to_string(&path).await?;
        let lines: Vec<serde_json::Value> = contents
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<_, _>>()?;
        assert_eq!(lines.len(), 4);
        assert!(lines[0].get("rule_id").is_none());
        assert!(lines[1].get("rule_id").is_none());
        assert_eq!(lines[2]["rule_id"], "default_deny");
        assert_eq!(lines[3]["rule_id"], "deadbolt.authz.allow");

        verify_audit_log(&path).await?;
        let sink = JsonlHashChainSink::open(&path).await?;
        sink.record(entry("after-reopen")).await?;
        drop(sink);
        verify_audit_log(&path).await?;
        Ok(())
    }

    #[tokio::test]
    async fn rule_id_is_protected_by_the_chain() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempdir()?;
        let path = directory.path().join("rule-id.jsonl");
        let sink = JsonlHashChainSink::open(&path).await?;
        sink.record(entry("legacy")).await?;
        let mut denied = entry("denied");
        denied.decision = "deny".to_owned();
        denied.rule_id = Some("default_deny".to_owned());
        sink.record(denied).await?;
        drop(sink);
        verify_audit_log(&path).await?;

        let original = tokio::fs::read_to_string(&path).await?;
        let field = "\"rule_id\":\"default_deny\",";
        assert_eq!(original.matches(field).count(), 1);

        // Rewriting the value and stripping the field must both break the chain.
        for tampered in [
            original.replace(field, "\"rule_id\":\"deadbolt.authz.allow\","),
            original.replace(field, ""),
        ] {
            tokio::fs::write(&path, tampered).await?;
            let verification = verify_audit_log(&path).await;
            assert!(matches!(
                verification,
                Err(DeadboltError::AuditChainIntegrity(message))
                    if message.contains("line 2")
                        && message.contains("entry hash does not match")
            ));
        }
        Ok(())
    }

    #[tokio::test]
    async fn version_reason_context_and_rule_id_are_hashed_on_disk()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempdir()?;
        let path = directory.path().join("versioned.jsonl");
        let mut denied = entry("audit-client");
        denied.decision = "deny".to_owned();
        denied.rule_id = Some("default_deny".to_owned());
        denied.reason = Some("policy evaluation returned false".to_owned());
        denied.raw_context_hash = Some("a".repeat(64));
        let expected = denied.clone();
        {
            let sink = JsonlHashChainSink::open(&path).await?;
            sink.record(denied).await?;
        }

        let contents = tokio::fs::read_to_string(&path).await?;
        let record: serde_json::Value = serde_json::from_str(contents.trim())?;
        assert_eq!(
            record["timestamp"]
                .as_str()
                .ok_or("timestamp is not a string")?
                .parse::<chrono::DateTime<Utc>>()?,
            expected.timestamp
        );
        assert_eq!(record["request_id"], expected.request_id.to_string());
        assert_eq!(record["actor"], expected.actor);
        assert_eq!(record["protocol"], expected.protocol);
        assert_eq!(record["tool_name"], serde_json::Value::Null);
        assert_eq!(record["action"], expected.action);
        assert_eq!(record["resource"], expected.resource);
        assert_eq!(record["decision"], expected.decision);
        assert_eq!(record["rule_id"], "default_deny");
        assert_eq!(record["schema_version"], "0.1.0");
        assert_eq!(record["reason"], "policy evaluation returned false");
        assert_eq!(record["raw_context_hash"], "a".repeat(64));
        for field in [
            "node_id",
            "node_seq_num",
            "node_prev_hash",
            "agent_id",
            "session_id",
            "session_seq",
            "prev_session_hash",
            "pid",
        ] {
            assert_eq!(record.get(field), None, "{field} should be absent");
        }
        let verification = verify_audit_logs(std::slice::from_ref(&path)).await;
        assert!(verification.is_ok(), "{verification:?}");

        for (field, value) in [
            ("schema_version", "9.9.9"),
            ("reason", "changed reason"),
            ("raw_context_hash", &"b".repeat(64)),
            ("rule_id", "changed_rule"),
        ] {
            let mut mutated: serde_json::Value = serde_json::from_str(contents.trim())?;
            mutated[field] = serde_json::Value::String(value.to_owned());
            let tampered_path = directory.path().join(format!("tampered-{field}.jsonl"));
            tokio::fs::write(
                &tampered_path,
                format!("{}\n", serde_json::to_string(&mutated)?),
            )
            .await?;
            assert!(
                verify_audit_logs(std::slice::from_ref(&tampered_path))
                    .await
                    .is_err(),
                "tampering with {field} must fail verification"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn legacy_unversioned_and_versioned_records_verify_together()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempdir()?;
        let path = directory.path().join("mixed-schema-versions.jsonl");
        let mut legacy = entry("legacy");
        legacy.schema_version = None;
        {
            let sink = JsonlHashChainSink::open(&path).await?;
            sink.record(legacy).await?;
        }
        {
            let sink = JsonlHashChainSink::open(&path).await?;
            sink.record(entry("versioned")).await?;
        }
        let contents = tokio::fs::read_to_string(&path).await?;
        let records: Vec<serde_json::Value> = contents
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<_, _>>()?;
        assert!(records[0].get("schema_version").is_none());
        assert_eq!(records[1]["schema_version"], "0.1.0");
        let verification = verify_audit_logs(std::slice::from_ref(&path)).await;
        assert!(verification.is_ok(), "{verification:?}");
        Ok(())
    }
}
