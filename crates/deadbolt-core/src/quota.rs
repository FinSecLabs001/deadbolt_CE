use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
};

use chrono::{Datelike, TimeZone, Utc};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::DeadboltError;

pub const MAX_CE_NODES: usize = 5;
pub const MAX_CE_CONCURRENT_AGENTS: usize = 3;
pub const MAX_CE_MONTHLY_TOOL_CALLS: u64 = 25_000;
const MAX_SECONDS: u64 = 2_190 * 3_600;
const HTTP_IDLE_SECONDS: i64 = 60;
const CLOCK_ROLLBACK_SKEW_SECONDS: i64 = 5;
const INITIAL_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuotaMode {
    Community,
    CommercialSoftCap,
}

pub struct QuotaManager {
    path: PathBuf,
    mode: QuotaMode,
    integrity_key: [u8; 32],
    pub active_sessions: AtomicU32,
    pub evaluated_tool_calls: AtomicU64,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct State {
    months: BTreeMap<String, MonthUsage>,
    sessions: BTreeMap<String, Session>,
    #[serde(default)]
    nodes: BTreeSet<String>,
    last_updated: i64,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct MonthUsage {
    total_active_seconds: u64,
    tool_calls: u64,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Session {
    accounted_until: i64,
    expires_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_session_id: Option<Uuid>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StateRecord {
    sequence: u64,
    previous_hash: String,
    state: State,
    hash: String,
}

#[derive(Serialize)]
struct StateRecordMaterial<'a> {
    sequence: u64,
    previous_hash: &'a str,
    state: &'a State,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StateAnchor {
    sequence: u64,
    hash: String,
    mac: String,
}

#[derive(Serialize)]
struct StateAnchorMaterial<'a> {
    sequence: u64,
    hash: &'a str,
}

impl QuotaManager {
    pub fn state_path(&self) -> &Path {
        &self.path
    }

    pub fn open(path: impl AsRef<Path>, mode: QuotaMode) -> Result<Arc<Self>, DeadboltError> {
        let path = path.as_ref().to_path_buf();
        let parent = path
            .parent()
            .ok_or_else(|| state_error("quota file has no parent"))?;
        std::fs::create_dir_all(parent).map_err(state_error)?;
        let key = load_or_create_key(&path)?;
        let mut new_state_file = match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => {
                file.lock().map_err(state_error)?;
                Some(file)
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => None,
            Err(error) => return Err(state_error(error)),
        };
        let manager = Arc::new(Self {
            path,
            mode,
            integrity_key: key,
            active_sessions: AtomicU32::new(0),
            evaluated_tool_calls: AtomicU64::new(0),
        });
        if let Some(file) = new_state_file.as_mut() {
            let state = State {
                last_updated: Utc::now().timestamp(),
                ..State::default()
            };
            let hash = append_state(file, &state, 1, INITIAL_HASH, &manager.integrity_key)?;
            save_anchor(&manager.path, 1, &hash, &manager.integrity_key)?;
        } else {
            manager.transaction(|_, _| Ok(()))?;
        }
        Ok(manager)
    }

    pub fn open_default(mode: QuotaMode) -> Result<Arc<Self>, DeadboltError> {
        #[cfg(windows)]
        let home = std::env::var_os("USERPROFILE");
        #[cfg(not(windows))]
        let home = std::env::var_os("HOME");
        let home = home.ok_or_else(|| state_error("home directory is unavailable"))?;
        let directory = PathBuf::from(home).join(".deadbolt");
        let path = directory.join("ce_usage_state.json");
        if !path.exists() && directory.join("ce_usage.json").exists() {
            return Err(state_error(
                "legacy quota state requires integrity migration; refusing to reset usage",
            ));
        }
        if !path.exists()
            && (directory.join("node_id").exists() || directory.join("node_signing.key").exists())
        {
            return Err(state_error(
                "quota state is missing while local node identity exists",
            ));
        }
        Self::open(path, mode)
    }

    pub fn start_session(self: &Arc<Self>) -> Result<QuotaSession, DeadboltError> {
        let key = format!("mcp:{}", Uuid::new_v4());
        self.transaction(|state, now| {
            self.check_capacity(state)?;
            self.check_hours(state, now)?;
            state.sessions.insert(
                key.clone(),
                Session {
                    accounted_until: now,
                    expires_at: None,
                    pending_session_id: None,
                },
            );
            Ok(())
        })?;
        Ok(QuotaSession {
            manager: Arc::clone(self),
            key: Some(key),
        })
    }

    pub fn record_http_call(&self, key: &str) -> Result<(), DeadboltError> {
        if key.is_empty() || key.len() > 512 {
            return Err(state_error("invalid HTTP session key"));
        }
        let key = format!("http:{key}");
        self.transaction(|state, now| {
            if !state.sessions.contains_key(&key) {
                self.check_capacity(state)?;
            }
            self.check_call(state, now)?;
            let expires_at = now
                .checked_add(HTTP_IDLE_SECONDS)
                .ok_or_else(|| state_error("timestamp overflow"))?;
            state
                .sessions
                .entry(key)
                .and_modify(|session| session.expires_at = Some(expires_at))
                .or_insert(Session {
                    accounted_until: now,
                    expires_at: Some(expires_at),
                    pending_session_id: None,
                });
            increment_calls(state, now)
        })
    }

    pub fn record_tool_call(&self) -> Result<(), DeadboltError> {
        self.transaction(|state, now| {
            self.check_call(state, now)?;
            increment_calls(state, now)
        })
    }

    pub fn record_tool_call_for(
        &self,
        local_node_id: &str,
        observed_node_id: Option<&str>,
    ) -> Result<(), DeadboltError> {
        self.record_tool_calls_for(local_node_id, observed_node_id, 1)
    }

    pub fn record_tool_calls_for(
        &self,
        local_node_id: &str,
        observed_node_id: Option<&str>,
        count: u64,
    ) -> Result<(), DeadboltError> {
        if count == 0 {
            return Err(state_error("tool call count must be positive"));
        }
        self.transaction(|state, now| {
            if self.mode == QuotaMode::Community {
                self.register_nodes(state, local_node_id, observed_node_id)?;
            }
            self.check_call_count(state, now, count)?;
            increment_calls_by(state, now, count)
        })
    }

    pub fn record_agent_activity_for(
        &self,
        local_node_id: &str,
        observed_node_id: Option<&str>,
        agent_id: &str,
    ) -> Result<(), DeadboltError> {
        self.transaction(|state, now| {
            if self.mode == QuotaMode::Community {
                self.register_nodes(state, local_node_id, observed_node_id)?;
                touch_agent(state, now, agent_key(agent_id)?)?;
            }
            Ok(())
        })
    }
    pub fn record_http_session(
        &self,
        fallback: Option<&str>,
        session_id: Uuid,
        verified: bool,
    ) -> Result<(), DeadboltError> {
        self.record_http_session_for(fallback, session_id, verified, None, None, None)
    }

    pub fn record_http_session_for(
        &self,
        fallback: Option<&str>,
        session_id: Uuid,
        verified: bool,
        local_node_id: Option<&str>,
        observed_node_id: Option<&str>,
        agent_id: Option<&str>,
    ) -> Result<(), DeadboltError> {
        if fallback.is_some_and(|key| key.is_empty() || key.len() > 512) {
            return Err(state_error("invalid HTTP session key"));
        }
        let anonymous_key = fallback.map(|key| format!("http:{key}"));
        let verified_key = format!("http:verified:{session_id}");
        self.transaction(|state, now| {
            if let Some(local_node_id) = local_node_id {
                self.register_nodes(state, local_node_id, observed_node_id)?;
            }
            self.check_call(state, now)?;
            let expiry = now
                .checked_add(HTTP_IDLE_SECONDS)
                .ok_or_else(|| state_error("timestamp overflow"))?;
            if verified {
                let pending_key = anonymous_key.as_ref().filter(|key| {
                    state
                        .sessions
                        .get(*key)
                        .is_some_and(|session| session.pending_session_id == Some(session_id))
                });
                if !state.sessions.contains_key(&verified_key) {
                    if let Some(key) = pending_key {
                        let mut session = state
                            .sessions
                            .remove(key)
                            .ok_or_else(|| state_error("pending session disappeared"))?;
                        session.pending_session_id = None;
                        session.expires_at = Some(expiry);
                        state.sessions.insert(verified_key.clone(), session);
                    } else {
                        self.check_capacity(state)?;
                        state.sessions.insert(
                            verified_key.clone(),
                            Session {
                                accounted_until: now,
                                expires_at: Some(expiry),
                                pending_session_id: None,
                            },
                        );
                    }
                }
                state
                    .sessions
                    .get_mut(&verified_key)
                    .ok_or_else(|| state_error("verified session disappeared"))?
                    .expires_at = Some(expiry);
                if self.mode == QuotaMode::Community
                    && let Some(agent_id) = agent_id
                {
                    touch_agent(state, now, agent_key(agent_id)?)?;
                }
            } else {
                let key = anonymous_key
                    .ok_or_else(|| state_error("HTTP peer identity is unavailable"))?;
                if !state.sessions.contains_key(&key) {
                    self.check_capacity(state)?;
                }
                if self.mode == QuotaMode::Community {
                    touch_agent(state, now, key.clone())?;
                }
                state
                    .sessions
                    .entry(key)
                    .and_modify(|session| {
                        session.expires_at = Some(expiry);
                        session.pending_session_id = Some(session_id);
                    })
                    .or_insert(Session {
                        accounted_until: now,
                        expires_at: Some(expiry),
                        pending_session_id: Some(session_id),
                    });
            }
            increment_calls(state, now)
        })
    }

    fn check_capacity(&self, state: &State) -> Result<(), DeadboltError> {
        if self.mode == QuotaMode::Community
            && active_agent_count(state) >= MAX_CE_CONCURRENT_AGENTS
        {
            return Err(DeadboltError::QuotaExceeded(upgrade_message(
                "concurrent active agent limit (3) reached",
            )));
        }
        Ok(())
    }

    fn register_nodes(
        &self,
        state: &mut State,
        local_node_id: &str,
        observed_node_id: Option<&str>,
    ) -> Result<(), DeadboltError> {
        if self.mode != QuotaMode::Community {
            return Ok(());
        }
        if local_node_id.trim().is_empty()
            || observed_node_id.is_some_and(|node_id| node_id.trim().is_empty())
        {
            return Err(state_error("verified node identity is empty"));
        }
        let mut nodes = state.nodes.clone();
        nodes.insert(local_node_id.to_owned());
        if let Some(node_id) = observed_node_id {
            nodes.insert(node_id.to_owned());
        }
        if nodes.len() > MAX_CE_NODES {
            return Err(DeadboltError::QuotaExceeded(upgrade_message(
                "distinct node limit (5) reached",
            )));
        }
        state.nodes = nodes;
        Ok(())
    }

    fn check_call(&self, state: &State, now: i64) -> Result<(), DeadboltError> {
        self.check_call_count(state, now, 1)
    }

    fn check_call_count(&self, state: &State, now: i64, count: u64) -> Result<(), DeadboltError> {
        self.check_hours(state, now)?;
        let current = state
            .months
            .get(&month_key(now)?)
            .map_or(0, |usage| usage.tool_calls);
        if self.mode == QuotaMode::Community
            && current
                .checked_add(count)
                .is_none_or(|total| total > MAX_CE_MONTHLY_TOOL_CALLS)
        {
            return Err(DeadboltError::QuotaExceeded(upgrade_message(
                "monthly tool-call limit (25,000) reached",
            )));
        }
        Ok(())
    }

    fn check_hours(&self, state: &State, now: i64) -> Result<(), DeadboltError> {
        if self.mode == QuotaMode::Community
            && state
                .months
                .get(&month_key(now)?)
                .is_some_and(|usage| usage.total_active_seconds > MAX_SECONDS)
        {
            return Err(DeadboltError::QuotaExceeded(
                "monthly agent-hour limit reached".to_owned(),
            ));
        }
        Ok(())
    }

    fn transaction<T>(
        &self,
        action: impl FnOnce(&mut State, i64) -> Result<T, DeadboltError>,
    ) -> Result<T, DeadboltError> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.path)
            .map_err(state_error)?;
        file.lock().map_err(state_error)?;
        let (mut state, sequence, previous_hash) =
            load_state(&mut file, &self.path, &self.integrity_key)?;
        let wall_now = Utc::now().timestamp();
        if wall_now.saturating_add(CLOCK_ROLLBACK_SKEW_SECONDS) < state.last_updated {
            return Err(state_error(
                "system clock moved backwards beyond allowed skew",
            ));
        }
        let now = wall_now.max(state.last_updated);
        advance(&mut state, now)?;
        let result = action(&mut state, now);
        let hash = append_state(
            &mut file,
            &state,
            sequence,
            &previous_hash,
            &self.integrity_key,
        )?;
        save_anchor(&self.path, sequence, &hash, &self.integrity_key)?;
        self.active_sessions.store(
            u32::try_from(active_agent_count(&state)).map_err(state_error)?,
            Ordering::Release,
        );
        let count = state
            .months
            .get(&month_key(now)?)
            .map_or(0, |month| month.tool_calls);
        self.evaluated_tool_calls.store(count, Ordering::Release);
        result
    }
}

pub struct QuotaSession {
    manager: Arc<QuotaManager>,
    key: Option<String>,
}

impl QuotaSession {
    pub fn finish(mut self) -> Result<(), DeadboltError> {
        self.release()
    }

    fn release(&mut self) -> Result<(), DeadboltError> {
        if let Some(key) = self.key.as_ref() {
            self.manager.transaction(|state, _| {
                if state.sessions.remove(key).is_none() {
                    return Err(state_error("session is missing from quota state"));
                }
                Ok(())
            })?;
            self.key = None;
        }
        Ok(())
    }
}

impl Drop for QuotaSession {
    fn drop(&mut self) {
        if let Err(error) = self.release() {
            tracing::error!(%error, "could not release quota session");
        }
    }
}

fn increment_calls(state: &mut State, now: i64) -> Result<(), DeadboltError> {
    increment_calls_by(state, now, 1)
}

fn increment_calls_by(state: &mut State, now: i64, count: u64) -> Result<(), DeadboltError> {
    let usage = state.months.entry(month_key(now)?).or_default();
    usage.tool_calls = usage
        .tool_calls
        .checked_add(count)
        .ok_or_else(|| state_error("tool call count overflow"))?;
    Ok(())
}

fn agent_key(agent_id: &str) -> Result<String, DeadboltError> {
    if agent_id.trim().is_empty() || agent_id.len() > 512 {
        return Err(state_error("invalid agent identity"));
    }
    Ok(format!("agent:{agent_id}"))
}

fn touch_agent(state: &mut State, now: i64, key: String) -> Result<(), DeadboltError> {
    if !state.sessions.contains_key(&key) && active_agent_count(state) >= MAX_CE_CONCURRENT_AGENTS {
        return Err(DeadboltError::QuotaExceeded(upgrade_message(
            "concurrent active agent limit (3) reached",
        )));
    }
    let expires_at = now
        .checked_add(HTTP_IDLE_SECONDS)
        .ok_or_else(|| state_error("timestamp overflow"))?;
    state
        .sessions
        .entry(key)
        .and_modify(|session| session.expires_at = Some(expires_at))
        .or_insert(Session {
            accounted_until: now,
            expires_at: Some(expires_at),
            pending_session_id: None,
        });
    Ok(())
}

fn active_agent_count(state: &State) -> usize {
    state
        .sessions
        .keys()
        .filter(|key| !key.starts_with("http:verified:"))
        .count()
}

fn upgrade_message(limit: &str) -> String {
    format!("{limit}; upgrade to Deadbolt Pro at https://app.dboltsec.tech")
}

fn advance(state: &mut State, now: i64) -> Result<(), DeadboltError> {
    if now < state.last_updated {
        return Err(state_error("system clock moved backwards"));
    }
    for session in state.sessions.values_mut() {
        if session.accounted_until > now {
            return Err(state_error("session timestamp is in the future"));
        }
        if session
            .expires_at
            .is_some_and(|expiry| expiry < session.accounted_until)
        {
            return Err(state_error("session expiry precedes its accounted time"));
        }
        let end = session.expires_at.map_or(now, |expiry| expiry.min(now));
        let mut from = session.accounted_until;
        while from < end {
            let date = Utc
                .timestamp_opt(from, 0)
                .single()
                .ok_or_else(|| state_error("invalid timestamp"))?;
            let (year, month) = if date.month() == 12 {
                (date.year() + 1, 1)
            } else {
                (date.year(), date.month() + 1)
            };
            let next = Utc
                .with_ymd_and_hms(year, month, 1, 0, 0, 0)
                .single()
                .ok_or_else(|| state_error("invalid month"))?
                .timestamp();
            let until = end.min(next);
            let seconds = u64::try_from(until - from).map_err(state_error)?;
            let usage = state.months.entry(month_key(from)?).or_default();
            usage.total_active_seconds = usage
                .total_active_seconds
                .checked_add(seconds)
                .ok_or_else(|| state_error("agent time overflow"))?;
            from = until;
        }
        session.accounted_until = end;
    }
    state
        .sessions
        .retain(|_, session| session.expires_at.is_none_or(|expiry| now <= expiry));
    state.last_updated = now;
    Ok(())
}

fn month_key(timestamp: i64) -> Result<String, DeadboltError> {
    let date = Utc
        .timestamp_opt(timestamp, 0)
        .single()
        .ok_or_else(|| state_error("invalid timestamp"))?;
    Ok(format!("{:04}-{:02}", date.year(), date.month()))
}

fn state_key_path(path: &Path) -> PathBuf {
    path.with_extension("key")
}

fn state_anchor_path(path: &Path) -> PathBuf {
    path.with_extension("anchor")
}

fn load_or_create_key(path: &Path) -> Result<[u8; 32], DeadboltError> {
    let key_path = state_key_path(path);
    if path.exists() && !key_path.exists() {
        return Err(state_error("state integrity key is missing"));
    }
    if !path.exists() && (key_path.exists() || state_anchor_path(path).exists()) {
        return Err(state_error("state journal is missing"));
    }
    match create_key_file(&key_path) {
        Ok(mut file) => {
            let mut key = [0; 32];
            OsRng
                .try_fill_bytes(&mut key)
                .map_err(|error| state_error(error.to_string()))?;
            file.write_all(&key).map_err(state_error)?;
            file.sync_all().map_err(state_error)?;
            Ok(key)
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let mut bytes = Vec::new();
            File::open(key_path)
                .and_then(|mut file| file.read_to_end(&mut bytes))
                .map_err(state_error)?;
            bytes
                .try_into()
                .map_err(|_| state_error("state integrity key has an invalid length"))
        }
        Err(error) => Err(state_error(error)),
    }
}

#[cfg(unix)]
fn create_key_file(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn create_key_file(path: &Path) -> std::io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

fn load_state(
    file: &mut File,
    path: &Path,
    key: &[u8; 32],
) -> Result<(State, u64, String), DeadboltError> {
    file.seek(SeekFrom::Start(0)).map_err(state_error)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(state_error)?;
    if bytes.is_empty() {
        return Err(state_error("state journal is empty"));
    }
    if bytes.last() != Some(&b'\n') {
        return Err(state_error("state journal has an incomplete final record"));
    }
    let mut expected_sequence = 1;
    let mut previous_hash = INITIAL_HASH.to_owned();
    let mut state = None;
    for line in bytes
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let record: StateRecord = serde_json::from_slice(line).map_err(state_error)?;
        if record.sequence != expected_sequence || record.previous_hash != previous_hash {
            return Err(state_error(
                "state journal sequence or hash link is invalid",
            ));
        }
        let material = StateRecordMaterial {
            sequence: record.sequence,
            previous_hash: &record.previous_hash,
            state: &record.state,
        };
        let expected_hash = state_hmac(key, &serde_json::to_vec(&material).map_err(state_error)?);
        if record.hash != expected_hash {
            return Err(state_error("state journal integrity check failed"));
        }
        previous_hash = record.hash;
        state = Some(record.state);
        expected_sequence = expected_sequence
            .checked_add(1)
            .ok_or_else(|| state_error("state journal sequence overflow"))?;
    }
    let state = state.ok_or_else(|| state_error("state journal has no records"))?;
    verify_anchor(path, expected_sequence - 1, &previous_hash, key)?;
    Ok((state, expected_sequence, previous_hash))
}

fn append_state(
    file: &mut File,
    state: &State,
    sequence: u64,
    previous_hash: &str,
    key: &[u8; 32],
) -> Result<String, DeadboltError> {
    let material = StateRecordMaterial {
        sequence,
        previous_hash,
        state,
    };
    let hash = state_hmac(key, &serde_json::to_vec(&material).map_err(state_error)?);
    let record = StateRecord {
        sequence,
        previous_hash: previous_hash.to_owned(),
        state: state.clone(),
        hash,
    };
    let bytes = serde_json::to_vec(&record).map_err(state_error)?;
    file.seek(SeekFrom::End(0)).map_err(state_error)?;
    file.write_all(&bytes).map_err(state_error)?;
    file.write_all(b"\n").map_err(state_error)?;
    file.sync_data().map_err(state_error)?;
    Ok(record.hash)
}

fn save_anchor(
    state_path: &Path,
    sequence: u64,
    hash: &str,
    key: &[u8; 32],
) -> Result<(), DeadboltError> {
    let material = StateAnchorMaterial { sequence, hash };
    let mac = state_hmac(key, &serde_json::to_vec(&material).map_err(state_error)?);
    let anchor = StateAnchor {
        sequence,
        hash: hash.to_owned(),
        mac,
    };
    let bytes = serde_json::to_vec(&anchor).map_err(state_error)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(state_anchor_path(state_path))
        .map_err(state_error)?;
    file.write_all(&bytes).map_err(state_error)?;
    file.sync_all().map_err(state_error)?;
    Ok(())
}

fn verify_anchor(
    state_path: &Path,
    sequence: u64,
    hash: &str,
    key: &[u8; 32],
) -> Result<(), DeadboltError> {
    let bytes = std::fs::read(state_anchor_path(state_path)).map_err(state_error)?;
    let anchor: StateAnchor = serde_json::from_slice(&bytes).map_err(state_error)?;
    let material = StateAnchorMaterial {
        sequence: anchor.sequence,
        hash: &anchor.hash,
    };
    let expected_mac = state_hmac(key, &serde_json::to_vec(&material).map_err(state_error)?);
    if anchor.sequence != sequence || anchor.hash != hash || anchor.mac != expected_mac {
        return Err(state_error("state journal anchor does not match its tail"));
    }
    Ok(())
}

fn state_hmac(key: &[u8; 32], message: &[u8]) -> String {
    let mut inner_pad = [0x36; 64];
    let mut outer_pad = [0x5c; 64];
    for (index, byte) in key.iter().enumerate() {
        inner_pad[index] ^= byte;
        outer_pad[index] ^= byte;
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(message);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_hash);
    hex::encode(outer.finalize())
}

fn state_error(error: impl std::fmt::Display) -> DeadboltError {
    DeadboltError::QuotaState(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_CE_CONCURRENT_AGENTS, MAX_CE_MONTHLY_TOOL_CALLS, MAX_CE_NODES, MAX_SECONDS,
        QuotaManager, QuotaMode, Session, State, advance, month_key,
    };
    use crate::DeadboltError;
    use chrono::{TimeZone, Utc};

    #[test]
    fn shared_state_enforces_session_and_call_limits() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("usage.json");
        let first = QuotaManager::open(&path, QuotaMode::Community)?;
        let second = QuotaManager::open(&path, QuotaMode::Community)?;
        let a = first.start_session()?;
        let b = second.start_session()?;
        let c = first.start_session()?;
        assert!(matches!(
            second.start_session(),
            Err(DeadboltError::QuotaExceeded(_))
        ));
        a.finish()?;
        let replacement = second.start_session()?;
        first.transaction(|state, now| {
            state.months.entry(month_key(now)?).or_default().tool_calls =
                MAX_CE_MONTHLY_TOOL_CALLS - 1;
            Ok(())
        })?;
        second.record_tool_call()?;
        assert!(matches!(
            first.record_tool_call(),
            Err(DeadboltError::QuotaExceeded(_))
        ));
        let soft = QuotaManager::open(&path, QuotaMode::CommercialSoftCap)?;
        let extra = soft.start_session()?;
        soft.record_tool_call()?;
        extra.finish()?;
        replacement.finish()?;
        b.finish()?;
        c.finish()?;
        let reopened = QuotaManager::open(&path, QuotaMode::Community)?;
        assert!(matches!(
            reopened.record_tool_call(),
            Err(DeadboltError::QuotaExceeded(_))
        ));
        Ok(())
    }

    #[test]
    fn distinct_verified_nodes_stop_at_five() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let manager =
            QuotaManager::open(dir.path().join("ce_usage_state.json"), QuotaMode::Community)?;
        manager.record_tool_call_for("node-local", None)?;
        for node in ["node-a", "node-b", "node-c", "node-d"] {
            manager.record_tool_call_for("node-local", Some(node))?;
        }
        assert!(matches!(
            manager.record_tool_call_for("node-local", Some("node-e")),
            Err(DeadboltError::QuotaExceeded(message))
                if message.contains("5") && message.contains("https://app.dboltsec.tech")
        ));
        let state = manager.transaction(|state, _| Ok(state.nodes.clone()))?;
        assert_eq!(state.len(), MAX_CE_NODES);
        Ok(())
    }

    #[test]
    fn concurrent_active_agents_stop_at_three() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let manager = QuotaManager::open(dir.path().join("usage"), QuotaMode::Community)?;
        for index in 1..=MAX_CE_CONCURRENT_AGENTS {
            manager.record_agent_activity_for("node-local", None, &format!("agent-{index}"))?;
        }
        assert!(matches!(
            manager.record_agent_activity_for("node-local", None, "agent-4"),
            Err(DeadboltError::QuotaExceeded(message))
                if message.contains("3") && message.contains("https://app.dboltsec.tech")
        ));
        assert!(
            manager
                .record_agent_activity_for("node-local", None, "agent-3")
                .is_ok()
        );
        Ok(())
    }

    #[test]
    fn monthly_limit_allows_25000_and_denies_25001() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let manager = QuotaManager::open(dir.path().join("usage"), QuotaMode::Community)?;
        manager.record_tool_calls_for("node-local", None, MAX_CE_MONTHLY_TOOL_CALLS - 1)?;
        manager.record_tool_call_for("node-local", None)?;
        assert_eq!(
            manager
                .evaluated_tool_calls
                .load(std::sync::atomic::Ordering::Acquire),
            25_000
        );
        assert!(matches!(
            manager.record_tool_call_for("node-local", None),
            Err(DeadboltError::QuotaExceeded(message))
                if message.contains("25,000") && message.contains("https://app.dboltsec.tech")
        ));
        Ok(())
    }

    #[test]
    fn detects_clock_rollback_and_authenticated_state_tampering()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("ce_usage_state.json");
        let manager = QuotaManager::open(&path, QuotaMode::Community)?;
        manager.transaction(|state, now| {
            state.last_updated = now + 60;
            Ok(())
        })?;
        assert!(matches!(
            manager.record_tool_call(),
            Err(DeadboltError::QuotaState(message)) if message.contains("clock moved backwards")
        ));
        drop(manager);
        let bytes = std::fs::read(&path)?;
        let tampered = bytes
            .iter()
            .position(|byte| *byte == b'0')
            .ok_or("state journal had no zero byte")?;
        let mut modified = bytes;
        modified[tampered] = b'1';
        std::fs::write(&path, modified)?;
        assert!(matches!(
            QuotaManager::open(&path, QuotaMode::Community),
            Err(DeadboltError::QuotaState(_))
        ));
        Ok(())
    }

    #[test]
    fn detects_usage_counter_rollback_by_journal_truncation()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("ce_usage_state.json");
        let manager = QuotaManager::open(&path, QuotaMode::Community)?;
        manager.record_tool_call()?;
        manager.record_tool_call()?;
        drop(manager);
        let contents = std::fs::read(&path)?;
        let first_record_end = contents
            .iter()
            .position(|byte| *byte == b'\n')
            .ok_or("state journal had no first record")?;
        std::fs::write(&path, &contents[..=first_record_end])?;
        assert!(matches!(
            QuotaManager::open(&path, QuotaMode::Community),
            Err(DeadboltError::QuotaState(message))
                if message.contains("anchor does not match")
        ));
        Ok(())
    }

    #[test]
    fn http_idle_expiry_and_month_rollover_are_accounted() -> Result<(), Box<dyn std::error::Error>>
    {
        let start = Utc
            .with_ymd_and_hms(2025, 1, 31, 23, 59, 30)
            .single()
            .ok_or("invalid time")?
            .timestamp();
        let mut state = State {
            last_updated: start,
            ..State::default()
        };
        state.sessions.insert(
            "http:test".to_owned(),
            Session {
                accounted_until: start,
                expires_at: Some(start + 60),
                pending_session_id: None,
            },
        );
        advance(&mut state, start + 61)?;
        assert_eq!(state.months["2025-01"].total_active_seconds, 30);
        assert_eq!(state.months["2025-02"].total_active_seconds, 30);
        assert!(state.sessions.is_empty());
        Ok(())
    }

    #[test]
    fn concurrent_managers_cannot_exceed_session_limit() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("usage.json");
        let manager = QuotaManager::open(&path, QuotaMode::Community)?;
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let mut threads = Vec::new();
        for _ in 0..8 {
            let manager = manager.clone();
            let barrier = barrier.clone();
            threads.push(std::thread::spawn(move || {
                barrier.wait();
                manager.start_session()
            }));
        }
        let mut sessions = Vec::new();
        for thread in threads {
            match thread.join().map_err(|_| "quota thread failed")? {
                Ok(session) => sessions.push(session),
                Err(DeadboltError::QuotaExceeded(_)) => {}
                Err(error) => return Err(error.into()),
            }
        }
        assert_eq!(sessions.len(), 3);
        Ok(())
    }

    #[test]
    fn hours_over_limit_and_corrupt_state_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("usage.json");
        let manager = QuotaManager::open(&path, QuotaMode::Community)?;
        manager.transaction(|state, now| {
            state
                .months
                .entry(month_key(now)?)
                .or_default()
                .total_active_seconds = MAX_SECONDS;
            Ok(())
        })?;
        manager.record_tool_call()?;
        manager.transaction(|state, now| {
            state
                .months
                .entry(month_key(now)?)
                .or_default()
                .total_active_seconds = MAX_SECONDS + 1;
            Ok(())
        })?;
        assert!(matches!(
            manager.record_tool_call(),
            Err(DeadboltError::QuotaExceeded(_))
        ));
        assert!(matches!(
            manager.start_session(),
            Err(DeadboltError::QuotaExceeded(_))
        ));
        std::fs::write(&path, b"{")?;
        assert!(matches!(
            manager.record_tool_call(),
            Err(DeadboltError::QuotaState(_))
        ));
        Ok(())
    }
}
