use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
};

use chrono::{Datelike, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::DeadboltError;

const MAX_AGENTS: usize = 3;
const MAX_SECONDS: u64 = 2_190 * 3_600;
const MAX_CALLS: u64 = 25_000;
const HTTP_IDLE_SECONDS: i64 = 60;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuotaMode {
    Community,
    CommercialSoftCap,
}

pub struct QuotaManager {
    path: PathBuf,
    mode: QuotaMode,
    pub active_sessions: AtomicU32,
    pub evaluated_tool_calls: AtomicU64,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct State {
    months: BTreeMap<String, MonthUsage>,
    sessions: BTreeMap<String, Session>,
    last_updated: i64,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct MonthUsage {
    total_active_seconds: u64,
    tool_calls: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Session {
    accounted_until: i64,
    expires_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_session_id: Option<Uuid>,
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
        match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut file) => {
                file.lock().map_err(state_error)?;
                let state = State {
                    last_updated: Utc::now().timestamp(),
                    ..State::default()
                };
                save(&mut file, &state)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(state_error(error)),
        }
        let manager = Arc::new(Self {
            path,
            mode,
            active_sessions: AtomicU32::new(0),
            evaluated_tool_calls: AtomicU64::new(0),
        });
        manager.transaction(|_, _| Ok(()))?;
        Ok(manager)
    }

    pub fn open_default(mode: QuotaMode) -> Result<Arc<Self>, DeadboltError> {
        #[cfg(windows)]
        let home = std::env::var_os("USERPROFILE");
        #[cfg(not(windows))]
        let home = std::env::var_os("HOME");
        let home = home.ok_or_else(|| state_error("home directory is unavailable"))?;
        Self::open(
            PathBuf::from(home).join(".deadbolt").join("ce_usage.json"),
            mode,
        )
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

    pub fn record_http_session(
        &self,
        fallback: Option<&str>,
        session_id: Uuid,
        verified: bool,
    ) -> Result<(), DeadboltError> {
        if fallback.is_some_and(|key| key.is_empty() || key.len() > 512) {
            return Err(state_error("invalid HTTP session key"));
        }
        let anonymous_key = fallback.map(|key| format!("http:{key}"));
        let verified_key = format!("http:verified:{session_id}");
        self.transaction(|state, now| {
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
                let session = state
                    .sessions
                    .get_mut(&verified_key)
                    .ok_or_else(|| state_error("verified session disappeared"))?;
                session.expires_at = Some(expiry);
            } else {
                let key = anonymous_key
                    .ok_or_else(|| state_error("HTTP peer identity is unavailable"))?;
                if !state.sessions.contains_key(&key) {
                    self.check_capacity(state)?;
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
        if self.mode == QuotaMode::Community && state.sessions.len() >= MAX_AGENTS {
            return Err(DeadboltError::QuotaExceeded(
                "concurrent agent limit reached".to_owned(),
            ));
        }
        Ok(())
    }

    fn check_call(&self, state: &State, now: i64) -> Result<(), DeadboltError> {
        self.check_hours(state, now)?;
        if self.mode == QuotaMode::Community
            && state
                .months
                .get(&month_key(now)?)
                .is_some_and(|usage| usage.tool_calls >= MAX_CALLS)
        {
            return Err(DeadboltError::QuotaExceeded(
                "monthly tool-call limit reached".to_owned(),
            ));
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
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).map_err(state_error)?;
        let mut state: State = serde_json::from_slice(&bytes).map_err(state_error)?;
        let now = Utc::now().timestamp();
        advance(&mut state, now)?;
        let result = action(&mut state, now);
        save(&mut file, &state)?;
        self.active_sessions.store(
            u32::try_from(state.sessions.len()).map_err(state_error)?,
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
    let usage = state.months.entry(month_key(now)?).or_default();
    usage.tool_calls = usage
        .tool_calls
        .checked_add(1)
        .ok_or_else(|| state_error("tool call count overflow"))?;
    Ok(())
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

fn save(file: &mut File, state: &State) -> Result<(), DeadboltError> {
    let bytes = serde_json::to_vec(state).map_err(state_error)?;
    file.seek(SeekFrom::Start(0)).map_err(state_error)?;
    file.set_len(0).map_err(state_error)?;
    file.write_all(&bytes).map_err(state_error)?;
    file.sync_data().map_err(state_error)?;
    Ok(())
}

fn state_error(error: impl std::fmt::Display) -> DeadboltError {
    DeadboltError::QuotaState(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_CALLS, MAX_SECONDS, QuotaManager, QuotaMode, Session, State, advance, month_key,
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
            state.months.entry(month_key(now)?).or_default().tool_calls = MAX_CALLS - 1;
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
