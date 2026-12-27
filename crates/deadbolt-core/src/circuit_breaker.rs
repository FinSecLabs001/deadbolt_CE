use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CircuitBreakerConfig {
    #[serde(default = "default_window_seconds")]
    pub window_seconds: u64,
    #[serde(default)]
    pub max_calls_per_window: u64,
    #[serde(default)]
    pub max_mutations_per_window: u64,
    #[serde(default)]
    pub max_request_bytes: u64,
    #[serde(default)]
    pub max_response_bytes: u64,
    #[serde(default)]
    pub max_session_egress_bytes: u64,
    #[serde(default = "default_cooldown_seconds")]
    pub cooldown_seconds: u64,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            window_seconds: default_window_seconds(),
            max_calls_per_window: 0,
            max_mutations_per_window: 0,
            max_request_bytes: 0,
            max_response_bytes: 0,
            max_session_egress_bytes: 0,
            cooldown_seconds: default_cooldown_seconds(),
        }
    }
}

const fn default_window_seconds() -> u64 {
    60
}

const fn default_cooldown_seconds() -> u64 {
    30
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum CircuitRule {
    None,
    Velocity,
    Volume,
}

impl CircuitRule {
    pub fn rule_id(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Velocity => Some("CIRCUIT_BREAKER_VELOCITY"),
            Self::Volume => Some("CIRCUIT_BREAKER_VOLUME"),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CircuitObservation {
    pub session_id: String,
    pub window_call_count: u64,
    pub window_mutation_count: u64,
    pub cumulative_session_bytes: u64,
    pub cooldown_active: bool,
    pub rule: CircuitRule,
}

#[derive(Default)]
struct SessionState {
    calls: Vec<u64>,
    mutations: Vec<u64>,
    cumulative_bytes: u64,
    cooldown_until: Option<u64>,
}

pub struct CircuitBreaker {
    config: CircuitBreakerConfig,
    shadow_mode: bool,
    now_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
    sessions: Mutex<HashMap<String, SessionState>>,
}

impl CircuitBreaker {
    pub fn new(config: CircuitBreakerConfig, shadow_mode: bool) -> Self {
        Self {
            config,
            shadow_mode,
            now_ms: Arc::new(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or(Duration::ZERO)
                    .as_millis()
                    .min(u128::from(u64::MAX)) as u64
            }),
            sessions: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_clock(mut self, clock: impl Fn() -> u64 + Send + Sync + 'static) -> Self {
        self.now_ms = Arc::new(clock);
        self
    }

    pub fn enabled(&self) -> bool {
        self.config.max_calls_per_window > 0
            || self.config.max_mutations_per_window > 0
            || self.config.max_request_bytes > 0
            || self.config.max_response_bytes > 0
            || self.config.max_session_egress_bytes > 0
    }

    pub fn inspect_request(
        &self,
        explicit_session: Option<&str>,
        request_bytes: u64,
        mutation: bool,
    ) -> CircuitObservation {
        self.inspect(explicit_session, request_bytes, 0, mutation, true)
    }

    pub fn inspect_response(
        &self,
        explicit_session: Option<&str>,
        response_bytes: u64,
    ) -> CircuitObservation {
        self.inspect(explicit_session, 0, response_bytes, false, false)
    }

    fn inspect(
        &self,
        explicit_session: Option<&str>,
        request_bytes: u64,
        response_bytes: u64,
        mutation: bool,
        is_request: bool,
    ) -> CircuitObservation {
        let session_id = explicit_session
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| "process-scoped".to_owned());
        let now = (self.now_ms)();
        let mut sessions = match self.sessions.lock() {
            Ok(sessions) => sessions,
            Err(poisoned) => poisoned.into_inner(),
        };
        let state = sessions.entry(session_id.clone()).or_default();
        let window_ms = self.config.window_seconds.saturating_mul(1000);
        let cutoff = now.saturating_sub(window_ms);
        state.calls.retain(|timestamp| *timestamp >= cutoff);
        state.mutations.retain(|timestamp| *timestamp >= cutoff);
        state.cumulative_bytes = state
            .cumulative_bytes
            .saturating_add(request_bytes)
            .saturating_add(response_bytes);

        if let Some(cooldown_until) = state.cooldown_until {
            if now < cooldown_until {
                return CircuitObservation {
                    session_id,
                    window_call_count: state.calls.len() as u64,
                    window_mutation_count: state.mutations.len() as u64,
                    cumulative_session_bytes: state.cumulative_bytes,
                    cooldown_active: true,
                    rule: CircuitRule::Velocity,
                };
            }
            state.cooldown_until = None;
        }

        if is_request {
            state.calls.push(now);
        }
        if is_request && mutation {
            state.mutations.push(now);
        }

        let mut rule = CircuitRule::None;
        if (self.config.max_request_bytes > 0 && request_bytes > self.config.max_request_bytes)
            || (self.config.max_response_bytes > 0
                && response_bytes > self.config.max_response_bytes)
            || (self.config.max_session_egress_bytes > 0
                && state.cumulative_bytes > self.config.max_session_egress_bytes)
        {
            rule = CircuitRule::Volume;
        } else if (self.config.max_calls_per_window > 0
            && state.calls.len() as u64 > self.config.max_calls_per_window)
            || (self.config.max_mutations_per_window > 0
                && state.mutations.len() as u64 > self.config.max_mutations_per_window)
        {
            rule = CircuitRule::Velocity;
        }

        if rule != CircuitRule::None && !self.shadow_mode {
            state.cooldown_until =
                Some(now.saturating_add(self.config.cooldown_seconds.saturating_mul(1000)));
        }

        CircuitObservation {
            session_id,
            window_call_count: state.calls.len() as u64,
            window_mutation_count: state.mutations.len() as u64,
            cumulative_session_bytes: state.cumulative_bytes,
            cooldown_active: state.cooldown_until.is_some(),
            rule,
        }
    }

    pub fn shadow_mode(&self) -> bool {
        self.shadow_mode
    }

    pub fn config(&self) -> &CircuitBreakerConfig {
        &self.config
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn burst_below_threshold_allows_and_velocity_trips() {
        let now = Arc::new(AtomicU64::new(1_000));
        let clock_now = Arc::clone(&now);
        let breaker = CircuitBreaker::new(
            CircuitBreakerConfig {
                window_seconds: 10,
                max_calls_per_window: 3,
                cooldown_seconds: 5,
                ..CircuitBreakerConfig::default()
            },
            false,
        )
        .with_clock(move || clock_now.load(Ordering::SeqCst));

        assert_eq!(
            breaker.inspect_request(Some("session-a"), 10, false).rule,
            CircuitRule::None
        );
        assert_eq!(
            breaker.inspect_request(Some("session-a"), 10, false).rule,
            CircuitRule::None
        );
        assert_eq!(
            breaker.inspect_request(Some("session-a"), 10, false).rule,
            CircuitRule::None
        );
        assert_eq!(
            breaker.inspect_request(Some("session-a"), 10, false).rule,
            CircuitRule::Velocity
        );
        assert!(
            breaker
                .inspect_request(Some("session-a"), 10, false)
                .cooldown_active
        );

        now.store(12_000, Ordering::SeqCst);
        assert_eq!(
            breaker.inspect_request(Some("session-a"), 10, false).rule,
            CircuitRule::None
        );
    }

    #[test]
    fn volume_caps_and_shadow_mode() {
        let breaker = CircuitBreaker::new(
            CircuitBreakerConfig {
                max_request_bytes: 100,
                max_response_bytes: 100,
                max_session_egress_bytes: 150,
                cooldown_seconds: 5,
                ..CircuitBreakerConfig::default()
            },
            false,
        )
        .with_clock(|| 10_000);
        assert_eq!(
            breaker.inspect_request(Some("s"), 101, false).rule,
            CircuitRule::Volume
        );

        let shadow = CircuitBreaker::new(
            CircuitBreakerConfig {
                max_request_bytes: 100,
                ..CircuitBreakerConfig::default()
            },
            true,
        )
        .with_clock(|| 20_000);
        let result = shadow.inspect_request(Some("s"), 101, false);
        assert_eq!(result.rule, CircuitRule::Volume);
        assert!(!result.cooldown_active);
    }

    #[test]
    fn unauthenticated_calls_share_process_scope() {
        let breaker = CircuitBreaker::new(
            CircuitBreakerConfig {
                max_calls_per_window: 1,
                cooldown_seconds: 5,
                ..CircuitBreakerConfig::default()
            },
            false,
        )
        .with_clock(|| 10_000);
        assert_eq!(
            breaker.inspect_request(None, 1, false).rule,
            CircuitRule::None
        );
        assert_eq!(
            breaker.inspect_request(None, 1, false).rule,
            CircuitRule::Velocity
        );
    }

    #[test]
    fn response_bytes_do_not_increment_request_counters() {
        let breaker = CircuitBreaker::new(CircuitBreakerConfig::default(), false);
        breaker.inspect_request(Some("s"), 10, true);
        let response = breaker.inspect_response(Some("s"), 20);
        assert_eq!(response.window_call_count, 1);
        assert_eq!(response.window_mutation_count, 1);
        assert_eq!(response.cumulative_session_bytes, 30);
    }
}
