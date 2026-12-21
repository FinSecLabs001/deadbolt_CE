use std::{
    collections::{BTreeMap, HashMap},
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Digest;
use uuid::Uuid;

use crate::DeadboltError;

const DOMAIN: &str = "deadbolt-risk-signal-v1";
const MAX_CLOCK_SKEW_SECONDS: i64 = 60;
const MAX_NONCES: usize = 10_000;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RiskSignalEnvelope {
    pub key_id: String,
    pub request_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
    pub nonce: Uuid,
    pub signals: BTreeMap<String, Value>,
    pub signature: String,
}

impl RiskSignalEnvelope {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, DeadboltError> {
        let mut payload = serde_json::json!({
            "key_id": self.key_id,
            "request_digest": self.request_digest,
            "expires_at": self.expires_at.to_rfc3339_opts(SecondsFormat::Nanos, true),
            "nonce": self.nonce,
            "signals": self.signals,
        });
        if let Some(issued_at) = self.issued_at {
            payload["issued_at"] =
                Value::String(issued_at.to_rfc3339_opts(SecondsFormat::Nanos, true));
        }
        let payload = serde_json::to_vec(&payload).map_err(|error| {
            DeadboltError::RiskSignalVerification(format!(
                "could not serialize signed envelope: {error}"
            ))
        })?;
        let mut signed = Vec::with_capacity(DOMAIN.len() + 1 + payload.len());
        signed.extend_from_slice(DOMAIN.as_bytes());
        signed.push(0);
        signed.extend_from_slice(&payload);
        Ok(signed)
    }

    pub fn sign(&mut self, signing_key: &ed25519_dalek::SigningKey) -> Result<(), DeadboltError> {
        use ed25519_dalek::Signer;
        self.signature = hex::encode(signing_key.sign(&self.signing_bytes()?).to_bytes());
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedRiskSignals {
    pub signals: Value,
    pub key_id: String,
    pub digest: String,
}

#[derive(Clone)]
pub struct RiskSignalVerifier {
    keys: Arc<HashMap<String, VerifyingKey>>,
    nonces: Arc<Mutex<NonceCache>>,
}

struct NonceCache {
    consumed: BTreeMap<Uuid, DateTime<Utc>>,
    journal: Option<PathBuf>,
}

#[derive(Deserialize, Serialize)]
struct JournalEntry {
    nonce: Uuid,
    expires_at: DateTime<Utc>,
}

impl RiskSignalVerifier {
    pub fn new(
        keys: HashMap<String, VerifyingKey>,
        journal: Option<PathBuf>,
    ) -> Result<Self, DeadboltError> {
        if keys.is_empty() {
            return Err(DeadboltError::RiskSignalVerification(
                "at least one trusted public key is required".to_owned(),
            ));
        }
        let mut consumed = BTreeMap::new();
        if let Some(path) = journal.as_deref() {
            match OpenOptions::new().read(true).append(true).open(path) {
                Ok(file) => {
                    let mut file = lock_journal(file)?;
                    load_journal(&mut file, &mut consumed, Utc::now())?;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(DeadboltError::RiskSignalVerification(format!(
                        "could not open nonce journal: {error}"
                    )));
                }
            }
        }
        Ok(Self {
            keys: Arc::new(keys),
            nonces: Arc::new(Mutex::new(NonceCache { consumed, journal })),
        })
    }

    pub fn verify(
        &self,
        envelope: &RiskSignalEnvelope,
        request_digest: &str,
        now: DateTime<Utc>,
    ) -> Result<VerifiedRiskSignals, DeadboltError> {
        if envelope.request_digest != request_digest {
            return Err(DeadboltError::RiskSignalVerification(
                "risk signals are bound to a different request".to_owned(),
            ));
        }
        if envelope.nonce.is_nil() || envelope.nonce.get_version_num() != 4 {
            return Err(DeadboltError::RiskSignalVerification(
                "risk-signal nonce must be a non-nil UUIDv4".to_owned(),
            ));
        }
        if now >= envelope.expires_at {
            return Err(DeadboltError::RiskSignalVerification(
                "risk-signal envelope is expired".to_owned(),
            ));
        }
        if envelope.issued_at.is_some_and(|issued_at| {
            issued_at.signed_duration_since(now) > Duration::seconds(MAX_CLOCK_SKEW_SECONDS)
        }) {
            return Err(DeadboltError::RiskSignalVerification(
                "risk-signal envelope was issued too far in the future".to_owned(),
            ));
        }
        let key = self.keys.get(&envelope.key_id).ok_or_else(|| {
            DeadboltError::RiskSignalVerification("untrusted risk-signal key ID".to_owned())
        })?;
        let signature_bytes = hex::decode(&envelope.signature).map_err(|_| {
            DeadboltError::RiskSignalVerification("invalid signature encoding".to_owned())
        })?;
        let signature = Signature::from_slice(&signature_bytes).map_err(|_| {
            DeadboltError::RiskSignalVerification("invalid signature length".to_owned())
        })?;
        key.verify_strict(&envelope.signing_bytes()?, &signature)
            .map_err(|_| {
                DeadboltError::RiskSignalVerification("signature verification failed".to_owned())
            })?;

        let mut cache = self.nonces.lock().map_err(|_| {
            DeadboltError::RiskSignalVerification(
                "risk-signal nonce cache is unavailable".to_owned(),
            )
        })?;
        cache.consumed.retain(|_, expiry| *expiry > now);
        let mut journal = match &cache.journal {
            Some(path) => Some(open_locked_journal(path)?),
            None => None,
        };
        if let Some(file) = &mut journal {
            load_journal(file, &mut cache.consumed, now)?;
        }
        if cache.consumed.contains_key(&envelope.nonce) {
            return Err(DeadboltError::RiskSignalVerification(
                "risk-signal nonce was already consumed".to_owned(),
            ));
        }
        if cache.consumed.len() >= MAX_NONCES {
            return Err(DeadboltError::RiskSignalVerification(
                "risk-signal nonce cache is full".to_owned(),
            ));
        }
        let entry = JournalEntry {
            nonce: envelope.nonce,
            expires_at: envelope.expires_at,
        };
        if let Some(file) = &mut journal {
            append_journal(file, &entry)?;
        }
        cache.consumed.insert(entry.nonce, entry.expires_at);

        let signal_value = serde_json::to_value(&envelope.signals).map_err(|error| {
            DeadboltError::RiskSignalVerification(format!(
                "could not canonicalize risk signals: {error}"
            ))
        })?;
        let digest = hex::encode(sha2::Sha256::digest(envelope.signing_bytes()?));
        Ok(VerifiedRiskSignals {
            signals: signal_value,
            key_id: envelope.key_id.clone(),
            digest,
        })
    }
}

fn open_locked_journal(path: &Path) -> Result<File, DeadboltError> {
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(path)
        .map_err(|error| {
            DeadboltError::RiskSignalVerification(format!("could not open nonce journal: {error}"))
        })?;
    lock_journal(file)
}

fn lock_journal(file: File) -> Result<File, DeadboltError> {
    file.lock().map_err(|error| {
        DeadboltError::RiskSignalVerification(format!("could not lock nonce journal: {error}"))
    })?;
    Ok(file)
}

fn load_journal(
    file: &mut File,
    consumed: &mut BTreeMap<Uuid, DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Result<(), DeadboltError> {
    file.seek(SeekFrom::Start(0)).map_err(|error| {
        DeadboltError::RiskSignalVerification(format!("could not seek nonce journal: {error}"))
    })?;
    let mut content = String::new();
    file.read_to_string(&mut content).map_err(|error| {
        DeadboltError::RiskSignalVerification(format!("could not read nonce journal: {error}"))
    })?;
    if !content.is_empty() && !content.ends_with('\n') {
        return Err(DeadboltError::RiskSignalVerification(
            "incomplete nonce journal entry".to_owned(),
        ));
    }
    for (index, line) in content.lines().enumerate() {
        let entry: JournalEntry = serde_json::from_str(line).map_err(|error| {
            DeadboltError::RiskSignalVerification(format!(
                "invalid nonce journal line {}: {error}",
                index + 1
            ))
        })?;
        if entry.expires_at > now {
            consumed
                .entry(entry.nonce)
                .and_modify(|expiry| *expiry = (*expiry).max(entry.expires_at))
                .or_insert(entry.expires_at);
        }
    }
    if consumed.len() > MAX_NONCES {
        return Err(DeadboltError::RiskSignalVerification(
            "nonce journal exceeds the bounded cache capacity".to_owned(),
        ));
    }
    Ok(())
}

fn append_journal(file: &mut File, entry: &JournalEntry) -> Result<(), DeadboltError> {
    let mut bytes = serde_json::to_vec(entry).map_err(|error| {
        DeadboltError::RiskSignalVerification(format!(
            "could not serialize nonce journal entry: {error}"
        ))
    })?;
    bytes.push(b'\n');
    file.write_all(&bytes)
        .and_then(|_| file.sync_all())
        .map_err(|error| {
            DeadboltError::RiskSignalVerification(format!(
                "could not persist consumed risk-signal nonce: {error}"
            ))
        })
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, sync::Barrier};

    use chrono::{Duration, Utc};
    use ed25519_dalek::SigningKey;
    use rand_core::{OsRng, RngCore};
    use serde_json::json;
    use uuid::Uuid;

    use super::{RiskSignalEnvelope, RiskSignalVerifier};

    fn setup() -> Result<(SigningKey, RiskSignalVerifier), Box<dyn std::error::Error>> {
        let mut secret = [0; 32];
        OsRng.fill_bytes(&mut secret);
        let key = SigningKey::from_bytes(&secret);
        let verifier =
            RiskSignalVerifier::new([("gateway".to_owned(), key.verifying_key())].into(), None)?;
        Ok((key, verifier))
    }

    fn envelope(
        key: &SigningKey,
        digest: &str,
        expires_at: chrono::DateTime<Utc>,
    ) -> Result<RiskSignalEnvelope, Box<dyn std::error::Error>> {
        let mut envelope = RiskSignalEnvelope {
            key_id: "gateway".to_owned(),
            request_digest: digest.to_owned(),
            issued_at: None,
            expires_at,
            nonce: Uuid::new_v4(),
            signals: BTreeMap::from([("risk_score".to_owned(), json!(0.9))]),
            signature: String::new(),
        };
        envelope.sign(key)?;
        Ok(envelope)
    }

    #[test]
    fn verifies_bound_signed_signals_and_rejects_replay_and_tampering()
    -> Result<(), Box<dyn std::error::Error>> {
        let (key, verifier) = setup()?;
        let now = Utc::now();
        let valid = envelope(&key, "request-digest", now + Duration::seconds(30))?;
        let verified = verifier.verify(&valid, "request-digest", now)?;
        assert_eq!(verified.signals["risk_score"], json!(0.9));
        assert!(verifier.verify(&valid, "request-digest", now).is_err());

        let mut tampered = envelope(&key, "request-digest", now + Duration::seconds(30))?;
        tampered.signals.insert("risk_score".to_owned(), json!(0.1));
        assert!(verifier.verify(&tampered, "request-digest", now).is_err());

        let expired = envelope(&key, "request-digest", now - Duration::seconds(120))?;
        assert!(verifier.verify(&expired, "request-digest", now).is_err());
        assert!(
            verifier
                .verify(
                    &envelope(&key, "other", now + Duration::seconds(30))?,
                    "request-digest",
                    now,
                )
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn persists_consumed_nonces_between_verifiers() -> Result<(), Box<dyn std::error::Error>> {
        let (key, _) = setup()?;
        let directory = tempfile::tempdir()?;
        let journal = directory.path().join("nonces.jsonl");
        let first = RiskSignalVerifier::new(
            [("gateway".to_owned(), key.verifying_key())].into(),
            Some(journal.clone()),
        )?;
        let envelope = envelope(&key, "digest", Utc::now() + Duration::seconds(30))?;
        first.verify(&envelope, "digest", Utc::now())?;

        let second = RiskSignalVerifier::new(
            [("gateway".to_owned(), key.verifying_key())].into(),
            Some(journal),
        )?;
        assert!(second.verify(&envelope, "digest", Utc::now()).is_err());
        Ok(())
    }

    #[test]
    fn enforces_exact_expiry_and_signed_issued_at_skew() -> Result<(), Box<dyn std::error::Error>> {
        let (key, verifier) = setup()?;
        let now = Utc::now();
        let at_expiry = envelope(&key, "digest", now)?;
        assert!(verifier.verify(&at_expiry, "digest", now).is_err());
        let recently_expired = envelope(&key, "digest", now - Duration::nanoseconds(1))?;
        assert!(verifier.verify(&recently_expired, "digest", now).is_err());
        let just_valid = envelope(&key, "digest", now + Duration::nanoseconds(1))?;
        verifier.verify(&just_valid, "digest", now)?;

        let legacy = envelope(&key, "digest", now + Duration::hours(1))?;
        assert!(
            !serde_json::to_value(&legacy)?
                .as_object()
                .ok_or("invalid envelope")?
                .contains_key("issued_at")
        );
        let parsed: RiskSignalEnvelope = serde_json::from_value(serde_json::to_value(&legacy)?)?;
        verifier.verify(&parsed, "digest", now)?;

        let mut at_skew = envelope(&key, "digest", now + Duration::hours(1))?;
        at_skew.issued_at = Some(now + Duration::seconds(60));
        at_skew.sign(&key)?;
        let mut tampered = at_skew.clone();
        tampered.issued_at = Some(now);
        assert!(verifier.verify(&tampered, "digest", now).is_err());
        verifier.verify(&at_skew, "digest", now)?;

        let mut future = envelope(&key, "digest", now + Duration::hours(1))?;
        future.issued_at = Some(now + Duration::seconds(60) + Duration::nanoseconds(1));
        future.sign(&key)?;
        assert!(verifier.verify(&future, "digest", now).is_err());
        Ok(())
    }

    #[test]
    fn independently_opened_verifiers_atomically_consume_journal_nonces()
    -> Result<(), Box<dyn std::error::Error>> {
        let (key, _) = setup()?;
        let directory = tempfile::tempdir()?;
        let journal = directory.path().join("nonces.jsonl");
        let first = RiskSignalVerifier::new(
            [("gateway".to_owned(), key.verifying_key())].into(),
            Some(journal.clone()),
        )?;
        let second = RiskSignalVerifier::new(
            [("gateway".to_owned(), key.verifying_key())].into(),
            Some(journal.clone()),
        )?;
        assert!(!journal.exists());

        for _ in 0..16 {
            let now = Utc::now();
            let envelope = envelope(&key, "digest", now + Duration::seconds(30))?;
            let barrier = Barrier::new(2);
            let first = &first;
            let second = &second;
            let (left, right) = std::thread::scope(|scope| {
                let run = |verifier: &RiskSignalVerifier| {
                    barrier.wait();
                    verifier.verify(&envelope, "digest", now)
                };
                let left = scope.spawn(move || run(first));
                let right = scope.spawn(move || run(second));
                (left.join(), right.join())
            });
            let left = left.map_err(|_| "first verifier thread panicked")?;
            let right = right.map_err(|_| "second verifier thread panicked")?;
            assert_ne!(left.is_ok(), right.is_ok());
            let error = match (left, right) {
                (Err(error), Ok(_)) | (Ok(_), Err(error)) => error,
                _ => return Err("unexpected verifier outcomes".into()),
            };
            assert!(error.to_string().contains("nonce was already consumed"));
        }
        assert_eq!(std::fs::read_to_string(journal)?.lines().count(), 16);
        Ok(())
    }

    #[test]
    fn incomplete_nonce_journal_fails_closed() -> Result<(), Box<dyn std::error::Error>> {
        let (key, _) = setup()?;
        let directory = tempfile::tempdir()?;
        let journal = directory.path().join("nonces.jsonl");
        let verifier = RiskSignalVerifier::new(
            [("gateway".to_owned(), key.verifying_key())].into(),
            Some(journal.clone()),
        )?;
        std::fs::write(&journal, b"{\"nonce\":")?;
        let now = Utc::now();
        assert!(
            verifier
                .verify(
                    &envelope(&key, "digest", now + Duration::seconds(30))?,
                    "digest",
                    now,
                )
                .is_err()
        );
        Ok(())
    }
}
