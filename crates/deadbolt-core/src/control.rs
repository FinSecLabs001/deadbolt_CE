use async_trait::async_trait;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::error::DeadboltError;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SignedBundle {
    pub payload: Vec<u8>,
    pub signature: Vec<u8>,
}

#[async_trait]
pub trait ControlPlaneClient: Send + Sync {
    async fn fetch_bundle(&self) -> Result<Option<SignedBundle>, DeadboltError>;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct LocalStandaloneClient;

#[async_trait]
impl ControlPlaneClient for LocalStandaloneClient {
    async fn fetch_bundle(&self) -> Result<Option<SignedBundle>, DeadboltError> {
        Ok(None)
    }
}

#[derive(Clone, Debug)]
pub struct Ed25519BundleVerifier {
    verifying_key: VerifyingKey,
}

impl Ed25519BundleVerifier {
    pub const fn new(verifying_key: VerifyingKey) -> Self {
        Self { verifying_key }
    }

    pub fn verify(&self, bundle: &SignedBundle) -> Result<(), DeadboltError> {
        let signature = Signature::from_slice(&bundle.signature).map_err(|error| {
            DeadboltError::SignatureVerification(format!(
                "bundle signature has an invalid encoding: {error}"
            ))
        })?;

        self.verifying_key
            .verify(&bundle.payload, &signature)
            .map_err(|error| {
                DeadboltError::SignatureVerification(format!(
                    "bundle signature did not verify: {error}"
                ))
            })
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};
    use rand_core::OsRng;

    use super::{Ed25519BundleVerifier, SignedBundle};
    use crate::error::DeadboltError;

    #[test]
    fn verifies_a_valid_ed25519_bundle() -> Result<(), DeadboltError> {
        let signing_key = SigningKey::generate(&mut OsRng);
        let payload = b"test policy bundle";
        let signature = signing_key.sign(payload);
        let bundle = SignedBundle {
            payload: payload.to_vec(),
            signature: signature.to_bytes().to_vec(),
        };
        let verifier = Ed25519BundleVerifier::new(signing_key.verifying_key());

        verifier.verify(&bundle)
    }

    #[test]
    fn rejects_an_invalid_ed25519_bundle() {
        let signing_key = SigningKey::generate(&mut OsRng);
        let other_key = SigningKey::generate(&mut OsRng);
        let payload = b"test policy bundle";
        let signature = signing_key.sign(payload);
        let bundle = SignedBundle {
            payload: payload.to_vec(),
            signature: signature.to_bytes().to_vec(),
        };
        let verifier = Ed25519BundleVerifier::new(other_key.verifying_key());

        assert!(matches!(
            verifier.verify(&bundle),
            Err(DeadboltError::SignatureVerification(_))
        ));
    }
}
