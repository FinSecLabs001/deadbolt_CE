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

    use super::{Ed25519BundleVerifier, SignedBundle};
    use crate::error::DeadboltError;

    #[test]
    fn verifies_known_ed25519_signature() -> Result<(), Box<dyn std::error::Error>> {
        let mut secret = [0; 32];
        hex::decode_to_slice(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            &mut secret,
        )?;
        let signing_key = SigningKey::from_bytes(&secret);
        assert_eq!(
            hex::encode(signing_key.verifying_key().to_bytes()),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        let signature = hex::decode(concat!(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        ))?;
        assert_eq!(signing_key.sign(b"").to_bytes().as_slice(), signature);
        Ed25519BundleVerifier::new(signing_key.verifying_key()).verify(&SignedBundle {
            payload: vec![],
            signature,
        })?;
        Ok(())
    }

    #[test]
    fn verifies_a_valid_ed25519_bundle() -> Result<(), DeadboltError> {
        let signing_key = SigningKey::from_bytes(&[1; 32]);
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
        let signing_key = SigningKey::from_bytes(&[1; 32]);
        let other_key = SigningKey::from_bytes(&[2; 32]);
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
