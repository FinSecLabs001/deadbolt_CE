use async_trait::async_trait;
use secrecy::SecretString;

use crate::error::DeadboltError;

#[async_trait]
pub trait SecretBroker: Send + Sync {
    async fn resolve(&self, secret_name: &str) -> Result<SecretString, DeadboltError>;
}

#[derive(Clone, Debug)]
pub struct EnvSecretBroker {
    allowed_prefixes: Vec<String>,
}

impl EnvSecretBroker {
    pub fn new<I, S>(allowed_prefixes: I) -> Result<Self, DeadboltError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let allowed_prefixes: Vec<String> = allowed_prefixes.into_iter().map(Into::into).collect();
        if allowed_prefixes.is_empty() || allowed_prefixes.iter().any(String::is_empty) {
            return Err(DeadboltError::SecretResolution(
                "at least one non-empty environment variable prefix is required".to_owned(),
            ));
        }

        Ok(Self { allowed_prefixes })
    }
}

#[async_trait]
impl SecretBroker for EnvSecretBroker {
    async fn resolve(&self, secret_name: &str) -> Result<SecretString, DeadboltError> {
        if !self
            .allowed_prefixes
            .iter()
            .any(|prefix| secret_name.starts_with(prefix))
        {
            return Err(DeadboltError::SecretResolution(
                "environment variable is not permitted by the configured prefixes".to_owned(),
            ));
        }

        let value = std::env::var(secret_name).map_err(|error| {
            DeadboltError::SecretResolution(format!(
                "permitted environment variable could not be read: {error}"
            ))
        })?;

        Ok(SecretString::from(value))
    }
}

#[cfg(test)]
mod tests {
    use super::{EnvSecretBroker, SecretBroker};
    use crate::error::DeadboltError;

    #[tokio::test]
    async fn rejects_names_outside_the_configured_prefixes() -> Result<(), DeadboltError> {
        let broker = EnvSecretBroker::new(["DEADBOLT_TEST_ALLOWED_"])?;
        let result = broker.resolve("PATH").await;

        assert!(matches!(result, Err(DeadboltError::SecretResolution(_))));
        Ok(())
    }

    #[test]
    fn rejects_empty_prefix_configuration() {
        let result = EnvSecretBroker::new([""]);

        assert!(matches!(result, Err(DeadboltError::SecretResolution(_))));
    }
}
