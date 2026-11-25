use std::sync::Arc;

use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use kernel::{AppError, Outbound, Secret, StartupError};
use sha1::{Digest, Sha1};
use tokio::sync::Semaphore;

const MAX_BYTES: usize = 256;

#[derive(Debug, Clone)]
pub(crate) struct Hasher(Arc<Inner>);

#[derive(Debug)]
struct Inner {
    params: Params,
    pepper: Option<Secret>,
    permits: Semaphore,
    dummy: String,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Verification {
    pub valid: bool,
    pub outdated: bool,
}

impl Hasher {
    pub fn new(memory_kib: u32, iterations: u32, pepper: Option<Secret>) -> Result<Self, StartupError> {
        let params = Params::new(memory_kib, iterations, 1, None)
            .map_err(|_| kernel::ConfigError::Invalid("IDENTITY_ARGON2_MEMORY_KIB"))?;
        let permits = Semaphore::new(std::thread::available_parallelism().map_or(2, usize::from));
        let mut inner = Inner { params, pepper, permits, dummy: String::new() };
        inner.dummy =
            inner.hash(&kernel::token::random_token()).map_err(|_| StartupError::MissingService("argon2"))?;
        Ok(Self(Arc::new(inner)))
    }

    pub async fn hash(&self, password: String) -> Result<String, AppError> {
        let inner = Arc::clone(&self.0);
        let _permit = self.0.permits.acquire().await.map_err(AppError::internal)?;
        tokio::task::spawn_blocking(move || inner.hash(&password)).await.map_err(AppError::internal)?
    }

    pub async fn verify(&self, password: String, hash: Option<String>) -> Result<Verification, AppError> {
        let inner = Arc::clone(&self.0);
        let _permit = self.0.permits.acquire().await.map_err(AppError::internal)?;
        tokio::task::spawn_blocking(move || inner.verify(&password, hash.as_deref()))
            .await
            .map_err(AppError::internal)
    }
}

impl Inner {
    fn argon(&self) -> Result<Argon2<'_>, AppError> {
        match &self.pepper {
            Some(pepper) => Argon2::new_with_secret(
                pepper.expose().as_bytes(),
                Algorithm::Argon2id,
                Version::V0x13,
                self.params.clone(),
            )
            .map_err(AppError::internal),
            None => Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, self.params.clone())),
        }
    }

    fn hash(&self, password: &str) -> Result<String, AppError> {
        Ok(self.argon()?.hash_password(password.as_bytes()).map_err(AppError::internal)?.to_string())
    }

    fn verify(&self, password: &str, hash: Option<&str>) -> Verification {
        let Ok(argon) = self.argon() else {
            return Verification { valid: false, outdated: false };
        };
        let stored = hash.unwrap_or(&self.dummy);
        let valid = argon.verify_password(password.as_bytes(), stored).is_ok() && hash.is_some();
        let outdated = PasswordHash::new(stored)
            .ok()
            .and_then(|parsed| Params::try_from(&parsed).ok())
            .is_none_or(|params| {
                (params.m_cost(), params.t_cost(), params.p_cost())
                    != (self.params.m_cost(), self.params.t_cost(), self.params.p_cost())
            });
        Verification { valid, outdated }
    }
}

pub(crate) fn check_policy(
    password: &str,
    email: &str,
    has_mfa: bool,
    product: &str,
) -> Result<(), AppError> {
    let minimum = if has_mfa { 8 } else { 15 };
    if password.chars().count() < minimum {
        return Err(AppError::Invalid(format!("password must have at least {minimum} characters")));
    }
    if password.len() > MAX_BYTES {
        return Err(AppError::Invalid("password is too long".into()));
    }
    let lowered = password.to_lowercase();
    let local = email.split('@').next().unwrap_or_default();
    let contains = |word: &str| word.chars().count() >= 4 && lowered.contains(&word.to_lowercase());
    if contains(local) || contains(product) {
        return Err(AppError::Invalid("password must not contain your email or the product name".into()));
    }
    Ok(())
}

pub(crate) async fn reject_breached(outbound: Option<&Outbound>, password: &str) -> Result<(), AppError> {
    let Some(outbound) = outbound else {
        return Ok(());
    };
    let digest = hex::encode_upper(Sha1::digest(password.as_bytes()));
    let (prefix, suffix) = digest.split_at(5);
    let url = format!("https://api.pwnedpasswords.com/range/{prefix}");
    let body =
        match outbound.request(axum::http::Method::GET, &url)?.header("Add-Padding", "true").send().await {
            Ok(response) => response.text().await.unwrap_or_default(),
            Err(error) => {
                tracing::warn!(%error, "breach check unavailable");
                return Ok(());
            }
        };
    if breached(&body, suffix) {
        return Err(AppError::Invalid("password appears in a known data breach".into()));
    }
    Ok(())
}

fn breached(body: &str, suffix: &str) -> bool {
    body.lines().filter_map(|line| line.trim().split_once(':')).any(|(hash, count)| {
        hash.eq_ignore_ascii_case(suffix) && count.trim().parse::<u64>().is_ok_and(|count| count > 0)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn hashes_and_verifies() {
        let hasher = Hasher::new(1024, 1, Some(Secret::new("pepper".into()))).unwrap();
        let hash = hasher.hash("correct horse battery".into()).await.unwrap();
        assert!(hash.starts_with("$argon2id$"));
        let good = hasher.verify("correct horse battery".into(), Some(hash.clone())).await.unwrap();
        assert!(good.valid && !good.outdated);
        assert!(!hasher.verify("wrong".into(), Some(hash.clone())).await.unwrap().valid);
        assert!(!hasher.verify("correct horse battery".into(), None).await.unwrap().valid);
        let stronger = Hasher::new(2048, 1, Some(Secret::new("pepper".into()))).unwrap();
        assert!(stronger.verify("correct horse battery".into(), Some(hash)).await.unwrap().outdated);
    }

    #[tokio::test]
    async fn pepper_is_required_to_verify() {
        let peppered = Hasher::new(1024, 1, Some(Secret::new("pepper".into()))).unwrap();
        let hash = peppered.hash("correct horse battery".into()).await.unwrap();
        let plain = Hasher::new(1024, 1, None).unwrap();
        assert!(!plain.verify("correct horse battery".into(), Some(hash)).await.unwrap().valid);
    }

    proptest::proptest! {
        #[test]
        fn policy_and_breach_parser_never_panic(password in ".{0,400}", body in ".{0,400}", suffix in "[0-9A-F]{0,35}") {
            let _ = check_policy(&password, "ada@example.com", false, "App");
            let _ = breached(&body, &suffix);
        }
    }

    #[test]
    fn enforces_length_by_assurance_level() {
        assert!(check_policy("short-pass", "a@b.co", false, "App").is_err());
        assert!(check_policy("short-pass", "a@b.co", true, "App").is_ok());
        assert!(check_policy(&"x".repeat(300), "a@b.co", false, "App").is_err());
    }

    #[test]
    fn rejects_context_words() {
        assert!(check_policy("my-alice-password-123", "alice@example.com", false, "App").is_err());
        assert!(check_policy("super-acme-secret-99", "bob@example.com", false, "Acme").is_err());
        assert!(check_policy("quiet violet harbor lamp", "bob@example.com", false, "Acme").is_ok());
    }

    #[test]
    fn parses_range_responses() {
        let body = "0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n00D4F6E8FA6EECAD2A3AA415EEC418D38EC:0";
        assert!(breached(body, "0018a45c4d1def81644b54ab7f969b88d65"));
        assert!(!breached(body, "00D4F6E8FA6EECAD2A3AA415EEC418D38EC"));
        assert!(!breached(body, "FFFF"));
    }
}
