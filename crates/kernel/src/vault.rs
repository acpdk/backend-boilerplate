use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, Generate, KeyInit, Payload},
};
use hmac::{Hmac, Mac};
use moka::sync::Cache;
use rand::RngExt;
use sha2::Sha256;
use sqlx::{PgPool, postgres::PgListener};
use tokio::sync::watch;
use uuid::Uuid;

use crate::{AppError, AppState, ConfigError, Secret};

const VERSION: u8 = 1;
const NONCE_LEN: usize = 12;
const SHRED_CHANNEL: &str = "vault_shred";

#[derive(Clone)]
pub struct Vault {
    db: PgPool,
    kek: Aes256Gcm,
    blind_key: [u8; 32],
    keys: Cache<Uuid, Arc<Aes256Gcm>>,
    shreds: Arc<AtomicU64>,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Vault")
    }
}

pub(crate) fn parse_key(name: &'static str, secret: &Secret) -> Result<[u8; 32], ConfigError> {
    let bytes = hex::decode(secret.expose().trim()).map_err(|_| ConfigError::Invalid(name))?;
    bytes.try_into().map_err(|_| ConfigError::Invalid(name))
}

fn seal(cipher: &Aes256Gcm, aad: &str, plaintext: &[u8]) -> Result<Vec<u8>, AppError> {
    let nonce = Nonce::generate();
    let sealed = cipher
        .encrypt(&nonce, Payload { msg: plaintext, aad: aad.as_bytes() })
        .map_err(|_| AppError::internal("encryption failed"))?;
    Ok([&[VERSION][..], nonce.as_slice(), &sealed].concat())
}

fn open(cipher: &Aes256Gcm, aad: &str, data: &[u8]) -> Result<Vec<u8>, AppError> {
    let corrupt = || AppError::internal("ciphertext cannot be decrypted");
    let (version, rest) = data.split_first().ok_or_else(corrupt)?;
    if *version != VERSION || rest.len() < NONCE_LEN {
        return Err(corrupt());
    }
    let (nonce, sealed) = rest.split_at(NONCE_LEN);
    let nonce = Nonce::try_from(nonce).map_err(|_| corrupt())?;
    cipher.decrypt(&nonce, Payload { msg: sealed, aad: aad.as_bytes() }).map_err(|_| corrupt())
}

impl Vault {
    pub fn new(db: PgPool, master_key: &[u8; 32], blind_key: [u8; 32]) -> Result<Self, ConfigError> {
        let kek =
            Aes256Gcm::new_from_slice(master_key).map_err(|_| ConfigError::Invalid("APP_MASTER_KEY"))?;
        let keys = Cache::builder().time_to_live(Duration::from_secs(300)).max_capacity(100_000).build();
        Ok(Self { db, kek, blind_key, keys, shreds: Arc::default() })
    }

    #[must_use]
    pub fn blind_index(&self, value: &str) -> Vec<u8> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.blind_key)
            .unwrap_or_else(|_| unreachable!("HMAC accepts any key length"));
        mac.update(value.as_bytes());
        mac.finalize().into_bytes().to_vec()
    }

    pub async fn encrypt(&self, subject: Uuid, context: &str, plaintext: &str) -> Result<Vec<u8>, AppError> {
        let key = self.key(subject, true).await?.ok_or_else(|| AppError::internal("data key missing"))?;
        seal(&key, &aad(subject, context), plaintext.as_bytes())
    }

    pub async fn decrypt(
        &self,
        subject: Uuid,
        context: &str,
        ciphertext: &[u8],
    ) -> Result<Option<String>, AppError> {
        let Some(key) = self.key(subject, false).await? else {
            return Ok(None);
        };
        let plaintext = open(&key, &aad(subject, context), ciphertext)?;
        String::from_utf8(plaintext).map(Some).map_err(AppError::internal)
    }

    pub async fn ping(&self) -> Result<(), AppError> {
        sqlx::query!("SELECT 1 AS ready").fetch_one(&self.db).await?;
        Ok(())
    }

    pub async fn preload(&self, subjects: &[Uuid]) -> Result<(), AppError> {
        let missing: Vec<Uuid> =
            subjects.iter().copied().filter(|subject| !self.keys.contains_key(subject)).collect();
        if missing.is_empty() {
            return Ok(());
        }
        let generation = self.shreds.load(Ordering::SeqCst);
        let rows = sqlx::query!(
            "SELECT subject_id, wrapped_key FROM vault.data_keys WHERE subject_id = ANY($1)",
            &missing
        )
        .fetch_all(&self.db)
        .await?;
        for row in rows {
            self.unwrap_key(row.subject_id, &row.wrapped_key)?;
        }
        if self.shreds.load(Ordering::SeqCst) != generation {
            self.keys.invalidate_all();
        }
        Ok(())
    }

    pub async fn shred(&self, subject: Uuid) -> Result<(), AppError> {
        let mut tx = self.db.begin().await?;
        sqlx::query!("DELETE FROM vault.data_keys WHERE subject_id = $1", subject).execute(&mut *tx).await?;
        sqlx::query!("SELECT pg_notify($1, $2)", SHRED_CHANNEL, subject.to_string())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        self.evict(Some(subject));
        Ok(())
    }

    pub async fn watch_shreds(
        self: Arc<Self>,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), sqlx::Error> {
        while !*shutdown.borrow() {
            if let Err(error) = self.listen_shreds(&mut shutdown).await {
                tracing::warn!(%error, "vault key watcher interrupted");
                self.evict(None);
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_secs(1)) => {}
                    _ = shutdown.changed() => {}
                }
            }
        }
        Ok(())
    }

    async fn listen_shreds(&self, shutdown: &mut watch::Receiver<bool>) -> Result<(), sqlx::Error> {
        let mut listener = PgListener::connect_with(&self.db).await?;
        listener.eager_reconnect(false);
        listener.listen(SHRED_CHANNEL).await?;
        self.evict(None);
        while !*shutdown.borrow() {
            tokio::select! {
                notification = listener.try_recv() => match notification? {
                    Some(notification) => self.evict(Uuid::try_parse(notification.payload()).ok()),
                    None => return Err(sqlx::Error::Protocol("listener connection lost".into())),
                },
                _ = shutdown.changed() => {}
            }
        }
        Ok(())
    }

    fn evict(&self, subject: Option<Uuid>) {
        self.shreds.fetch_add(1, Ordering::SeqCst);
        match subject {
            Some(subject) => self.keys.invalidate(&subject),
            None => self.keys.invalidate_all(),
        }
    }

    async fn key(&self, subject: Uuid, create: bool) -> Result<Option<Arc<Aes256Gcm>>, AppError> {
        if let Some(key) = self.keys.get(&subject) {
            return Ok(Some(key));
        }
        let generation = self.shreds.load(Ordering::SeqCst);
        let mut wrapped =
            sqlx::query_scalar!("SELECT wrapped_key FROM vault.data_keys WHERE subject_id = $1", subject)
                .fetch_optional(&self.db)
                .await?;
        if wrapped.is_none() && create {
            let fresh: [u8; 32] = rand::rng().random();
            let sealed = seal(&self.kek, &format!("dek:{subject}"), &fresh)?;
            sqlx::query!(
                "INSERT INTO vault.data_keys (subject_id, wrapped_key) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                subject,
                sealed
            )
            .execute(&self.db)
            .await?;
            wrapped =
                sqlx::query_scalar!("SELECT wrapped_key FROM vault.data_keys WHERE subject_id = $1", subject)
                    .fetch_optional(&self.db)
                    .await?;
        }
        let Some(wrapped) = wrapped else {
            return Ok(None);
        };
        let key = self.unwrap_key(subject, &wrapped)?;
        if self.shreds.load(Ordering::SeqCst) != generation {
            self.keys.invalidate(&subject);
        }
        Ok(Some(key))
    }

    fn unwrap_key(&self, subject: Uuid, wrapped: &[u8]) -> Result<Arc<Aes256Gcm>, AppError> {
        let raw = open(&self.kek, &format!("dek:{subject}"), wrapped)?;
        let key = Arc::new(Aes256Gcm::new_from_slice(&raw).map_err(AppError::internal)?);
        self.keys.insert(subject, Arc::clone(&key));
        Ok(key)
    }
}

fn aad(subject: Uuid, context: &str) -> String {
    format!("{context}:{subject}")
}

impl AppState {
    pub fn vault(&self) -> Result<&Arc<Vault>, AppError> {
        self.service::<Arc<Vault>>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seals_with_bound_context() {
        let cipher = Aes256Gcm::new_from_slice(&[7; 32]).unwrap();
        let sealed = seal(&cipher, "users.email:1", b"ada@example.com").unwrap();
        assert_eq!(sealed[0], VERSION);
        assert_eq!(open(&cipher, "users.email:1", &sealed).unwrap(), b"ada@example.com");
        assert!(open(&cipher, "users.email:2", &sealed).is_err());
        let mut tampered = sealed.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(open(&cipher, "users.email:1", &tampered).is_err());
        assert_ne!(seal(&cipher, "x", b"same").unwrap(), seal(&cipher, "x", b"same").unwrap());
    }

    #[sqlx::test(migrations = false)]
    async fn shredding_on_one_replica_evicts_the_key_on_others(db: PgPool) {
        crate::db::vault_migrator().run(&db).await.unwrap();
        let subject = Uuid::now_v7();
        let first = Arc::new(Vault::new(db.clone(), &[1; 32], [2; 32]).unwrap());
        let second = Vault::new(db, &[1; 32], [2; 32]).unwrap();
        let sealed = first.encrypt(subject, "test", "secret").await.unwrap();
        let (stop, stopped) = watch::channel(false);
        let watcher = tokio::spawn(Arc::clone(&first).watch_shreds(stopped));
        tokio::time::sleep(Duration::from_millis(200)).await;
        second.shred(subject).await.unwrap();
        let mut evicted = false;
        for _ in 0..50 {
            if first.decrypt(subject, "test", &sealed).await.unwrap().is_none() {
                evicted = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        stop.send(true).unwrap();
        watcher.await.unwrap().unwrap();
        assert!(evicted);
    }

    #[test]
    fn parses_hex_keys() {
        assert!(parse_key("K", &Secret::new("ab".repeat(32))).is_ok());
        assert!(parse_key("K", &Secret::new("ab".repeat(31))).is_err());
        assert!(parse_key("K", &Secret::new("zz".repeat(32))).is_err());
    }
}
