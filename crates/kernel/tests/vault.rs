#![allow(clippy::unwrap_used)]

use kernel::{Vault, db};
use sqlx::PgPool;
use uuid::Uuid;

async fn vault(pool: &PgPool) -> Vault {
    db::vault_migrator().run(pool).await.unwrap();
    Vault::new(pool.clone(), &[1; 32], [2; 32]).unwrap()
}

#[sqlx::test(migrations = false)]
async fn encrypts_per_subject_and_shreds(pool: PgPool) {
    let vault = vault(&pool).await;
    let (ada, bob) = (Uuid::now_v7(), Uuid::now_v7());
    let sealed = vault.encrypt(ada, "users.email", "ada@example.com").await.unwrap();
    assert!(!String::from_utf8_lossy(&sealed).contains("ada@example.com"));
    assert_eq!(vault.decrypt(ada, "users.email", &sealed).await.unwrap().as_deref(), Some("ada@example.com"));
    assert!(vault.decrypt(ada, "users.name", &sealed).await.is_err());
    vault.encrypt(bob, "users.email", "bob@example.com").await.unwrap();
    assert!(vault.decrypt(bob, "users.email", &sealed).await.is_err());

    let keys: i64 =
        sqlx::query_scalar("SELECT count(*) FROM vault.data_keys").fetch_one(&pool).await.unwrap();
    assert_eq!(keys, 2);

    vault.shred(ada).await.unwrap();
    assert_eq!(vault.decrypt(ada, "users.email", &sealed).await.unwrap(), None);
    let fresh = Vault::new(pool.clone(), &[1; 32], [2; 32]).unwrap();
    assert_eq!(fresh.decrypt(ada, "users.email", &sealed).await.unwrap(), None);
}

#[sqlx::test(migrations = false)]
async fn keys_require_the_master_key(pool: PgPool) {
    let vault = vault(&pool).await;
    let subject = Uuid::now_v7();
    let sealed = vault.encrypt(subject, "notes.body", "secret").await.unwrap();
    let other = Vault::new(pool.clone(), &[9; 32], [2; 32]).unwrap();
    assert!(other.decrypt(subject, "notes.body", &sealed).await.is_err());
}

#[sqlx::test(migrations = false)]
async fn blind_indexes_are_keyed_and_stable(pool: PgPool) {
    let vault = vault(&pool).await;
    let other = Vault::new(pool.clone(), &[1; 32], [3; 32]).unwrap();
    assert_eq!(vault.blind_index("ada@example.com"), vault.blind_index("ada@example.com"));
    assert_ne!(vault.blind_index("ada@example.com"), vault.blind_index("bob@example.com"));
    assert_ne!(vault.blind_index("ada@example.com"), other.blind_index("ada@example.com"));
}
