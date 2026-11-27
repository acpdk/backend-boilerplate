use kernel::{
    AppError, AppState,
    privacy::{DataFuture, Declaration, PersonalData, Subject},
};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::profile;

#[derive(Debug)]
pub(crate) struct IdentityData;

async fn export(state: &AppState, user_id: Uuid) -> Result<Value, AppError> {
    let mut conn = state.db.acquire().await?;
    let Some(user) = profile::find_user(state, &mut conn, user_id).await? else {
        return Ok(Value::Null);
    };
    let created_at = sqlx::query_scalar!("SELECT created_at FROM identity.users WHERE id = $1", user_id)
        .fetch_one(&mut *conn)
        .await?;
    let sessions = sqlx::query!(
        "SELECT user_agent, ip_prefix, created_at, last_seen_at FROM identity.sessions WHERE user_id = $1",
        user_id
    )
    .fetch_all(&mut *conn)
    .await?;
    let passkeys = sqlx::query!(
        "SELECT name, created_at, last_used_at FROM identity.passkeys WHERE user_id = $1",
        user_id
    )
    .fetch_all(&mut *conn)
    .await?;
    let totp = sqlx::query_scalar!("SELECT confirmed_at FROM identity.totp WHERE user_id = $1", user_id)
        .fetch_optional(&mut *conn)
        .await?
        .flatten();
    Ok(json!({
        "id": user.id,
        "email": user.email,
        "name": user.name,
        "locale": user.locale,
        "email_verified": user.email_verified,
        "created_at": created_at.unix_timestamp(),
        "two_factor_enabled_at": totp.map(time::OffsetDateTime::unix_timestamp),
        "sessions": sessions.iter().map(|s| json!({
            "user_agent": s.user_agent, "network": s.ip_prefix,
            "created_at": s.created_at.unix_timestamp(), "last_seen_at": s.last_seen_at.unix_timestamp(),
        })).collect::<Vec<_>>(),
        "passkeys": passkeys.iter().map(|p| json!({
            "name": p.name, "created_at": p.created_at.unix_timestamp(),
            "last_used_at": p.last_used_at.map(time::OffsetDateTime::unix_timestamp),
        })).collect::<Vec<_>>(),
    }))
}

async fn erase(state: &AppState, user_id: Uuid) -> Result<(), AppError> {
    let grants = sqlx::query_as!(
        crate::oidc::Grant,
        r#"SELECT provider AS "provider!", refresh_sealed, client_id FROM identity.oauth_accounts WHERE user_id = $1"#,
        user_id
    )
    .fetch_all(&state.db)
    .await?;
    crate::oidc::revoke(state, user_id, &grants).await;
    sqlx::query!("DELETE FROM identity.users WHERE id = $1", user_id).execute(&state.db).await?;
    state.vault()?.shred(user_id).await
}

impl PersonalData for IdentityData {
    fn declaration(&self) -> Declaration {
        Declaration {
            module: "identity",
            categories: &[
                "email address",
                "name",
                "language",
                "password hash",
                "sign-in sessions (user agent, network prefix)",
                "two-factor secret and recovery code hashes",
                "passkey public keys",
            ],
            purpose: "Create, authenticate and secure user accounts",
            legal_basis: "Contract (GDPR Art. 6(1)(b)); account security under legitimate interest (Art. 6(1)(f))",
            retention: "Until the account is erased; idle sessions are deleted after the idle timeout",
            processors: &["Resend (transactional email delivery)"],
        }
    }

    fn export<'a>(&'a self, state: &'a AppState, subject: Subject) -> DataFuture<'a, Value> {
        Box::pin(async move {
            match subject {
                Subject::User(user_id) => export(state, user_id).await,
                Subject::Org(_) => Ok(Value::Null),
            }
        })
    }

    fn erase<'a>(&'a self, state: &'a AppState, subject: Subject) -> DataFuture<'a, ()> {
        Box::pin(async move {
            match subject {
                Subject::User(user_id) => erase(state, user_id).await,
                Subject::Org(_) => Ok(()),
            }
        })
    }
}
