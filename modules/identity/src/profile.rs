use kernel::{AppError, AppState};
use sqlx::PgConnection;
use uuid::Uuid;

pub(crate) const EMAIL: &str = "identity.users.email";
pub(crate) const NAME: &str = "identity.users.name";
pub(crate) const TOTP_SECRET: &str = "identity.totp.secret";

#[derive(Debug, Clone)]
pub struct UserProfile {
    pub id: Uuid,
    pub email: String,
    pub name: String,
    pub locale: String,
    pub email_verified: bool,
}

pub(crate) struct Sealed {
    pub index: Vec<u8>,
    pub email: Vec<u8>,
    pub name: Vec<u8>,
}

pub(crate) async fn seal(
    state: &AppState,
    user_id: Uuid,
    email: &str,
    name: &str,
) -> Result<Sealed, AppError> {
    let vault = state.vault()?;
    Ok(Sealed {
        index: vault.blind_index(email),
        email: vault.encrypt(user_id, EMAIL, email).await?,
        name: vault.encrypt(user_id, NAME, name).await?,
    })
}

pub(crate) fn email_index(state: &AppState, email: &str) -> Result<Vec<u8>, AppError> {
    Ok(state.vault()?.blind_index(email))
}

async fn open(
    state: &AppState,
    id: Uuid,
    email: &[u8],
    name: Option<&[u8]>,
    locale: String,
    email_verified: bool,
) -> Result<Option<UserProfile>, AppError> {
    let vault = state.vault()?;
    let Some(email) = vault.decrypt(id, EMAIL, email).await? else {
        return Ok(None);
    };
    let name = match name {
        Some(sealed) => vault.decrypt(id, NAME, sealed).await?.unwrap_or_default(),
        None => String::new(),
    };
    Ok(Some(UserProfile { id, email, name, locale, email_verified }))
}

pub async fn find_user(
    state: &AppState,
    conn: &mut PgConnection,
    user_id: Uuid,
) -> Result<Option<UserProfile>, AppError> {
    let Some(row) = sqlx::query!(
        r#"SELECT id, email_sealed, name_sealed, locale, email_verified_at IS NOT NULL AS "email_verified!"
           FROM identity.users WHERE id = $1"#,
        user_id
    )
    .fetch_optional(conn)
    .await?
    else {
        return Ok(None);
    };
    open(state, row.id, &row.email_sealed, row.name_sealed.as_deref(), row.locale, row.email_verified).await
}

pub async fn find_users(
    state: &AppState,
    conn: &mut PgConnection,
    user_ids: &[Uuid],
) -> Result<Vec<UserProfile>, AppError> {
    let rows = sqlx::query!(
        r#"SELECT id, email_sealed, name_sealed, locale, email_verified_at IS NOT NULL AS "email_verified!"
           FROM identity.users WHERE id = ANY($1)"#,
        user_ids
    )
    .fetch_all(conn)
    .await?;
    state.vault()?.preload(&rows.iter().map(|row| row.id).collect::<Vec<_>>()).await?;
    let mut profiles = Vec::with_capacity(rows.len());
    for row in rows {
        if let Some(profile) =
            open(state, row.id, &row.email_sealed, row.name_sealed.as_deref(), row.locale, row.email_verified)
                .await?
        {
            profiles.push(profile);
        }
    }
    Ok(profiles)
}

pub(crate) async fn require(
    state: &AppState,
    conn: &mut PgConnection,
    user_id: Uuid,
) -> Result<UserProfile, AppError> {
    find_user(state, conn, user_id).await?.ok_or(AppError::Unauthenticated)
}
