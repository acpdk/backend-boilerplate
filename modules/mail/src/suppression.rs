use kernel::{AppError, token};
use sqlx::PgConnection;

fn hash(email: &str) -> Vec<u8> {
    token::hash_token(&email.trim().to_lowercase())
}

pub async fn is_suppressed(conn: &mut PgConnection, email: &str) -> Result<bool, AppError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM mail.suppressions WHERE email_hash = $1) AS "suppressed!""#,
        hash(email)
    )
    .fetch_one(conn)
    .await?)
}

pub(crate) async fn suppress(
    conn: &mut PgConnection,
    emails: &[String],
    reason: &str,
) -> Result<(), AppError> {
    let hashes: Vec<Vec<u8>> = emails.iter().map(|email| hash(email)).collect();
    sqlx::query!(
        "INSERT INTO mail.suppressions (email_hash, reason) SELECT unnest($1::bytea[]), $2 ON CONFLICT DO NOTHING",
        &hashes,
        reason
    )
    .execute(conn)
    .await?;
    Ok(())
}
