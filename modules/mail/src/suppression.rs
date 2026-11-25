use kernel::{AppError, Vault};
use sqlx::PgConnection;

fn hash(vault: &Vault, email: &str) -> Vec<u8> {
    vault.blind_index(&email.trim().to_lowercase())
}

pub async fn is_suppressed(vault: &Vault, conn: &mut PgConnection, email: &str) -> Result<bool, AppError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM mail.suppressions WHERE email_hash = $1) AS "suppressed!""#,
        hash(vault, email)
    )
    .fetch_one(conn)
    .await?)
}

pub(crate) async fn suppress(
    vault: &Vault,
    conn: &mut PgConnection,
    emails: &[String],
    reason: &str,
) -> Result<(), AppError> {
    let hashes: Vec<Vec<u8>> = emails.iter().map(|email| hash(vault, email)).collect();
    sqlx::query!(
        "INSERT INTO mail.suppressions (email_hash, reason) SELECT unnest($1::bytea[]), $2 ON CONFLICT DO NOTHING",
        &hashes,
        reason
    )
    .execute(conn)
    .await?;
    Ok(())
}
