use kernel::{
    AppError, AppState, db,
    privacy::{DataFuture, Declaration, PersonalData, Subject},
};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{member::service, orgs::OrgDeleted};

#[derive(Debug)]
pub(crate) struct TenancyData;

async fn export_user(state: &AppState, user_id: Uuid) -> Result<Value, AppError> {
    let mut tx = db::user_tx(&state.db, user_id).await?;
    let rows = sqlx::query!(
        "SELECT o.id, o.name, r.name AS role, m.created_at FROM tenancy.memberships m
         JOIN tenancy.organizations o ON o.id = m.org_id JOIN tenancy.roles r ON r.id = m.role_id
         WHERE m.user_id = $1 ORDER BY m.created_at",
        user_id
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(json!({
        "memberships": rows.iter().map(|row| json!({
            "organization_id": row.id, "organization": row.name, "role": row.role,
            "joined_at": row.created_at.unix_timestamp(),
        })).collect::<Vec<_>>(),
    }))
}

async fn export_org(state: &AppState, org_id: Uuid) -> Result<Value, AppError> {
    let mut tx = db::tenant_tx(&state.db, org_id).await?;
    let org =
        sqlx::query!("SELECT name, require_mfa, created_at FROM tenancy.organizations WHERE id = $1", org_id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(org) = org else {
        return Ok(Value::Null);
    };
    let members = sqlx::query!(
        "SELECT m.user_id, r.name AS role, m.created_at FROM tenancy.memberships m
         JOIN tenancy.roles r ON r.id = m.role_id WHERE m.org_id = $1",
        org_id
    )
    .fetch_all(&mut *tx)
    .await?;
    let ids: Vec<Uuid> = members.iter().map(|member| member.user_id).collect();
    let profiles = identity::find_users(state, &mut tx, &ids).await?;
    let roles =
        sqlx::query!("SELECT name, builtin, permissions FROM tenancy.roles WHERE org_id = $1", org_id)
            .fetch_all(&mut *tx)
            .await?;
    let keys = sqlx::query!(
        "SELECT name, permissions, created_at, last_used_at, expires_at FROM tenancy.api_keys WHERE org_id = $1",
        org_id
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(json!({
        "name": org.name,
        "require_mfa": org.require_mfa,
        "created_at": org.created_at.unix_timestamp(),
        "members": members.iter().map(|member| {
            let email = profiles.iter().find(|p| p.id == member.user_id).map(|p| p.email.clone());
            json!({ "user_id": member.user_id, "email": email, "role": member.role, "joined_at": member.created_at.unix_timestamp() })
        }).collect::<Vec<_>>(),
        "roles": roles.iter().map(|role| json!({ "name": role.name, "builtin": role.builtin, "permissions": role.permissions })).collect::<Vec<_>>(),
        "api_keys": keys.iter().map(|key| json!({
            "name": key.name, "permissions": key.permissions, "created_at": key.created_at.unix_timestamp(),
            "last_used_at": key.last_used_at.map(time::OffsetDateTime::unix_timestamp), "expires_at": key.expires_at.map(time::OffsetDateTime::unix_timestamp),
        })).collect::<Vec<_>>(),
    }))
}

async fn owned_orgs(state: &AppState, user_id: Uuid) -> Result<Vec<Uuid>, AppError> {
    let mut tx = db::user_tx(&state.db, user_id).await?;
    let orgs = sqlx::query_scalar!(
        "SELECT m.org_id FROM tenancy.memberships m
         JOIN tenancy.roles r ON r.id = m.role_id AND r.builtin = 'owner'
         JOIN tenancy.organizations o ON o.id = m.org_id AND o.personal_owner IS NULL
         WHERE m.user_id = $1",
        user_id
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(orgs)
}

async fn sole_owner(conn: &mut sqlx::PgConnection, org_id: Uuid) -> Result<Option<String>, AppError> {
    Ok(sqlx::query_scalar!(
        "SELECT o.name FROM tenancy.organizations o WHERE o.id = $1
           AND (SELECT count(*) FROM tenancy.memberships m JOIN tenancy.roles r ON r.id = m.role_id
                WHERE m.org_id = o.id AND r.builtin = 'owner') = 1",
        org_id
    )
    .fetch_optional(conn)
    .await?)
}

async fn sole_owned(state: &AppState, user_id: Uuid) -> Result<Vec<String>, AppError> {
    let mut names = Vec::new();
    for org_id in owned_orgs(state, user_id).await? {
        let mut tx = db::tenant_tx(&state.db, org_id).await?;
        names.extend(sole_owner(&mut tx, org_id).await?);
        tx.commit().await?;
    }
    Ok(names)
}

async fn erase_user(state: &AppState, user_id: Uuid) -> Result<(), AppError> {
    check(state, user_id).await?;
    for org_id in owned_orgs(state, user_id).await? {
        let mut tx = db::tenant_tx(&state.db, org_id).await?;
        sqlx::query!("SELECT id FROM tenancy.organizations WHERE id = $1 FOR UPDATE", org_id)
            .fetch_one(&mut *tx)
            .await?;
        if let Some(name) = sole_owner(&mut tx, org_id).await? {
            return Err(AppError::Conflict(format!(
                "transfer ownership of {name} before deleting the account"
            )));
        }
        sqlx::query!("DELETE FROM tenancy.memberships WHERE org_id = $1 AND user_id = $2", org_id, user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        service(state)?.forget(org_id, user_id);
    }
    let mut tx = db::user_tx(&state.db, user_id).await?;
    let personal =
        sqlx::query_scalar!("SELECT id FROM tenancy.organizations WHERE personal_owner = $1", user_id)
            .fetch_optional(&mut *tx)
            .await?;
    tx.commit().await?;
    if let Some(org_id) = personal {
        let mut tx = db::tenant_tx(&state.db, org_id).await?;
        sqlx::query!("DELETE FROM tenancy.organizations WHERE id = $1", org_id).execute(&mut *tx).await?;
        state.jobs.publish(&mut tx, &OrgDeleted { org_id }).await?;
        tx.commit().await?;
        service(state)?.forget_org(org_id);
        state.vault()?.shred(org_id).await?;
    }
    Ok(())
}

async fn check(state: &AppState, user_id: Uuid) -> Result<(), AppError> {
    let owned = sole_owned(state, user_id).await?;
    if owned.is_empty() {
        Ok(())
    } else {
        Err(AppError::Conflict(format!(
            "transfer ownership of {} before deleting the account",
            owned.join(", ")
        )))
    }
}

impl PersonalData for TenancyData {
    fn declaration(&self) -> Declaration {
        Declaration {
            module: "tenancy",
            categories: &[
                "organization memberships and roles",
                "invited email addresses",
                "API key metadata",
            ],
            purpose: "Organize users into organizations and control what they can access",
            legal_basis: "Contract (GDPR Art. 6(1)(b))",
            retention: "Until the membership or organization is deleted; invitations expire after 7 days",
            processors: &["Resend (invitation emails)"],
        }
    }

    fn export<'a>(&'a self, state: &'a AppState, subject: Subject) -> DataFuture<'a, Value> {
        Box::pin(async move {
            match subject {
                Subject::User(user_id) => export_user(state, user_id).await,
                Subject::Org(org_id) => export_org(state, org_id).await,
            }
        })
    }

    fn erase<'a>(&'a self, state: &'a AppState, subject: Subject) -> DataFuture<'a, ()> {
        Box::pin(async move {
            match subject {
                Subject::User(user_id) => erase_user(state, user_id).await,
                Subject::Org(_) => Ok(()),
            }
        })
    }

    fn check_erasure<'a>(&'a self, state: &'a AppState, subject: Subject) -> DataFuture<'a, ()> {
        Box::pin(async move {
            match subject {
                Subject::User(user_id) => check(state, user_id).await,
                Subject::Org(_) => Ok(()),
            }
        })
    }
}
