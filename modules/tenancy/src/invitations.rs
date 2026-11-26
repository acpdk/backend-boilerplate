use std::{sync::Arc, time::Duration};

use axum::{
    extract::{Path, State},
    http::StatusCode,
};
use identity::Authenticated;
use kernel::{
    AppError, AppState, Permissions, SharedLimiter,
    audit::{self, Entry},
    db,
    http::Json,
    mail::{Action, Message, Notice, queue_mail},
    token,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    MEMBERS_INVITE, MEMBERS_READ,
    member::{Member, role_permissions, service},
    orgs::{authority, held},
};

const INVITATION_TTL_SECS: f64 = 604_800.0;
const ORG_INVITES: SharedLimiter = SharedLimiter::new("invite_org", 100, Duration::from_hours(24));
const RECIPIENT_INVITES: SharedLimiter = SharedLimiter::new("invite_to", 3, Duration::from_hours(1));

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Invite {
    email: String,
    role_id: Uuid,
}

#[utoipa::path(post, path = "/orgs/{org_id}/invitations", tag = "tenancy", params(("org_id" = uuid::Uuid, Path)), request_body = Invite, responses((status = "2XX", body = serde_json::Value), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn create(
    State(state): State<AppState>,
    member: Member,
    Json(input): Json<Invite>,
) -> Result<(StatusCode, Json<Value>), AppError> {
    member.require(MEMBERS_INVITE)?;
    let inviter = member.user()?.user_id;
    let email = identity::normalize_email(&input.email)?;
    let vault = state.vault()?;
    let mut tx = member.tx(&state.db).await?;
    let role = sqlx::query!(
        "SELECT r.builtin, r.permissions, o.name AS org_name FROM tenancy.roles r
         JOIN tenancy.organizations o ON o.id = r.org_id WHERE r.id = $1 AND r.org_id = $2",
        input.role_id,
        member.org_id
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::Invalid("unknown role".into()))?;
    let granted = role_permissions(member.registry(), role.builtin.as_deref(), &role.permissions);
    let caller = authority(&mut tx, &member).await?;
    if role.builtin.as_deref() == Some("owner")
        || (!caller.owner && !granted.is_subset_of(caller.permissions))
    {
        return Err(AppError::Forbidden);
    }
    ORG_INVITES.hit(&state, &member.org_id.to_string()).await?;
    RECIPIENT_INVITES.hit(&state, &format!("{}:{email}", member.org_id)).await?;
    let token = format!("{}.{}", member.org_id.simple(), token::random_token());
    let id = sqlx::query_scalar!(
        "INSERT INTO tenancy.invitations (org_id, email_index, email_sealed, role_id, token_hash, invited_by, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, now() + make_interval(secs => $7))
         ON CONFLICT (org_id, email_index) DO UPDATE SET role_id = excluded.role_id, token_hash = excluded.token_hash,
           invited_by = excluded.invited_by, expires_at = excluded.expires_at
         RETURNING id",
        member.org_id,
        vault.blind_index(&email),
        vault.encrypt(member.org_id, INVITATION_EMAIL, &email).await?,
        input.role_id,
        token::hash_token(&token),
        inviter,
        INVITATION_TTL_SECS
    )
    .fetch_one(&mut *tx)
    .await?;
    let link = format!("{}/accept-invitation#token={token}", service(&state)?.origin);
    let locale = identity::find_user(&state, &mut tx, inviter)
        .await?
        .map_or_else(|| "en".to_owned(), |user| user.locale);
    let message =
        Message::notice(&state, &locale, &email, &invitation_notice(&locale, &role.org_name, link))?;
    queue_mail(&state, &mut tx, &message).await?;
    member.audit(&mut tx, "tenancy.invitation_created", Some(id.to_string())).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
}

fn invitation_notice(locale: &str, org: &str, url: String) -> Notice {
    let (subject, body, label) = if locale == "es" {
        (
            format!("Invitación a {org}"),
            format!("Te han invitado a unirte a {org}. La invitación caduca en 7 días."),
            "Aceptar invitación",
        )
    } else {
        (
            format!("You are invited to {org}"),
            format!("You have been invited to join {org}. The invitation expires in 7 days."),
            "Accept invitation",
        )
    };
    Notice {
        heading: subject.clone(),
        subject,
        paragraphs: vec![body],
        action: Some(Action { label: label.to_owned(), url }),
    }
}

const INVITATION_EMAIL: &str = "tenancy.invitations.email";

#[derive(Serialize, utoipa::ToSchema)]
pub(crate) struct Invitation {
    id: Uuid,
    email: String,
    role_id: Uuid,
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
}

#[utoipa::path(get, path = "/orgs/{org_id}/invitations", tag = "tenancy", params(("org_id" = uuid::Uuid, Path)), responses((status = 200, body = Vec<Invitation>), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn list(
    State(state): State<AppState>,
    member: Member,
) -> Result<Json<Vec<Invitation>>, AppError> {
    member.require(MEMBERS_READ)?;
    let mut tx = member.tx(&state.db).await?;
    let rows = sqlx::query!(
        "SELECT id, email_sealed, role_id, expires_at FROM tenancy.invitations WHERE org_id = $1 AND expires_at > now()
         ORDER BY created_at",
        member.org_id
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let vault = state.vault()?;
    let mut invitations = Vec::with_capacity(rows.len());
    for row in rows {
        let email =
            vault.decrypt(member.org_id, INVITATION_EMAIL, &row.email_sealed).await?.unwrap_or_default();
        invitations.push(Invitation { id: row.id, email, role_id: row.role_id, expires_at: row.expires_at });
    }
    Ok(Json(invitations))
}

#[utoipa::path(delete, path = "/orgs/{org_id}/invitations/{id}", tag = "tenancy", params(("org_id" = uuid::Uuid, Path), ("id" = uuid::Uuid, Path)), responses((status = "2XX", description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn revoke(
    State(state): State<AppState>,
    member: Member,
    Path((_, id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, AppError> {
    member.require(MEMBERS_INVITE)?;
    let mut tx = member.tx(&state.db).await?;
    let deleted =
        sqlx::query!("DELETE FROM tenancy.invitations WHERE id = $2 AND org_id = $1", member.org_id, id)
            .execute(&mut *tx)
            .await?;
    if deleted.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    member.audit(&mut tx, "tenancy.invitation_revoked", Some(id.to_string())).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Accept {
    token: String,
}

#[utoipa::path(post, path = "/invitations/accept", tag = "tenancy", request_body = Accept, responses((status = 200, body = serde_json::Value), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn accept(
    State(state): State<AppState>,
    Authenticated(session): Authenticated,
    Json(input): Json<Accept>,
) -> Result<Json<Value>, AppError> {
    let invalid = || AppError::Invalid("invalid or expired invitation".into());
    let org_id =
        input.token.split_once('.').and_then(|(org, _)| Uuid::try_parse(org).ok()).ok_or_else(invalid)?;
    let mut tx = db::tenant_tx(&state.db, org_id).await?;
    sqlx::query_scalar!("SELECT id FROM tenancy.organizations WHERE id = $1 FOR UPDATE", org_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(invalid)?;
    let invitation = sqlx::query!(
        "DELETE FROM tenancy.invitations WHERE token_hash = $1 AND org_id = $2 AND expires_at > now()
         RETURNING email_index, role_id, invited_by",
        token::hash_token(&input.token),
        org_id
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(invalid)?;
    let registry = Arc::clone(state.service::<Arc<Permissions>>()?);
    let role =
        sqlx::query!("SELECT builtin, permissions FROM tenancy.roles WHERE id = $1", invitation.role_id)
            .fetch_one(&mut *tx)
            .await?;
    let granted = role_permissions(&registry, role.builtin.as_deref(), &role.permissions);
    let inviter = match invitation.invited_by {
        Some(inviter) => held(&mut tx, &registry, org_id, inviter).await?,
        None => None,
    };
    if !inviter.is_some_and(|inviter| inviter.owner || granted.is_subset_of(inviter.permissions)) {
        return Err(AppError::Forbidden);
    }
    let user =
        identity::find_user(&state, &mut tx, session.user_id).await?.ok_or(AppError::Unauthenticated)?;
    if !user.email_verified || state.vault()?.blind_index(&user.email) != invitation.email_index {
        return Err(AppError::Forbidden);
    }
    sqlx::query!(
        "INSERT INTO tenancy.memberships (org_id, user_id, role_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
        org_id,
        session.user_id,
        invitation.role_id
    )
    .execute(&mut *tx)
    .await?;
    audit::record(
        &mut tx,
        Entry {
            action: "tenancy.invitation_accepted",
            actor: Some(session.user_id),
            org: Some(org_id),
            ..Entry::default()
        },
    )
    .await?;
    tx.commit().await?;
    service(&state)?.forget(org_id, session.user_id);
    Ok(Json(json!({ "org_id": org_id })))
}
