use axum::{
    extract::{Path, State},
    http::StatusCode,
};
use kernel::{AppError, AppState, http::Json, token};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    API_KEYS_MANAGE,
    member::{Member, api_key, service},
    orgs::clean_name,
};

#[derive(Serialize, utoipa::ToSchema)]
pub(crate) struct ApiKey {
    id: Uuid,
    name: String,
    permissions: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    last_used_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    expires_at: Option<OffsetDateTime>,
}

#[utoipa::path(get, path = "/orgs/{org_id}/api-keys", tag = "tenancy", params(("org_id" = uuid::Uuid, Path)), responses((status = 200, body = Vec<ApiKey>), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn list(
    State(state): State<AppState>,
    member: Member,
) -> Result<Json<Vec<ApiKey>>, AppError> {
    member.require(API_KEYS_MANAGE)?;
    let mut tx = member.tx(&state.db).await?;
    let keys = sqlx::query_as!(
        ApiKey,
        "SELECT id, name, permissions, created_at, last_used_at, expires_at FROM tenancy.api_keys
         WHERE org_id = $1 ORDER BY created_at",
        member.org_id
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(keys))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateKey {
    name: String,
    permissions: Vec<String>,
    expires_in_days: Option<u16>,
}

#[utoipa::path(post, path = "/orgs/{org_id}/api-keys", tag = "tenancy", params(("org_id" = uuid::Uuid, Path)), request_body = CreateKey, responses((status = "2XX", body = serde_json::Value), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn create(
    State(state): State<AppState>,
    member: Member,
    Json(input): Json<CreateKey>,
) -> Result<(StatusCode, Json<Value>), AppError> {
    member.require(API_KEYS_MANAGE)?;
    let creator = member.user()?;
    creator.require_recent()?;
    let name = clean_name(&input.name)?;
    let set = member.grantable(&input.permissions)?;
    let permissions: Vec<String> = member.registry().names(set).into_iter().map(str::to_owned).collect();
    let key = api_key(member.org_id);
    let mut tx = member.tx(&state.db).await?;
    let id = sqlx::query_scalar!(
        "INSERT INTO tenancy.api_keys (org_id, name, token_hash, permissions, created_by, expires_at)
         VALUES ($1, $2, $3, $4, $5, now() + make_interval(days => $6)) RETURNING id",
        member.org_id,
        name,
        token::hash_token(&key),
        &permissions,
        creator.user_id,
        input.expires_in_days.map(i32::from)
    )
    .fetch_one(&mut *tx)
    .await?;
    member.audit(&mut tx, "tenancy.api_key_created", Some(id.to_string())).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(json!({ "id": id, "key": key }))))
}

#[utoipa::path(delete, path = "/orgs/{org_id}/api-keys/{id}", tag = "tenancy", params(("org_id" = uuid::Uuid, Path), ("id" = uuid::Uuid, Path)), responses((status = "2XX", description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn revoke(
    State(state): State<AppState>,
    member: Member,
    Path((_, id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, AppError> {
    member.require(API_KEYS_MANAGE)?;
    let mut tx = member.tx(&state.db).await?;
    let hash = sqlx::query_scalar!(
        "DELETE FROM tenancy.api_keys WHERE id = $2 AND org_id = $1 RETURNING token_hash",
        member.org_id,
        id
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AppError::NotFound)?;
    member.audit(&mut tx, "tenancy.api_key_revoked", Some(id.to_string())).await?;
    tx.commit().await?;
    service(&state)?.forget_key(&hash);
    Ok(StatusCode::NO_CONTENT)
}
