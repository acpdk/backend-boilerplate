use axum::{
    extract::{Path, State},
    http::StatusCode,
};
use kernel::{AppError, AppState, http::Json};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    MEMBERS_READ, ROLES_MANAGE,
    member::{Member, role_permissions, service},
    orgs::{authority, clean_name, conflict, lock_org},
};

async fn guard_role(
    tx: &mut sqlx::PgConnection,
    member: &Member,
    role_id: Uuid,
    granted: Option<&[String]>,
) -> Result<(), AppError> {
    lock_org(tx, member.org_id).await?;
    let caller = authority(tx, member).await?;
    let role = sqlx::query!(
        "SELECT permissions FROM tenancy.roles WHERE id = $1 AND org_id = $2 AND builtin IS NULL",
        role_id,
        member.org_id
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AppError::NotFound)?;
    let held = role_permissions(member.registry(), None, &role.permissions);
    let granted = granted.map_or(held, |names| member.registry().set(names.iter().map(String::as_str)));
    let within = held.is_subset_of(caller.permissions) && granted.is_subset_of(caller.permissions);
    if !(caller.owner || within) {
        return Err(AppError::Forbidden);
    }
    Ok(())
}

#[derive(Serialize, utoipa::ToSchema)]
pub(crate) struct Role {
    id: Uuid,
    name: String,
    builtin: Option<String>,
    permissions: Vec<&'static str>,
}

#[utoipa::path(get, path = "/orgs/{org_id}/roles", tag = "tenancy", params(("org_id" = uuid::Uuid, Path)), responses((status = 200, body = Vec<Role>), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn list(State(state): State<AppState>, member: Member) -> Result<Json<Vec<Role>>, AppError> {
    member.require(MEMBERS_READ)?;
    let mut tx = member.tx(&state.db).await?;
    let rows = sqlx::query!(
        "SELECT id, name, builtin, permissions FROM tenancy.roles WHERE org_id = $1 ORDER BY builtin NULLS LAST, name",
        member.org_id
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(
        rows.into_iter()
            .map(|row| Role {
                permissions: member.registry().names(role_permissions(
                    member.registry(),
                    row.builtin.as_deref(),
                    &row.permissions,
                )),
                id: row.id,
                name: row.name,
                builtin: row.builtin,
            })
            .collect(),
    ))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct RoleInput {
    name: Option<String>,
    permissions: Option<Vec<String>>,
}

fn validated(member: &Member, input: &RoleInput) -> Result<(Option<String>, Option<Vec<String>>), AppError> {
    let name = input.name.as_deref().map(clean_name).transpose()?;
    let permissions = input
        .permissions
        .as_deref()
        .map(|names| {
            member
                .grantable(names)
                .map(|set| member.registry().names(set).into_iter().map(str::to_owned).collect())
        })
        .transpose()?;
    Ok((name, permissions))
}

#[utoipa::path(post, path = "/orgs/{org_id}/roles", tag = "tenancy", params(("org_id" = uuid::Uuid, Path)), request_body = RoleInput, responses((status = "2XX", body = serde_json::Value), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn create(
    State(state): State<AppState>,
    member: Member,
    Json(input): Json<RoleInput>,
) -> Result<(StatusCode, Json<Value>), AppError> {
    member.require(ROLES_MANAGE)?;
    let (name, permissions) = validated(&member, &input)?;
    let name = name.ok_or_else(|| AppError::Invalid("name is required".into()))?;
    let mut tx = member.tx(&state.db).await?;
    let id = sqlx::query_scalar!(
        "INSERT INTO tenancy.roles (org_id, name, permissions) VALUES ($1, $2, $3) RETURNING id",
        member.org_id,
        name,
        &permissions.unwrap_or_default()
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(|error| conflict(error, "a role with this name already exists"))?;
    member.audit(&mut tx, "tenancy.role_created", Some(id.to_string())).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
}

#[utoipa::path(patch, path = "/orgs/{org_id}/roles/{role_id}", tag = "tenancy", params(("org_id" = uuid::Uuid, Path), ("role_id" = uuid::Uuid, Path)), request_body = RoleInput, responses((status = "2XX", description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn update(
    State(state): State<AppState>,
    member: Member,
    Path((_, role_id)): Path<(Uuid, Uuid)>,
    Json(input): Json<RoleInput>,
) -> Result<StatusCode, AppError> {
    member.require(ROLES_MANAGE)?;
    let (name, permissions) = validated(&member, &input)?;
    let mut tx = member.tx(&state.db).await?;
    guard_role(&mut tx, &member, role_id, permissions.as_deref()).await?;
    let updated = sqlx::query!(
        "UPDATE tenancy.roles SET name = coalesce($3, name), permissions = coalesce($4, permissions)
         WHERE id = $2 AND org_id = $1 AND builtin IS NULL",
        member.org_id,
        role_id,
        name,
        permissions.as_deref()
    )
    .execute(&mut *tx)
    .await
    .map_err(|error| conflict(error, "a role with this name already exists"))?;
    if updated.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    member.audit(&mut tx, "tenancy.role_updated", Some(role_id.to_string())).await?;
    tx.commit().await?;
    service(&state)?.forget_org(member.org_id);
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(delete, path = "/orgs/{org_id}/roles/{role_id}", tag = "tenancy", params(("org_id" = uuid::Uuid, Path), ("role_id" = uuid::Uuid, Path)), responses((status = "2XX", description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn delete(
    State(state): State<AppState>,
    member: Member,
    Path((_, role_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, AppError> {
    member.require(ROLES_MANAGE)?;
    let mut tx = member.tx(&state.db).await?;
    guard_role(&mut tx, &member, role_id, None).await?;
    let deleted = sqlx::query!(
        "DELETE FROM tenancy.roles WHERE id = $2 AND org_id = $1 AND builtin IS NULL",
        member.org_id,
        role_id
    )
    .execute(&mut *tx)
    .await
    .map_err(|error| conflict(error, "the role is still assigned to members"))?;
    if deleted.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    member.audit(&mut tx, "tenancy.role_deleted", Some(role_id.to_string())).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
