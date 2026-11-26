use std::collections::HashMap;

use axum::{
    extract::{Path, State},
    http::StatusCode,
};
use identity::{Authenticated, UserRegistered};
use kernel::{
    AppError, AppState, Event, PermissionSet, Permissions,
    audit::{self, Entry},
    db,
    http::Json,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    MEMBERS_MANAGE, MEMBERS_READ, ORG_UPDATE,
    member::{Actor, Member, service},
};

const BUILTIN_ROLES: [(&str, &str); 4] =
    [("owner", "Owner"), ("admin", "Admin"), ("member", "Member"), ("billing", "Billing")];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgCreated {
    pub org_id: Uuid,
}

impl Event for OrgCreated {
    const NAME: &'static str = "tenancy.org_created";
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgDeleted {
    pub org_id: Uuid,
}

impl Event for OrgDeleted {
    const NAME: &'static str = "tenancy.org_deleted";
}

pub(crate) fn clean_name(raw: &str) -> Result<String, AppError> {
    let name = raw.trim();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return Err(AppError::Invalid("name must have between 1 and 100 characters".into()));
    }
    Ok(name.to_owned())
}

pub(crate) fn conflict(error: sqlx::Error, message: &str) -> AppError {
    match &error {
        sqlx::Error::Database(db) if matches!(db.code().as_deref(), Some("23505" | "23503")) => {
            AppError::Conflict(message.to_owned())
        }
        _ => error.into(),
    }
}

async fn create(state: &AppState, name: &str, owner: Uuid, personal: bool) -> Result<Option<Uuid>, AppError> {
    let org_id = Uuid::now_v7();
    let mut tx = db::tenant_tx(&state.db, org_id).await?;
    let created = sqlx::query_scalar!(
        "INSERT INTO tenancy.organizations (id, name, personal_owner) VALUES ($1, $2, $3)
         ON CONFLICT (personal_owner) DO NOTHING RETURNING id",
        org_id,
        name,
        personal.then_some(owner)
    )
    .fetch_optional(&mut *tx)
    .await?;
    if created.is_none() {
        return Ok(None);
    }
    let (builtins, names): (Vec<&str>, Vec<&str>) = BUILTIN_ROLES.into_iter().unzip();
    let owner_role = sqlx::query_scalar!(
        r#"WITH inserted AS (
             INSERT INTO tenancy.roles (org_id, builtin, name) SELECT $1, * FROM unnest($2::text[], $3::text[])
             RETURNING id, builtin
           )
           SELECT id AS "id!" FROM inserted WHERE builtin = 'owner'"#,
        org_id,
        &builtins as &[&str],
        &names as &[&str]
    )
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query!(
        "INSERT INTO tenancy.memberships (org_id, user_id, role_id) VALUES ($1, $2, $3)",
        org_id,
        owner,
        owner_role
    )
    .execute(&mut *tx)
    .await?;
    state.jobs.publish(&mut tx, &OrgCreated { org_id }).await?;
    audit::record(
        &mut tx,
        Entry { action: "tenancy.org_created", actor: Some(owner), org: Some(org_id), ..Entry::default() },
    )
    .await?;
    tx.commit().await?;
    Ok(Some(org_id))
}

pub(crate) async fn create_personal(state: AppState, event: UserRegistered) -> Result<(), AppError> {
    create(&state, "Personal", event.user_id, true).await.map(|_| ())
}

#[derive(Serialize, utoipa::ToSchema)]
pub(crate) struct OrgSummary {
    id: Uuid,
    name: String,
    personal: bool,
    role: String,
}

#[utoipa::path(get, path = "/orgs", tag = "tenancy", responses((status = 200, body = Vec<OrgSummary>), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn list(
    State(state): State<AppState>,
    Authenticated(session): Authenticated,
) -> Result<Json<Vec<OrgSummary>>, AppError> {
    let mut tx = db::user_tx(&state.db, session.user_id).await?;
    let orgs = sqlx::query_as!(
        OrgSummary,
        r#"SELECT o.id, o.name, o.personal_owner IS NOT NULL AS "personal!", r.name AS role
           FROM tenancy.memberships m
           JOIN tenancy.organizations o ON o.id = m.org_id
           JOIN tenancy.roles r ON r.id = m.role_id
           WHERE m.user_id = $1 ORDER BY o.created_at"#,
        session.user_id
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(orgs))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateOrg {
    name: String,
}

#[utoipa::path(post, path = "/orgs", tag = "tenancy", request_body = CreateOrg, responses((status = "2XX", body = serde_json::Value), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn create_org(
    State(state): State<AppState>,
    Authenticated(session): Authenticated,
    Json(input): Json<CreateOrg>,
) -> Result<(StatusCode, Json<Value>), AppError> {
    if !session.email_verified {
        return Err(AppError::Forbidden);
    }
    let name = clean_name(&input.name)?;
    let id = create(&state, &name, session.user_id, false).await?.ok_or(AppError::NotFound)?;
    Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
}

#[derive(Serialize, utoipa::ToSchema)]
pub(crate) struct OrgDetail {
    id: Uuid,
    name: String,
    personal: bool,
    require_mfa: bool,
    require_device_bound_admins: bool,
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
    owner: bool,
    permissions: Vec<&'static str>,
}

#[utoipa::path(get, path = "/orgs/{org_id}", tag = "tenancy", params(("org_id" = uuid::Uuid, Path)), responses((status = 200, body = OrgDetail), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn get(State(state): State<AppState>, member: Member) -> Result<Json<OrgDetail>, AppError> {
    let mut tx = member.tx(&state.db).await?;
    let org = sqlx::query!(
        r#"SELECT id, name, personal_owner IS NOT NULL AS "personal!", require_mfa, require_device_bound_admins, created_at
           FROM tenancy.organizations WHERE id = $1"#,
        member.org_id
    )
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(OrgDetail {
        id: org.id,
        name: org.name,
        personal: org.personal,
        require_mfa: org.require_mfa,
        require_device_bound_admins: org.require_device_bound_admins,
        created_at: org.created_at,
        owner: member.owner,
        permissions: member.registry().names(member.permissions),
    }))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpdateOrg {
    name: Option<String>,
    require_mfa: Option<bool>,
    require_device_bound_admins: Option<bool>,
}

#[utoipa::path(patch, path = "/orgs/{org_id}", tag = "tenancy", params(("org_id" = uuid::Uuid, Path)), request_body = UpdateOrg, responses((status = "2XX", description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn update(
    State(state): State<AppState>,
    member: Member,
    Json(input): Json<UpdateOrg>,
) -> Result<StatusCode, AppError> {
    member.require(ORG_UPDATE)?;
    let name = input.name.as_deref().map(clean_name).transpose()?;
    let mut tx = member.tx(&state.db).await?;
    sqlx::query!(
        "UPDATE tenancy.organizations SET name = coalesce($2, name), require_mfa = coalesce($3, require_mfa),
           require_device_bound_admins = coalesce($4, require_device_bound_admins) WHERE id = $1",
        member.org_id,
        name,
        input.require_mfa,
        input.require_device_bound_admins
    )
    .execute(&mut *tx)
    .await?;
    member.audit(&mut tx, "tenancy.org_updated", None).await?;
    tx.commit().await?;
    service(&state)?.forget_org(member.org_id);
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(delete, path = "/orgs/{org_id}", tag = "tenancy", params(("org_id" = uuid::Uuid, Path)), responses((status = "2XX", description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn delete(State(state): State<AppState>, member: Member) -> Result<StatusCode, AppError> {
    let mut tx = member.tx(&state.db).await?;
    lock_org(&mut tx, member.org_id).await?;
    require_current_owner(&mut tx, &member).await?;
    let deleted = sqlx::query!(
        "DELETE FROM tenancy.organizations WHERE id = $1 AND personal_owner IS NULL",
        member.org_id
    )
    .execute(&mut *tx)
    .await?;
    if deleted.rows_affected() == 0 {
        return Err(AppError::Conflict("personal organizations cannot be deleted".into()));
    }
    state.jobs.publish(&mut tx, &OrgDeleted { org_id: member.org_id }).await?;
    member.audit(&mut tx, "tenancy.org_deleted", None).await?;
    tx.commit().await?;
    service(&state)?.forget_org(member.org_id);
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, utoipa::ToSchema)]
pub(crate) struct MemberInfo {
    user_id: Uuid,
    email: String,
    name: String,
    role_id: Uuid,
    role: String,
    #[serde(with = "time::serde::rfc3339")]
    joined_at: OffsetDateTime,
}

#[utoipa::path(get, path = "/orgs/{org_id}/members", tag = "tenancy", params(("org_id" = uuid::Uuid, Path)), responses((status = 200, body = Vec<MemberInfo>), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn members(
    State(state): State<AppState>,
    member: Member,
) -> Result<Json<Vec<MemberInfo>>, AppError> {
    member.require(MEMBERS_READ)?;
    let mut tx = member.tx(&state.db).await?;
    let rows = sqlx::query!(
        "SELECT m.user_id, m.role_id, r.name AS role, m.created_at FROM tenancy.memberships m
         JOIN tenancy.roles r ON r.id = m.role_id WHERE m.org_id = $1 ORDER BY m.created_at",
        member.org_id
    )
    .fetch_all(&mut *tx)
    .await?;
    let ids: Vec<Uuid> = rows.iter().map(|row| row.user_id).collect();
    let profiles: HashMap<Uuid, identity::UserProfile> = identity::find_users(&state, &mut tx, &ids)
        .await?
        .into_iter()
        .map(|profile| (profile.id, profile))
        .collect();
    tx.commit().await?;
    let members: Vec<MemberInfo> = rows
        .into_iter()
        .filter_map(|row| {
            let profile = profiles.get(&row.user_id)?;
            Some(MemberInfo {
                user_id: row.user_id,
                email: profile.email.clone(),
                name: profile.name.clone(),
                role_id: row.role_id,
                role: row.role,
                joined_at: row.created_at,
            })
        })
        .collect();
    Ok(Json(members))
}

pub(crate) async fn shred_org(state: AppState, event: OrgDeleted) -> Result<(), AppError> {
    state.vault()?.shred(event.org_id).await
}

pub(crate) async fn lock_org(conn: &mut PgConnection, org_id: Uuid) -> Result<Option<Uuid>, AppError> {
    Ok(sqlx::query_scalar!(
        "SELECT personal_owner FROM tenancy.organizations WHERE id = $1 FOR UPDATE",
        org_id
    )
    .fetch_one(conn)
    .await?)
}

pub(crate) struct Held {
    pub owner: bool,
    pub permissions: PermissionSet,
}

pub(crate) async fn authority(conn: &mut PgConnection, member: &Member) -> Result<Held, AppError> {
    match &member.actor {
        Actor::User(user) => role_of(conn, member, user.user_id).await?.ok_or(AppError::Forbidden),
        Actor::ApiKey(key_id) => {
            let row = sqlx::query!(
                "SELECT k.permissions, r.builtin, r.permissions AS held FROM tenancy.api_keys k
                 JOIN tenancy.memberships m ON m.org_id = k.org_id AND m.user_id = k.created_by
                 JOIN tenancy.roles r ON r.id = m.role_id
                 WHERE k.id = $1 AND k.org_id = $2 AND (k.expires_at IS NULL OR k.expires_at > now())",
                key_id,
                member.org_id
            )
            .fetch_optional(conn)
            .await?
            .ok_or(AppError::Forbidden)?;
            let registry = member.registry();
            let permissions = registry
                .set(row.permissions.iter().map(String::as_str))
                .intersection(crate::member::role_permissions(registry, row.builtin.as_deref(), &row.held));
            Ok(Held { owner: false, permissions })
        }
    }
}

pub(crate) async fn held(
    conn: &mut PgConnection,
    registry: &Permissions,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<Option<Held>, AppError> {
    let row = sqlx::query!(
        "SELECT r.builtin, r.permissions FROM tenancy.memberships m
         JOIN tenancy.roles r ON r.id = m.role_id WHERE m.org_id = $1 AND m.user_id = $2",
        org_id,
        user_id
    )
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|row| Held {
        owner: row.builtin.as_deref() == Some("owner"),
        permissions: crate::member::role_permissions(registry, row.builtin.as_deref(), &row.permissions),
    }))
}

async fn role_of(conn: &mut PgConnection, member: &Member, user_id: Uuid) -> Result<Option<Held>, AppError> {
    held(conn, member.registry(), member.org_id, user_id).await
}

async fn require_current_owner(conn: &mut PgConnection, member: &Member) -> Result<Uuid, AppError> {
    let me = member.require_owner()?.user_id;
    match role_of(conn, member, me).await? {
        Some(held) if held.owner => Ok(me),
        _ => Err(AppError::Forbidden),
    }
}

async fn owners(conn: &mut PgConnection, org_id: Uuid) -> Result<i64, AppError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT count(*) AS "count!" FROM tenancy.memberships m JOIN tenancy.roles r ON r.id = m.role_id
           WHERE m.org_id = $1 AND r.builtin = 'owner'"#,
        org_id
    )
    .fetch_one(conn)
    .await?)
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChangeRole {
    role_id: Uuid,
}

#[utoipa::path(patch, path = "/orgs/{org_id}/members/{user_id}", tag = "tenancy", params(("org_id" = uuid::Uuid, Path), ("user_id" = uuid::Uuid, Path)), request_body = ChangeRole, responses((status = "2XX", description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn change_role(
    State(state): State<AppState>,
    member: Member,
    Path((_, user_id)): Path<(Uuid, Uuid)>,
    Json(input): Json<ChangeRole>,
) -> Result<StatusCode, AppError> {
    member.require(MEMBERS_MANAGE)?;
    let mut tx = member.tx(&state.db).await?;
    lock_org(&mut tx, member.org_id).await?;
    let caller = authority(&mut tx, &member).await?;
    let current = role_of(&mut tx, &member, user_id).await?.ok_or(AppError::NotFound)?;
    let role = sqlx::query!(
        "SELECT builtin, permissions FROM tenancy.roles WHERE id = $1 AND org_id = $2",
        input.role_id,
        member.org_id
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::Invalid("unknown role".into()))?;
    let granted =
        crate::member::role_permissions(member.registry(), role.builtin.as_deref(), &role.permissions);
    let touches_owner = current.owner || role.builtin.as_deref() == Some("owner");
    let outranked =
        !granted.is_subset_of(caller.permissions) || !current.permissions.is_subset_of(caller.permissions);
    if !caller.owner && (touches_owner || outranked) {
        return Err(AppError::Forbidden);
    }
    if touches_owner {
        member.require_owner()?;
    }
    if current.owner && role.builtin.as_deref() != Some("owner") && owners(&mut tx, member.org_id).await? <= 1
    {
        return Err(AppError::Conflict("an organization needs at least one owner".into()));
    }
    sqlx::query!(
        "UPDATE tenancy.memberships SET role_id = $3 WHERE org_id = $1 AND user_id = $2",
        member.org_id,
        user_id,
        input.role_id
    )
    .execute(&mut *tx)
    .await?;
    member.audit(&mut tx, "tenancy.member_role_changed", Some(user_id.to_string())).await?;
    tx.commit().await?;
    service(&state)?.forget(member.org_id, user_id);
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(delete, path = "/orgs/{org_id}/members/{user_id}", tag = "tenancy", params(("org_id" = uuid::Uuid, Path), ("user_id" = uuid::Uuid, Path)), responses((status = "2XX", description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn remove_member(
    State(state): State<AppState>,
    member: Member,
    Path((_, user_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, AppError> {
    let leaving = member.user()?.user_id == user_id;
    if !leaving {
        member.require(MEMBERS_MANAGE)?;
    }
    let mut tx = member.tx(&state.db).await?;
    let personal_owner = lock_org(&mut tx, member.org_id).await?;
    if personal_owner == Some(user_id) {
        return Err(AppError::Conflict("the owner cannot leave a personal organization".into()));
    }
    let caller = authority(&mut tx, &member).await?;
    let current = role_of(&mut tx, &member, user_id).await?.ok_or(AppError::NotFound)?;
    if !leaving && !caller.owner && !current.permissions.is_subset_of(caller.permissions) {
        return Err(AppError::Forbidden);
    }
    if current.owner {
        if !caller.owner {
            return Err(AppError::Forbidden);
        }
        if !leaving {
            member.require_owner()?;
        }
        if owners(&mut tx, member.org_id).await? <= 1 {
            return Err(AppError::Conflict("an organization needs at least one owner".into()));
        }
    }
    sqlx::query!(
        "DELETE FROM tenancy.memberships WHERE org_id = $1 AND user_id = $2",
        member.org_id,
        user_id
    )
    .execute(&mut *tx)
    .await?;
    member.audit(&mut tx, "tenancy.member_removed", Some(user_id.to_string())).await?;
    tx.commit().await?;
    service(&state)?.forget(member.org_id, user_id);
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Transfer {
    user_id: Uuid,
}

#[utoipa::path(post, path = "/orgs/{org_id}/transfer", tag = "tenancy", params(("org_id" = uuid::Uuid, Path)), request_body = Transfer, responses((status = "2XX", description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn transfer(
    State(state): State<AppState>,
    member: Member,
    Json(input): Json<Transfer>,
) -> Result<StatusCode, AppError> {
    let mut tx = member.tx(&state.db).await?;
    if lock_org(&mut tx, member.org_id).await?.is_some() {
        return Err(AppError::Conflict("personal organizations cannot be transferred".into()));
    }
    let me = require_current_owner(&mut tx, &member).await?;
    if input.user_id == me {
        return Err(AppError::Invalid("choose another member".into()));
    }
    role_of(&mut tx, &member, input.user_id).await?.ok_or(AppError::NotFound)?;
    sqlx::query!(
        "UPDATE tenancy.memberships m SET role_id = r.id FROM tenancy.roles r
         WHERE m.org_id = $1 AND r.org_id = $1
           AND ((m.user_id = $2 AND r.builtin = 'owner') OR (m.user_id = $3 AND r.builtin = 'admin'))",
        member.org_id,
        input.user_id,
        me
    )
    .execute(&mut *tx)
    .await?;
    member.audit(&mut tx, "tenancy.ownership_transferred", Some(input.user_id.to_string())).await?;
    tx.commit().await?;
    let service = service(&state)?;
    service.forget(member.org_id, me);
    service.forget(member.org_id, input.user_id);
    Ok(StatusCode::NO_CONTENT)
}
