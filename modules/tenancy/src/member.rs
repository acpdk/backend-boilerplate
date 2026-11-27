use std::{sync::Arc, time::Duration};

use axum::{
    extract::{FromRequestParts, RawPathParams},
    http::{header, request::Parts},
};
use identity::{Authenticated, SessionUser};
use kernel::{
    AppError, AppState, Broadcast, Env, Generation, Permission, PermissionSet, Permissions, StartupError, db,
    token,
};
use moka::sync::Cache;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::{API_KEYS_MANAGE, MEMBERS_MANAGE, ORG_DELETE, ORG_UPDATE, ROLES_MANAGE};

const KEY_PREFIX: &str = "sk_";

#[derive(Debug, Clone)]
pub enum Actor {
    User(SessionUser),
    ApiKey(Uuid),
}

#[derive(Debug, Clone)]
pub struct Member {
    pub org_id: Uuid,
    pub actor: Actor,
    pub permissions: PermissionSet,
    pub owner: bool,
    registry: Arc<Permissions>,
}

impl Member {
    pub fn require(&self, permission: Permission) -> Result<(), AppError> {
        self.registry.require(self.permissions, permission)
    }

    pub fn user(&self) -> Result<&SessionUser, AppError> {
        match &self.actor {
            Actor::User(session) => Ok(session),
            Actor::ApiKey(_) => Err(AppError::Forbidden),
        }
    }

    pub fn require_owner(&self) -> Result<&SessionUser, AppError> {
        let user = self.user()?;
        if !self.owner {
            return Err(AppError::Forbidden);
        }
        user.require_recent()?;
        Ok(user)
    }

    pub async fn tx(&self, db: &PgPool) -> Result<Transaction<'static, Postgres>, AppError> {
        Ok(db::tenant_tx(db, self.org_id).await?)
    }

    pub async fn audit(
        &self,
        conn: &mut sqlx::PgConnection,
        action: &str,
        target: Option<String>,
    ) -> Result<(), AppError> {
        let (actor, target) = match &self.actor {
            Actor::User(session) => (Some(session.user_id), target),
            Actor::ApiKey(key) => (None, Some(format!("{} via api_key:{key}", target.unwrap_or_default()))),
        };
        kernel::audit::record(
            conn,
            kernel::audit::Entry { action, actor, org: Some(self.org_id), target, ..Default::default() },
        )
        .await
    }

    pub(crate) fn registry(&self) -> &Permissions {
        &self.registry
    }

    pub(crate) fn grantable(&self, names: &[String]) -> Result<PermissionSet, AppError> {
        if let Some(unknown) = names.iter().find(|name| !self.registry.is_known(name)) {
            return Err(AppError::Invalid(format!("unknown permission {unknown}")));
        }
        let set = self.registry.set(names.iter().map(String::as_str));
        if !self.owner && !set.is_subset_of(self.permissions) {
            return Err(AppError::Forbidden);
        }
        Ok(set)
    }
}

#[derive(Debug, Clone, Copy)]
struct Access {
    permissions: PermissionSet,
    owner: bool,
    admin: bool,
    require_mfa: bool,
    require_device_bound: bool,
}

#[derive(Debug)]
pub(crate) struct Service {
    access: Cache<(Uuid, Uuid), Access>,
    keys: Cache<Vec<u8>, (Uuid, Uuid, PermissionSet)>,
    broadcast: Broadcast,
    generation: Generation,
    pub origin: String,
}

impl Service {
    pub fn from_env(env: &Env, broadcast: Broadcast) -> Result<Self, StartupError> {
        let seconds: u64 = env.or("TENANCY_CACHE_SECS", 10)?;
        let capacity = if seconds == 0 { 0 } else { 100_000 };
        let ttl = Duration::from_secs(seconds.max(1));
        Ok(Self {
            access: Cache::builder()
                .time_to_live(ttl)
                .max_capacity(capacity)
                .support_invalidation_closures()
                .build(),
            keys: Cache::builder()
                .time_to_live(ttl)
                .max_capacity(capacity)
                .support_invalidation_closures()
                .build(),
            broadcast,
            generation: Generation::default(),
            origin: env.required("APP_PUBLIC_ORIGIN")?,
        })
    }

    pub fn forget(&self, org_id: Uuid, user_id: Uuid) {
        self.evict(Some(&format!("a:{org_id}:{user_id}")), true);
    }

    pub fn forget_org(&self, org_id: Uuid) {
        self.evict(Some(&format!("o:{org_id}")), true);
    }

    pub fn forget_key(&self, hash: &[u8]) {
        self.evict(Some(&format!("k:{}", hex::encode(hash))), true);
    }

    pub fn evict(&self, key: Option<&str>, announce: bool) {
        self.generation.bump();
        let parsed = key.and_then(|key| key.split_once(':'));
        match parsed {
            Some(("a", ids)) => {
                if let Some((org, user)) = ids
                    .split_once(':')
                    .and_then(|(org, user)| Some((org.parse::<Uuid>().ok()?, user.parse().ok()?)))
                {
                    self.access.invalidate(&(org, user));
                    let _ = self.keys.invalidate_entries_if(move |_, value| value.0 == org);
                }
            }
            Some(("o", org)) => {
                if let Ok(org_id) = org.parse::<Uuid>() {
                    let _ = self.access.invalidate_entries_if(move |key, _| key.0 == org_id);
                    let _ = self.keys.invalidate_entries_if(move |_, value| value.0 == org_id);
                }
            }
            Some(("k", hash)) => {
                if let Ok(hash) = hex::decode(hash) {
                    self.keys.invalidate(&hash);
                }
            }
            _ => {
                self.access.invalidate_all();
                self.keys.invalidate_all();
            }
        }
        if let (true, Some(key)) = (announce, key) {
            self.broadcast.send("tenancy", key);
        }
    }
}

pub(crate) fn service(state: &AppState) -> Result<&Arc<Service>, AppError> {
    state.service::<Arc<Service>>()
}

pub(crate) fn builtin_permissions(registry: &Permissions, builtin: &str) -> PermissionSet {
    match builtin {
        "owner" => registry.all(),
        "admin" => registry.matching(|name| name != ORG_DELETE.0),
        "billing" => registry.matching(|name| name.starts_with("billing.") || is_read(name)),
        _ => registry.matching(is_read),
    }
}

fn is_admin(registry: &Permissions, permissions: PermissionSet) -> bool {
    let control = [ORG_UPDATE, ORG_DELETE, MEMBERS_MANAGE, ROLES_MANAGE, API_KEYS_MANAGE]
        .map(|permission| permission.0);
    !permissions.is_subset_of(registry.matching(|name| !control.contains(&name)))
}

fn is_read(name: &str) -> bool {
    name.rsplit('.').next() == Some("read")
}

pub(crate) fn role_permissions(
    registry: &Permissions,
    builtin: Option<&str>,
    names: &[String],
) -> PermissionSet {
    builtin
        .map_or_else(|| registry.set(names.iter().map(String::as_str)), |b| builtin_permissions(registry, b))
}

pub(crate) fn api_key(org_id: Uuid) -> String {
    format!("{KEY_PREFIX}{}_{}", org_id.simple(), token::random_token())
}

fn key_org(key: &str) -> Option<Uuid> {
    let (org, _) = key.strip_prefix(KEY_PREFIX)?.split_once('_')?;
    Uuid::try_parse(org).ok()
}

impl FromRequestParts<AppState> for Member {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let params = RawPathParams::from_request_parts(parts, state).await.map_err(|_| AppError::NotFound)?;
        let org_id = params
            .iter()
            .find(|(name, _)| *name == "org_id")
            .and_then(|(_, value)| Uuid::try_parse(value).ok())
            .ok_or(AppError::NotFound)?;
        let registry = Arc::clone(state.service::<Arc<Permissions>>()?);
        let bearer = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .filter(|token| token.starts_with(KEY_PREFIX));
        if let Some(key) = bearer {
            let (key_id, permissions) = authenticate_key(state, org_id, key, &registry).await?;
            return Ok(Self { org_id, actor: Actor::ApiKey(key_id), permissions, owner: false, registry });
        }
        let Authenticated(session) = Authenticated::from_request_parts(parts, state).await?;
        let access = access(state, org_id, session.user_id, &registry).await?.ok_or(AppError::NotFound)?;
        if access.require_mfa && session.aal < 2 {
            return Err(AppError::MfaRequired);
        }
        if access.admin && access.require_device_bound && session.aal < 3 {
            return Err(AppError::DeviceBoundRequired);
        }
        Ok(Self {
            org_id,
            actor: Actor::User(session),
            permissions: access.permissions,
            owner: access.owner,
            registry,
        })
    }
}

async fn access(
    state: &AppState,
    org_id: Uuid,
    user_id: Uuid,
    registry: &Permissions,
) -> Result<Option<Access>, AppError> {
    let service = service(state)?;
    if let Some(access) = service.access.get(&(org_id, user_id)) {
        return Ok(Some(access));
    }
    let ticket = service.generation.ticket();
    let mut tx = db::tenant_tx(&state.db, org_id).await?;
    let row = sqlx::query!(
        "SELECT r.builtin, r.permissions, o.require_mfa, o.require_device_bound_admins
         FROM tenancy.memberships m
         JOIN tenancy.roles r ON r.id = m.role_id
         JOIN tenancy.organizations o ON o.id = m.org_id
         WHERE m.org_id = $1 AND m.user_id = $2",
        org_id,
        user_id
    )
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    let access = row.map(|row| {
        let permissions = role_permissions(registry, row.builtin.as_deref(), &row.permissions);
        Access {
            permissions,
            owner: row.builtin.as_deref() == Some("owner"),
            admin: is_admin(registry, permissions),
            require_mfa: row.require_mfa,
            require_device_bound: row.require_device_bound_admins,
        }
    });
    if let Some(access) = access {
        service.access.insert((org_id, user_id), access);
        if service.generation.changed(ticket) {
            service.access.invalidate(&(org_id, user_id));
        }
    }
    Ok(access)
}

async fn authenticate_key(
    state: &AppState,
    org_id: Uuid,
    key: &str,
    registry: &Permissions,
) -> Result<(Uuid, PermissionSet), AppError> {
    if key_org(key) != Some(org_id) {
        return Err(AppError::Unauthenticated);
    }
    let service = service(state)?;
    let hash = token::hash_token(key);
    if let Some((cached_org, key_id, permissions)) = service.keys.get(&hash) {
        return if cached_org == org_id { Ok((key_id, permissions)) } else { Err(AppError::Unauthenticated) };
    }
    let ticket = service.generation.ticket();
    let mut tx = db::tenant_tx(&state.db, org_id).await?;
    let row = sqlx::query!(
        "UPDATE tenancy.api_keys k SET last_used_at = now()
         FROM tenancy.memberships m JOIN tenancy.roles r ON r.id = m.role_id
         WHERE k.token_hash = $1 AND k.org_id = $2 AND (k.expires_at IS NULL OR k.expires_at > now())
           AND m.org_id = k.org_id AND m.user_id = k.created_by
         RETURNING k.id, k.permissions, r.builtin, r.permissions AS held",
        hash,
        org_id
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AppError::Unauthenticated)?;
    tx.commit().await?;
    let permissions = registry
        .set(row.permissions.iter().map(String::as_str))
        .intersection(role_permissions(registry, row.builtin.as_deref(), &row.held));
    service.keys.insert(hash.clone(), (org_id, row.id, permissions));
    if service.generation.changed(ticket) {
        service.keys.invalidate(&hash);
    }
    Ok((row.id, permissions))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_keys_embed_their_organization() {
        let org = Uuid::now_v7();
        let key = api_key(org);
        assert!(key.starts_with("sk_"));
        assert_eq!(key_org(&key), Some(org));
        assert_eq!(key_org("sk_nothex_abc"), None);
        assert_eq!(key_org("pk_x"), None);
    }

    #[test]
    fn builtin_roles_follow_permission_names() {
        let registry =
            Permissions::new(&[ORG_DELETE, Permission("members.read"), Permission("billing.manage")])
                .unwrap();
        assert_eq!(registry.names(builtin_permissions(&registry, "owner")).len(), 3);
        assert_eq!(
            registry.names(builtin_permissions(&registry, "admin")),
            ["members.read", "billing.manage"]
        );
        assert_eq!(
            registry.names(builtin_permissions(&registry, "billing")),
            ["members.read", "billing.manage"]
        );
        assert_eq!(registry.names(builtin_permissions(&registry, "member")), ["members.read"]);
    }
}
