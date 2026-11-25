mod api_keys;
mod data;
mod invitations;
mod member;
mod orgs;
mod roles;

use std::sync::Arc;

use axum::{
    Router,
    routing::{delete, get, patch, post},
};
use identity::UserRegistered;
use kernel::{
    AppState, Env, Event, JobSpec, Module, Permission, Services, StartupError, Trigger, privacy::PersonalData,
};
use sqlx::migrate::Migrator;

pub use member::{Actor, Member};
pub use orgs::{OrgCreated, OrgDeleted};

pub const ORG_UPDATE: Permission = Permission("org.update");
pub const ORG_DELETE: Permission = Permission("org.delete");
pub const MEMBERS_READ: Permission = Permission("members.read");
pub const MEMBERS_INVITE: Permission = Permission("members.invite");
pub const MEMBERS_MANAGE: Permission = Permission("members.manage");
pub const ROLES_MANAGE: Permission = Permission("roles.manage");
pub const API_KEYS_MANAGE: Permission = Permission("api_keys.manage");

static PERMISSIONS: [Permission; 7] =
    [ORG_UPDATE, ORG_DELETE, MEMBERS_READ, MEMBERS_INVITE, MEMBERS_MANAGE, ROLES_MANAGE, API_KEYS_MANAGE];
static MIGRATIONS: Migrator = sqlx::migrate!("./migrations");

#[derive(Debug)]
pub struct Tenancy;

impl Module for Tenancy {
    fn name(&self) -> &'static str {
        "tenancy"
    }

    fn init(&self, env: &Env, services: &mut Services) -> Result<(), StartupError> {
        services.insert(Arc::new(member::Service::from_env(env)?));
        Ok(())
    }

    fn permissions(&self) -> &'static [Permission] {
        &PERMISSIONS
    }

    fn migrations(&self) -> &'static Migrator {
        &MIGRATIONS
    }

    fn routes(&self) -> Router<AppState> {
        Router::new()
            .route("/orgs", get(orgs::list).post(orgs::create_org))
            .route("/orgs/{org_id}", get(orgs::get).patch(orgs::update).delete(orgs::delete))
            .route("/orgs/{org_id}/transfer", post(orgs::transfer))
            .route("/orgs/{org_id}/members", get(orgs::members))
            .route("/orgs/{org_id}/members/{user_id}", patch(orgs::change_role).delete(orgs::remove_member))
            .route("/orgs/{org_id}/roles", get(roles::list).post(roles::create))
            .route("/orgs/{org_id}/roles/{role_id}", patch(roles::update).delete(roles::delete))
            .route("/orgs/{org_id}/invitations", get(invitations::list).post(invitations::create))
            .route("/orgs/{org_id}/invitations/{id}", delete(invitations::revoke))
            .route("/orgs/{org_id}/api-keys", get(api_keys::list).post(api_keys::create))
            .route("/orgs/{org_id}/api-keys/{id}", delete(api_keys::revoke))
            .route("/invitations/accept", post(invitations::accept))
    }

    fn personal_data(&self) -> Option<Arc<dyn PersonalData>> {
        Some(Arc::new(data::TenancyData))
    }

    fn jobs(&self) -> Vec<JobSpec> {
        vec![JobSpec::new(
            "tenancy.create_personal_org",
            Trigger::Event(UserRegistered::NAME),
            orgs::create_personal,
        )]
    }
}
