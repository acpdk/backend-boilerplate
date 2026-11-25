mod api_keys;
mod data;
mod invitations;
mod member;
mod orgs;
mod roles;

use std::sync::Arc;

use identity::UserRegistered;
use kernel::{
    AppState, Broadcast, Env, Event, JobSpec, Module, Permission, Services, StartupError, Trigger,
    privacy::PersonalData,
};
use sqlx::migrate::Migrator;
use utoipa_axum::{router::OpenApiRouter, routes};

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
        let broadcast = services.get::<Broadcast>().cloned().unwrap_or_default();
        let service = Arc::new(member::Service::from_env(env, broadcast.clone())?);
        let local = Arc::clone(&service);
        broadcast.subscribe("tenancy", move |key| local.evict(key, false));
        services.insert(service);
        Ok(())
    }

    fn permissions(&self) -> &'static [Permission] {
        &PERMISSIONS
    }

    fn migrations(&self) -> &'static Migrator {
        &MIGRATIONS
    }

    fn routes(&self) -> OpenApiRouter<AppState> {
        OpenApiRouter::new()
            .routes(routes!(orgs::list, orgs::create_org))
            .routes(routes!(orgs::get, orgs::update, orgs::delete))
            .routes(routes!(orgs::transfer))
            .routes(routes!(orgs::members))
            .routes(routes!(orgs::change_role, orgs::remove_member))
            .routes(routes!(roles::list, roles::create))
            .routes(routes!(roles::update, roles::delete))
            .routes(routes!(invitations::list, invitations::create))
            .routes(routes!(invitations::revoke))
            .routes(routes!(api_keys::list, api_keys::create))
            .routes(routes!(api_keys::revoke))
            .routes(routes!(invitations::accept))
    }

    fn personal_data(&self) -> Option<Arc<dyn PersonalData>> {
        Some(Arc::new(data::TenancyData))
    }

    fn jobs(&self) -> Vec<JobSpec> {
        vec![
            JobSpec::new(
                "tenancy.create_personal_org",
                Trigger::Event(UserRegistered::NAME),
                orgs::create_personal,
            ),
            JobSpec::new("tenancy.shred_org", Trigger::Event(OrgDeleted::NAME), orgs::shred_org),
        ]
    }
}
