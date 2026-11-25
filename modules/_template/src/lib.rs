use std::sync::Arc;

use axum::{
    extract::{Path, State},
    http::StatusCode,
};
use kernel::{
    AppError, AppState, Event, JobSpec, Module, Permission, Trigger,
    audit::{self, Entry},
    db,
    http::Json,
    privacy::{DataFuture, Declaration, PersonalData, Subject},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::migrate::Migrator;
use tenancy::{Member, OrgDeleted};
use time::OffsetDateTime;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

pub const NOTES_READ: Permission = Permission("notes.read");
pub const NOTES_WRITE: Permission = Permission("notes.write");

static PERMISSIONS: [Permission; 2] = [NOTES_READ, NOTES_WRITE];
static MIGRATIONS: Migrator = sqlx::migrate!("./migrations");
const BODY: &str = "notes.body";

#[derive(Debug)]
pub struct Notes;

impl Module for Notes {
    fn name(&self) -> &'static str {
        "notes"
    }

    fn permissions(&self) -> &'static [Permission] {
        &PERMISSIONS
    }

    fn migrations(&self) -> &'static Migrator {
        &MIGRATIONS
    }

    fn routes(&self) -> OpenApiRouter<AppState> {
        OpenApiRouter::new().routes(routes!(list, create)).routes(routes!(delete))
    }

    fn jobs(&self) -> Vec<JobSpec> {
        vec![JobSpec::new("notes.org_deleted", Trigger::Event(OrgDeleted::NAME), org_deleted)]
    }

    fn personal_data(&self) -> Option<Arc<dyn PersonalData>> {
        Some(Arc::new(NotesData))
    }
}

async fn org_deleted(state: AppState, event: OrgDeleted) -> Result<(), AppError> {
    let mut tx = db::tenant_tx(&state.db, event.org_id).await?;
    sqlx::query!("DELETE FROM notes.notes WHERE org_id = $1", event.org_id).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct Note {
    id: Uuid,
    body: String,
    author_id: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewNote {
    body: String,
}

async fn load(state: &AppState, org_id: Uuid, limit: Option<i64>) -> Result<Vec<Note>, AppError> {
    let mut tx = db::tenant_tx(&state.db, org_id).await?;
    let rows = sqlx::query!(
        "SELECT id, author_id, body_sealed, created_at FROM notes.notes WHERE org_id = $1 ORDER BY created_at DESC LIMIT $2",
        org_id,
        limit
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let vault = state.vault()?;
    let mut notes = Vec::with_capacity(rows.len());
    for row in rows {
        let body = vault.decrypt(org_id, BODY, &row.body_sealed).await?.unwrap_or_default();
        notes.push(Note { id: row.id, body, author_id: row.author_id, created_at: row.created_at });
    }
    Ok(notes)
}

#[utoipa::path(get, path = "/orgs/{org_id}/notes", tag = "notes", params(("org_id" = Uuid, Path)),
    responses((status = 200, body = Vec<Note>), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn list(State(state): State<AppState>, member: Member) -> Result<Json<Vec<Note>>, AppError> {
    member.require(NOTES_READ)?;
    Ok(Json(load(&state, member.org_id, Some(100)).await?))
}

#[utoipa::path(post, path = "/orgs/{org_id}/notes", tag = "notes", params(("org_id" = Uuid, Path)), request_body = NewNote,
    responses((status = 201, body = serde_json::Value), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn create(
    State(state): State<AppState>,
    member: Member,
    Json(input): Json<NewNote>,
) -> Result<(StatusCode, Json<Value>), AppError> {
    member.require(NOTES_WRITE)?;
    let body = input.body.trim();
    if body.is_empty() || body.len() > 10_000 {
        return Err(AppError::Invalid("body must have between 1 and 10000 bytes".into()));
    }
    let sealed = state.vault()?.encrypt(member.org_id, BODY, body).await?;
    let author = member.user().ok().map(|session| session.user_id);
    let mut tx = member.tx(&state.db).await?;
    let id = sqlx::query_scalar!(
        "INSERT INTO notes.notes (org_id, author_id, body_sealed) VALUES ($1, $2, $3) RETURNING id",
        member.org_id,
        author,
        sealed
    )
    .fetch_one(&mut *tx)
    .await?;
    member.audit(&mut tx, "notes.created", Some(id.to_string())).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
}

#[utoipa::path(delete, path = "/orgs/{org_id}/notes/{id}", tag = "notes",
    params(("org_id" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 204, description = "Deleted"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn delete(
    State(state): State<AppState>,
    member: Member,
    Path((_, id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, AppError> {
    member.require(NOTES_WRITE)?;
    let mut tx = member.tx(&state.db).await?;
    let deleted = sqlx::query!("DELETE FROM notes.notes WHERE id = $1 AND org_id = $2", id, member.org_id)
        .execute(&mut *tx)
        .await?;
    if deleted.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    member.audit(&mut tx, "notes.deleted", Some(id.to_string())).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug)]
struct NotesData;

impl PersonalData for NotesData {
    fn declaration(&self) -> Declaration {
        Declaration {
            module: "notes",
            categories: &["note contents", "note author id"],
            purpose: "Let organization members keep shared notes",
            legal_basis: "Contract (GDPR Art. 6(1)(b))",
            retention: "Until the note or the organization is deleted",
            processors: &[],
        }
    }

    fn export<'a>(&'a self, state: &'a AppState, subject: Subject) -> DataFuture<'a, Value> {
        Box::pin(async move {
            match subject {
                Subject::Org(org_id) => Ok(json!(load(state, org_id, None).await?)),
                Subject::User(_) => Ok(Value::Null),
            }
        })
    }

    fn erase<'a>(&'a self, state: &'a AppState, subject: Subject) -> DataFuture<'a, ()> {
        Box::pin(async move {
            if let Subject::User(user_id) = subject {
                let mut conn = state.db.acquire().await?;
                audit::record(
                    &mut conn,
                    Entry { action: "notes.author_erased", actor: Some(user_id), ..Entry::default() },
                )
                .await?;
            }
            Ok(())
        })
    }
}
