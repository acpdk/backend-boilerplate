use std::{future::Future, pin::Pin, sync::Arc};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::{AppError, AppState};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum Subject {
    User(Uuid),
    Org(Uuid),
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Declaration {
    pub module: &'static str,
    pub categories: &'static [&'static str],
    pub purpose: &'static str,
    pub legal_basis: &'static str,
    pub retention: &'static str,
    pub processors: &'static [&'static str],
}

pub type DataFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, AppError>> + Send + 'a>>;

pub trait PersonalData: Send + Sync {
    fn declaration(&self) -> Declaration;

    fn export<'a>(&'a self, state: &'a AppState, subject: Subject) -> DataFuture<'a, Value>;

    fn erase<'a>(&'a self, state: &'a AppState, subject: Subject) -> DataFuture<'a, ()>;

    fn check_erasure<'a>(&'a self, _state: &'a AppState, _subject: Subject) -> DataFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}

#[derive(Clone)]
pub struct PersonalDataRegistry(pub Arc<Vec<Arc<dyn PersonalData>>>);

impl std::fmt::Debug for PersonalDataRegistry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_list().entries(self.0.iter().map(|handler| handler.declaration().module)).finish()
    }
}
