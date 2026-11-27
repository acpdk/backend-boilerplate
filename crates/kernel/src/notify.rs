use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::Event;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notification {
    pub user_id: Uuid,
    pub kind: String,
    pub id: Option<String>,
}

impl Event for Notification {
    const NAME: &'static str = "kernel.notification";
}
