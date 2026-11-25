use std::any::type_name;

use http::Extensions;

use crate::{AppError, AppState};

#[derive(Debug, Default)]
pub struct Services(Extensions);

impl Services {
    pub fn insert<T: Clone + Send + Sync + 'static>(&mut self, service: T) {
        self.0.insert(service);
    }

    #[must_use]
    pub fn get<T: Send + Sync + 'static>(&self) -> Option<&T> {
        self.0.get::<T>()
    }
}

impl AppState {
    pub fn service<T: Send + Sync + 'static>(&self) -> Result<&T, AppError> {
        self.services
            .get::<T>()
            .ok_or_else(|| AppError::internal(format!("service {} is not registered", type_name::<T>())))
    }
}
