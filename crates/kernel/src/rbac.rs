use std::collections::HashMap;

use crate::{AppError, StartupError};

const MAX_PERMISSIONS: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Permission(pub &'static str);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PermissionSet(u128);

impl PermissionSet {
    #[must_use]
    pub fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    #[must_use]
    pub fn is_subset_of(self, other: Self) -> bool {
        self.0 & !other.0 == 0
    }
}

#[derive(Debug, Clone)]
pub struct Permissions {
    names: Vec<&'static str>,
    index: HashMap<&'static str, u32>,
}

impl Permissions {
    pub fn new<'a>(declared: impl IntoIterator<Item = &'a Permission>) -> Result<Self, StartupError> {
        let mut names = Vec::new();
        let mut index = HashMap::new();
        for permission in declared {
            let position = u32::try_from(names.len()).unwrap_or(u32::MAX);
            if index.insert(permission.0, position).is_some() {
                return Err(StartupError::DuplicatePermission(permission.0));
            }
            names.push(permission.0);
        }
        if names.len() > MAX_PERMISSIONS {
            return Err(StartupError::TooManyPermissions(names.len()));
        }
        Ok(Self { names, index })
    }

    #[must_use]
    pub fn all(&self) -> PermissionSet {
        self.matching(|_| true)
    }

    #[must_use]
    pub fn matching(&self, predicate: impl Fn(&str) -> bool) -> PermissionSet {
        self.set(self.names.iter().copied().filter(|name| predicate(name)))
    }

    #[must_use]
    pub fn set<'a>(&self, names: impl IntoIterator<Item = &'a str>) -> PermissionSet {
        PermissionSet(
            names.into_iter().filter_map(|name| self.index.get(name)).fold(0, |bits, i| bits | 1 << i),
        )
    }

    #[must_use]
    pub fn names(&self, set: PermissionSet) -> Vec<&'static str> {
        self.names.iter().enumerate().filter(|(i, _)| set.0 & 1 << i != 0).map(|(_, name)| *name).collect()
    }

    #[must_use]
    pub fn is_known(&self, name: &str) -> bool {
        self.index.contains_key(name)
    }

    pub fn require(&self, set: PermissionSet, permission: Permission) -> Result<(), AppError> {
        let Some(position) = self.index.get(permission.0) else {
            return Err(AppError::internal(format!("permission {} is not declared", permission.0)));
        };
        if set.0 & 1 << position == 0 {
            return Err(AppError::Forbidden);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const READ: Permission = Permission("notes.read");
    const WRITE: Permission = Permission("notes.write");

    fn registry() -> Permissions {
        Permissions::new(&[READ, WRITE]).unwrap()
    }

    #[test]
    fn checks_membership() {
        let registry = registry();
        let readers = registry.set(["notes.read"]);
        assert!(registry.require(readers, READ).is_ok());
        assert!(matches!(registry.require(readers, WRITE), Err(AppError::Forbidden)));
    }

    #[test]
    fn rejects_undeclared_permissions() {
        let registry = registry();
        assert!(matches!(registry.require(registry.all(), Permission("x")), Err(AppError::Internal(_))));
    }

    #[test]
    fn ignores_unknown_names() {
        let registry = registry();
        assert_eq!(registry.set(["gone", "notes.write"]), registry.set(["notes.write"]));
    }

    #[test]
    fn round_trips_names() {
        let registry = registry();
        assert_eq!(registry.names(registry.all()), ["notes.read", "notes.write"]);
        assert!(registry.set(["notes.read"]).is_subset_of(registry.all()));
    }

    #[test]
    fn rejects_duplicates() {
        assert!(matches!(Permissions::new(&[READ, READ]), Err(StartupError::DuplicatePermission(_))));
    }
}
