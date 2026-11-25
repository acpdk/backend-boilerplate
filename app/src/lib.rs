use kernel::Module;

#[must_use]
pub fn modules() -> Vec<Box<dyn Module>> {
    Vec::new()
}
