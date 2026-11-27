# Building a module

`modules/_template` is a complete, tested module (`notes`). Copy it to start a new one:

```sh
cp -r modules/_template modules/acme-projects
```

Then rename the crate in `Cargo.toml`, the schema, the migration file and the `Module::name`. Add the crate to `app/Cargo.toml` and return it from `app/src/lib.rs`:

```rust
pub fn modules() -> Vec<Box<dyn Module>> {
    vec![Box::new(acme_projects::Projects)]
}
```

## Checklist

| Concern | Rule |
|---|---|
| Schema | One Postgres schema per module. Never query another module's schema; call its public functions or subscribe to its events |
| Migrations | `<UTC timestamp>_<module>_<name>.sql`, never edited after release. Expand, deploy, then contract |
| Tenant data | Carry `org_id`, enable RLS with `kernel.current_org()`, and query inside `member.tx(&state.db)` |
| Grants | Grant the `app` role only the statements it needs (`SELECT, INSERT` for append-only data) |
| Access | Take a `tenancy::Member`, declare permissions in `Module::permissions`, call `member.require(PERMISSION)?` |
| Plans | Gate paid features with `billing::entitlements(&state, org_id).await?.require("feature")?` |
| Personal data | Encrypt with `state.vault()?.encrypt(subject, "module.field", value)`, look up with `blind_index`, implement `PersonalData` |
| Side effects | Publish events or enqueue jobs inside the same transaction as the write; never call external services inline |
| Notifications | Publish `kernel::Notification { user_id, kind, id }` in the same transaction; the `push` module delivers it. Put no personal data in `kind` or `id` |
| Audit | `member.audit(&mut tx, "module.action", target)` for every security or administrative change |
| API | Annotate handlers with `#[utoipa::path]` and register them with `routes!`. Run `cargo run -p server -- openapi > openapi.json` |
| Errors | Return `AppError`; it renders RFC 9457 problems and never leaks internals |
| Tests | `kernel::testing::app` boots your module with real migrations, the restricted `app` role and a captured outbox |

## Permissions

Built-in roles derive from permission names. Owners get everything, admins everything except `org.delete`, billing members get `billing.*`, and every role gets names ending in `.read`. Name your read permissions `<module>.read` so members can see your data by default.
