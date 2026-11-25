# Upgrading from upstream

Products keep the boilerplate as the `upstream` remote and never edit core paths (`crates/`, core `modules/`, `server/`, `deploy/` defaults). Product code lives in `app/` and in new module folders.

```sh
git remote add upstream https://github.com/acpdk/backend-boilerplate.git
git fetch upstream
git merge upstream/main
cargo build --workspace
cargo test --workspace
cargo run -p server -- openapi > openapi.json
git diff openapi.json
```

What to expect:

- `CHANGELOG.md` lists breaking changes to `kernel` with a migration note. The compiler points to every place that needs an update.
- New migrations run with the next `server migrate`. They follow expand/contract, so the previous binary keeps working while you roll out.
- A diff in `openapi.json` shows every contract change your frontend must absorb before you deploy.
- New required settings appear in `deploy/.env.example` and the README. Production refuses to start until they are set.
