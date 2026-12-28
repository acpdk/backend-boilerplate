# Contributing

`backend-boilerplate` is a personal project built with LLMs. Most of the code is
written by models, so the most useful contributions are:

- **Bug reports**, above all security issues (report those privately, see
  [SECURITY.md](SECURITY.md)).
- **Review and criticism** of the existing code and design.
- **Small, focused pull requests.** Larger changes are best discussed in an
  issue first, since they must fit [the plan](PLAN.md).

## Before opening a pull request

```sh
cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace
```

This runs format, lint and tests (with `SQLX_OFFLINE=true`, as in the [README](README.md#development)). Run `cargo deny check && cargo audit && cargo vet` too when the change adds or updates a dependency, and `scripts/semver.sh` when it changes a public item of the kernel or a module. A breaking change raises the workspace `version` and adds a migration note to `CHANGELOG.md`.

- One goal per pull request, kept small, with its own documentation updated.
- Code a person can follow: clear names, short functions, a simple structure
  and no needless tricks. Comments only for documentation and where the code
  cannot say it.
- Tests for every change.
- A well-known, maintained library is preferred to writing the same work by
  hand; a new dependency is pinned in the lockfile and passes the dependency
  audit.
- No new fixed limit, shortcut or temporary code without an entry in
  [Known debt](docs/debt.md) that gives the reason and the phase that removes it.
- No private details of any machine or person: local paths, host or device
  names, IP addresses, user names, email addresses, tokens or keys.
- Everything in the repository is in English: code, comments, documentation,
  commits and pull requests.

Pull requests are squash-merged, so the title becomes the commit message. Use
[Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`,
`docs:`, `ci:`, `chore:`). Say in the description if you used an LLM; it is
expected here, not a problem.

The project is run by one person, so pull requests and issues are reviewed
every few days. Those that add nothing to the code or the design, such as
cosmetic churn, untested changes or reports without a way to reproduce them,
are closed with a short note.

By contributing you agree that your work is released under the
[MIT license](LICENSE).
