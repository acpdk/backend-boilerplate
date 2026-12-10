# Known debt

Limits and shortcuts the template still carries, each with the reason and the phase that removes it. A pull request that adds one records it here; a pull request that touches one fixes it when that is cheap.

An entry is **critical** when it can break a security guarantee, leak a secret or corrupt data; **blocking** when it stops changes from being checked or merged; everything else is **minor**. Critical entries come first, and no phase closes with one open.

The phases are those of making the four boilerplates public: **2** (CI in tiers like [adkos](https://github.com/adkosdev/adkos): `ci-fast`, `ci-full`, `nightly`, merge queue, one local command per tier, coverage) and **3** (release tags and the remaining quality tools).

| Debt | Class | Why | Phase |
|------|-------|-----|-------|
| No merge queue | Minor | A pull request is tested on its own branch, not on top of the latest `main`, so two pull requests that pass alone can break `main` together | 2: turn on the merge queue in the `main` ruleset; both tiers already run on `merge_group` |
| The `fuzz` job is not a required check, and its own lockfile is not checked by `cargo deny`, `cargo audit` or `cargo vet` | Minor | Adding a required check is a change to the `main` ruleset, so a break in the fuzz targets can merge; the fuzz workspace only builds test binaries that never ship, and Dependabot keeps its lockfile up to date | 3: make `fuzz` required and run the dependency checks on `fuzz/Cargo.lock` |
| The fuzz corpus starts from the seeds on every run | Minor | Each run explores from scratch, so the nightly run finds less than one that kept its corpus | 3: cache `fuzz/corpus` between runs |
| No check of the public API between versions | Minor | A breaking change to what projects build on can merge unnoticed | 3: `cargo semver-checks` |
| No release tags or release notes per version | Minor | Projects built on the template cannot pin or compare versions | 3: `v0.1.0` with its notes in `CHANGELOG.md` |
