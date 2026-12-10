# Known debt

Limits and shortcuts the template still carries, each with the reason and the phase that removes it. A pull request that adds one records it here; a pull request that touches one fixes it when that is cheap.

An entry is **critical** when it can break a security guarantee, leak a secret or corrupt data; **blocking** when it stops changes from being checked or merged; everything else is **minor**. Critical entries come first, and no phase closes with one open.

The phases are those of making the four boilerplates public: **2** (CI in tiers like [adkos](https://github.com/adkosdev/adkos): `ci-fast`, `ci-full`, `nightly`, merge queue, one local command per tier, coverage) and **3** (release tags and the remaining quality tools).

| Debt | Class | Why | Phase |
|------|-------|-----|-------|
| No merge queue | Minor | A pull request is tested on its own branch, not on top of the latest `main`, so two pull requests that pass alone can break `main` together | 2: turn on the merge queue in the `main` ruleset; both tiers already run on `merge_group` |
| No coverage threshold | Minor | A change can drop tests without failing CI | 2 |
| No single local command reproduces CI | Minor | Each job's steps must be run by hand | 2 |
| Parsers of untrusted input have property tests (`proptest`) but no fuzz targets | Minor | Inputs outside the generated shapes are not explored | 3: `cargo fuzz` targets in `ci-full` and `nightly` |
| No check of the public API between versions | Minor | A breaking change to what projects build on can merge unnoticed | 3: `cargo semver-checks` |
| No release tags or release notes per version | Minor | Projects built on the template cannot pin or compare versions | 3: `v0.1.0` with its notes in `CHANGELOG.md` |
