# Security

`backend-boilerplate` is a template, mostly written with LLMs, and it has not had an
external security audit. Review it before you build anything that matters on
it. Security reports are very welcome.

## Reporting a vulnerability

Report it privately through GitHub: open the **Security** tab of this
repository and choose **Report a vulnerability**. Please do not open a public
issue for something that could be exploited.

Useful details are the commit you tested, how to reproduce it and what an
attacker gains.

## What to expect

This is a personal project, so there is no fixed response time. Reports are
read and answered in the private advisory. An exploitable issue stays private
until its fix is merged; then the advisory is published, with credit unless
you prefer otherwise.

## Scope

Only the latest `main` is supported. Everything in the repository is in scope:
every crate and module, the migrations, the container image and the deployment files.

Projects built from this template publish their own policy: [docs/security-policy.md](docs/security-policy.md) is a starting point to copy to their `SECURITY.md`.
