# Contributing to Segmentra

Thank you for helping. Segmentra changes firewall rules on real hosts, so correctness and safety come before features: a mistake can lock people out or open a port.

By taking part you agree to the [code of conduct](CODE_OF_CONDUCT.md). **Report security problems privately**, as described in [SECURITY.md](SECURITY.md), never in a public issue.

## Before you start

- **Bugs:** open an issue with the steps to reproduce, or send a pull request with a test that fails without the fix.
- **Features and larger changes:** open an issue first, so that nobody writes code that cannot be merged.
- **Good first contributions:** documentation, tests on distributions listed under [Not tested yet](docs/testing-status.md#not-tested-yet), and clear bug reports.

## Development setup

You need Node.js 20.19+ or 22.12+ (CI uses 22), Docker, Python 3 and OpenSSL.

```bash
npm install
```

```bash
./start.sh dev
```

This starts PostgreSQL, applies the migrations and runs the API on http://localhost:8080 and the web UI on http://localhost:5173. The sign-in is `admin` / `admin123`, for development only. [docs/Architecture.md](docs/Architecture.md) explains how the parts fit together and [docs/lab.md](docs/lab.md) starts Docker machines to deploy to. Never point a development copy at hosts you cannot afford to lose access to.

## Tests

```bash
npm run build
```

```bash
node --test tests/*.test.mjs
```

These need no database or running API. They import the compiled code, so build first. CI runs them on every pull request, together with the lint and a test against a real PostgreSQL.

Changes to generated rules, executors or sessions also need the integration tests with real firewalls, which CI does not run: `npm run test:integration:ssh-docker` and `npm run test:integration:firewall-managers`. [tests/README.md](tests/README.md) describes all suites and what they need. Say in the pull request which ones you ran.

## Rules of the code base

- **Migrations** are plain `NNN_description.sql` files in `packages/db/migrations`. They must be safe to run twice. Never edit one that is already on `main`.
- **Tests** use Node's own `node:test`; there is no other test framework.
- **API input** is validated with Zod. Update routes use `updateSchema(...)`, never `.partial()` on a schema with defaults.
- **Permissions and approvals:** check the role in the route, write an audit event for every change, and test that the wrong role is refused.
- **Secrets** never go into logs, error messages, audit events or the command line.
- **New environment settings** also go into `docker-compose.yml` and [docs/installation.md](docs/installation.md).
- **Dependencies:** avoid new ones where you can. After a change run `npm run licenses` and commit `THIRD_PARTY_NOTICES.md`. Copyleft licences such as the GPL cannot be accepted.

## Pull requests

Keep each one to a single topic, explain why the change is needed and update the documentation with it. Commits carry your name and email address publicly; GitHub offers a [no-reply address](https://docs.github.com/en/account-and-profile/setting-up-and-managing-your-personal-account-on-github/managing-email-preferences/setting-your-commit-email-address) if you do not want that.

Contributions are accepted under the [Apache License 2.0](LICENSE), the licence of the project (section 5 of the licence). Only submit work you have the right to contribute.
