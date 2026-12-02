# Demo data

To see real firewalls and traffic instead, use the [test labs](lab.md). To explore the UI without real servers, load the sample dataset after the migrations and the seed. In the local development setup (`./run.sh --start --development`) the database runs on `127.0.0.1:15432` and the loader uses that connection when `DATABASE_URL` is not set:

```bash
npm run db:demo                 # local dev; set DATABASE_URL for another database
npm run db:demo -- --remove     # delete the demo data again
```

The demo data is for development and evaluation installs only; never load it into a production installation. The loader enables three demo users with a well-known password, so it refuses to run with `NODE_ENV=production`, against a database that is not on localhost (`DATABASE_URL` host other than `localhost` / `127.0.0.1` / `::1` / a Unix socket), or against a database that already has users or hosts not from the demo dataset, unless you pass `--force` (`npm run db:demo -- --force`; `SEGMENTRA_DEMO_FORCE=1` still works). Use `--force` only on a throw-away evaluation instance.

Always load the dataset through `npm run db:demo`. The SQL file creates the demo users disabled, with a password nobody knows; only the loader, after its checks, enables them and sets the demo password. Piping `demo-data.sql` into a database by hand (for example with `psql`) therefore gives you the sample records, but no account you can log in with.

It adds four VLANs, nine tags, ten Linux hosts (web, app, database, bastion, monitoring, SCADA and an OT gateway), four policy sets with versions in every lifecycle state (deployed, draft, pending approval, approved and scheduled), six OT/IoT devices protected by the gateway with FORWARD rules, deployments in several states and an audit trail. The file is `packages/db/demo/demo-data.sql` (plain SQL, idempotent: re-running changes nothing). `npm run db:demo` enables three demo users with the password `SegmentraDemo2026!`: `maria.p` (operator), `nikos.k` (approver) and `ana.v` (viewer); log in as them to see the UI with each role. A demo user whose password or account was changed afterwards is left as it is on a re-run. The demo hosts have no SSH credentials, so readiness, compliance and live-rule checks against them fail honestly; attach a credential and point a host at a real machine to go further.

`npm run db:demo -- --remove` (`packages/db/demo/demo-remove.sql`) deletes the demo records and the demo users. Deployments that were made later of a demo policy version are deleted with it; other deployments keep their history without the rows of demo hosts. Records the demo users created outside the dataset stay, without their attribution.
