# Upgrade notes

What changes for operators when upgrading. Read it before running `docker compose up -d --build` (see [Upgrading to a New Version](installation.md#upgrading-to-a-new-version)). The newest release comes first.

## Audit fixes (28 December 2026)

Migration 071 (new columns only). Rebuild the API and web images together (`docker compose up -d --build`).

- **Email:** before this version, `smtp://` could send the SMTP password without encryption when the server did not offer STARTTLS. Such servers are now refused unless `SEGMENTRA_SMTP_ALLOW_PLAINTEXT=true`. If you use email notifications with `smtp://` and your server offered no STARTTLS, change that password.
- **Expiry "Remove":** the rules are removed from the firewall backend they were deployed to, even when the host's backend was changed in the inventory since. Afterwards the host is checked for remaining Segmentra rules, and the expiry fails (with a notification) when some are found. For deployments from before the upgrade the backend is not recorded, so the current one is used.
- **Approving a deployment** is refused with `409 approval_scope_changed` when other hosts than those shown to the approver are outside the policy's scope by then. The reason is updated; read it and approve again. API clients can send `expectedApprovalReason`.
- **Start and resume** check the scope again right before the rules are used. A host that came into an add-on policy's scope in between fails and is not changed.
- **Automatic updates:** a host with a temporary policy no longer stops the other hosts of the same update.
- **Tag rules:** editing a rule keeps the membership time of hosts that still match, so their deployments need no new approval.
- **Changing a password** answers `409 account_changed` when an admin reset or deactivated the account at the same moment.
- **Deactivating a user** revokes the user's API tokens for good; create new ones after reactivating the account.
- **High risk:** the port `sshd` listens on behind a port forward counts as an SSH port, so some policies that needed no high-risk approval may need one now.
- **Compliance reports:** a NetworkPolicy that is missing in the cluster counts as drift, and long lists no longer hide unmanaged hosts. New reports can therefore show more findings than earlier ones.
- **SIEM forwarding** continues when an API instance loses the primary role and gets it back.

Smaller fixes of the same audit (no migration). Rebuild the Ansible runner together with the API: its playbooks changed.

- **Node.js:** development installs need 20.19+ or 22.12+ (Vite 7); the installers and start scripts now check it. The container images are not affected.
- **Temporary deployments:** a deployment that waits for an approval or a start (no schedule) fails with `deployment_expired` when its expiry time passes, instead of staying open for ever. Several expired deployments are processed side by side, and a busy host no longer holds up the others.
- **Canary and progressive rollouts** keep the order of the hosts across pause and resume.
- **High risk:** port lists split over a policy, its base policy and its add-on policies are counted together, so some deployments may need an approval that needed none before.
- **IoT assets:** `PUT /api/iot-assets/:id` now honours `vlanId: null` (clears the VLAN) and `gatewayIds` (replaces the gateways). Both were ignored before; check API clients that send them.
- **Drift and out-of-date lists and metrics** no longer count disabled hosts or hosts whose policy was removed.
- **Firewall learning:** the duration counts from the moment logging starts on each host.
- **AbuseIPDB auto-block:** an address that is only blocked for some ports, one protocol or some interfaces now gets its full DENY rule.
- **LDAP with StartTLS** works with a directory addressed by IP; its certificate must contain that address.
- **iptables hosts:** Segmentra waits up to 10 seconds for the xtables lock, and an Ansible apply that hangs is stopped on the host before the automatic revert fires.
- **`scripts/restore-previous-policy.sh --timestamp`** accepts the start of a backup's time and refuses it when several backups match.
- **API errors:** a malformed URL or a NUL character in a value gives 400 instead of 500.

## New setting: users may approve their own changes (December 2026)

No migration. Off by default, so nothing changes on upgrade.

- **Admin → Approvals → Allow users to approve their own changes (small teams).** When an admin turns it on, the person who created, edited or submitted a policy version may approve it, and the creator of a deployment that needs approval may approve it. The `approver` or `admin` role is still required: for one person to create, approve and deploy, give that user `operator` and `approver` (or `admin`).
- Each such approval is recorded with `selfApproved: true` in the Audit Log (`POLICY_APPROVE`, `DEPLOYMENT_APPROVED`), changing the setting writes `APPROVAL_SETTING_UPDATE`, and new compliance reports show whether the setting is on and how many self-approvals fell in the period.
- Turning it on removes the four-eyes control; see [Security](security.md). Turning it off again restores it, also for versions that are still waiting.
- API: `GET` / `PUT /api/admin/approval-setting` (admin, signed-in session), read-only for every role at `GET /api/policy-versions/approval-setting`.

## Installer, Docker and backup changes (December 2026 review)

No migration. Nothing changes for a running install until you rebuild (`docker compose up -d --build`).

- **Rebuild the Ansible runner together with the API** (`docker compose up -d --build` does both). The playbooks in the runner image now print per-host markers the API relies on; with an old runner image a host of a failed Ansible run is recorded as "outcome unknown" with a note to rebuild the runner.
- **Old deployment bundles are deleted.** The directories under `BUNDLES_DIR` of deployments that ended more than `SEGMENTRA_OPERATIONAL_LOG_RETENTION_DAYS` (default 180) ago are removed daily; those deployments then show no playbook log.

- **A first production install publishes the UI on `127.0.0.1` only.** `./install.sh --production` (and `install.ps1`) writes `WEB_BIND=127.0.0.1` to `.env` on a first install, because the UI is plain HTTP; `--listen-all` writes `0.0.0.0` instead and the installer warns. **Existing installs are not changed**: an `.env` without `WEB_BIND` keeps the compose default (every interface), also when the installer is run again. See [Reaching the UI after a production install](installation.md#reaching-the-ui-after-a-production-install).
- **Optional settings in `.env` now reach the API container.** Until now `docker-compose.yml` passed only a fixed list, so settings such as `SEGMENTRA_SMTP_URL`, `SEGMENTRA_METRICS_TOKEN`, `SEGMENTRA_DRIFT_CHECK_INTERVAL_MINUTES`, `SEGMENTRA_EXPIRY_REMOVE_ADMIN_ONLY`, `SEGMENTRA_K8S_PROTECTED_NAMESPACES`, `SEGMENTRA_SKIP_MIGRATIONS` and the pool, timeout and lock settings had no effect in a Docker install. **Check your `.env` before upgrading:** a line that was ignored so far takes effect at the next `docker compose up -d`, and a value the API rejects (for example `SEGMENTRA_LDAP_TOKEN_TTL_MINUTES` outside 5–720) stops it from starting, with the reason in `docker compose logs segmentra-app`.
- **nginx request sizes.** The bundled nginx accepts 25 MB only for the backup import and the OUI vendor list upload, and 2 MB on every other API path (it was 25 MB everywhere; the API itself never took more than 1 MB there). A reverse proxy in front needs no change.
- **nginx caching.** Only the hashed files under `/assets/` are cached for a year; the favicon and logos are cached for an hour, so a changed logo shows up.
- **The Ansible runner runs with an init process** (`init: true`), so finished SSH connections of Ansible runs no longer pile up as zombie processes. It takes effect when the runner container is recreated.
- **`scripts/segmentra-backup.sh`:** `dump` also saves the pinned SSH host keys next to the SQL file (`*.known_hosts`); a relative file name is now taken from the directory the script is called from (a `restore backups/<file>` that only exists under the Segmentra folder still works); `DB_USER` / `DB_NAME` are read from `.env` as well. The procedure for rebuilding on another server was wrong (the API could not log in to the database afterwards) and is corrected in [backup-restore.md](backup-restore.md#rebuilding-the-installation-on-another-server).
- **Skipped unique indexes.** `npm run db:migrate` (and every API start in Docker) now reports each unique index that migrations 046, 047 and 053 skipped because of duplicates, with the statement that creates it. Running the migrations again never created them; see [Before you upgrade](#before-you-upgrade).
- **`SEGMENTRA_RESET_DB=1 ./start.sh`** (and `start.bat`) refuses when the folder holds a production install (`.env` with `SEGMENTRA_KEK_B64`, or a `segmentra-app` container).
- An admin password reset, and the production start that replaces a default admin password, now revoke that user's API tokens. Scripts using a token of a user whose password an admin resets need a new token.

## Inventory and compiler changes (December 2026 review)

No migration.

- **Some servers show as out of date once.** A policy scoped by interface role now lists the matching interfaces in name order. Until now the order followed the database rows, so the same server and policy could give two different hashes. A server with two or more enabled interfaces of the same role, whose rows were not in name order, is listed as out of date once after the upgrade. The rules on the server are equivalent; redeploy to clear it. Where a project template has automatic updates on, those servers are redeployed once by it. Policies scoped by interface name, or to all interfaces, are not affected.
- **More inventory changes need an admin** (operators get `403`): a new hostname that moves a server to another project (`project_change_requires_admin`); the switches *rules on Docker-published ports* and *encrypted overlay* of a server; and adding, deleting or changing the role, name or enabled state of a server's interface when an approved or pending policy that applies to the server uses that role or name as its interface scope (`interface_in_approved_policy`). Scripts that do these with an operator token need an admin token.
- **IoT gateways need the `iot-gateway` tag** when an asset is assigned to them (`400 invalid_gateway`). Existing assignments are kept.
- **firewalld and UFW servers need Python 3.6 or later** (`python3`). Python 3.6 and 3.7 (RHEL, AlmaLinux and Rocky Linux 8, Ubuntu 18.04) failed before with a Python error; they work now.
- **Configuration backup:** a server's SSH listen port is exported and imported. The import warns for every policy set that was an add-on policy or built on another set in the backup (both are still not restored), and does not apply a management VLAN that has no subnet.
- **IoT coverage:** a rule without ports, or with more than 2,000 ports, is shown as "all services" and counts as cleartext allowed. The "cleartext services allowed" figure of compliance reports can go up for such assets.
- `PUT /api/hosts/:id` with only `swarmRole` or `swarmAddr` keeps the stored Swarm name (it used to clear the membership).

## Release with migration 069: add-on policies

- Migration 069 adds `policy_sets.is_addon` (false) and `deployments.addon_policy_version_ids` (empty). Existing policy sets are not add-ons and behave as before. The rulesets and hashes of servers that no add-on covers are unchanged, so no server shows as out of date because of the upgrade.
- New: a policy set can be an **add-on policy** (the box **Additive: add this policy along with any other rules the servers run** when creating a policy set, or **Add-on policy** on its page; API field `isAddon`). Its rules are added on top of the policy each server in its scope already has, for example one generated by a project template. See [Add-on policies](guide.md#add-on-policies-extra-rules-per-tag-vlan-or-list-of-servers).
- An add-on policy is never deployed by itself: `POST /api/deployments` with one of its versions answers `409 addon_policy_not_deployable`. Scripts that deploy every approved version must skip policy sets with `is_addon`.
- After an add-on version is approved, or a server gets or loses the add-on's tag, the affected servers are listed as out of date. Nothing is deployed until they are redeployed with their own policy (by a person, or by a project template's automatic updates where an admin turned those on).
- A server that entered an add-on's scope after the add-on version was approved needs the deployment approval, like any server that joined a policy's scope late.
- Turning the switch on or off on a policy set with approved versions invalidates those approvals (`409 version_changed_since_approval`). A policy set that was already deployed by itself cannot become an add-on (`409 addon_policy_has_deployments`).
- `GET /api/deployments/:id` returns `addon_policies`, `GET /api/troubleshoot/hosts/:id/policies` returns `addonPolicies` and marks such rules `layer: "addon"`, and `GET /api/policy-versions/:id` returns `policy_set_is_addon`.
- Not carried by policy-as-code documents or the configuration backup: set the switch again after an import.

## Release with migration 068: automatic updates per project template

- Migration 068 adds `project_blueprints.auto_update` (off) with its limit and bookkeeping columns. Nothing changes until an admin turns the switch on for a project template.
- With it on, Segmentra creates by itself the deployments for new servers and out-of-date address lists of that project template (never a newer policy version), through the same checks as `POST /deployments`. Deployments that need approval wait; the others are started by the scheduler within a minute. See the user guide, "Automatic updates".
- New: `PUT /api/project-blueprints/:id/auto-update` (`{ enabled, maxHosts? }`) and `POST .../auto-update/run`, both admin only; audit actions `PROJECT_BLUEPRINT_AUTO_UPDATE_SETTING` and `PROJECT_BLUEPRINT_AUTO_UPDATE`; setting `SEGMENTRA_TEMPLATE_AUTO_UPDATE_INTERVAL_MINUTES` (default 5, 0 = never run).
- This is the first place where Segmentra changes a firewall without a click. It is opt-in per project template.

## Project Templates: "Keep the servers up to date"

- The Project Templates page has a new card that lists, for the selected projects, the servers a deployment would change: new servers without rules, servers whose address lists are out of date because another server joined or left, and servers still on an older approved version. **Deploy to these N servers** creates one deployment per policy for exactly those servers and starts it; a deployment that needs approval (new servers, high-risk policies) is only created.
- Nothing is deployed automatically, and there is no new setting. `GET /api/project-blueprints/:id` now returns `rollout`, `rolloutReason` and `openDeployment` per host and `stalenessCheckedAt`. No migration.
- "Out of date" comes from the existing out-of-date check (`SEGMENTRA_POLICY_STALENESS_INTERVAL_MINUTES`, default 10). With the check turned off (0), use **Check again now** on the card.

## Templates menu: Project Templates and Rule Set Templates

- The menu entry **Templates** is now a group with two entries: **Project Templates** (the screen first released as "Project Blueprints") and **Rule Set Templates** (the existing Templates screen). Both pages open with a short explanation and a five-step flow.
- New: **Add from templates** in the rule editor of a DRAFT or REJECTED policy version copies the rules of one or more rule set templates into it (`POST /api/policy-versions/:id/rules/from-templates`, body `{ "templateIds": [...] }`, operator or admin, audit action `POLICY_RULES_FROM_TEMPLATE`). Rules the version already has are not added twice. The authors of the templates become editors of the version and cannot approve it.
- Rule Set Templates no longer show the target tag, auto-apply and the "Instantiate" button: a template is a list of rules and the policy decides where they apply. A template that already has auto-apply on keeps working and is marked in the list with a **Turn off** button; the API (`/policy-templates/:id/instantiate`, `targetTagId`, `autoApply`) is unchanged. A new template opens at once so its rules can be added.
- Only names on the screens and in the documentation changed otherwise. Addresses, API paths (`/api/project-blueprints`, `/api/policy-templates`), tables and audit actions keep their names, so nothing needs updating. No migration.
- Policy sets generated from now on say "Generated from project template ..." in their description; the next "Generate policies" updates the description of existing ones without creating a version.

## Release with migration 067 (not part of a project)

- Migration 067 replaces the SQL function `segmentra_host_project` (one extra case) and adds `discovery_profiles.host_project`. Existing hosts and profiles behave as before.
- New: **Not part of a project** in the host form, and **Project of the hosts found** on discovery profiles.

## Release with migration 066 (blueprint baseline)

- Migration 066 adds `project_blueprints.base_policy_set_id`. Existing blueprints have no baseline and behave as before.
- If you had set "Builds on" by hand on policy sets a blueprint generated: choose the same policy set as the blueprint's **Baseline policy** before the next "Generate policies". A blueprint without a baseline removes a hand-set one from its policy sets when it generates.
- Policy Sets has new filters: Project, Made by, Versions.

## Release with migration 065 ("project group" is now "project")

- The feature first released as "project groups" is called **projects** everywhere: Inventory → Projects, the host field **Project**, the rule option **Same project only**.
- Migration 065 renames the columns, the blueprint table, the setting and the SQL function. No data changes. Approvals stay valid and no host becomes out of date or drifted: the approval hash and the address-set names on the firewalls are unchanged.
- API field names changed. If you call the API from scripts, update them: `sourceSameGroup` → `sourceSameProject`, `groupOverride` → `projectOverride`, `GET /hosts?group=` / `?nogroup=true` → `?project=` / `?noproject=true`, `/hosts/project-groups/overview` → `/hosts/projects/overview` (fields `projects`, `noProject`), `/admin/host-group-setting` → `/admin/host-project-setting`, blueprint fields `allGroups` / `groups` → `allProjects` / `projects`.
- Files: policy as code now writes `sameProject`; backups write `sourceSameProject`, `projectOverride`, `hostProjectPattern`. Files written with the old names (`sameProjectGroup`, `sourceSameGroup`, `groupOverride`, `hostGroupPattern`) are still read with the same meaning.

## Release with migration 064 (project blueprints)

- Migration 064 adds three tables (`project_blueprints`, `project_blueprint_lines`, `project_blueprint_projects`) and two columns on `policy_sets` (`blueprint_id`, `blueprint_role`). Nothing existing changes; no compiled ruleset changes.
- New: Policies → Project Blueprints, Inventory → Projects, a project filter on the Hosts list, and a project dropdown in the host form (see the user guide).
- A blueprint creates tags named `bp-<server name>` and auto-tagging rules named "Blueprint: servers named ...". If you already have tags starting with `bp-`, a blueprint reuses a tag with exactly the same name.

## Release with migration 063 (projects)

**Migration.** `063_host_groups` adds `policy_rules.source_same_project` and the same column on template rules (both `false` for every existing rule), `hosts.project_override`, the setting `host_project_pattern` and the SQL function `segmentra_host_project`. Nothing existing changes: no rule uses the option until someone ticks it, so compiled rules, approval hashes and drift baselines stay as they were.

**New: Same project only** on a rule's tag source, for fleets made of many copies of one layout. See [Projects](guide.md#projects-one-policy-for-many-projects-with-the-same-layout).

- The project of a host is read from its hostname (default: everything after the first dot). Admin → Projects changes the pattern; the host form (admin) sets a single host's project by hand.
- Renaming a host, changing its project or changing the pattern alters what such rules resolve to. Nothing is deployed by itself: the affected hosts are listed as out of date.
- Policy-as-code documents carry the option as `sameProject: true` on a rule, the configuration backup as `sourceSameProject` on a rule, `projectOverride` on a host and `hostProjectPattern` in the settings. A backup or document written by this release with the option set is refused by an older release (unknown key).

## Release with migrations 058–062 (audit round 9)

**Migrations.** `058_host_drift_status` and `059_host_policy_staleness` add the tables behind scheduled drift detection and the out-of-date policy list, `060_api_tokens` adds API tokens, `061_host_ssh_listen_port` adds `hosts.ssh_listen_port`, and `062_policy_layers` adds `policy_sets.base_policy_set_id` and `deployments.base_policy_version_id`. All are additive; no existing row changes.

**New, and on by default:**

- **Out-of-date policies.** Every 10 minutes the API recompiles the version each host runs and lists hosts whose rules would now differ on the Dashboard, with an audit entry and a `POLICY_OUT_OF_DATE` notification. Expect hosts to be listed right after this upgrade: the release changes the compiled rules of firewalld hosts (below), and inventory changes since each host's last deployment show up for the first time. Nothing is deployed automatically; use **Redeploy…** when it suits you, or set `SEGMENTRA_POLICY_STALENESS_INTERVAL_MINUTES=0` to turn the check off.

**New, and off until you use it:**

- **Policy layering** (**Builds on** on a policy set). Choosing or changing a set's base makes that set's approved versions answer `409 version_changed_since_approval` until a version is approved again. Sets without a base are unaffected.
- **Scheduled drift detection** (`SEGMENTRA_DRIFT_CHECK_INTERVAL_MINUTES`).
- **API tokens** (sidebar → API tokens). Tokens cannot reach `/api/admin`, SSH credentials, the password change or token management (`403 session_required`).
- **Prometheus metrics** at `GET /api/metrics` (`SEGMENTRA_METRICS_TOKEN`).
- **Email notification channels** (`SEGMENTRA_SMTP_URL`, `SEGMENTRA_SMTP_FROM`). Email channels created earlier failed on every send; they start delivering once SMTP is configured.
- **SSH listen port** on a host reached through a port forward (admin only). Without it the management SSH rule opens the SSH port Segmentra connects to, as before.
- **`SEGMENTRA_EXPIRY_REMOVE_ADMIN_ONLY=true`** reserves the expiry action **Remove** for admins.

**Compiled rules change on firewalld hosts** (they are listed as out of date until the next deployment): the input path now accepts MLD (link-local ICMPv6 to multicast groups), as the other backends already did. Rules of iptables, nftables and UFW hosts are unchanged unless an SSH listen port is set.

**Behaviour changes to expect:**

- The `COMPLIANCE_DRIFT` notification event is now sent (by scheduled drift detection); channels subscribed to it start receiving it once the schedule is on.
- firewalld older than 0.9.5 refuses a policy with an outbound DENY before anything changes, instead of applying rules that would cut established connections.
- A policy set that others build on cannot be deleted (`409 policy_set_in_use_as_base`).

## Release with migrations 051–053 (audit round 7)

**Migrations.** `051_scope_membership_times` records when a host joined a tag, a VLAN or a policy set's host list, and when a policy set's scope changed; all existing memberships count as old (`-infinity`), so nothing that deploys today starts needing an approval because of the upgrade. It also adds `deployment_hosts.may_be_applied`, filled from the messages of hosts whose outcome was unknown. `052_unique_mgmt_ip` and `053_unique_mgmt_ip_port` make the SSH target unique: one host row per management address **and SSH port** (053 replaces 052's address-only index, so several machines behind one NAT gateway or bastion can be managed through different SSH ports). If several hosts share an address and port, the migration prints a `WARNING` listing them and skips the index (give each machine one host row, then create the index with the `CREATE UNIQUE INDEX` statement that the migration run prints); the API refuses new duplicates either way (`409 mgmt_ip_taken`).

**Compiled rules change on every host** (hosts show drift until the next deployment): the output chain always accepts ICMPv6 neighbour discovery, MLD and DHCPv6 client traffic, the input chain also accepts MLD, Swarm nodes always allow the cluster ports **to** their peers, and a CIDR covered by another one in the same rule is dropped.

**Behaviour changes to expect:**

- **Second-person approvals:** a deployment needs a deployment approval when a target host joined the policy set's scope after the version was approved, or the scope changed after the approval. Onboarding a new host into an approved policy is therefore a two-person step. Deployments are refused when the version's rules no longer match their approved hash (`409 version_changed_since_approval`).
- **Admin-only now:** removing a previous backend's rules; changing the subnet of a VLAN, or the address or FORWARD-used tags of an IoT asset, that approved rules use; Kubernetes system namespaces, deny-all and overwriting unmanaged policies; recording enforcement-point ACL text; host edits that would make a tag rule assign or remove a credential-scoped tag.
- **Re-enter secrets for a new destination:** changing an LDAP URL or a Kubernetes API server URL, or turning TLS off, needs the bind password / cluster credentials again.
- **Discovery** adds new hosts disabled; enable them in Inventory after review. Tag rules evaluate enabled hosts only.
- **Expiry:** temporary deployments now expire whatever state they were left in (QUEUED after a retry, FAILED, PAUSED); REVERT chooses the previous version per host and can create several revert deployments; a version a pending REVERT needs cannot be archived (`409 version_needed_for_revert`).
- **iptables hosts with IPv6 but no `ip6tables-restore`** now fail readiness and deployment instead of leaving IPv6 unfiltered; install `ip6tables` (or disable IPv6 on the host).
- **Ansible** uses the API's pinned host keys; keys the runner had pinned only in its own file are pinned again on first contact.
- **Logins:** the 5-failure backoff now applies per username and client address; a separate limit (`SEGMENTRA_LOGIN_USER_MAX_FAILURES`, default 50 per 15 minutes) covers all addresses.
- **SIEM:** the catch-up window is 24 hours (`SEGMENTRA_SIEM_CATCHUP_MINUTES`) instead of 60 minutes; older unsent events produce one `SIEM_FORWARDING_GAP` audit event. **New SIEM integrations default to TCP** (delivery is confirmed and failed events are resent). Existing integrations stored without a `protocol` keep UDP, so nothing moves on upgrade; the Integrations page now marks them "UDP: delivery not confirmed". Switch each to `"protocol": "tcp"` once its collector listens on TCP (most syslog receivers use port 514 or 601 for TCP; check yours). Scripts that create SIEM integrations without a `protocol` and expect UDP must now send `"protocol": "udp"`.
- **Demo data:** loading it by piping the SQL into the database no longer creates usable accounts; use `npm run db:demo` on a development install. The legacy `demo-data/seed-demo-data.js` script is gone.

New environment variables: `SEGMENTRA_LOGIN_USER_MAX_FAILURES`, `SEGMENTRA_SIEM_CATCHUP_MINUTES`, `SEGMENTRA_K8S_PROTECTED_NAMESPACES` (see [installation](installation.md)).

**Dependency upgrades.** `zod` 4.6 (high: memory exhaustion on oversized constrained collections), `node-pg-migrate` 9.0 (high: `glob`), `ldapts` 8.2 (moderate: `uuid`), `typescript-eslint` 8.74 (development only). No high or critical `npm audit` finding remains; two moderate ones stay in `glob` 13 / `minimatch` 10, which `node-pg-migrate` 9.0 pins and uses only to list the bundled migrations folder. What operators may notice:

- API validation messages for malformed requests use Zod 4's wording (e.g. `Invalid input: expected number, received string`); error codes and the messages Segmentra writes itself are unchanged.
- Ids are still accepted in any PostgreSQL uuid form; update requests still leave omitted fields unchanged (Zod 4 changed both by default; `apps/api/src/lib/zod-update.ts` and `tests/deps-zod4.test.mjs` keep the old behaviour).
- Development installs need Node.js 20.19+ or 22.12+ (Vite 7); the container image uses Node.js 22.

---

## Release with migrations 045–050

## Before you upgrade

- Back up the database and `.env` (see [Backup and restore](backup-restore.md)). Keep the same `SEGMENTRA_KEK_B64`.
- Upgrade when no deployment, Firewall Learning session or policy test is running. Recreating `segmentra-app` stops the API: hosts still running are recorded as "outcome unknown" and can be retried; a policy test whose start was interrupted is restored from its backup by the next start, and other sessions are restored by their scheduler when they end.
- Run **one** API instance per database (see [Single API instance](#single-api-instance)).
- Managed hosts that use the **Ansible executor** need Python 3.9 or later (see [Runtime](#runtime-and-images)).

## Database migrations

Migrations run automatically when `segmentra-app` starts (or with `npm run db:migrate`). All of them are idempotent and safe on a populated database. Some only create a unique index when the existing data allows it and otherwise print a PostgreSQL `WARNING` and continue; the API enforces the same rule for new writes either way. The migration run (`npm run db:migrate`, and every start of `segmentra-app`) ends with a banner for each such index that is still missing, listing the duplicates. To get the index, resolve the duplicates, then run the `CREATE UNIQUE INDEX` statement that `npm run db:migrate` prints for the missing index (in a Docker install the same banner is in `docker compose logs segmentra-app` at every start; run the statement with `docker compose exec segmentra-db psql -U segmentra -d segmentra`). Running the migrations again does not create it: a migration that has run is not run a second time.

| Migration | What it does | What it may warn about |
|---|---|---|
| `045_auth_audit_indexes` | Indexes on `audit_events` for the per-user and per-action lookups (user delete check, compliance report) | — |
| `046_policy_lifecycle_integrity` | Renumbers rules that share an order index within a version (stable, `order_index` then rule id: 10, 20, 20, 30 → 10, 20, 21, 30), then adds a unique constraint on (version, order index); stores the approved rules' hash; keeps a per-set version counter so version numbers are never reused; records who last changed a template; unique index on `lower(policy_sets.name)` | `renumbered N policy rule(s) ...` when ties existed (this includes APPROVED and DEPLOYED versions, see [compiled rules](#compiled-rules-change-on-every-host)); `policy set names are not unique (case-insensitive): ...` when names differ only in case (index `uq_policy_sets_name_ci` skipped) |
| `047_inventory_hardening` | Snapshot of the VLAN subnets each discovery target set resolves to (filled from the current subnets); per-run discovery heartbeat; case-insensitive unique SSH credential names, hostnames and tag names; unique interface name and a single primary interface per host | One warning per kind when duplicates exist (`SSH credential names differ only in case`, `hostnames differ only in case`, `tag names differ only in case`, `duplicate interface names`, `hosts with more than one primary interface`); that index is skipped |
| `048_deployment_lifecycle_integrity` | `deployments.approval_reason`, expiry claim columns (`expiry_started_at`, `expiry_heartbeat_at`), `expiring_soon_notified_at`; gives existing approvals a generic reason; marks REMOVE/REVERT expiries that an older version claimed but never finished, so the API resumes them at startup | — (expect `[Policy Expiry] Finished N expiry action(s) interrupted by an API restart` in the log when old unfinished claims existed) |
| `049_audit_siem_reports_integrity` | `audit_events.siem_claimed_at` (two-phase SIEM delivery); `compliance_reports.content_hmac` and a trigger that rejects UPDATE and DELETE on `compliance_reports`; removes duplicate threat-intel cache rows and creates their unique index; index on `integration_events(created_at)` | — |
| `050_session_restore_backoff_rules_hash` | Policy-test restore backoff (`restore_retry_at`) and the tested rules' hash; creation-time indexes on both session tables; `k8s_clusters.kubeconfig_tls_skip_verify` | — |

`npm run db:migrate` also prints a banner (exit code still 0) when the case-insensitive indexes of migration 042 are missing because of duplicate usernames.

Any later migration that has to change rows of `compliance_reports` must disable the immutability trigger first. External SQL that inserts into `policy_rules` with an untargeted `ON CONFLICT DO NOTHING` fails against the new deferrable constraint; use `ON CONFLICT (id) DO NOTHING`.

## Compiled rules change on every host

The compiler output changed, so the rendered rules and their hash differ from what every deployed host runs. Hosts show drift (and render differences) **until a policy is deployed to them again**. The new rules take effect only with that deployment. The changes:

- **Output chain:** loopback and established/related traffic are accepted at the top of the output chain (nftables, iptables, UFW, enforced and log-only), so outbound deny rules no longer break replies to inbound connections.
- **DHCPv6:** the baseline accepts DHCPv6 client replies (`fe80::/10`, UDP 547 → 546) on nftables, ip6tables, UFW and firewalld.
- **Docker-published ports:** a published-port rule with several ports or ranges is split into one `ct original proto-dst` rule per port or range.
- **Sorted elements:** elements of sets, protected destinations and Swarm peers are sorted numerically.
- **Log-only rules** (Firewall Learning, policy tests): each log rule logs only new connections with a rate limit (nftables `ct state new limit rate 100/second burst 500 packets`, iptables `--ctstate NEW -m limit --limit 100/sec --limit-burst 500`) followed by an accept rule; loopback and established traffic are not logged; a compiler-controlled marker identifies log-only rulesets. Log prefixes are unchanged.
- **Rule order:** rules are ordered by order index, then rule id; ties renumbered by migration 046 change the `rule<N>` comments.
- `$` is removed from rule comments; firewalld rich-rule priorities after the management rules shift by one.

## Behaviour changes

### Deployments and hosts

- **Backups are checked first.** A deployment or session is refused before anything changes when the current Segmentra table or chains of a host cannot be backed up into a loadable file. Boot files that do not validate are never written (`not_persisted`, warning `boot_file_invalid`); an unloadable earlier nft boot file is removed (`boot_file_removed`). Saved iptables files that fail `iptables-restore --test` (for example ones referencing an ipset that is not loaded at boot) are refused.
- **Targets outside the policy set scope** (TAG, VLAN or host list) are allowed but need a **deployment approval** by a second person, like high-risk deployments; the reason is stored in `approval_reason`. The scope is checked again at start and by the scheduler.
- **Scheduled deployments** need an ISO date with a timezone offset (`2026-11-16T22:00:00+01:00` or `...Z`); a time more than 60 s in the past is refused (`400 scheduled_at_in_past`), and `expiresAt` must be after both now and the scheduled time (`400 expires_at_too_early`). A scheduled run that starts more than `SEGMENTRA_SCHEDULE_MAX_LATENESS_MINUTES` (default 60) late, or whose creator is inactive or deleted, fails with an audit event and a notification.
- **Cancel and pause** leave running hosts alone: only hosts that have not started are marked SKIPPED; running hosts record their real outcome.
- **Policy expiry** resumes an action that was interrupted (startup, or after a lease). REVERT returns to the version that was last actually applied on the hosts, also when that deployment is now EXPIRED or CANCELLED.
- **Management VLAN:** a setting that points to a missing VLAN or a VLAN without a usable subnet makes deployments, renders and session starts refuse with `management_vlan_invalid` instead of falling back to "SSH from anywhere".
- **Deployment bundles:** files are `0600`, directories `0700`; log files are per run (`<executor>.<runId>.stdout|stderr.log`); `bundle_hash` covers the manifest and every rule file; SSH executor keys are written to the OS temp directory, not the bundle; leftover secrets of interrupted runs are removed at startup.
- **Host backups** under `/var/backups/segmentra` keep the 10 newest files per kind.

### Policies

- Order indexes are unique within a version (`409 duplicate_order_index`).
- Policy set names are unique ignoring case (`409 policy_set_name_taken`), also on policy-as-code and backup import.
- Version numbers are never reused after a version is deleted.
- Submit refuses versions that cannot be compiled (`400 version_not_submittable` with the problems) and an empty version unless the request has `allowEmpty: true` (the UI asks for confirmation).
- Approve can be bound to the reviewed submission (`expectedSubmittedAt`, `409 version_changed` when it was resubmitted); the rules' hash is stored at approval.
- Non-canonical CIDR prefixes such as `/000` are refused; ports are stored canonically (`00080` → `80`).
- Approvers can open the render view. Impact diff takes at most 50 hosts.

### Users and authentication

- **Password policy:** at least 12 characters in production (`NODE_ENV=production`), 8 otherwise; at most 72 bytes; a new password must differ from the current one. Existing passwords keep working.
- **LDAP sessions** last `SEGMENTRA_LDAP_TOKEN_TTL_MINUTES` (default 60 minutes); local sessions keep 12 hours.
- **Login backoff per username:** after 5 failures a username backs off from 30 s up to 15 minutes, in addition to the per-IP limit. Someone guessing a real username can lock that user out for up to 15 minutes.
- **Users with history cannot be deleted** (`409 user_in_use`): any user who has logged in, created or approved something has audit rows. Deactivate them instead.
- **Bootstrap** works while no active local admin exists, and needs a username that is not taken.
- New local usernames are restricted to ASCII letters, digits and `. _ @ -`.

### Inventory

These are **admin-only**: a host's Swarm cluster, role and address; the management VLAN and its subnet; the subnet of a VLAN that a discovery profile scans; assigning or removing tags and VLANs that an SSH credential is scoped to (directly, in bulk, by CSV or through tag rules). Operators get `403` with a message.

- **Discovery profiles must be saved again by an admin** after an admin changes the subnet of a VLAN they scan: until then runs are refused with `409 discovery_targets_changed` (scheduled runs end `FAILED`).
- CSV import: header names must match the documented columns; a missing column or an empty cell keeps the existing value.
- A credential that hosts currently use is deleted only with `force=true`; tags, VLANs and hosts a credential is scoped to cannot be deleted.
- Hosts cannot be deleted while a learning or policy-test session is active on them.
- IoT gateways must be enabled hosts.

### API changes for scripts

- `GET /api/security-audit/scan` returns the latest result and no longer starts a scan; use `POST /api/security-audit/scan`.
- Session lists (`GET /api/troubleshoot/audit/sessions`, `GET /api/policy-test/sessions`) are paginated (`?limit`, default 50, max 200, `?offset`) and return `{sessions,total,limit,offset,hasMore}` without log data. Read logs from `GET /api/troubleshoot/audit/sessions/:id/logs` and `GET /api/policy-test/sessions/:id/logs`. Collected logs are capped (`SEGMENTRA_SESSION_LOG_MAX_BYTES`, default 50 MB) and stored as aggregated flows plus a sample; sessions stored before the upgrade keep their full log data.
- Backup import accepts the raw JSON document as the request body as well as the `{content:"…"}` wrapper.
- **SIEM delivery is at-least-once:** after a crash an event can arrive twice. Every message carries `eventId` (and `sourceIp` when known) in its structured data; the syslog TIMESTAMP is the event time.
- Learning starts are limited to `SEGMENTRA_LEARNING_MAX_HOSTS` (default 50) hosts.
- Changing the destination host of a webhook or integration requires entering its secrets again (`400 secrets_required_for_new_destination`).
- Outside production the API listens on `127.0.0.1` and `::1` only (set `HOST` to change it). The Docker image and `NODE_ENV=production` keep listening on all interfaces. The development start scripts (`start.sh`, `run.sh`) set `SEGMENTRA_ALLOW_PRIVATE_WEBHOOKS=true` unless it is set, so the demo lab's local SIEM collector works; never set it in production.
- `GET /api/health` checks the database and returns `503` when it is unreachable.

### Single API instance

Only one API instance per database is supported. The first process takes a PostgreSQL advisory lock (the "primary instance") and runs restart recovery, the background jobs and SIEM forwarding. A second process serves requests, logs a warning and retries every `SEGMENTRA_INSTANCE_LOCK_RETRY_MS` (default 30 s); it takes over when the primary dies.

### Compliance reports

- New statuses: metrics and controls can be `not_assessed` or `no_data` (no enabled hosts, drift check not run), and controls `partial`. Drift-dependent controls are never "evidence" without a drift check. Audit-logging controls (PCI DSS 10.2.1, ISO 27001 A.8.15, HIPAA 164.312(b) and 164.308(a)(1)(ii)(D)) are `partial` until authentication events exist.
- New reports are protected with an HMAC-SHA256 keyed from `SEGMENTRA_KEK_B64`. Reports created before the upgrade verify with their SHA-256 and are marked "legacy integrity". **Rotating the KEK makes keyed reports show an integrity mismatch** (the message names this cause).
- Stored reports cannot be updated or deleted, also not with SQL (trigger).

## New environment variables

All optional. Defaults in brackets; details in the [configuration reference](installation.md#environment-variables).

| Variable | Default |
|---|---|
| `HOST` | loopback outside production, all interfaces in production or a container |
| `SEGMENTRA_LDAP_TOKEN_TTL_MINUTES` | 60 |
| `SEGMENTRA_DB_POOL_MAX` | 20 |
| `SEGMENTRA_DB_CONNECTION_TIMEOUT_MS` | 30000 |
| `SEGMENTRA_SCHEDULE_MAX_LATENESS_MINUTES` | 60 (0 = no limit) |
| `SEGMENTRA_SHUTDOWN_GRACE_MS` | 5000 |
| `SEGMENTRA_INSTANCE_LOCK_RETRY_MS` | 30000 |
| `SEGMENTRA_INSTANCE_LOCK_RECONNECT_MS` | 5000 |
| `SEGMENTRA_SSH_MAX_OUTPUT_BYTES` | 32 MiB |
| `SEGMENTRA_SESSION_LOG_MAX_BYTES` | 50 MB |
| `SEGMENTRA_SESSION_MAX_FLOWS` | 20000 |
| `SEGMENTRA_SESSION_MAX_ENTRIES` | 500 |
| `SEGMENTRA_LEARNING_MAX_HOSTS` | 50 |
| `SEGMENTRA_OPERATIONAL_LOG_RETENTION_DAYS` | 180 (daily job) |
| `SEGMENTRA_DB_HOST`, `_PORT`, `_USER`, `_PASSWORD`, `_NAME` | set by `docker-compose.yml`; the entrypoint builds a URL-encoded `DATABASE_URL` from them |

`TRUST_PROXY=true` now logs a warning at startup; set the number of proxy hops instead (`1` behind the bundled nginx).

## Runtime and images

- API and web images build on **Node.js 22** (`node:22.23.5-trixie-slim`); nginx `1.30.6-alpine`, Docker CLI `28.5.2-cli`, PostgreSQL `16.16`. Image tags are pinned to exact versions.
- The Ansible runner uses `python:3.12.16-slim-trixie` with **ansible-core 2.21.6**. Managed hosts need **Python 3.9 or later** for the Ansible executor; hosts with an older Python (RHEL/CentOS 8 platform-python 3.6, Ubuntu 20.04's 3.8) must use **SSH Direct**, which is unaffected.
- `docker-compose.yml` adds healthchecks for `segmentra-app` (`/api/health`) and `segmentra-web`, json-file log rotation (10 MB × 5) and `stop_grace_period: 20s` for the API. In production, the API entrypoint stops with a `FATAL` message when no user exists and neither `SEGMENTRA_ADMIN_PASSWORD` nor `SEGMENTRA_BOOTSTRAP_TOKEN` is set.

## Known limitations

- Approved versions resolve TAG, VLAN, HOST and IoT-asset sources at deploy time: inventory edits change the effective rules of an approved version without a new approval.
- An operator can still change host attributes (hostname, OS, VLAN) so that an admin's tag rule assigns a credential-scoped tag; an admin creating a TAG-scoped credential on a tag that an operator's rule manages hands that operator control over it.
- Approvers can start policy tests with unapproved versions; operators can start Firewall Learning and remove a previous backend's rules without approval. Admins are outside separation of duties.
- Log-only sampling logs at most 100 new connections per second per rule.
- The policy-test parser accepts kernel-format lines only, but a local `logger -t kernel` line still passes the text check; the rsyslog drop-in's facility filter is the actual protection.
- With the Ansible executor, `rollback_performed` stays false (the recap has no revert signal).
- Collapsed failed-login counts held in memory are written at a graceful shutdown, but lost if the API process crashes.
- If the primary's lock connection drops, another process taking over in that short window could start recovering runs the first process is still executing; the first process takes them back on reconnect.
- A schedule within the 60-second skew window starts at once through the scheduler.
- Notifications that are awaited (the expiry job) can take up to about 25 s per event when a channel hangs (one retry within the deadline).
- Not tested in this release: systemd paths and real reboots after the compiler and executor changes, real firewalld and UFW hosts, journald facility handling on RHEL (`imjournal`), the firewalld/UFW playbooks with ansible-core 2.21. See [testing status](testing-status.md).

## Follow-up dependency upgrades

Done in the round 7 release: `zod` 4, `node-pg-migrate` 9, `ldapts` 8 and `typescript-eslint` 8.74 (see above). Still planned: `express` 5, and `node-pg-migrate` once a release moves past `glob` 13. See [security](security.md#remaining-gaps).
