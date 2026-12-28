# Segmentra Architecture Documentation

This document provides detailed technical information about Segmentra's architecture, API endpoints, database schema, file structure, and troubleshooting.

---

## Table of Contents

1. [Overview](#overview)
2. [File Structure](#file-structure)
3. [API Endpoints](#api-endpoints)
4. [Database Schema](#database-schema)
5. [Deployment Executors](#deployment-executors)
6. [Advanced Features](#advanced-features)
   - [Firewall Learning (Traffic Discovery)](#firewall-learning-traffic-discovery)
   - [Drift Detection & Configuration Compliance](#drift-detection--configuration-compliance)
   - [Safety Guardrails](#safety-guardrails)
   - [High-Risk Policy Detection](#high-risk-policy-detection)
   - [Policy Impact Analysis](#policy-impact-analysis)
   - [Host Readiness Verification](#host-readiness-verification)
   - [SSH Credential Resolution](#ssh-credential-resolution)
   - [Inventory Discovery](#inventory-discovery)
   - [Scheduled Deployments](#scheduled-deployments)
   - [Host Policy Visualization](#host-policy-visualization)
   - [Auto-Tagging Rule Engine](#auto-tagging-rule-engine)
   - [Policy Templates](#policy-templates)
   - [Visual Topology Design](#visual-topology-design)
   - [Policy Auto-Recommendations](#policy-auto-recommendations)
   - [Integrations Framework](#integrations-framework)
   - [On-Device Policy Testing](#on-device-policy-testing)
   - [Kubernetes Microsegmentation](#kubernetes-microsegmentation)
   - [OT/IoT Microsegmentation](#otiot-microsegmentation)
   - [Policy Expiry](#policy-expiry)
   - [Notification System](#notification-system)
   - [Security Posture Audit](#security-posture-audit)
   - [Role-Based Access Control (RBAC)](#role-based-access-control-rbac)
7. [Firewall Backend Configuration](#firewall-backend-configuration)
   - [Generated Firewall Rules](#generated-firewall-rules)
   - [Async Deployment Execution](#async-deployment-execution)
   - [Login Security](#login-security)
8. [Troubleshooting](#troubleshooting)
9. [Configuration Details](#configuration-details)
   - [Environment Variables](#environment-variables)
   - [Background Jobs](#background-jobs)
   - [Docker Compose Configuration](#docker-compose-configuration)
   - [Security Considerations](#security-considerations)
   - [Secret Storage & Encryption](#secret-storage--encryption)
   - [Current v1 Limitations](#current-v1-limitations)

---

## Overview

TypeScript monorepo:

| Component | Location | Purpose |
|-----------|----------|---------|
| **API** | `apps/api` | Express + PostgreSQL backend |
| **UI** | `apps/web` | React (Vite) frontend |
| **Compiler** | `packages/compiler` | Policy → nftables/iptables rules or native firewalld/UFW artifacts |
| **Executor** | `packages/executor` | SSH Direct + Ansible deployment |
| **DB** | `packages/db` | PostgreSQL migrations + seed scripts |

Production runs 4 Docker containers: `segmentra-web` (nginx, port 80), `segmentra-app` (API, published on 127.0.0.1:8080 only), `segmentra-db` (PostgreSQL, 127.0.0.1:15432 only), `segmentra-ansible-runner` (Ansible executor). With the hardened override (`docker-compose.hardened.yml`) the Ansible runner is not started (only with `--profile ansible`) and only nginx is published.

> **Security note — Docker socket:** `segmentra-app` mounts `/var/run/docker.sock` so the Ansible executor can run `docker exec segmentra-ansible-runner ansible-playbook ...`. Access to the Docker socket is equivalent to root on the Docker host. If you only use the SSH executor, remove that mount (and `group_add`) from `docker-compose.yml`, or use the hardened override, which does this.

---

## File Structure

```
apps/
  api/                         # Express API (TypeScript)
    src/
      db/                      # PostgreSQL pool
      middleware/              # JWT auth + RBAC (requireAuth, requireRole)
      routes/                  # REST endpoints
        admin.ts               # Users, LDAP, AD group mapping, executor + management VLAN settings
        audit.ts
        auth.ts
        compliance.ts          # Drift detection & compliance checking
        dashboard.ts
        deployments.ts         # Deployments, executors, scheduled deployments, stale-host timeout
        enforcement-points.ts  # Switch/gateway enforcement
        flow-collectors.ts     # NetFlow/sFlow collectors
        health.ts
        host-readiness.ts      # Host capability verification
        integrations.ts        # SIEM/SOAR/Vuln/ThreatIntel integrations
        iot-assets.ts          # IoT/OT assets and gateway assignments
        kubernetes.ts          # Kubernetes clusters, NetworkPolicy generation
        notifications.ts       # Notification channel management
        policy-testing.ts      # On-device policy testing
        recommendations.ts     # Policy auto-recommendations
        security-audit.ts      # Security posture scanning
        ssh-credentials.ts     # SSH credentials (scopes, sudo modes)
        topology.ts            # Visual topology design
        troubleshoot.ts        # Lookups, simulation, Firewall Learning
        inventory/             # hosts.ts, interfaces.ts, tags.ts, vlans.ts, tag-rules.ts, discovery.ts
        policies/              # policy-sets.ts, policy-versions.ts, policy-rules.ts, policy-code.ts, render.ts, templates.ts
      services/                # Business logic, e.g.:
        ssh-credentials.ts     # Credential resolution + decryption for SSH connections
        discovery.ts           # Inventory discovery runs and scheduler
        deployment-expiry.ts   # Policy expiry processor (NOTIFY_ONLY / REMOVE / REVERT)
        forward-rules.ts       # FORWARD rules / protected devices for IoT gateways
        policy-diff.ts         # Policy version comparison
        safety-check.ts        # Pre-deployment safety validation
        high-risk.ts           # High-risk policy detection
        log-parser.ts          # Firewall log parsing for learning sessions
        audit-scheduler.ts     # Background job for expired audit sessions
        tag-rule-engine.ts     # Auto-tagging evaluation engine
        template-engine.ts     # Policy template instantiation / auto-apply
        recommendation-engine.ts # Audit-to-policy recommendations
        topology-to-policy.ts  # Visual topology -> policy conversion
        policy-test-analyzer.ts  # Policy test gap analysis
        notifications.ts       # Multi-channel notification delivery
        excessive-rules-audit.ts # Security posture scanning engine
        secrets.ts, crypto.ts  # Encrypted secret store (AES-256-GCM)
      lib/                     # env.ts (environment config), safe-http.ts, rule validation, ...
      index.ts                 # Express app entry point + background jobs
  web/                         # React UI (Vite)
    src/
      components/              # AppShell, RequireAuth, RequireRole, DiscoveryTab, HostPolicyVisualization
      pages/                   # One page per navigation entry (Dashboard, Inventory, Policy Sets, ...)
      lib/                     # API client, auth helpers
infra/
  app/Dockerfile               # API container: multi-stage, non-root, docker CLI + openssh-client + sshpass
  app/docker-entrypoint.sh     # Validates secrets, runs migrations + seed, starts the API
  web/                         # nginx image (UI + /api proxy)
  ansible-runner/              # Ansible container + playbooks (only needed for the Ansible executor)
    Dockerfile
    playbooks/
      apply-firewall.yml
packages/
  db/                          # node-pg-migrate migrations + scripts
    migrations/                # 001_init.sql ... 071_applied_backend_and_approval_scope.sql (plain SQL)
    scripts/
      migrate.js
      seed-roles.js            # Roles + initial admin user
  shared/                      # shared TS types
  compiler/                    # nftables/iptables and native firewalld/UFW rendering
    src/
      compile.ts               # Per-host rulesets; supports logOnlyMode for firewall learning
  executor/                    # Ansible runner + SSH direct executor
    src/
      run-ansible.ts
      run-ssh.ts               # SSH Direct apply with lockout auto-revert
      read-rules.ts            # Read Segmentra's live rules + drift hash
      check-host-readiness.ts  # Host capability verification
      audit-ssh.ts             # Firewall learning/audit session management
      discover-host.ts         # Read-only fact collection for inventory discovery
      remove-policy.ts         # Remove Segmentra's rules (expiry REMOVE)
      firewall-backup.ts       # Scoped backup/restore snippets (+ persistSnippet)
      persist-scripts.ts       # Reboot persistence via the distro's own service (shell + output parser)
      persistence.ts           # checkHostPersistence (read-only check: readiness, compliance, Ansible)
      ssh-options.ts           # SSH/sudo/askpass helpers
      types.ts                 # Shared executor types
docker-compose.yml             # segmentra-db, segmentra-ansible-runner, segmentra-app, segmentra-web
docker-compose.hardened.yml    # Hardened production override (see docs/security.md)
```

---

## API Endpoints

Base URL: `http://localhost:8080/api` (behind the bundled nginx: `http://<host>/api`).

Routers are mounted in `apps/api/src/index.ts` (inventory and policy sub-routers in `routes/inventory/index.ts` and `routes/policies/index.ts`). Unless noted otherwise every endpoint requires a valid JWT (`Authorization: Bearer <token>`); the roles listed are the ones passed to `requireRole(...)`. "All roles" means `viewer`, `operator`, `approver` and `admin`. Unauthenticated endpoints: `GET /health`, `POST /auth/login`, `POST /auth/logout` and `POST /admin/bootstrap`.

### Health

- `GET /health` — liveness and database check (no auth): `200 { ok: true, db: 'ok' }` when PostgreSQL answers `SELECT 1` within 3 s, otherwise `503 { ok: false, db: 'unavailable' }`

### Authentication

- `POST /auth/login` — Body: `{ "username": "...", "password": "..." }`. Tries a local user (`users.password_hash`) first, then LDAP. Attempts are counted per client IP and per username before the password check (see [Login Security](#login-security)). Directory (LDAP) users get tokens valid for `SEGMENTRA_LDAP_TOKEN_TTL_MINUTES` (default 60), local users 12 h.
- `POST /auth/logout` — with a valid token, bumps the user's `token_version`, which ends all of that user's sessions; audited as `LOGOUT`. Without a valid token it is a no-op
- `GET /auth/me` — current user + roles
- `GET /auth/tokens`, `POST /auth/tokens`, `DELETE /auth/tokens/:id` — personal API tokens (session login required, local users only). Body of create: `{ name, scope?: 'full'|'read_only', expiresInDays? }` (1–365 days, default 90; the UI offers 7 days to 1 year); the response carries the token (`sgm_…`) once. A bearer starting with `sgm_` authenticates as its user with live roles (`read_only`: viewer, GET only); `/admin`, `/ssh-credentials`, `/auth/tokens` and `/auth/change-password` answer `403 session_required` to any token (`services/api-tokens.ts`)
- `POST /auth/change-password` — change the current local user's password (password policy below; `400 password_unchanged` when the new password equals the current one; 5 wrong current passwords per user per 15 minutes, then `429`). Revokes all other sessions and returns a fresh token

### Admin (`admin`)

- `POST /admin/bootstrap` — creates a local admin when no active local admin exists (fresh install, or recovery when every local admin is deactivated or only directory admins are left); `409 already_initialized` otherwise. Requires `token`, optional `username` (`409 username_taken` if the name exists, so recovering a lost `admin` account needs another name), and `password` (password policy below). Stores a bcrypt hash so the account can log in again. No JWT required, enabled only when `SEGMENTRA_BOOTSTRAP_TOKEN` is set (404 otherwise), 3 attempts per IP per 15 minutes. Creation is serialized with a database table lock and audited (`BOOTSTRAP_ADMIN_CREATED`).
- `GET /admin/roles`
- `GET /admin/ldap-settings` / `PUT /admin/ldap-settings` — the bind password is never returned; an empty password on save keeps the stored one
- `GET /admin/ad-group-role-map` / `POST /admin/ad-group-role-map` / `DELETE /admin/ad-group-role-map/:id`
- `GET /admin/executor-setting` / `PUT /admin/executor-setting` — deployment executor (`ansible` or `ssh`)
- `GET /admin/approval-setting` / `PUT /admin/approval-setting` — body `{ allowSelfApproval: boolean }`; whether the author of a policy version or the creator of a deployment may approve it (`system_settings.allow_self_approval`, off by default; audit `APPROVAL_SETTING_UPDATE`). Every role can read it at `GET /policy-versions/approval-setting`
- `GET /admin/management-vlan-setting` / `PUT /admin/management-vlan-setting` — refuses a VLAN without a subnet (`400 vlan_without_subnet`) or with a /0 subnet (`400 management_vlan_too_broad`)
- `GET /admin/users`, `GET /admin/users/:id`, `POST /admin/users`, `PUT /admin/users/:id`, `DELETE /admin/users/:id`
- `POST /admin/users/:id/reset-password` — local users only (`409 ldap_user_password` for LDAP users); revokes the user's sessions

Password policy (admin create/reset, change-password, bootstrap): at least 12 characters when `NODE_ENV=production`, 8 otherwise, at most 72 UTF-8 bytes. New usernames are trimmed and limited to ASCII letters, digits and `._-@` (max 100). `DELETE /admin/users/:id` returns `409 user_in_use` (with `referencedBy`) when any record refers to the user (audit events, policy versions, deployments, ...): deactivate such users instead.

LDAP settings, AD group mappings, the executor setting and the management VLAN setting are audited (`LDAP_SETTINGS_UPDATE`, `AD_GROUP_ROLE_MAP_ADD` / `AD_GROUP_ROLE_MAP_DELETE`, `EXECUTOR_SETTING_UPDATE`, `MANAGEMENT_VLAN_UPDATE`) with old and new values, never secrets.

### Inventory (read: all roles; write: `operator`, `admin`)

#### Hosts
- `GET /hosts?hostname=&ip=&tag=&vlan=&env=&backend=&enabled=&page=&limit=` — hosts with tags, VLAN info and `effective_credential` (paginated, default 50, max 1000 per page)
- `GET /hosts/:id` — host with tags, VLAN info and `effective_credential`
- `POST /hosts` — Body: `{ hostname, mgmtIp?, sshPort?, environment?, osFamily?, firewallBackend?: 'nftables'|'iptables'|'firewalld'|'ufw'|'auto', vlanId?, tagIds?, enabled?, sshCredentialId? }`
- `PUT /hosts/:id` — same fields, all optional
- `DELETE /hosts/:id` — deletes the host; `409 host_has_deployment_history` if it has deployment history (disable it instead), `409 host_has_active_session` while a learning or policy-test session is pending, deploying, running or collecting on it (checked under the host lock; `409 host_busy` when the lock is not free within 15 s)
- `POST /hosts/bulk/delete`, `/bulk/assign-vlan`, `/bulk/assign-tag`, `/bulk/set-enabled`, `/bulk/import` (CSV import: headers must match the documented columns exactly, ignoring case, spaces and `-`; unknown columns are ignored and returned as `ignoredColumns`; a missing column or an empty cell keeps the existing value)

Hostnames and tag names are unique ignoring case (`409 hostname_exists`, `409 tag_exists`). Swarm cluster, role and address are admin-only (`403`), like `mgmtIp`. Assigning or removing a tag or VLAN that an SSH credential is scoped to needs `admin` (`403 credential_scope_change_requires_admin`), on every path (host create/update, bulk assign, CSV import, tag rules targeting such a tag). `HOST_UPDATE` audit events carry old and new values; rule-driven tag changes are audited as `HOST_TAGS_RULE_SYNC` (system actor).

`effective_credential` is a non-secret summary of the SSH credential the host would use: `{ id, name, authMethod, sudoMode, scopeType, via: 'ASSIGNED'|'HOST'|'TAG'|'VLAN'|'GLOBAL', scopeName }` (`null` when no credential applies). `sshCredentialId` (uuid, or `null` to clear) sets the explicit credential assignment `hosts.ssh_credential_id`; only `admin` may send it (`403` for operators). See [SSH credential resolution](#ssh-credential-resolution).

#### Interfaces
- `GET /hosts/:id/interfaces`
- `POST /hosts/:id/interfaces` — Body: `{ name, role?, ipAddress?, cidr?, vlanId?, isPrimary?, enabled? }`
- `PUT /interfaces/:interfaceId`
- `DELETE /interfaces/:interfaceId`

Interface names are unique per host (`409 interface_exists`); marking an interface primary demotes the previous primary one. Changes are audited (`INTERFACE_CREATE`, `INTERFACE_UPDATE`, `INTERFACE_DELETE`).

#### Tags
- `GET /tags`
- `POST /tags` — Body: `{ name, description? }`
- `PUT /tags/:id`
- `DELETE /tags/:id` — `409 tag_in_use` while policy or template rules reference the tag, `409 tag_in_use_by_ssh_credential` while an SSH credential is scoped to it

#### VLANs
- `GET /vlans`
- `POST /vlans` — Body: `{ vlanTag, name, description?, subnet? }` (`vlan_tag` is unique)
- `PUT /vlans/:id` — on the management VLAN: `admin` only (`403 management_vlan_admin_only`), subnet required and not `0.0.0.0/0` / `::/0` (`400 management_vlan_subnet_required`, `400 management_vlan_subnet_too_wide`), subnet changes audited as `MANAGEMENT_VLAN_SUBNET_CHANGE`. Changing the subnet of a VLAN that a discovery profile scans needs `admin` (`403 discovery_vlan_admin_only`)
- `DELETE /vlans/:id` — `409 vlan_in_use` while policy or template rules reference the VLAN; also `409 management_vlan_in_use`, `409 vlan_in_use_by_discovery` and `409 vlan_in_use_by_ssh_credential`

#### Tag Rules (Auto-Tagging)
- `GET /tag-rules` — rules with match counts
- `GET /tag-rules/:id` — rule with matched hosts
- `POST /tag-rules/preview` — Body: `{ criteria }`; returns `{ hosts: [{ id, hostname }] }` without writing anything
- `POST /tag-rules` — Body: `{ name, tagId, enabled?, priority?, criteria: { conditions: [{ field, operator, value }], logic: 'AND'|'OR' } }`; an enabled rule is applied immediately
- `PUT /tag-rules/:id`
- `DELETE /tag-rules/:id` — also removes the tags this rule assigned
- `POST /tag-rules/:id/evaluate`, `POST /tag-rules/evaluate-all`, `POST /tag-rules/evaluate-host/:hostId`

#### Discovery (read: all roles; profiles: `admin`; run: `operator`, `admin`)
- `GET /discovery/profiles` — profiles with their target sets and last run
- `GET /discovery/profiles/:id`
- `POST /discovery/profiles` — Body: `{ name, enabled?, scheduleIntervalMinutes?: number|null, defaultTagName? (default 'new-server'), targets: [{ sshCredentialId, sshPort?, cidrs?, vlanIds? }] }` (1–20 target sets)
- `PUT /discovery/profiles/:id`
- `DELETE /discovery/profiles/:id`
- `POST /discovery/profiles/:id/run` — starts a run in the background (`202 { runId, status: 'RUNNING' }`; `409 discovery_running` if one is already running; `409 discovery_targets_changed` with a `DISCOVERY_RUN_REFUSED` audit event when a VLAN target's subnet differs from the one stored when an admin saved the profile)
- `GET /discovery/profiles/:id/runs` — run history
- `GET /discovery/runs/:runId` — run with per-address results

### Policies + Approvals

#### Policy Sets (read: all roles; write: `operator`, `admin`)
- `GET /policy-sets`
- `POST /policy-sets` — Body: `{ name, description?, scopeType: 'TAG'|'VLAN'|'HOST_LIST', scopeTagId?, scopeVlanId?, hostIds? }`
- `GET /policy-sets/:id`
- `PUT /policy-sets/:id`
- `DELETE /policy-sets/:id`

Policy set names are unique ignoring case (`409 policy_set_name_taken` on create, rename, template instantiate, topology generation and import). `POLICY_SET_UPDATE` audit events carry the old and new scope. The scope does not limit deployment targets: a deployment to hosts outside it needs a deployment approval (see [Deployments](#deployments-read-all-roles-write-operator-admin)).
- `POST /compliance/reports` — `operator`, `approver`, `admin`. Generates and stores a compliance evidence snapshot (frameworks, period, thresholds, optional `liveDrift` for operator/admin). `GET /compliance/reports`, `GET /compliance/reports/:id?format=json|html|csv&dataset=` — all roles; reports are immutable and the SHA-256 is re-checked on every read. See [compliance-reports.md](compliance-reports.md)
- `GET /policy-sets/:id/export?format=yaml|json&version=latest|N|<id>` — all roles. Policy as code: the policy set as a `segmentra.io/v1` `PolicySet` document (names instead of ids, deterministic output). See [policy-as-code.md](policy-as-code.md)
- `POST /policy-sets/import?dryRun=&updateScope=` — `operator`, `admin`. Body: YAML text, the document as JSON, or `{ content }`. Creates the policy set or a DRAFT version; idempotent; never approves; `dryRun` rolls back; an existing set's scope is only changed with `updateScope`. `400` with `problems[{path,message}]` for an invalid document, `409 ambiguous_policy_set`

#### Policy Versions
- `GET /policy-sets/:id/versions` — all roles
- `POST /policy-sets/:id/versions` — `operator`, `admin`. Creates a `DRAFT` version. Body: `{ changeSummary?, interfaceScopeType?, interfaceScopeRoles?, interfaceScopeNames? }`
- `GET /policy-versions/pending-approval` — `approver`, `admin`. Versions in `PENDING_APPROVAL`, with the requester and the author's reason (`submission_note`)
- `GET /policy-versions/my-requests` — all roles. The versions I submitted in the last 30 days with their status, who decided, when and why; `superseded` is true for a rejected version that a newer waiting, approved or deployed version replaced (Dashboard card, menu counter)
- `GET /policy-versions/:versionId` — all roles
- `PUT /policy-versions/:versionId` — `operator`, `admin`; only while `DRAFT` or `REJECTED`
- `POST /policy-versions/:versionId/submit-approval` — `operator`, `admin`. Status → `PENDING_APPROVAL`; evaluates and sets `is_high_risk`. Refused with `400 version_not_submittable` (`details` lists the problems) when a rule fails validation, an interface-name/role scope is empty or a source/destination no longer exists, and with `400 empty_version` for a version without rules unless the body has `allowEmpty: true`. Optional body `{ reason }` (up to 1000 characters) is stored as `submission_note`. The audit event carries `requestedBy`, `requestedAt`, `reason`, `policySet`, `versionNumber`
- `POST /policy-versions/:versionId/approve` — `approver`, `admin`. Refused (`403`) for the creator, the submitter and anyone who edited the version (`policy_version_editors`) — this applies to every version, including for admins. Optional body `{ expectedSubmittedAt }` (ISO with offset): `409 version_changed` when the version was resubmitted since. Stores `approved_rules_hash` (SHA-256 of the interface scope and the rules in deploy order)
- `POST /policy-versions/:versionId/reject` — `approver`, `admin`. Body: `{ reason }`. Approve and reject audit events carry `decidedBy`, `decidedAt`, `decision`, the requester, the author's `reason` and (reject) `rejectionReason`
- `POST /policy-versions/:versionId/clone` — `operator`, `admin`. Copies the version and its rules into a new `DRAFT`
- `DELETE /policy-versions/:versionId` — `operator`, `admin`. Only `DRAFT` or `REJECTED` versions
- `POST /policy-versions/:versionId/archive` — `operator`, `admin`. `APPROVED`, `DEPLOYED` or `PENDING_APPROVAL` → `ARCHIVED`

#### Policy Rules (read: all roles; write: `operator`, `admin`)
- `GET /policy-versions/:versionId/rules`
- `POST /policy-versions/:versionId/rules` — `orderIndex` is unique within a version (`409 duplicate_order_index`; 0..2147483647). Body: `{ orderIndex, direction: 'IN'|'OUT'|'BOTH'|'FORWARD', action: 'ALLOW'|'DENY', protocol, ports?, sourceType, sourceValue, destinationType?, destinationValue?, logMode?, comment?, usePolicyInterfaceScope?, interfaceScopeType?, interfaceScopeRoles?, interfaceScopeNames? }`. `destinationType` (`CIDR|TAG|VLAN|HOST|IOT_ASSET`) and `destinationValue` are required for `FORWARD` rules and must be empty otherwise.
- `PUT /policy-rules/:ruleId` — partial update; rules can only be added, changed or deleted while the version is `DRAFT` or `REJECTED`
- `DELETE /policy-rules/:ruleId`

#### Policy Utilities
- `GET /policy-versions/:versionId/diff?fromVersionId=...` — all roles. Rule list diff between two versions
- `GET /policy-versions/:versionId/render/host/:hostId` — `operator`, `approver`, `admin`. Per-host nft/iptables preview: `{ backend, sha256, text }`
- `POST /policy-versions/:candidateVersionId/impact-diff` — all roles. Semantic impact analysis
  - Body: `{ currentVersionId: string, hostIds: string[] }` (1–50 host ids)
  - Returns: `{ diff: Array<{ hostId, hostname, changes: { newAllows, removedAllows, newDenies, removedDenies }, summary }> }`

#### Policy Templates (read: all roles; write: `operator`, `admin`)
The UI calls these Rule Set Templates.
- `POST /policy-versions/:versionId/rules/from-templates` — Body: `{ templateIds: [...] }` (1–20). Copies the templates' rules to the end of a DRAFT/REJECTED version; rules it already has, or whose reference no longer exists, are left out (`rulesAdded`, `skippedDuplicates`, `skippedMissing`). Template authors become editors of the version
- `GET /policy-templates` — templates with rule and instantiation counts
- `GET /policy-templates/categories`
- `GET /policy-templates/:id`
- `POST /policy-templates` — Body: `{ name, category?, targetTagId?, autoApply?, interfaceScopeType?, ... }`
- `PUT /policy-templates/:id`, `DELETE /policy-templates/:id`
- `GET /policy-templates/:id/rules`, `POST /policy-templates/:id/rules`
- `PUT /policy-templates/rules/:ruleId`, `DELETE /policy-templates/rules/:ruleId`
- `POST /policy-templates/:id/instantiate` — creates policy set + DRAFT version + rules
- `POST /policy-templates/:id/preview` — all roles; preview of what instantiation would create

### Deployments (read: all roles; write: `operator`, `admin`)

- `POST /deployments` — Body: `{ policyVersionId, mode: 'CANARY'|'PROGRESSIVE'|'FULL', targetQuery: { tags?, vlans?, hosts? }, canarySize?, batchSize?, scheduledAt?, expiresAt?, expiryAction?: 'NOTIFY_ONLY'|'REMOVE'|'REVERT' }`
  - The policy version must be `APPROVED` or `DEPLOYED`; disabled hosts are skipped
  - Status is `SCHEDULED` when `scheduledAt` is given, otherwise `QUEUED`. `scheduledAt` and `expiresAt` need an ISO date with a timezone offset (`400 invalid_scheduled_at` / `invalid_expires_at`); a `scheduledAt` more than 60 s in the past gives `400 scheduled_at_in_past`, and `expiresAt` must be after both now and `scheduledAt` (`400 expires_at_too_early`). A scheduled run that starts more than `SEGMENTRA_SCHEDULE_MAX_LATENESS_MINUTES` (default 60, `0` = no limit) late, or whose creator is inactive or deleted, fails with an audit event and a `DEPLOYMENT_FAILED` notification
  - **Safety check**: verifies SSH access is preserved. `FULL` mode is blocked (`400 safety_check_failed`) if SSH would be blocked; `CANARY`/`PROGRESSIVE` only warn, and the `201` body carries the result as `safetyCheck`
  - **Management VLAN**: a management VLAN setting that points to a missing VLAN or a VLAN without a usable subnet gives `409 management_vlan_invalid` (create and start)
  - **High risk**: the version's risk is re-evaluated with the real target count; a high-risk deployment is created with `requires_approval = true` and cannot start until a second person approves it
  - **Outside the policy set scope**: targets outside the policy set's scope (TAG, VLAN or HOST_LIST) also set `requires_approval = true`; the reason is stored in `deployments.approval_reason` and returned. The scope is checked again at `/start` and by the scheduler (`DEPLOYMENT_APPROVAL_REQUIRED` audit event when a deployment newly needs approval); expiry reverts are exempt
- `GET /deployments?search=&mode=&status=&createdBy=&tag=&vlan=&fromDate=&toDate=&sortBy=&sortOrder=&page=&limit=` — paginated list (max 100 per page); `createdBy` is a username
- `GET /deployments/creators` — the users who created deployments (for the "Created by" filter)
- `GET /deployments/:deploymentId`
- `GET /deployments/:deploymentId/hosts` — per-host status
- `GET /deployments/:deploymentId/artifacts` — bundles (`bundle_name`, `bundle_hash` over the manifest and every rule file; no server paths)
- `GET /executions/:executionId/logs` — stdout/stderr of an execution
- `POST /deployments/:deploymentId/start` — claims a `QUEUED`/`SCHEDULED` deployment, returns `202` and runs the executor in the background (`409 deployment_requires_approval` with `approvalReason` while an approval is pending)
- `POST /deployments/:deploymentId/approve` — `approver`, `admin`. Approves a deployment with `requires_approval`; the creator cannot approve their own deployment (`403 cannot_approve_own_deployment`) unless `allow_self_approval` is on (the audit event then carries `selfApproved: true`)
- `POST /deployments/:deploymentId/pause` — `RUNNING` → `PAUSED`. The host being deployed finishes; the executor stops before the next host, and not-yet-started hosts stay `PENDING`
- `POST /deployments/:deploymentId/resume` — continues a `PAUSED` deployment with the remaining hosts
- `POST /deployments/:deploymentId/stop` (alias `/cancel`) — `SCHEDULED`/`QUEUED`/`RUNNING`/`PAUSED` → `CANCELLED`; only `PENDING`/`PAUSED` hosts are marked `SKIPPED`, hosts already running (SSH or Ansible) finish and record their real outcome. Returns `hostsSkipped` and `hostsStillRunning`
- Pause, resume and retry are audited (`DEPLOYMENT_PAUSED`, `DEPLOYMENT_RESUMED`, `DEPLOYMENT_RETRY_REQUESTED`)
- `POST /deployments/:deploymentId/retry-failed` — for `FAILED`/`PARTIAL` deployments that have not expired: resets failed hosts (and hosts skipped by a halted canary/progressive rollout) to `PENDING` and sets the deployment back to `QUEUED`; start it again with `/start`

Host deployments that stay `RUNNING` (counted from when the host lock was acquired) for longer than the stale-host timeout (default 60 minutes or more, derived from `SEGMENTRA_SSH_COMMAND_TIMEOUT_MS` and the Ansible timeout; override with `SEGMENTRA_HOST_DEPLOYMENT_TIMEOUT_MS`) are marked `FAILED` ("Deployment timeout: Host did not respond within N minutes"). Deployments still executing in this process (or owned by another live API process) are skipped, and deployments left `RUNNING` by a previous process are failed ("outcome unknown") and finalized at startup by the primary instance (`recoverInterruptedDeployments`). The check runs every 2 minutes and when deployments or deployment hosts are fetched.

### Dashboard (any authenticated user)

- `GET /dashboard/stats` — deployment totals, running deployments, success rate (`SUCCEEDED / (SUCCEEDED + FAILED + PARTIAL + CANCELLED)`, `EXPIRED` excluded), `deploymentOutcomes`, status breakdown, top deployers, recent and current deployments, 30-day activity (UTC `YYYY-MM-DD` dates)

### Audit (all roles)

- `GET /audit?actor=&action=&entityType=&from=&to=&limit=&before=` — matching audit events, newest first; `limit` 1–5000 (default 500), `before` = the `nextCursor` of the previous page

### Compliance & Drift Detection (`operator`, `admin`)

- `GET /compliance/hosts/:hostId` — `{ hostId, hostname, status: 'compliant'|'drifted'|'unknown'|'error', currentHash, expectedHash, backend, lastDeployment, message?, error? }`. Compares the hash of Segmentra's live rules with `deployment_hosts.applied_live_hash` (see [Drift Detection](#drift-detection--configuration-compliance)). Also returns `persistence: { status, state, method, warnings, error }`: whether the distribution's boot configuration holds the same Segmentra state (`state: in_sync|differs|missing|none|learning`); a compliant host whose boot configuration differs or is missing keeps status `compliant` with a message. On iptables hosts the status is `drifted` with `reason: 'bypass_possible'` and `bypassRules` listed when an ACCEPT ahead of Segmentra's jump in `INPUT`/`FORWARD` can let traffic past the policy (the message names the jump's position). While a learning or policy-test session runs on the host, the response carries `activeSession` and a message
- `POST /compliance/hosts/bulk` — Body: `{ hostIds: string[] }`
- `GET /compliance/drift`, `POST /compliance/drift/run` — stored result of the scheduled drift detection (`host_drift_status`), and run it now
- `GET /compliance/outdated`, `POST /compliance/outdated/run` — hosts whose deployed rules are out of date against today's inventory (`host_policy_staleness`), and recompute now. Neither deploys anything

### Metrics

- `GET /metrics` — Prometheus text format, counts only (hosts, deployments and policy versions per status, active log-only sessions, drifted and out-of-date hosts). Exists only when `SEGMENTRA_METRICS_TOKEN` is set and needs that value as bearer token; `404` otherwise (`routes/metrics.ts`)

### Host Readiness (`operator`, `admin`)

- `POST /host-readiness/hosts/:hostId/check` — `{ hostname, ready, backend: 'nftables'|'iptables'|'firewalld'|'ufw'|'unknown', nftVersion?, iptablesVersion?, sudoAccess, sudoMode: 'nopasswd'|'password', sudoError?: 'password_required'|'wrong_password'|'tty_required'|'not_permitted', kernelSupport, errors[], warnings[] }`
  - Verifies nft/iptables availability, sudo with the credential's privilege escalation mode (`id -u` + a ruleset read via `sudo sh -c`) and kernel support
  - Updates `firewall_backend` if it is `auto`
  - Also returns `persistence?: { distro, method, available, status, warnings[], notes[] }` (read-only check of reboot persistence; see [Reboot persistence](#reboot-persistence))

### Troubleshoot (read: all roles; actions: `operator`, `admin`)

- `GET /troubleshoot/policies/by-ip?ip=...` — which policies apply to an IP
- `GET /troubleshoot/hosts/:hostId/policies` — policies deployed to a host
- `GET /troubleshoot/policy-versions/:versionId/hosts` — hosts running a version
- `POST /troubleshoot/simulate-communication` — Body: `{ sourceIp, sourcePort?, destIp, destPort?, protocol? }`. A host or gateway with an active log-only session is treated as accepting everything, with a note

`GET /troubleshoot/hosts/:hostId/policies` also returns `activeSession`, a `notice` and `enforced` per policy while a log-only session runs on the host.

#### Firewall Learning (Audit Sessions)

- `POST /troubleshoot/audit/start` — Body: `{ hosts: uuid[], durationMinutes: 1-1440 }` (at most `SEGMENTRA_LEARNING_MAX_HOSTS` hosts, default 50). Backs up Segmentra's own rules, deploys a log-only policy and configures rsyslog; sends a `FIREWALL_SESSION_STARTED` notification
- `GET /troubleshoot/audit/sessions?limit=&offset=&hostId=` — `{ sessions, total, limit, offset, hasMore }` (`limit` default 50, max 200); `log_data` holds only a summary (counts, errors, warnings), plus `restore_error`
- `GET /troubleshoot/audit/sessions/:id` — entries and flows paged with `entryOffset`/`entryLimit` (default 100, max 1000) and `flowOffset`/`flowLimit` (default 1000, max 5000); `entryCount` / `flowCount` give the totals
- `POST /troubleshoot/audit/sessions/:id/restore` — restore now and collect/parse the logs (`restoreSkipped: true` when a deployment replaced the session rules)
- `GET /troubleshoot/audit/sessions/:id/logs` — parsed entries and flows, paged like the detail endpoint
- `POST /troubleshoot/audit/sessions/:id/cancel` — restore and mark `CANCELLED`

### SSH Credentials (`admin`)

- `GET /ssh-credentials` — `id, name, username, auth_method, sudo_mode, scope_type, scope_id, scope_name, priority, created_at, has_passphrase, has_sudo_password, assigned_host_count, discovery_target_count` (no secret values or secret IDs)
- `POST /ssh-credentials` — Body: `{ name, username, authMethod: 'KEY', privateKeyPem, passphrase? }` or `{ name, username, authMethod: 'PASSWORD', password }`, plus `sudoMode?: 'NOPASSWD'|'LOGIN_PASSWORD'|'SUDO_PASSWORD'` (default `NOPASSWD`), `sudoPassword?` (required for `SUDO_PASSWORD`), `scopeType?: 'GLOBAL'|'TAG'|'VLAN'|'HOST'|'NONE'` (default `GLOBAL`), `scopeId?` (tag/VLAN/host id for `TAG`/`VLAN`/`HOST`), `priority?` (-1000..1000, default 0)
  - The key (and passphrase) is validated with `ssh-keygen -y`. Errors: `400 invalid_key_or_passphrase`, `400 invalid_sudo_mode` (`LOGIN_PASSWORD` with a key credential), `400 sudo_password_required`, `400 scope_id_required`, `400 scope_not_found`; passwords and passphrases must not contain line breaks
- `PUT /ssh-credentials/:id` — Body: `{ name?, username?, scopeType?, scopeId?, priority?, sudoMode?, sudoPassword?, password?, passphrase? }`. `password` only for password credentials; `passphrase` only for key credentials (validated against the stored key; `null`/`''` removes it if the key is unencrypted); omitted secrets are kept. The private key cannot be replaced: create a new credential instead
- `DELETE /ssh-credentials/:id` — refused with `409` while the credential is used by a discovery target set (`credential_in_use_by_discovery`), explicitly assigned to hosts (`credential_assigned_to_hosts`) or used by an enforcement point (`credential_used_by_enforcement_points`); `409 credential_in_effective_use` while hosts currently resolve to it through its scope, unless `?force=true` (the audit event lists the affected hosts). Secrets no other credential shares are deleted with it

Credential names are unique ignoring case (`409 credential_name_exists`); usernames use the same character set the executor enforces. Create, update and delete are audited (`SSH_CREDENTIAL_CREATE`, `SSH_CREDENTIAL_UPDATE`, `SSH_CREDENTIAL_DELETE`) without secrets.

### Visual Topology (read: all roles; write: `operator`, `admin`)

- `GET /topology/views`, `GET /topology/views/:id`
- `POST /topology/views`, `PUT /topology/views/:id`, `DELETE /topology/views/:id`
- `POST /topology/views/:id/flows`, `DELETE /topology/flows/:flowId`
- `POST /topology/views/:id/generate-policies` — generates one `HOST_LIST` policy set with a DRAFT version from the flows; the rules go through normal rule validation (`409 policy_set_name_taken` for a taken name)
- `GET /topology/auto-discover` — builds a topology from inventory and deployed policies

The Topology page is shown to every role; only `operator` and `admin` can edit. Flow changes are audited (`TOPOLOGY_FLOW_CREATE`, `TOPOLOGY_FLOW_DELETE`).

### Policy Recommendations (read: all roles; write: `operator`, `admin`)

- `GET /recommendations?status=&hostId=`
- `GET /recommendations/:id`
- `POST /recommendations/generate` — Body: `{ auditSessionId, hostId }`
- `POST /recommendations/:id/accept`, `POST /recommendations/:id/reject`
- `POST /recommendations/:id/apply` — applies an accepted recommendation as a DRAFT policy version

### Integrations (`admin`, all endpoints)

- `GET /integrations`, `GET /integrations/:id` (with recent events), `POST /integrations`, `PUT /integrations/:id`, `DELETE /integrations/:id`
- `POST /integrations/:id/test`, `POST /integrations/:id/sync`
- `GET /integrations/:id/events`
- `GET /integrations/vulnerabilities/by-host/:hostId`
- `GET /integrations/threat-intel` — active threat intelligence entries

Secret fields (API keys, tokens) are masked in responses (e.g. `••••abcd`); sending the masked value back on update keeps the stored value, except when the destination host (`host`, `url`, `webhookUrl`, `baseUrl`, `endpoint`, `apiUrl`) changes: then the secrets must be sent again (`400 secrets_required_for_new_destination`).

### Policy Testing (read: all roles; actions: `operator`, `approver`, `admin`)

- `GET /policy-test/sessions?hostId=&status=&limit=&offset=` — `{ sessions, total, limit, offset, hasMore }` (`limit` default 50, max 200); `raw_log_data` holds only a summary, plus `restore_error`
- `GET /policy-test/sessions/:id` — entries and flows paged like the learning session detail
- `GET /policy-test/sessions/:id/logs`
- `POST /policy-test/start` — Body: `{ policyVersionId, hostId, durationMinutes? (1-1440, default 30) }`. A host with backend `auto` is resolved first (`409 backend_unknown` if that fails); sends a `FIREWALL_SESSION_STARTED` notification
- `POST /policy-test/sessions/:id/stop`
- `POST /policy-test/sessions/:id/collect-logs`
- `POST /policy-test/sessions/:id/analyze` — only from `COLLECTING` / `COMPLETED` (`409 not_analyzable`); `coveragePercent` is `null` without flows, `rulesChangedSinceTest` says whether the version's rules changed since the test started

### Kubernetes (read: all roles; clusters: `admin`; test/sync/workloads/generate/apply: `operator`, `admin`)

- `GET /k8s/clusters`, `GET /k8s/clusters/:id`
- `POST /k8s/clusters`, `PUT /k8s/clusters/:id`, `DELETE /k8s/clusters/:id`
- `POST /k8s/clusters/:id/test-connection` — checks the stored credentials against the API server; for a non-JSON answer only the HTTP status code and reason are reported
- `POST /k8s/clusters/:id/sync` — not implemented: returns `501 not_implemented`, no Kubernetes API call
- `GET /k8s/clusters/:id/workloads?namespace=&kind=`
- `POST /k8s/clusters/:id/workloads`, `DELETE /k8s/workloads/:workloadId`
- `POST /k8s/workloads/:workloadId/map-tag`, `DELETE /k8s/workloads/:workloadId/tags/:tagId` (`404 workload_not_found` / `tag_not_found`)
- `GET /k8s/clusters/:id/network-policies`
- `POST /k8s/clusters/:id/deploy-policy` — Body: `{ policyVersionId, namespace, policyName }`. Generates an Ingress-only NetworkPolicy manifest from an `APPROVED`/`DEPLOYED` version, stores it with status `GENERATED` and returns it with warnings for rules that cannot be expressed (OUT, FORWARD, ICMP, ...). Inbound DENYs before a broader ALLOW become `ipBlock.except` entries; a DENY that cannot be expressed that way returns `422 deny_not_expressible`, and a version with no expressible ingress rule returns `422 no_ingress_rules` unless the body sets `allowDenyAll: true`. Namespace / name must be DNS-1123. Generation does not touch the cluster (UI: "Generate NetworkPolicy")
- `POST /k8s/clusters/:id/network-policies/:npId/apply` — server-side apply of a stored manifest with the cluster's credentials (optional dry run); after an apply error the live object is read back and the record becomes `APPLIED` (`reconciled: true`) when it carries this record's annotation and spec
- `POST /k8s/clusters/:id/network-policies/:npId/check` — drift of the live object: `IN_SYNC` / `DRIFTED` / `MISSING`
- `POST /k8s/clusters/:id/network-policies/:npId/remove` — deletes the live object (UID and resourceVersion preconditions) of an `APPLIED` record, or of a `FAILED` record whose live object's `segmentra.io/record-id` annotation names it

Apply and remove hold an advisory lock per cluster/namespace/name (`409 busy` after a 2-minute wait). For kubeconfig clusters the stored server URL and TLS mode follow the kubeconfig (`400 api_server_url_from_kubeconfig`; responses carry `effective_tls_skip_verify`). Cluster and workload changes are audited (`K8S_CLUSTER_CREATE`, `K8S_CLUSTER_UPDATE` with old/new URL, `K8S_CLUSTER_CONNECTION_SYNC`, `K8S_WORKLOAD_CREATE`, `K8S_WORKLOAD_UPDATE`, `K8S_WORKLOAD_DELETE`, `K8S_WORKLOAD_TAG_MAP`, `K8S_WORKLOAD_TAG_UNMAP`).

### OT/IoT catalog, coverage and discovery (mounted at `/iot-assets`, before the asset router)

- `GET /iot-assets/protocols`, `GET /iot-assets/coverage`, `GET /iot-assets/oui/status`; `POST /iot-assets/oui` (admin)
- `POST /iot-assets/discover` `{ gatewayId }` (operator/admin, read-only SSH), `POST /iot-assets/discover/import`

### OT/IoT Assets (read: all roles; write: `operator`, `admin`)

- `GET /iot-assets?assetType=&zone=&vlanId=`, `GET /iot-assets/:id`
- `POST /iot-assets`, `PUT /iot-assets/:id`, `DELETE /iot-assets/:id`
- `POST /iot-assets/bulk-import`
- `POST /iot-assets/:id/gateways` — Body: `{ gatewayIds: uuid[] }` (assign gateway hosts that protect the asset)
- `DELETE /iot-assets/:id/gateways/:hostId`
- `GET /iot-assets/gateways/list` — gateway hosts with protected assets and FORWARD rule counts
- `GET /iot-assets/gateways/:hostId`
- `POST /iot-assets/:id/tags`, `DELETE /iot-assets/:id/tags/:tagId`

Gateways must be existing, enabled hosts (`invalid_gateway`); asset addresses cannot be `/0`. Gateway and tag changes are audited (`IOT_GATEWAY_ASSIGN`, `IOT_GATEWAY_REMOVE`, `IOT_ASSET_TAG_ADD`, `IOT_ASSET_TAG_REMOVE`).
- `GET /iot-assets/:id/flows`
- `POST /iot-assets/:id/baseline`

### Flow Collectors (read: all roles; write: `admin`)

- `GET /flow-collectors`, `GET /flow-collectors/:id`, `GET /flow-collectors/:id/flows`
- `POST /flow-collectors`, `PUT /flow-collectors/:id`, `DELETE /flow-collectors/:id`

### Enforcement Points (read: all roles; write: `admin`; deploy: `operator`, `admin`)

- `GET /enforcement-points`, `GET /enforcement-points/:id`, `GET /enforcement-points/:id/acls`
- `POST /enforcement-points`, `PUT /enforcement-points/:id`, `DELETE /enforcement-points/:id`
- `POST /enforcement-points/:id/deploy-acl` — Body: `{ policyVersionId, aclName, aclConfig }` (version must be `APPROVED`/`DEPLOYED`)

### Notifications (`admin`)

- `GET /notifications/channels`, `GET /notifications/channels/:id`
- `POST /notifications/channels` — Body: `{ name, type: 'slack'|'webhook'|'email', config: {}, enabled? }`
- `PUT /notifications/channels/:id`, `DELETE /notifications/channels/:id`
- `POST /notifications/channels/:id/test`
- `POST /notifications/channels/:id/rules` — Body: `{ eventType, enabled? }`
- `DELETE /notifications/rules/:ruleId`
- `GET /notifications/log?status=&limit=`

Webhook URLs and secrets are masked in responses like integration secrets; when a channel's destination host changes the secrets must be sent again (`400 secrets_required_for_new_destination`). Channel and rule changes are audited (`NOTIFICATION_CHANNEL_UPDATE`, `NOTIFICATION_CHANNEL_DELETE`, `NOTIFICATION_RULE_ADD`, `NOTIFICATION_RULE_DELETE`; destination hosts only, never secrets).

### Security Posture Audit (read: all roles; scan: `operator`, `admin`)

- `POST /security-audit/scan` — runs a full scan, stores the result and returns the findings
- `GET /security-audit/latest` (alias `GET /security-audit/scan`) — latest stored scan; never runs a scan
- `GET /security-audit/history` — last 20 scans
- `GET /security-audit/summary` — finding counts of the latest scan

---

## Database Schema

Migrations live in `packages/db/migrations/` as plain `NNN_description.sql` files (001–050), applied by `npm run db:migrate` (`packages/db/scripts/migrate.js` → node-pg-migrate). There are no `.js` wrappers: node-pg-migrate loads both `.js` and `.sql` files with the same name, so older releases ran most migrations twice.

The tables below list the main columns; migrations 033–050 added, among others: Kubernetes CNI, apply state and warnings (033–035), Swarm host columns (036), `compliance_reports` (037; `content_hmac` and an UPDATE/DELETE-rejecting trigger in 049), IoT discovery/coverage (038), `submission_note` (039), `users.token_version` (040), the learning-session restore lease (041), case-insensitive usernames and notification-rule dedupe (042), LDAP STARTTLS (043), IoT address normalisation (044), audit-event indexes (045), policy lifecycle integrity (046), inventory hardening (047), deployment lifecycle columns (048), SIEM claims and report integrity (049), policy-test restore backoff and `rules_hash` (050). Migrations 042, 046 and 047 create their case-insensitive unique indexes only when no duplicates exist; otherwise they raise a `WARNING` listing the duplicates and skip the index (the API enforces uniqueness regardless).

### Auth & RBAC

#### `users`
- `id` (uuid, PK)
- `username` (text, unique)
- `display_name` (text)
- `email` (text)
- `password_hash` (text, nullable) — For local authentication
- `directory_subject` (text) — AD GUID or DN for LDAP users
- `is_active` (boolean)
- `token_version` (int) — bumped by logout, password change and admin reset; tokens carrying an older value are rejected (migration 040)
- `created_at` (timestamptz)
- `last_login_at` (timestamptz)

#### `roles`
- `id` (uuid, PK)
- `name` (text, unique) — `viewer|operator|approver|admin`
- `description` (text)

#### `user_roles`
- `user_id` (uuid, FK → users.id)
- `role_id` (uuid, FK → roles.id)
- Primary key: `(user_id, role_id)`

#### `ldap_settings`
- `id` (uuid, PK)
- `enabled` (boolean)
- `url` (text)
- `bind_dn` (text)
- `bind_password_secret_id` (uuid, FK → secret_store.id)
- `base_dn` (text)
- `user_filter` (text)
- `group_filter` (text)
- `use_ldaps` (boolean)
- `tls_ca_cert_secret_id` (uuid, FK → secret_store.id, nullable)
- `created_at` (timestamptz)

#### `ad_group_role_map`
- `id` (uuid, PK)
- `ad_group_dn` (text)
- `role_id` (uuid, FK → roles.id)

#### `secret_store`
- `id` (uuid, PK)
- `name` (text)
- `type` (text, no CHECK) — e.g. `SSH_KEY`, `SSH_KEY_PASSPHRASE`, `SSH_PASSWORD`, `SUDO_PASSWORD`, `LDAP_BIND`
- `encrypted_blob` (bytea)
- `created_at` (timestamptz)
- `rotated_at` (timestamptz, nullable)
- `is_active` (boolean)

### Inventory

#### `tags`
- `id` (uuid, PK)
- `name` (text, unique)
- `description` (text)
- `is_system` (boolean, default false) — system tags `iot-gateway` and `bastion` (migration 020)

#### `vlans`
- `id` (uuid, PK)
- `vlan_tag` (int, unique since migration 021)
- `name` (text)
- `description` (text)
- `subnet` (text, nullable) — VLAN subnet; used for VLAN sources, management VLAN baseline SSH access and discovery targets

#### `hosts`
- `id` (uuid, PK)
- `hostname` (text, unique)
- `mgmt_ip` (inet)
- `ssh_port` (int, default 22) — SSH port for deployments
- `project_override` (text, nullable; migration 063) — project set by hand; NULL = derived from the hostname (see [Projects](#projects)). Admin only
- `ssh_listen_port` (int, nullable; migration 061) — the port sshd listens on when Segmentra reaches the host through a port forward; NULL = `ssh_port`. The management SSH baseline opens this port. Admin only
- `environment` (text)
- `os_family` (text)
- `firewall_backend` (text) — `auto|nftables|iptables|firewalld|ufw`
- `vlan_id` (uuid, FK → vlans.id, nullable)
- `enabled` (boolean, default true) — Disabled hosts are skipped from deployments
- `ssh_credential_id` (uuid, FK → ssh_credentials.id, nullable, ON DELETE SET NULL) — explicit SSH credential assignment; overrides scope resolution (migration 030)
- `created_at` (timestamptz)
- `updated_at` (timestamptz)

**Important Notes**:
- **SSH Port**: The `ssh_port` field (default: 22) specifies which SSH port to use when connecting to the host for deployments. Both Ansible and SSH Direct executors automatically use the configured port for each host.
- **Disabled Hosts**: Hosts with `enabled=false` are **automatically skipped** from all policy deployments. Disabled hosts will never receive firewall policies, even if they are included in deployment target queries (tags, VLANs, or direct host selection). They will be marked as `SKIPPED` in deployment status with the message "Host is disabled".

#### `host_tags`
- `host_id` (uuid, FK → hosts.id)
- `tag_id` (uuid, FK → tags.id)
- `source` (text, default `manual`) — `manual|rule|integration` (migration 009)
- `source_rule_id` (uuid, FK → tag_rules.id, nullable)
- Primary key: `(host_id, tag_id)` — Many-to-many relationship

#### `host_interfaces`
- `id` (uuid, PK)
- `host_id` (uuid, FK → hosts.id)
- `name` (text) — Interface name (e.g., `eth0`, `ens3`)
- `role` (text) — Interface role (e.g., `data`, `management`)
- `ip_address` (inet, nullable)
- `cidr` (int, nullable) — prefix length
- `vlan_id` (uuid, FK → vlans.id, nullable)
- `is_primary` (boolean)
- `enabled` (boolean)
- `created_at` (timestamptz)

### Policies

#### `policy_sets`
- `id` (uuid, PK)
- `name` (text) — unique ignoring case (`uq_policy_sets_name_ci`, migration 046, when no duplicates existed)
- `description` (text)
- `scope_type` (text) — `TAG|VLAN|HOST_LIST`
- `scope_tag_id` (uuid, FK → tags.id, nullable)
- `scope_vlan_id` (uuid, FK → vlans.id, nullable)
- `created_by` (uuid, FK → users.id)
- `created_at` (timestamptz)
- `source_template_id` (uuid, FK → policy_templates.id, nullable)
- `is_addon` (boolean, default false; migration 069) — add-on policy: never deployed by itself, its rules are added to the other policies of the hosts in its scope (see [Add-on Policies](#add-on-policies))
- `base_policy_set_id` (uuid, FK → policy_sets.id, nullable; migration 062) — the set this one builds on (one level; see [Policy Layering](#policy-layering))
- `last_version_number` (int, default 0) — highest version number ever used, kept by trigger `trg_policy_versions_last_number`, so numbers of deleted versions are not reused (migration 046)

#### `policy_set_hosts`
- `policy_set_id` (uuid, FK → policy_sets.id)
- `host_id` (uuid, FK → hosts.id)
- Primary key: `(policy_set_id, host_id)` — Only used when `scope_type=HOST_LIST`

#### `policy_versions`
- `id` (uuid, PK)
- `policy_set_id` (uuid, FK → policy_sets.id)
- `version_number` (int) — unique per policy set (`uq_policy_versions_set_version`, migration 025)
- `status` (text) — `DRAFT|PENDING_APPROVAL|APPROVED|REJECTED|DEPLOYED|ARCHIVED`
- `submitted_by` (uuid, FK users, ON DELETE SET NULL) — user who submitted the version for approval
- `change_summary` (text, nullable)
- `created_by` (uuid, FK → users.id)
- `created_at` (timestamptz)
- `submitted_at` (timestamptz, nullable)
- `approved_by` (uuid, FK → users.id, nullable)
- `approved_at` (timestamptz, nullable)
- `rejected_by` (uuid, FK → users.id, nullable)
- `rejected_at` (timestamptz, nullable)
- `rejection_reason` (text, nullable)
- `interface_scope_type` (text) — `ALL_INTERFACES|INTERFACE_NAME|INTERFACE_ROLE`
- `interface_scope_names` (text[], nullable)
- `interface_scope_roles` (text[], nullable)
- `is_high_risk` (boolean, default false)
- `approved_rules_hash` (text, nullable) — SHA-256 of the interface scope and rules at approval (migration 046)
- `source_template_id` (uuid, FK → policy_templates.id, nullable)
- `expires_at` (timestamptz, nullable), `expiry_action` (text, default `NOTIFY_ONLY`) — migration 017 (the expiry used at runtime is the one on `deployments`)

#### `policy_version_editors` (migration 025)
- `policy_version_id` (uuid, FK → policy_versions.id), `user_id` (uuid, FK → users.id), `created_at`
- Primary key: `(policy_version_id, user_id)` — users who edited a version; they cannot approve it

#### `policy_rules`
- `id` (uuid, PK)
- `policy_version_id` (uuid, FK → policy_versions.id)
- `order_index` (int) — unique per version (`uq_policy_rules_version_order`, `DEFERRABLE INITIALLY IMMEDIATE`, migration 046; existing ties were renumbered); rules are read in `order_index, id` order
- `direction` (text, default `IN`) — `IN|OUT|BOTH|FORWARD` (CHECK since migration 028)
- `action` (text) — `ALLOW|DENY`
- `protocol` (text) — `tcp|udp|icmp|any`
- `ports` (text, nullable) — Normalized format: `"22"` or `"80,443"` or `"1000-2000"`
- `source_type` (text) — `CIDR|TAG|VLAN|HOST`
- `source_value` (text) — CIDR string OR tag_id/vlan_id/host_id serialized
- `destination_type` (text, nullable) — `CIDR|TAG|VLAN|HOST|IOT_ASSET`; required for `FORWARD` rules, NULL otherwise (migration 028)
- `destination_value` (text, nullable) — CIDR or the id of the tag/VLAN/host/IoT asset
- `log_mode` (text) — `NONE|LOG|LOG_RATE_LIMITED`
- `comment` (text)
- `use_policy_interface_scope` (boolean, default true)
- `interface_scope_type` (text, nullable) — Rule-level override
- `interface_scope_roles` (text[], nullable)
- `interface_scope_names` (text[], nullable)

### Deployments & Execution

#### `deployments`
- `id` (uuid, PK)
- `policy_version_id` (uuid, FK → policy_versions.id) — Must be APPROVED or DEPLOYED
- `mode` (text) — `CANARY|PROGRESSIVE|FULL`
- `target_query` (jsonb) — `{ tags: uuid[], vlans: uuid[], hosts: uuid[] }`
- `target_count` (int)
- `created_by` (uuid, FK → users.id)
- `created_at` (timestamptz)
- `started_at` (timestamptz, nullable)
- `finished_at` (timestamptz, nullable)
- `status` (text) — `SCHEDULED|QUEUED|RUNNING|PAUSED|SUCCEEDED|FAILED|PARTIAL|CANCELLED|EXPIRED`
- `requires_approval` (boolean, default false) — set for high-risk deployments and for targets outside the policy set scope; a second person must approve
- `approval_reason` (text, nullable) — why approval is required (migration 048)
- `base_policy_version_id` (uuid, FK → policy_versions.id, nullable; migration 062) — the base set's version this deployment puts under its own rules, fixed at create
- `addon_policy_version_ids` (uuid[], default `{}`; migration 069) — the add-on policy versions this deployment adds after its own rules, fixed at create (sorted; per host only those whose scope contains the host apply; see [Add-on Policies](#add-on-policies))
- `approved_by` (uuid, FK → users.id, nullable)
- `approved_at` (timestamptz, nullable)
- `canary_size` (int, nullable)
- `batch_size` (int, nullable)
- `scheduled_at` (timestamptz, nullable) — For deferred/scheduled deployments (migration 007)
- `expires_at` (timestamptz, nullable), `expiry_action` (text, default `NOTIFY_ONLY`: `NOTIFY_ONLY|REMOVE|REVERT`), `expired` (boolean, default false) — migration 017
- `progress` (jsonb, nullable) — live progress of a running deployment (migration 023)
- `notes` (text, nullable) — e.g. why a system-created revert deployment exists (migration 026)
- `revert_of_deployment_id` (uuid, FK → deployments.id, nullable) — set on the deployment created by an expiry REVERT (migration 026)
- `expiry_outcome` (jsonb, nullable) — result of the expiry action (migration 026)
- `expiry_started_at`, `expiry_heartbeat_at` (timestamptz, nullable) — claim and lease of a running expiry action, so an interrupted action is resumed (migration 048)
- `expiring_soon_notified_at` (timestamptz, nullable) — claim of the 24 h warning (migration 048)

#### `deployment_hosts`
- `deployment_id` (uuid, FK → deployments.id)
- `host_id` (uuid, FK → hosts.id)
- `status` (text) — `PENDING|RUNNING|SUCCEEDED|FAILED|SKIPPED` (`PAUSED` only on rows from older versions)
- `started_at` (timestamptz, nullable)
- `finished_at` (timestamptz, nullable)
- `message` (text, nullable)
- `applied_hash` (text, nullable) — SHA-256 of the compiled policy text (not comparable with a live read)
- `applied_live_hash` (text, nullable) — `v2:`-prefixed hash of Segmentra's own live rules read back after apply; the drift baseline (migration 025)
- `expiry_status`, `expiry_message` (text, nullable), `expiry_processed_at` (timestamptz, nullable) — per-host result of the expiry action (migration 026)
- `rollback_performed` (boolean, default false) — set from the SSH Direct result when a failed apply was rolled back (immediate rollback succeeded or the lockout revert finished); always false for Ansible runs, whose recap carries no revert signal
- `persistence_status` (text, nullable) — reboot persistence of this host after the deployment: `persisted|not_persisted|removed|unknown`; NULL = not reported (host failed before that step, or deployed by an older version) (migration 032)
- `persistence_method` (text, nullable) — `nftables.service|netfilter-persistent|iptables-services|firewalld|ufw` (migration 032)
- `persistence_message` (text, nullable) — summary plus warnings/notes, e.g. `firewalld_active: …`, `iptables_persistent_missing: …`, `unsupported_distro: …` (migration 032)
- Primary key: `(deployment_id, host_id)`

#### `deployment_artifacts`
- `id` (uuid, PK)
- `deployment_id` (uuid, FK → deployments.id)
- `bundle_path` (text) — not returned by the artifacts API (`bundle_name` instead)
- `bundle_hash` (text) — over the manifest and every rule file
- `manifest` (jsonb)
- `created_at` (timestamptz)

#### `execution_runs`
- `id` (uuid, PK)
- `deployment_id` (uuid, FK → deployments.id)
- `executor_type` (text) — `ansible_cli|ssh_direct`
- `command` (text)
- `exit_code` (int, nullable)
- `stdout_path` (text, nullable)
- `stderr_path` (text, nullable)
- `started_at` (timestamptz)
- `finished_at` (timestamptz, nullable)
- `status` (text, default `RUNNING`) — e.g. `RUNNING|DONE`

### Auditing

#### `host_drift_status` (migration 058)
- `host_id` (uuid, PK, FK → hosts.id), `status` (`compliant|drifted`), `reason`, `message`, `checked_at`, `drifted_since`, `last_error` — last result of the scheduled drift detection per host

#### `host_policy_staleness` (migration 059)
- `host_id` (uuid, PK, FK → hosts.id), `deployment_id` (FK → deployments.id), `status` (`current|outdated|error`), `applied_hash`, `expected_hash`, `message`, `checked_at`, `outdated_since` — last result of the out-of-date policy check per host

#### `api_tokens` (migration 060)
- `id` (uuid, PK), `user_id` (FK → users.id, cascade), `name`, `token_hash` (SHA-256, unique), `token_prefix`, `scope` (`full|read_only`), `created_at`, `expires_at`, `last_used_at`, `revoked_at`

#### `audit_events`
- `id` (uuid, PK)
- `actor_user_id` (uuid, FK → users.id, nullable)
- `action` (text) — e.g., `DEPLOYMENT_CREATED`, `DEPLOYMENT_FINISHED`, `POLICY_APPROVED`
- `entity_type` (text) — e.g., `DEPLOYMENT`, `POLICY_VERSION`
- `entity_id` (uuid)
- `timestamp` (timestamptz)
- `ip_address` (inet, nullable) — source IP of the request (`::ffff:` forms stored as IPv4); NULL for system events
- `metadata` (jsonb) — Rich metadata for the event
- `siem_claimed_at` (timestamptz, nullable) — set when the SIEM forwarder claims the row (migration 049); a claim older than 120 s is taken over by the sweep
- `siem_forwarded_at` (timestamptz, nullable) — set only after at least one collector accepted the message (see Integrations)

**Deployment Audit Metadata Structure**:
```json
{
  "policySetName": "DMZ Servers",
  "policyVersionNumber": 1,
  "deploymentMode": "CANARY",
  "targetType": "Tags, Hosts",
  "targetTags": ["web-servers", "dmz"],
  "targetVlans": [],
  "targetHosts": ["webserver01", "webserver02"],
  "result": "SUCCEEDED|FAILED|PARTIAL",
  "createdAt": "2026-01-08T18:10:43Z",
  "startedAt": "2026-01-08T18:11:02Z",
  "finishedAt": "2026-01-08T18:15:30Z",
  "hostCounts": {
    "total": 10,
    "succeeded": 8,
    "failed": 2,
    "skipped": 0
  }
}
```

### Secrets / SSH

#### `ssh_credentials`
- `id` (uuid, PK)
- `name` (text)
- `username` (text)
- `private_key_secret_id` (uuid, FK → secret_store.id, nullable) — private key (`auth_method = 'KEY'`)
- `passphrase_secret_id` (uuid, FK → secret_store.id, nullable) — key passphrase
- `password_secret_id` (uuid, FK → secret_store.id, nullable) — login password (`auth_method = 'PASSWORD'`)
- `auth_method` (text) — `KEY|PASSWORD`
- `sudo_mode` (text, default `NOPASSWD`) — `NOPASSWD|LOGIN_PASSWORD|SUDO_PASSWORD` (migration 029; `LOGIN_PASSWORD` only with `PASSWORD` auth)
- `sudo_password_secret_id` (uuid, FK → secret_store.id, nullable) — separate sudo password (required for `SUDO_PASSWORD`)
- `scope_type` (text) — `GLOBAL|TAG|VLAN|HOST|NONE` (CHECK since migration 030; `NONE` = stored only, never chosen automatically)
- `scope_id` (uuid, nullable) — tag/VLAN/host id for `TAG`/`VLAN`/`HOST`, NULL for `GLOBAL`/`NONE` (CHECK); no FK, so a deleted tag/VLAN/host leaves the credential matching nothing
- `priority` (integer, default 0) — tie-breaker within one resolution level, higher wins (migration 030)
- `created_at` (timestamptz)

CHECK constraints: `auth_method` `KEY` needs `private_key_secret_id`, `PASSWORD` needs `password_secret_id` (migration 024); `LOGIN_PASSWORD` needs `auth_method = 'PASSWORD'` and `SUDO_PASSWORD` needs `sudo_password_secret_id` (migration 029).

### Firewall Learning & Settings

#### `firewall_audit_sessions`
- `id` (uuid, PK)
- `host_id` (uuid, FK → hosts.id)
- `status` (text, default `RUNNING`) — e.g. `RUNNING|COMPLETED|FAILED|CANCELLED`
- `duration_minutes` (integer)
- `started_at` (timestamptz)
- `scheduled_restore_at` (timestamptz)
- `restored_at` (timestamptz, nullable)
- `backup_path` (text) — Path to the backup on the host (`/var/backups/segmentra/...`)
- `log_file_path` (text) — Path to log file on remote server
- `log_data` (jsonb, nullable) — aggregated communication flows (at most `SEGMENTRA_SESSION_MAX_FLOWS`), a bounded sample of parsed entries and raw lines, counts (`entryCount`, `flowCount`, `lineCount`), `truncated` and `logWarning`; restore state under `restore`
- `created_by` (uuid, FK → users.id)
- `created_at` (timestamptz)

#### `system_settings`
- `key` (text, PK) — e.g., `deployment_executor`, `management_vlan_id`, `allow_self_approval` (`'true'`: the author of a policy version or the creator of a deployment may approve it, with the approver or admin role; absent or `'false'`: a second person must. `services/approval-setting.ts` `selfApprovalAllowed`, `GET/PUT /api/admin/approval-setting`, read-only for every role at `GET /api/policy-versions/approval-setting`; such approvals carry `selfApproved: true` in their audit event)
- `value` (text)
- `description` (text, nullable)
- `updated_at` (timestamptz)

### Notifications

#### `notification_channels`
- `id` (uuid, PK), `name`, `type` (slack/webhook/email), `config` (jsonb, masked display copy only), `enabled`
- `config_secret_id` (FK → secret_store, type `NOTIFICATION_CONFIG`): the full config (webhook URL, `authHeader`, `customHeaders`) encrypted with AES-256-GCM
- `created_by`, `created_at`, `updated_at`

#### `notification_rules`
- `id` (uuid, PK), `channel_id` (FK), `event_type`, `enabled`, `filter` (jsonb, optional)

#### `notification_log`
- `id` (uuid, PK), `channel_id` (FK), `event_type`, `subject`, `payload` (jsonb)
- `status` (PENDING/SENT/FAILED), `error_message`, `sent_at`, `created_at`

### Auto-Tagging

#### `tag_rules`
- `id` (uuid, PK)
- `tag_id` (uuid, FK → tags.id)
- `name` (text)
- `description` (text, nullable)
- `enabled` (boolean, default true)
- `priority` (integer, default 0)
- `criteria` (jsonb) — `{ conditions: [{field, operator, value}], logic: 'AND'|'OR' }`
- `created_by` (uuid, FK → users.id)
- `created_at`, `updated_at` (timestamptz)

#### `tag_rule_results`
- `tag_rule_id` (uuid, FK → tag_rules.id)
- `host_id` (uuid, FK → hosts.id)
- `matched` (boolean)
- `evaluated_at` (timestamptz)
- Primary key: `(tag_rule_id, host_id)`

**Note**: `host_tags` table extended with `source` ('manual'|'rule'|'integration') and `source_rule_id` columns.

### Policy Templates

#### `policy_templates`
- `id` (uuid, PK)
- `name`, `description`, `category` (text)
- `target_tag_id` (uuid, FK → tags.id, nullable)
- `auto_apply` (boolean, default false)
- `interface_scope_type`, `interface_scope_roles[]`, `interface_scope_names[]`
- `created_by`, `created_at`, `updated_at`
- `updated_by` (uuid, FK → users.id, nullable) — last editor of the template or its rules (migration 046); the author and last editor are recorded as editors of every version instantiated from the template

#### `policy_template_rules`
- Mirrors `policy_rules` schema (order_index, direction, action, protocol, ports, source_type, source_value, destination_type, destination_value, log_mode, comment, interface scope overrides)
- `policy_template_id` (uuid, FK → policy_templates.id)

**Note**: `policy_sets` and `policy_versions` extended with `source_template_id` column.

### Visual Topology

#### `topology_views`
- `id` (uuid, PK), `name`, `description`
- `layout_data` (jsonb) — Node positions and edge data
- `created_by`, `created_at`, `updated_at`

#### `topology_flows`
- `id` (uuid, PK), `topology_view_id` (FK)
- `source_type`, `source_value`, `target_type`, `target_value`
- `direction`, `action`, `protocol`, `ports`, `comment`

### Policy Recommendations

#### `policy_recommendations`
- `id` (uuid, PK)
- `audit_session_id` (uuid, FK → firewall_audit_sessions.id)
- `host_id` (uuid, FK → hosts.id)
- `status` — `PENDING|ACCEPTED|REJECTED|APPLIED`
- `recommended_rules` (jsonb) — Array of rules with confidence and flow count
- `confidence_score` (numeric)
- `reviewed_by`, `reviewed_at`, `applied_policy_version_id`

### Integrations

#### `integrations`
- `id` (uuid, PK), `type` (siem/soar/vulnerability_db/threat_intel), `provider`, `name`
- `enabled`, `config` (jsonb, masked display copy only), `credentials_secret_id` (FK → secret_store)
- `config_secret_id` (FK → secret_store, type `INTEGRATION_CONFIG`): the full config (e.g. `apiKey`) encrypted with AES-256-GCM
- `last_sync_at`, `last_sync_status`

#### `integration_events`
- `id`, `integration_id` (FK), `direction` (inbound/outbound), `event_type`, `payload` (jsonb), `status`

#### `host_vulnerabilities`
- `host_id` (FK), `integration_id` (FK), `cve_id`, `severity`, `status` (open/patched/mitigated)

#### `threat_intel_entries`
- `integration_id` (FK), `entry_type` (ip/cidr), `value`, `threat_type`, `confidence`, `expires_at`

### Policy Test Sessions

#### `policy_test_sessions`
- `id` (uuid, PK)
- `policy_version_id` (FK), `host_id` (FK)
- `status` — e.g. `PENDING|DEPLOYING|RUNNING|COLLECTING|COMPLETED|FAILED`
- `duration_minutes`, `started_at`, `scheduled_end_at`, `completed_at`
- `backup_path`, `log_file_path`, `raw_log_data` (jsonb) — aggregated flows plus a bounded sample of entries and raw lines (see [Firewall Learning](#firewall-learning-traffic-discovery))
- `restore_retry_at` (timestamptz, nullable) — backoff of failed restores; `rules_hash` (text) — hash of the ordered effective rules and interface scope at test start (migration 050). New tests include baseline and add-on policy layers. Older sessions hashed only the main version, so comparing them with layered policies can trigger a warning
- `analysis_results` (jsonb) — matchedFlows, unmatchedFlows, unexpectedBlocks, unexpectedAllows, summary

### Kubernetes

#### `k8s_clusters`
- `id`, `name`, `api_server_url`, `auth_type`, `credentials_secret_id`, `ca_cert_secret_id`
- `default_namespace`, `last_sync_at`, `last_sync_status`, `enabled`
- `kubeconfig_tls_skip_verify` (boolean, default false) — the kubeconfig disables TLS verification (migration 050)

#### `k8s_workloads`
- `cluster_id` (FK), `namespace`, `kind`, `name`, `labels` (jsonb), `pod_ips[]`, `service_cluster_ip`, `service_ports` (jsonb)

#### `k8s_workload_tags`
- `workload_id` (FK), `tag_id` (FK), `source` (label_sync/manual)

#### `k8s_network_policies`
- `cluster_id` (FK), `policy_version_id` (FK), `namespace`, `policy_name`, `manifest` (jsonb), `status` (`GENERATED` for manifests created by deploy-policy), `deployed_hash`

### OT/IoT

#### `iot_assets`
- `id`, `name`, `asset_type` (plc/hmi/sensor/camera/printer/hvac/medical/other)
- `vendor`, `model`, `firmware_version`, `mac_address`, `ip_address`
- `vlan_id` (FK), `zone` (Purdue level text), `criticality`, `fingerprint` (jsonb)

#### `iot_asset_tags`
- `asset_id` (FK), `tag_id` (FK)

#### `flow_collectors`
- `id`, `name`, `type` (netflow_v5/v9/sflow/ipfix/span_analyzer), `listen_address`, `listen_port`, `config` (jsonb), `enabled`

#### `iot_observed_flows`
- `collector_id` (FK), `source_ip`, `source_port`, `dest_ip`, `dest_port`, `protocol`, `bytes_total`, `packets_total`, `first_seen_at`, `last_seen_at`

#### `enforcement_points`
- `id`, `name`, `type` (switch_acl/gateway_firewall), `vendor`, `mgmt_ip`, `ssh_credential_id` (FK)

#### `enforcement_acls`
- `enforcement_point_id` (FK), `policy_version_id` (FK), `acl_name`, `acl_config`, `status`, `deployed_hash`

#### `iot_asset_gateways` (migration 019)
- `asset_id` (FK → iot_assets.id), `host_id` (FK → hosts.id) — gateway hosts that protect an asset. Forwarded traffic to a protected asset is dropped on the gateway unless a `FORWARD` rule allows it
- Primary key: `(asset_id, host_id)`

### Inventory Discovery (migration 027)

#### `discovery_profiles`
- `id`, `name` (unique), `enabled`
- `schedule_interval_minutes` (int, nullable) — NULL = manual runs only; 1..525600
- `default_tag_name` (text, default `new-server`) — tag applied to imported hosts
- `next_run_at`, `last_run_at`, `created_by`, `created_at`, `updated_at`

#### `discovery_targets`
- `id`, `profile_id` (FK, cascade), `position`
- `ssh_credential_id` (FK → ssh_credentials.id, ON DELETE RESTRICT)
- `ssh_port` (default 22), `cidrs` (text[]), `vlan_ids` (uuid[], no FK; VLANs without a subnet are skipped)
- `approved_vlan_subnets` (jsonb) — the VLAN subnets resolved when an admin saved the profile; a run is refused while a VLAN's current subnet differs (migration 047)

#### `discovery_runs`
- `id`, `profile_id` (FK, cascade), `trigger` (`manual|scheduled`), `status` (`RUNNING|SUCCEEDED|FAILED`)
- `started_at`, `finished_at`, counters `addresses_scanned`, `ssh_open`, `login_ok`, `imported`, `already_present`, `login_failed`
- `results` (jsonb) — per-address results (addresses with an open SSH port, capped), `error`, `created_by`
- `heartbeat_at` (timestamptz) — refreshed every 30 s while running; only runs with a stale heartbeat are failed at startup (migration 047)
- At most one `RUNNING` run per profile (partial unique index)

### Security Posture Audit (migration 022)

#### `security_audit_results`
- `id`, `findings` (jsonb), `summary` (jsonb), `triggered_by` (FK → users.id), `created_at`

---

## Deployment Executors

Segmentra supports two deployment executors, selectable in **Admin → Deployment Executor** (`system_settings.deployment_executor`; the default after migration 003 is `ansible`). The hardened compose override has no Ansible runner, so it requires SSH Direct.

### Ansible

- Runs `infra/ansible-runner/playbooks/apply-firewall.yml` against all target hosts in one playbook run (Ansible's parallel forks)
- On a failed apply, a `rescue` block restores the host from that run's scoped backup (raw table/chains or native Segmentra policy objects/blocks)
- Raw nftables/iptables schedule an unattended revert and check reachability (the revert script deletes itself when it fires and is deleted when it is cancelled); native firewalld/UFW use `apply-manager.yml` with a systemd rollback timer, fresh SSH connection, and strict persistence verification
- The `CANARY` / `PROGRESSIVE` gates are not applied: all hosts are deployed in the same run
- Requires the Ansible container (`segmentra-ansible-runner`) and the Docker socket in the API container
- Uses `become: true` (sudo) for privileged operations; the sudo password (if any) is passed as `ansible_become_password` in a temporary `host_vars` file, passphrase-protected keys are loaded into an `ssh-agent` in the runner (see [security.md](security.md#how-secrets-are-used-when-connecting-to-hosts))

#### How Ansible Executor Connects to the Container

**Connection Mechanism: Docker Socket (Not SSH)**

The app connects to the Ansible executor container using **Docker's API**, not SSH.

**How it works:**

1. **Docker Socket Mounting**
   - The `segmentra-app` container mounts the Docker socket:
     ```yaml
     volumes:
       - /var/run/docker.sock:/var/run/docker.sock
     ```
   - This gives the API container access to the Docker daemon on the host.

2. **Docker Exec Command**
   - When Ansible executor is selected, the code runs:
     ```bash
     docker exec segmentra-ansible-runner ansible-playbook -i /bundles/.../inventory.ini /runner/playbooks/apply-firewall.yml
     ```
   - This executes `ansible-playbook` inside the `segmentra-ansible-runner` container.

3. **Shared Volume**
   - Both containers share the `segmentra_bundles` volume:
     ```yaml
     volumes:
       - segmentra_bundles:/bundles
     ```
   - The API container writes deployment bundles (inventory, per-host policy files, temporary key files and `host_vars` password files) to `/bundles/<deploymentId>/`; key and password files are written only once the host locks are held and deleted when the playbook finishes (bundle files mode 0600, directories 0700; files left by a crash are removed at the next startup). Logs are per run (`<executor>.<runId>.stdout|stderr.log`)
   - The Ansible runner container reads from the same path.

**Visual Flow:**

```
┌─────────────────────────────────┐
│  segmentra-app (API Container)  │
│                                  │
│  1. Generates deployment bundle │
│     → writes to /bundles/...    │
│                                  │
│  2. Executes:                    │
│     docker exec                  │
│       segmentra-ansible-runner   │
│       ansible-playbook ...       │
│                                  │
│  (via Docker socket)             │
└──────────┬──────────────────────┘
           │ Docker Socket
           │ /var/run/docker.sock
           ▼
┌─────────────────────────────────┐
│  Docker Daemon (Host)            │
│                                  │
│  Executes command in container  │
└──────────┬──────────────────────┘
           │
           ▼
┌─────────────────────────────────┐
│  segmentra-ansible-runner       │
│                                  │
│  - Runs ansible-playbook         │
│  - Reads from /bundles/...       │
│  - Connects to target hosts      │
│    via SSH (using SSH keys)      │
└─────────────────────────────────┘
```

**Important Points:**

- **No SSH between containers**: The API container uses Docker exec via the socket.
- **SSH is used by Ansible**: The Ansible runner connects to target hosts via SSH using the SSH credentials you configure.
- **Security Note**: Mounting `/var/run/docker.sock` gives the API container full Docker access. Treat it as **high trust**.

**Code Reference:**

The connection happens in `packages/executor/src/run-ansible.ts`:
```typescript
const child = spawn('docker', ['exec', params.runnerContainer, 'ansible-playbook', ...]);
```

This runs the `docker` CLI command from inside the API container, which communicates with the Docker daemon through the mounted socket.

### SSH Direct

- Lightweight direct SSH/SCP execution, no Ansible or Docker socket needed
- Requires `ssh` and `scp` on the API host (plus `sshpass` for password credentials; all included in the API image)
- Decrypted keys are written to a private directory under the OS temp dir (`segmentra-key-*`) for the duration of the connection, not to the bundle
- Runs every root step as `sudo sh -c '…'` (passwordless, or with the sudo password on stdin)
- Runs sequentially (one host at a time) and applies the `CANARY` / `PROGRESSIVE` gates (see [Async Deployment Execution](#async-deployment-execution))
- **Lockout protection:** before applying, it schedules an automatic revert on the host (via `systemd-run` or `nohup`, default 120 s); if Segmentra cannot reach the host again after the apply, the previous state is restored

**Both executors:**
- Need an account with full sudo rights (`ALL`), not root
- Back up only Segmentra's own raw table/chains or native policy objects/marked blocks to `/var/backups/segmentra/` before applying (the 10 newest backups per kind are kept). The backup is checked (`nft -c`, `iptables-restore --test`) before anything changes; a host whose current Segmentra state cannot be backed up in a loadable form is refused with nothing changed
- Roll back to that backup on failure
- Work with nftables, iptables, firewalld, and UFW (see [Generated rules](#generated-firewall-rules) and [native managers](firewall-managers.md))
- Make the final state survive a reboot with the distribution's own service (see [Reboot persistence](#reboot-persistence))

---

## Advanced Features

### Firewall Learning (Traffic Discovery)

Learning/log-only sessions currently support raw nftables/iptables only. Native firewalld/UFW attempts are rejected before changing live or permanent ACLs. Ordinary host/gateway policy simulation and drift/compliance support native managers.

Firewall Learning is a powerful feature that helps administrators discover the correct firewall rules by observing actual network traffic patterns. This is particularly useful when deploying firewall policies to new systems or when you need to understand what traffic should be allowed without accidentally blocking legitimate communication.

#### How It Works

1. **Session Creation**: User selects one or more hosts and specifies a duration (e.g., 60 minutes)
2. **Backup**: Segmentra backs up its own state (`table inet segmentra`, or the `SEGMENTRA-*` chains and their jumps) to `/var/backups/segmentra/`; rules of other tools are not touched
3. **Log-Only Policy Deployment**: 
   - Compiles a log-only firewall policy that logs new connections but doesn't block anything
   - The default for unmatched inbound traffic becomes accept (nft `input` chain policy `accept`; iptables `SEGMENTRA-IN` ends with `RETURN`)
   - Adds a logging rule for new connections (rate-limited to 100/s, burst 500) before each rule's accept; loopback and established traffic are not logged
   - On iptables hosts both IPv4 and IPv6 are backed up, switched to log-only and restored
   - Configures rsyslog to write FW-AUDIT kernel messages to a custom log file (`/var/log/segmentra-audit-*.log`, mode 0600)
4. **Traffic Collection**: System collects traffic logs for the specified duration
5. **Automatic Restore**: Background scheduler automatically restores original firewall rules when duration expires
6. **Log Retrieval & Parsing**: System retrieves the log file (capped, see Limitations), parses it as a stream and groups entries into communication flows; the log file is removed from the host after collection. Once the host's rules are restored the session closes even if log collection fails (the problem is stored as `logWarning`)
7. **Results Display**: User can view parsed communication flows showing:
   - Direction (IN/OUT)
   - Source and destination IPs
   - Protocol (TCP/UDP/ICMP)
   - Port numbers
   - Traffic counts
   - First and last seen timestamps

#### Technical Implementation

- **Compiler Enhancement**: `packages/compiler/src/compile.ts` supports `logOnlyMode` parameter
  - When enabled, unmatched traffic is accepted instead of dropped
  - Each log rule is `<match> ct state new limit … log … accept` followed by `<match> accept`, so a packet over the rate limit is still attributed to its rule (iptables: `--ctstate NEW -m limit`)
  - Ends with a rate-limited catch-all log rule for new connections that matched no rule
  - Marks the ruleset as log-only with a compiler-controlled marker (an empty nft chain `log_only_mode`, an iptables no-op rule with comment `segmentra:log_only_mode`)
- **Executor Functions**: `packages/executor/src/audit-ssh.ts` provides:
  - `startAuditSession()` - Backs up rules and configures logging
  - `deployLogOnlyPolicy()` - Deploys log-only firewall policy
  - `restoreAuditSession()` - Restores original rules from backup
  - `retrieveAuditLogs()` - Copies the log file from the remote server, at most `maxBytes` (default 50 MB, whole lines; the result has `truncated`), without reading it into memory
  - `cleanupAuditSessionArtifacts()` - Removes the session's rsyslog drop-in and policy file without restoring rules (used when a deployment replaced the session rules)
- **Log Parser**: `apps/api/src/services/log-parser.ts` parses firewall logs as a stream (`aggregateFirewallLogFile`):
  - Supports both nftables and iptables log formats; accepts only kernel-format lines (timestamp, optional `<host> kernel:` / `[uptime]`, `IN=`/`OUT=` and `SRC=`/`DST=` required)
  - Extracts IP addresses, ports, protocols, directions
  - Groups entries into communication flows with counts while reading; stores at most `SEGMENTRA_SESSION_MAX_FLOWS` flows (default 20000), `SEGMENTRA_SESSION_MAX_ENTRIES` sample entries (default 500) and 50 sample raw lines, and reads at most `SEGMENTRA_SESSION_LOG_MAX_BYTES` (default 50 MB)
- **Scheduler**: `apps/api/src/services/audit-scheduler.ts` processes expired sessions:
  - Runs every minute to check for sessions that need restoration
  - Automatically restores rules, retrieves logs, and parses results
  - A failed restore is retried with backoff (policy tests: 2, 4, 8 … up to 60 minutes); `AUDIT_RESTORE_FAILED` is notified at the 3rd failure and every 10th after. Automatic restores, restore failures and interrupted-start recovery are audited with a system actor (`FIREWALL_LEARNING_AUTO_RESTORE`, `FIREWALL_LEARNING_RESTORE_FAILED`, `FIREWALL_LEARNING_INTERRUPTED_RECOVERY`, and the `POLICY_TEST_*` equivalents)
- **Database**: `firewall_audit_sessions` table stores session state and parsed log data

#### Logging Configuration

- **nftables / iptables**: an rsyslog RainerScript drop-in writes messages of facility `kern` that contain "FW-AUDIT" to the session log; a message sent with `logger` from user space does not match. The rsyslog self-test writes to its own `<log>.selftest` file
- Logs are written to `/var/log/segmentra-audit-<hostname>-<timestamp>.log` on remote servers
- rsyslog configuration is automatically cleaned up during restore
- rsyslog is reloaded through systemctl / service / rc-service, or restarted directly where there is no service manager; a self-test checks that the drop-in is active, and otherwise the session's FW-AUDIT lines are collected from `journalctl -k` or the kernel log files (`kern.log`, `messages`, `syslog`) from the position recorded at session start

#### Usage

- **UI**: Navigate to Troubleshoot → Firewall Learning
  - Add hosts by hostname or IP address
  - Specify duration in minutes (1-1440, max 24 hours)
  - Click "Start Audit" to begin
  - View active sessions with countdown timers
  - After completion, select server from dropdown to view communication flows
- **API**: Use `/api/troubleshoot/audit/*` endpoints for programmatic access

#### Benefits

- **Zero-Risk Discovery**: Observe traffic without blocking anything
- **Automatic Restoration**: Original rules are automatically restored after duration
- **Multi-Server Support**: Run learning sessions on multiple servers simultaneously
- **Parsed Results**: Communication flows are automatically parsed and grouped
- **Session Persistence**: Sessions persist across page refreshes and API restarts
- **Manual Control**: Can manually cancel or restore sessions if needed

#### Limitations

- Requires SSH access and full sudo rights (with or without a sudo password) on target hosts
- Log file size depends on traffic volume; at most `SEGMENTRA_SESSION_LOG_MAX_BYTES` (default 50 MB) is downloaded and parsed, and the session records `truncated` when the log was capped
- Log-only sampling is limited to 100 new connections per second per rule
- At most `SEGMENTRA_LEARNING_MAX_HOSTS` (default 50) hosts per learning start
- Session lists return only a summary; entries and flows are read page by page from the detail and logs endpoints
- rsyslog configuration changes require sudo access
- Background processes for log capture may not persist across system reboots (logs are written directly to file)

### Drift Detection & Configuration Compliance

Segmentra provides **agentless drift detection** by comparing current firewall rules on hosts against the last successfully deployed policy hash.

#### How It Works

1. **Baseline**: Right after a successful apply, the executor reads Segmentra's own live rules back from the host and stores their hash in `deployment_hosts.applied_live_hash`. (`applied_hash`, the hash of the compiled file, is not comparable with a live read.)

2. **Rule Reading**: The compliance check reads only Segmentra's own state over SSH (as root via `sudo sh -c`, passwordless or with the sudo password on stdin):
   - nftables: `table inet segmentra`
   - iptables: the `SEGMENTRA-IN` / `SEGMENTRA-OUT` chains (and `SEGMENTRA-FWD` when present) plus their jumps from `INPUT` / `OUTPUT` / `FORWARD`

   Rules of Docker, Kubernetes, fail2ban and other tools are not part of the hash. On iptables the read also reports `jumpPosition` (the position of Segmentra's jump in `INPUT`) and `bypassRules`: ACCEPT rules of other tools ahead of the jump in `INPUT` or `FORWARD` (loopback and established-only ACCEPTs excluded).

3. **Normalization & Hashing**: The rules are normalized and hashed with SHA-256; the hash is prefixed with `v2:`.

4. **Comparison** with `applied_live_hash` of the last successful deployment:
   - **Compliant**: hashes match
   - **Drifted**: hashes differ, or Segmentra's table/chain or its jump is missing; also when `bypassRules` is not empty (`reason: 'bypass_possible'`, the rules listed), even though Segmentra's own chains are unchanged
   - **Unknown**: no successful deployment, the baseline was recorded by an older version (no `v2:` prefix; redeploy once), or the expiry `REMOVE` action removed the rules
   - **Error**: rules could not be read (SSH failure, sudo, etc.)

#### Usage

- **Per-Host Check**: Use the "Check Compliance" button in Inventory → Hosts
- **Bulk Check**: Select multiple hosts and use **Check Compliance** in the bulk actions
- **Status Display**: Compliance status is shown in the inventory table
- **API Access**: `GET /api/compliance/hosts/:hostId` or `POST /api/compliance/hosts/bulk`

#### Benefits

- **No Agent Required**: Uses existing SSH credentials
- **Real-time Detection**: Check compliance on-demand
- **Bulk Operations**: Check hundreds of hosts at once
- **Visual Indicators**: Color-coded status in UI

#### Scheduled drift detection

`services/drift-monitor.ts`, off unless `SEGMENTRA_DRIFT_CHECK_INTERVAL_MINUTES` is set (5–10080): runs the same check for every host with a deployed policy, two at a time, under `tryAcquireHostLock` (busy hosts are skipped for that run). Results go to `host_drift_status`; a host that becomes drifted is audited as `COMPLIANCE_DRIFT_DETECTED` (`COMPLIANCE_DRIFT_RESOLVED` when compliant again) and one `COMPLIANCE_DRIFT` notification is sent per run. Nothing is repaired.

#### Out-of-date policies

`services/policy-staleness.ts`, every `SEGMENTRA_POLICY_STALENESS_INTERVAL_MINUTES` (default 10, `0` = off): for each host's current deployment it compiles the same version with today's inventory, exactly as `generateBundle` does (including the base layer), and compares the hash with `deployment_hosts.applied_hash`. No host is contacted. Results go to `host_policy_staleness`; newly outdated hosts are audited (`POLICY_OUT_OF_DATE`) with one notification per run. The Dashboard's **Redeploy…** creates an ordinary deployment of the same version; starting it is a person's action.

### Policy Layering

A policy set can build on one base set (`policy_sets.base_policy_set_id`; one level, a base cannot itself have a base, and a set that others build on cannot be deleted: `409 policy_set_in_use_as_base`). A host still receives one ruleset per deployment.

- **Compile input:** `layeredRuleRows(db, versionId, baseVersionId)` in `services/policy-layers.ts` returns the base version's rules first (order indexes -N..-1, marked `layer: 'base'`; the base version's interface scope is written onto rules that used the policy's scope), then the version's own. Because the first matching rule wins, a base DENY cannot be overridden.
- **Which base version:** the base set's newest `APPROVED`/`DEPLOYED` version, fixed on the deployment at create (`deployments.base_policy_version_id`; `409 base_policy_not_approved` when there is none) and checked again at run start. Render, safety check, policy tests and the out-of-date check use the current one, so a newer approved base version lists the dependent hosts as out of date.
- **Approvals:** the base set id is part of `versionContentHash` only when there is one. Changing a set's base therefore invalidates its approvals (`409 version_changed_since_approval`), while hashes of sets without a base are unchanged.
- **Review:** `GET /policy-versions/pending-approval` and `GET /policy-versions/:id` return `base_policy_set_id`, `base_policy_set_name`, `base_version_id`, `base_version_number`, `base_rule_count` and `policy_set_is_addon`; the Approvals dialog and the version page show them (`components/ReviewRules.tsx`). `PUT /policy-sets/:id` records the user who changes the base, the add-on switch or the scope as an editor of the set's DRAFT / REJECTED / PENDING_APPROVAL versions (`recordPolicySetChangeEditor`). Approve accepts `expectedReviewToken` (`versionReviewToken`: content hash plus scope; never stored) and answers `409 version_changed` on a mismatch.
- **High-risk:** deployment create judges the deployed version, its base version and its add-on versions (`isDeploymentHighRisk`); `is_high_risk` is only ever written for the deployed version.
- **Expiry:** a REVERT copies the previous deployment's base version, and "same version" also compares it.
- **Not layer-aware:** policy-as-code documents, the configuration backup, Kubernetes generation, IoT coverage, the excessive-rules audit and recommendation de-duplication.

### Add-on Policies

A policy set marked `policy_sets.is_addon` (migration 069; `isAddon` on policy set create/update) is never deployed by itself (`409 addon_policy_not_deployable`). The rules of its newest `APPROVED`/`DEPLOYED` version are added to the ruleset of every host in its scope, whatever policy that host is deployed with. `services/policy-addons.ts`:

- **Compile input:** every compile site calls `withAddons(db, ctx, hostId, rows, sharedSets)`. It returns the (layered) rules plus the host's add-on rules (`layer: 'addon'`, order indexes from `ADDON_ORDER_BASE` = 1,000,000, add-on sets in name order, the add-on version's interface scope written onto rules that used "the policy's scope") and the address sets in a fixed order: shared sets, the add-on rules' sets, then the host's "same project" sets. For a host no add-on applies to, rows and sets are exactly what they were, so its hash does not change.
- **Which versions:** `deployments.addon_policy_version_ids` (sorted uuid array) is fixed at create: the newest approved version of every add-on set with a target host in its scope (`addonVersionIdsForDeployment`). The run start checks them again (`addonVersionProblem`: still approved, unchanged, still an add-on). Which of them apply to a host is its scope membership when the ruleset is compiled. Preview, safety check, policy tests and the out-of-date check use the current versions (`'current'`); Active Rules and a preview with `?deploymentId=` use what the deployment recorded.
- **Approvals:** the switch is part of `versionContentHash` only when set. A host that joined an add-on's scope after the add-on version's approval, or whose add-on scope changed after it, is returned by `hostsOutsideScope` with reason `addon_joined_after_approval` / `addon_scope_changed_after_approval` and goes through the existing deployment approval, including coverage (`approved_out_of_scope_host_ids`) and withdrawal at start.
- **Staleness:** a newer approved add-on version, or a host entering or leaving an add-on's scope, changes the recompiled hash, so the host is listed as out of date. Project template automatic updates compare the ordered per-host add-on IDs and baseline before scheduling. A changed or unverifiable layer requires manual deployment.
- **Migration 070.** SSH and Ansible write `deployment_hosts.applied_addon_version_ids` alongside success. An empty array records no add-ons. NULL means no snapshot. Historical views preserve the recorded order across scope and name changes. They still resolve address sets from current inventory. Older deployments with add-ons show an estimate. `deployments.automatic_update` marks template jobs for rechecking under the host lock. Open jobs from before the migration are identified from creation audit events. Review pending jobs manually if those events have been purged.
- **Order numbers:** add-on rows are numbered from `ADDON_ORDER_BASE`, or from one after the highest order index of the rows they are added to when that is higher (`addonRowsForHost(ctx, hostId, ownRows)`), so they always sort after the policy's own rules. **Renaming** an add-on set that has an approved version is admin-only (`403 addon_rename_requires_admin`): the name decides the order between add-ons and is not in the approval hash.
- **Expiry:** a REVERT copies the previous deployment's add-on versions, and "same version" also compares them.
- **Limits:** no base and not a base (`assertAddonAllowed`, `assertBaseAllowed`), not a project-template set or baseline, not a set that was already deployed by itself (`409 addon_policy_has_deployments`). Nothing is added to an add-on version itself (preview or test of it). Not add-on-aware: policy-as-code, backup, Kubernetes generation, IoT coverage, excessive-rules audit, recommendation de-duplication.
- **Tests:** `tests/policy-addons.test.mjs`.

### Projects

For fleets made of many copies of one layout (`worker-1.customer.country.project1`, `pgsql01.customer.country.project1`, `worker-1.customer.country2.project1`, ...): one approved policy serves every copy, and no copy is opened to another. `services/host-projects.ts`, migration 063.

- **Project of a host:** `hosts.project_override` (admin only), else what the regular expression in `system_settings.host_project_pattern` captures from the lower-cased hostname (default `^[^.]+\.(.+)$`: everything after the first dot), else none. It is computed only by the SQL function `segmentra_host_project(hostname, project_override)`, never in application code, so every compile site agrees.
- **No project by hand:** `hosts.project_override = '-'` (`NO_PROJECT`, migration 067) makes `segmentra_host_project` return NULL whatever the hostname is; `-` cannot be a project name, so no query changed. API: `projectOverride: "-"` (admin only, validated by `projectOverrideSchema`); backups carry it. Discovery profiles have `host_project` (API `hostProject`: null = automatic, `-`, or a name), written to `hosts.project_override` when a host is imported.
- **The rule option:** `policy_rules.source_same_project` (API `sourceSameProject`, TAG sources only; a CHECK constraint and `validateRuleSemantics` refuse it elsewhere). On the host a rule is compiled for, the source is the enabled hosts carrying the tag whose project equals that host's project. A host without a project gets an empty set: the rule matches nothing there.
- **Compile:** address sets are shared by all hosts of a compile, except these. `sourceSetName` gives same-project sources their own set name (`src_tag_<id>_grp`), the shared loop skips them, and each host compiles with `{ ...sets, ...(await sameProjectSets(db, rules, hostId)) }`. `generateBundle`, the render preview and the out-of-date check build this identically (same hashes); the safety check, policy tests and their analysis, and the connection simulation resolve the source for the host in question. Search by IP reports such rules without checking the project. Kubernetes generation skips them with a warning.
- **Approvals:** the flag is part of `versionContentHash` (and of the policy-test `rules_hash`), added only when set, so hashes of versions without it are unchanged.
- **Staleness:** a renamed host, a changed override or a changed pattern changes what the recompile produces, so the affected hosts are listed as out of date; nothing deploys automatically.
- **Carried by:** version clone, template rules and instantiation, policy diff, policy as code (`sameProject`), backup (`sourceSameProject`, `projectOverride`, `hostProjectPattern`).
- **Admin:** `GET`/`PUT /admin/host-project-setting` and `POST /admin/host-project-setting/preview` (`{ pattern }`; `400 invalid_pattern` unless it is a valid PostgreSQL regular expression with a capture group; audit `HOST_PROJECT_PATTERN_UPDATE`). Host list and detail return `project_project`.
- **Not project-aware:** FORWARD destinations, VLAN and HOST sources, IoT coverage, the excessive-rules audit, recommendations.

- **Review:** `GET /hosts/projects/overview` returns every project with its hosts and tag counts and the hosts without a project, computed live with the same SQL function (there is no projects table); `GET /hosts?project=` / `?noproject=true` filter the host list. UI: Inventory → Projects.

### Project Templates

A project template is a convenience layer over projects; the compiler and the deployment path do not know about it. `services/project-blueprints.ts`, `routes/project-blueprints.ts`, migration 064.

- **Data:** `project_blueprints` (name, `all_projects`, `generated_at`, `generated_hash`), `project_blueprint_lines` (position, from/to as `NAME` or `CIDR`, protocol, ports, comment), `project_blueprint_projects` (the selected projects), and `policy_sets.blueprint_id` / `blueprint_role` marking the policy sets a project template generated.
- **Server name:** the hostname up to the first dot, lower case; a trailing `*` matches any ending. `lineProblems` refuses a project template in which one name covers another, because a host takes its rules from one policy set.
- **Generate** (`POST /project-blueprints/:id/generate`, operator/admin, one transaction): per name a tag `bp-<name>` and a tag rule on the hostname; per name a policy-as-code document (inbound ALLOW on the destination; a server-name source is a TAG source with `sameProject: true`; outside addresses are CIDR; server → outside address is an OUT ALLOW) applied with `applyPolicy`, which creates the policy set or a DRAFT version and is idempotent. Tag rules are evaluated right after the commit. Non-admins pass the credential-scope guard.
- **Approval and deployment:** unchanged. The page calls `submit-approval`, `approve` and `POST /deployments` once per generated policy set; separation of duties, high-risk approval, scope approval for hosts that joined after approval, and the readiness check all apply.
- **Overview** (`GET /project-blueprints/:id`): per name the policy set, its draft / pending / deployable versions and the hosts in the selected projects (with whether the tag is already assigned); per project the names without a server and the servers the list does not name.
- **Baseline:** `project_blueprints.base_policy_set_id` (migration 066; validated by `blueprintBaseProblem`: exists, builds on nothing, not generated by this project template). Generate writes it to `base_policy_set_id` of every generated set through `assertBaseAllowed` and audits `POLICY_SET_UPDATE`. Because the base set is part of `versionContentHash`, versions approved before the change answer `version_changed_since_approval`; where the rules did not change, generate creates a DRAFT copy of the newest approved version so there is something to approve. The fingerprint that decides "generate again" (`generationHash`) includes the baseline only when there is one. A policy set used as a project template's baseline cannot be deleted (409 `policy_set_in_use_as_base`).
- **Policy set list:** `GET /policy-sets?project=<name>` returns the sets whose scope (tag, VLAN, host list) contains a host of the project; rows carry `blueprint_name`.
- **Rollout** (same overview): per covered host `rolloutStateOf` compares the host's latest successful deployment (not removed on expiry) with the deployable version of its generated set: `new` (none, or another policy set), `newer_version`, `outdated` / `error` (from `host_policy_staleness`, only when that row is about the host's current deployment), `not_tagged`, `disabled`, `current`; plus `openDeployment` (a deployment of that version still QUEUED/SCHEDULED/RUNNING/PAUSED for the host) and `lastAttemptFailed` (its newest row for that version is FAILED or SKIPPED). The page's "Keep the servers up to date" card creates one deployment per policy set for the hosts that need one, new hosts separately because they need a scope approval, and starts those that need no approval.
- **Automatic updates** (`services/blueprint-auto-update.ts`, migration 068, opt-in per project template): `PUT /project-blueprints/:id/auto-update` and `POST .../auto-update/run` are admin only. A primary-instance job (every `SEGMENTRA_TEMPLATE_AUTO_UPDATE_INTERVAL_MINUTES`, default 5) runs the staleness check, then for each template with `auto_update`: `planAutoUpdate` takes `outdated` and `new` hosts only (never `newer_version`), skips hosts with an open deployment or `lastAttemptFailed`, and does nothing when the total exceeds `auto_update_max_hosts`. Deployments are created with `createDeploymentRecord`, the function behind `POST /deployments`, as the admin who enabled the switch (`auto_update_by`; the run stops when that user is no longer an active admin) with `startWhenNoApproval`: without an approval requirement the deployment is `SCHEDULED` for now and started by the scheduler with its readiness and approval-hash checks; with one it stays `QUEUED`. Audit `PROJECT_BLUEPRINT_AUTO_UPDATE_SETTING`, `PROJECT_BLUEPRINT_AUTO_UPDATE` (system, `onBehalfOf`), and `automatic` in `DEPLOYMENT_CREATED`.
- **Size:** the overview reads all hosts once and resolves each host's server name once. Measured with 3000 hosts in 300 projects: overview 0.05 s (about 570 KB, it carries the covered hosts), generate about 1 s for 7 policy sets.
- **Not covered:** hosts without a project; backup and policy as code (the generated policy sets are covered, the list is not).

### Safety Guardrails

Segmentra includes pre-deployment safety checks to prevent administrators from locking themselves out.

#### Safety Check Process

Before allowing a deployment, the system:

1. **Compiles Policy**: Generates firewall ruleset for each target host
2. **Verifies SSH Access**: Checks that the compiled ruleset preserves SSH access from the management VLAN
3. **Validates Management CIDR**: Uses the configured management VLAN's subnet (from `system_settings.management_vlan_id`)
4. **Applies Mode-Specific Rules**:
   - **FULL mode**: **Blocks** deployment if SSH access would be blocked
   - **CANARY/PROGRESSIVE**: **Warns** but allows deployment (assumes canary/batch testing)

#### Implementation

- **Service**: `apps/api/src/services/safety-check.ts`
- **Integration**: Automatic check in `POST /deployments` endpoint
- **UI Feedback**: Visual warnings/errors in deployment creation form
- **Error Response**: Returns detailed safety check results with warnings/errors

#### Safety Check Result

```typescript
{
  safe: boolean;
  warnings: string[];
  errors: string[];
  sshAccessPreserved: boolean;
  blockingRules: Array<{ ruleIndex, action, source, protocol, ports?, comment? }>;
}
```

### High-Risk Policy Detection

Segmentra automatically flags potentially dangerous policy changes. A high-risk deployment needs a second person's approval before it can start.

#### How It Works

When a policy version is submitted for approval, the system automatically evaluates it against a set of heuristics to determine if it represents a high-risk change. The evaluation considers:

1. **Wide Interface Scope + Many Targets**:
   - Policy with `interface_scope_type = 'ALL_INTERFACES'` targeting 20+ hosts
   - Indicates a change that affects all network interfaces across many systems

2. **Very Broad Source Ranges to Sensitive Ports**:
   - Rules with `sourceType = 'CIDR'` and very broad CIDRs that ALLOW access to sensitive ports. CIDRs are parsed and normalised; a source list counts as very broad when it covers, in total, at least a /8 (IPv4) or a /16 (IPv6), so two /9 halves count like 0.0.0.0/0. Non-canonical prefixes such as `/000` are refused by rule validation:
     - SSH (22)
     - PostgreSQL (5432)
     - MySQL (3306)
     - SQL Server (1433)
     - RDP (3389)
   - Or wide port ranges (1-65535) combined with broad sources

3. **Management Access Beyond Management VLAN**:
   - ALLOW rules for TCP ports 22, 5432, 3306, 1433, 3389 from sources that are NOT the configured management VLAN CIDR
   - Prevents accidental opening of administrative access to untrusted networks

4. **"Any/Any" Style Rules**:
   - Rules with `protocol = 'any'` and wide port ranges (or no ports) combined with very broad CIDR sources
   - Represents extremely permissive firewall rules

#### Risk Evaluation Process

1. **On Submission**: When `POST /policy-versions/:id/submit-approval` is called, the system:
   - Loads the policy version and all its rules
   - Evaluates each heuristic against the policy
   - Sets `policy_versions.is_high_risk = true` if any heuristic triggers
   - Includes `isHighRisk` flag in audit metadata

2. **On Approval**: `POST /policy-versions/:id/approve` refuses every version (high-risk or not, even for admins) when the approver created, edited or submitted it. The `isHighRisk` flag is recorded in the audit event.

3. **On Deployment Creation**: `POST /deployments`:
   - Re-evaluates the risk with the actual target count and sets `is_high_risk` if it now triggers
   - Creates a high-risk deployment with `requires_approval = true`: it cannot be started (manually or by the scheduler) until an `approver`/`admin` other than its creator calls `POST /deployments/:id/approve`

#### Implementation

- **Service**: `apps/api/src/services/high-risk.ts`
- **Function**: `isPolicyVersionHighRisk(params: { policyVersionId: string, targetCount?: number }): Promise<boolean>`; `isDeploymentHighRisk` runs it for a deployment's own, base and add-on versions; `splitWidePortRules` catches a wide port range split over several rules from one very broad source
- **Integration Points**:
  - Policy version submission (`POST /policy-versions/:id/submit-approval`)
  - Policy version approval (`POST /policy-versions/:id/approve`, audit metadata only)
  - Deployment creation (`POST /deployments`)

#### High-Risk Heuristics Details

```typescript
// Example heuristics (simplified)
- ALL_INTERFACES + targetCount >= 20 → high-risk
- CIDR source like 0.0.0.0/0 or /0-/8 + sensitive ports (22, 5432, etc.) → high-risk
- TCP port 22/5432/3306/1433/3389 + source NOT management VLAN → high-risk
- protocol='any' + wide ports + very broad CIDR → high-risk
```

#### Benefits

- **Prevents Accidents**: Catches dangerous configurations before deployment
- **Enforces Review**: Ensures high-risk changes receive proper scrutiny
- **Audit Compliance**: High-risk status is logged for compliance tracking
- **Configurable Thresholds**: Heuristic thresholds can be tuned (currently 20 hosts for wide scope)

#### Database Schema

The `policy_versions` table includes:
- `is_high_risk` (boolean, default false) — Set automatically during submission

#### API Behavior

- **Submission**: Automatically sets `is_high_risk` flag
- **Approval**: Self-approval is blocked for all versions unless the `allow_self_approval` setting is on; the flag is only recorded
- **Deployment**: Re-evaluates the flag with the actual scope; high-risk deployments require a second approval before they start

### Policy Impact Analysis

Before approving a policy version, reviewers can analyze the impact of changes. (The navigation entry **Policy Impact Analysis** is a different feature: on-device policy testing, see [On-Device Policy Testing](#on-device-policy-testing).)

#### Features

- **Semantic Diff**: Compares current deployed version vs. candidate version
- **Rule Categorization**: Identifies:
  - New allows (rules being added that allow traffic)
  - Removed allows (rules being removed that previously allowed traffic)
  - New denies (rules being added that block traffic)
  - Removed denies (rules being removed that previously blocked traffic)
- **Per-Host Analysis**: Shows impact for sample hosts (1-3 hosts)
- **Summary Counts**: Quick overview of total changes

#### Usage

- **In the Approvals page**: lists all versions pending approval (policy set, version, rule count, submitter, date, change summary, approve/reject). Under **Impact Analysis (Optional)** for a version:
  1. Choose the version to compare against
  2. Choose sample hosts
  3. Click **Analyze Impact**
- **API**: `POST /api/policy-versions/:candidateVersionId/impact-diff`

#### Benefits

- **Confidence**: Understand changes before deployment
- **Risk Assessment**: Identify potential connectivity issues
- **Documentation**: See exactly what will change

### Host Readiness Verification

Before deploying, verify that hosts are ready to receive firewall policies.

#### Checks Performed

1. **Firewall Backend Detection**:
   - Uses privileged SSH to check active firewalld/UFW first; two active managers are an error
   - Falls back to installed nftables, then iptables, only when no native manager is active
   - Native readiness verifies Python 3, systemd, manager capabilities, IPv6 requirements, and absence of an old raw Segmentra policy

2. **Version Detection**:
   - Reads `nft --version` if available
   - Reads `iptables --version` if available

3. **Sudo Access Verification** (with the credential's privilege escalation mode):
   - Runs `id -u` and `nft list ruleset` / `iptables-save` in one `sudo sh -c` — `sudo -n` for *sudo without password*, `sudo -k -S -p ''` with the password on stdin otherwise — and requires uid 0
   - Classifies sudo refusals (`sudoError`): `password_required`, `wrong_password`, `tty_required`, `not_permitted`
   - Verifies `iptables-restore` availability if needed

4. **Kernel Support**:
   - Checks for `nf_tables` kernel module (for nftables)

5. **Auto-Detection**:
   - If host `firewall_backend` is set to "auto", updates it based on detection

#### Usage

- **Per-Host**: Click "Check Readiness" button in Inventory → Hosts
- **API**: `POST /api/host-readiness/hosts/:hostId/check`

#### Result Format

```typescript
{
  hostname: string;
  ready: boolean;
  backend: 'nftables' | 'iptables' | 'firewalld' | 'ufw' | 'unknown';
  nftVersion?: string;
  iptablesVersion?: string;
  sudoAccess: boolean;
  sudoMode: 'nopasswd' | 'password';
  sudoError?: 'password_required' | 'wrong_password' | 'tty_required' | 'not_permitted';
  kernelSupport: boolean;
  errors: string[];      // Critical issues preventing deployment
  warnings: string[];   // Non-critical issues (may still work)
}
```

### SSH Credential Resolution

Every SSH connection to a managed host (readiness, deployments, backend detection, drift checks, policy expiry, Firewall Learning, policy tests, Ansible runs) picks the credential the same way (`EFFECTIVE_CREDENTIAL_LATERAL` in `apps/api/src/services/ssh-credentials.ts`):

1. the credential **explicitly assigned** to the host (`hosts.ssh_credential_id`; set by an admin in Inventory → edit host, or by discovery for the hosts it imports)
2. a credential with scope `HOST` for that host
3. a credential with scope `TAG` for one of the host's tags
4. a credential with scope `VLAN` for the host's VLAN
5. a `GLOBAL` credential

Within one level the highest `priority` wins, then the newest credential. `NONE` ("not assigned") credentials are never chosen automatically; they are used by discovery target sets and for hosts they are explicitly assigned to. There is no fallback: if the chosen credential fails, Segmentra does not try the next one. The result is exposed as `effective_credential` on `/api/hosts` and shown in the **SSH credential** column of Inventory → Hosts.

**Privilege escalation** (`sudo_mode`, migration 029): `NOPASSWD` (`sudo -n`), `LOGIN_PASSWORD` (the login password of a password credential) or `SUDO_PASSWORD` (a separate stored password). Passwords are sent to `sudo -k -S` on stdin. Every root step runs as `sudo sh -c '…'`, so the account needs full sudo rights (`ALL`); `requiretty`, `su`/`doas` and similar are not supported. Key credentials may be passphrase-protected: the passphrase is checked with `ssh-keygen -y` when saving and supplied at connect time through an OpenSSH askpass helper (`ssh-agent` in the Ansible runner). sudo refusals are classified as `password_required`, `wrong_password`, `tty_required` or `not_permitted` (see [Host Readiness Issues](#host-readiness-issues)).

### Inventory Discovery

Inventory → **Discovery** (`/api/discovery/*`, `services/discovery.ts`, migration 027):

- A **profile** has 1–20 **target sets** (SSH credential + IPv4 CIDRs and/or VLAN subnets + SSH port), an optional schedule (every N minutes; none = manual) and a tag for new hosts (default `new-server`). Profiles are managed by admins; operators can **Run Now**
- Limits: IPv4 only, each network at most /20 (4096 addresses), at most 8192 addresses per run; checked when saving and again at run time
- A run TCP-probes the SSH port, logs in with the target set's credential, collects read-only facts (hostname, OS, firewall tool) and imports hosts that are not yet in inventory (matched by management IP); existing hosts are left untouched
- An imported host gets the profile's tag and, unless scope resolution already picks the same credential, an explicit assignment of the credential that logged in (`hosts.ssh_credential_id`). Credentials added inline in the UI are stored with scope `NONE` (unless made global)
- Saving a profile stores the subnets its VLAN targets resolve to (`discovery_targets.approved_vlan_subnets`). A run is refused (`409 discovery_targets_changed` for a manual run, `FAILED` for a scheduled one, audited as `DISCOVERY_RUN_REFUSED` / `DISCOVERY_RUN_FAILED`) while a VLAN's current subnet differs from that snapshot, until an admin saves the profile again. Changing the subnet of a scanned VLAN needs `admin`; deleting it is refused
- Each run stores counters and per-address results (`discovery_runs`); at most one run per profile is `RUNNING`. The scheduler runs every minute; a running run refreshes `heartbeat_at` every 30 s, and only runs whose heartbeat is older than 120 s are marked `FAILED` (at startup and by the scheduler, which also fails runs still `RUNNING` after 6 hours)
- A credential used by a target set cannot be deleted (`409`)

### Scheduled Deployments

Deployments can be scheduled for future execution, useful for maintenance windows.

#### Features

- **Simple Scheduling**: Specify `scheduledAt` when creating a deployment; it is created with status `SCHEDULED`
- **Automatic Start**: A background job runs every minute and starts deployments whose `scheduled_at <= now()` (up to 10 per run, each claimed atomically)
- **Approval First**: A deployment with `requires_approval` (high risk, or targets outside the policy set scope, re-checked when the run starts) is only started once it has been approved
- **Lateness and creator checks**: a run more than `SEGMENTRA_SCHEDULE_MAX_LATENESS_MINUTES` (default 60, `0` = no limit) after its `scheduled_at`, or whose creator is inactive or deleted, fails with an audit event and a `DEPLOYMENT_FAILED` notification
- **Manual Start Still Possible**: `POST /deployments/:id/start` starts a scheduled deployment early
- **No Calendar Logic**: Simple "tonight at 02:00" style scheduling, no recurrence

#### Usage

- **UI**: Use datetime picker in deployment creation form
- **API**: Include `scheduledAt: "2026-01-10T02:00:00Z"` in deployment creation payload
- **Format**: ISO 8601 datetime string with a timezone offset (`Z` or `+02:00`); a time more than 60 s in the past is refused (`400 scheduled_at_in_past`)
- **Starting**: Automatic at the scheduled time; or call `POST /deployments/:id/start` earlier

#### Implementation

- **Database**: `deployments.scheduled_at` field (added in migration 007)
- **Background Job**: Runs every minute in `apps/api/src/index.ts`
- **Processing**: `processScheduledDeployments()` in `apps/api/src/routes/deployments.ts` claims each due deployment and runs it (primary instance only); a start error marks the deployment `FAILED`. Scheduler runs are audited as `DEPLOYMENT_STARTED` with a system actor

#### Example

```json
{
  "policyVersionId": "...",
  "mode": "FULL",
  "targetQuery": { "hosts": ["..."] },
  "scheduledAt": "2026-01-10T02:00:00Z"
}
```

### Host Policy Visualization

Segmentra provides a visual diagram showing all firewall policies applied to a specific host, making it easy to understand network connectivity at a glance.

#### Features

- **Interactive SVG Diagram**: Host displayed in center with sources arranged in a circle
- **Color-Coded Connections**: 
  - Green arrows for ALLOW connections
  - Red arrows for DENY connections (when enabled)
- **Connection Details**: 
  - Port numbers displayed on arrows
  - Protocol badges (T=TCP, U=UDP, I=ICMP)
  - Source type icons (🌐 CIDR, 🏷️ TAG, 🔌 VLAN, 🖥️ HOST)
- **Direction Filtering**: Toggle between IN, OUT, or BOTH directions
- **Denied Connections Toggle**: Show or hide denied connections
- **Source Resolution**: Automatically resolves TAG/VLAN/HOST sources to display names

#### Usage

- **Access**: Click "View Visualization" button in Inventory → Hosts table
- **Modal Dialog**: Opens full-screen modal with interactive diagram
- **Controls**: 
  - Direction dropdown: Filter by IN/OUT/BOTH
  - Checkbox: Show/hide denied connections
  - Close button: Return to inventory

#### Visual Layout

The diagram uses a circular layout algorithm:
- Host icon (🖥️) positioned at center
- Sources arranged in a circle around the host
- Radius automatically adjusts based on number of sources
- Arrows connect sources to host, showing connection direction
- Port numbers and protocol badges displayed along arrows

#### Implementation

- **Component**: `apps/web/src/components/HostPolicyVisualization.tsx`
- **Data Source**: Uses existing `GET /api/troubleshoot/hosts/:hostId/policies` endpoint
- **Source Resolution**: Fetches tags, VLANs, and hosts for name resolution
- **Rendering**: Pure SVG using React SVG elements (no external dependencies)
- **Layout Algorithm**: Trigonometric calculations for circular positioning

#### Example Visual Structure

```
        [🌐 Network Icon]
        "192.168.1.0/24"
            ↓ (green, port 22)
    [🖥️ Host Name] ← (red, port 80) [🏷️ Tag Icon "web-servers"]
            ↑ (green, port 443)
        [🔌 VLAN Icon]
        "VLAN-10"
```

#### Benefits

- **Quick Understanding**: See all connections to/from a host at a glance
- **Visual Debugging**: Identify connectivity issues visually
- **Policy Review**: Understand what policies are actually applied
- **Documentation**: Visual representation of network security posture

### Auto-Tagging Rule Engine

The auto-tagging engine automatically assigns tags to hosts based on configurable criteria, replacing manual-only tag management.

#### How It Works

1. **Define Rules**: Create tag rules with conditions (hostname matches regex, IP in CIDR range, VLAN membership, OS family, etc.)
2. **Evaluation**: Rules evaluate against all hosts, supporting AND/OR logic across conditions
3. **Auto-Assignment**: Matching hosts automatically receive the target tag with `source='rule'`
4. **Source Tracking**: Tags track their origin (manual, rule, or integration) — rule engine never overwrites manual tags
5. **Background Job**: Rules auto-evaluate every 5 minutes; on-demand evaluation also available

#### Supported Criteria

| Field | Operators |
|-------|----------|
| hostname | equals, not_equals, matches (regex), contains |
| mgmt_ip | equals, in_cidr |
| vlan_id, vlan_tag | equals, not_equals |
| os_family, environment | equals, not_equals, matches, contains |
| firewall_backend | equals, not_equals |
| tag | has_tag |

### Policy Templates

Called **Rule Set Templates** in the UI: named lists of rules that accelerate policy creation.

- **Add from templates** (`POST /policy-versions/:versionId/rules/from-templates`, `routes/policies/policy-rules.ts`): copies the rules of 1–20 templates to the end of a DRAFT/REJECTED version under the version lock. `templateRulesToAppend` leaves out a rule the version (or an earlier template of the request) already has, compared by `ruleContentKey` (direction, action, protocol, ports, source, destination for FORWARD, project flag, interface scope, log mode; not position or comment); a rule whose tag, VLAN, host or IoT asset no longer exists is skipped and reported. `templateEditors` are recorded as editors of the version. Audit `POLICY_RULES_FROM_TEMPLATE`.

- **Template Rules**: Mirror policy_rules schema exactly — same fields, same validation
- **Instantiation**: Creates real policy_set + policy_version + policy_rules in DRAFT status
- **Auto-Apply**: When enabled, creates a DRAFT policy set (once per template and tag) when hosts gain the template's target tag, whether by manual tagging, CSV import, tag rules or discovery. The version is attributed to the user whose change triggered it; a system trigger (tag rules, discovery) stores `created_by` NULL and a system audit actor. A taken name gets a free suffix (" (2)")
- **Editors**: the template's author and last editor (`policy_templates.updated_by`) are recorded as editors of the instantiated version, so they cannot approve it
- **Order**: tied template order indexes are renumbered on instantiation; template rule changes are audited (`TEMPLATE_RULE_CREATE`, `TEMPLATE_RULE_UPDATE`, `TEMPLATE_RULE_DELETE`)
- **Compiler Unchanged**: Templates produce standard policy objects, so the compiler needs zero changes

### Visual Topology Design

A network topology canvas for designing policies visually.

- **Nodes**: Represent tags, VLANs, or CIDR groups
- **Edges**: Represent allowed or denied flows (protocol, ports, direction)
- **Auto-Discovery**: Builds initial topology from existing inventory (tags with hosts, VLANs with hosts) and deployed policies
- **Policy Generation**: turns the view into one `HOST_LIST` policy set with a DRAFT version; the managed hosts behind the flow endpoints are attached to the set (CIDR endpoints are external and never attached). Generated rules go through the normal rule validation, comments are sanitised and ports normalised; the generating user is recorded as editor. All rules live in one policy set, so every attached host receives every rule

### Policy Auto-Recommendations

After a firewall audit/learning session completes, the recommendation engine analyzes traffic flows and suggests policy rules.

#### Pipeline

1. **Input**: `CommunicationFlow[]` from the audit session's parsed log data
2. **IP Resolution**: Look up each IP → host → tags/VLAN; prefer TAG-based rules over raw CIDRs
3. **Flow Grouping**: Consolidate flows by destination port; merge sources sharing the same tag
4. **Confidence Scoring**: Based on flow frequency, known service ports (80/443/22/53/3306/5432), and whether both endpoints are in inventory
5. **Deduplication**: Skip rules that already exist in deployed policies for the host
6. **Output**: Ranked list of recommended ALLOW rules with confidence scores

#### Workflow

- Generate recommendations from a completed audit session
- Review each recommendation (accept/reject)
- Apply accepted recommendations → creates DRAFT policy version through normal approval workflow

### Integrations Framework

Adapter-based integration system for external security tools.

| Type | Purpose |
|------|---------|
| SIEM | Forward audit events via syslog; **Test** sends a real syslog message. The destination host is checked like webhook destinations (on save and at send time) |
| SOAR | Configuration only (placeholder) |
| Vulnerability DB | Configuration only (placeholder); `host_vulnerabilities` is not populated by a real scanner sync |
| Threat Intelligence | AbuseIPDB: **Sync** fetches the blocklist into `threat_intel_entries` with confidence and expiry (`confidenceMinimum` 25–100, `maxResults` 1–10000, `expiryDays` 1–365, checked on save and on sync) |

- **Implemented today**: only the AbuseIPDB threat-intel sync and SIEM syslog forwarding do real work; other types/providers store configuration and return placeholder results on sync
- **SIEM scope**: every `audit_events` row is forwarded at least once, however it was inserted. An `AFTER INSERT` trigger (migration 031) runs `pg_notify('segmentra_audit', id)`; `services/siem-audit-listener.ts` (run by the primary instance) LISTENs on a dedicated connection (reconnects with backoff), claims the row via `audit_events.siem_claimed_at`, sends it through `services/siem-forwarder.ts` and sets `siem_forwarded_at` only after at least one collector accepted it; a failed send releases the claim. A sweep forwards unsent events of the last 60 minutes at startup, after reconnects and every minute, and takes over claims older than 120 s. A crash between send and bookkeeping can therefore cause a duplicate, which receivers can drop by the `eventId` SD parameter. The RFC 5424 TIMESTAMP is the event's `audit_events.timestamp`; `eventId` and `sourceIp` follow the first four SD parameters; control characters in SD values and MSG are written as `#ooo` (octal), and long values carry a `...(truncated)` marker. Do not call `forwardAuditToSiem` for audit events yourself
- **Secrets**: API keys and tokens live in the integration's `config` and are masked in API responses
- **Event Trail**: sync/test operations are logged in `integration_events`

### On-Device Policy Testing

Structured pre-enforcement testing that validates a policy against real traffic before enforcement.

#### How It Works (vs. Firewall Learning)

| | Firewall Learning | Policy Testing |
|---|---|---|
| **Purpose** | Discover unknown traffic | Validate known policy |
| **Input** | No policy (observe everything) | Specific policy version |
| **Output** | Communication flows | Gap analysis report |
| **Result** | "What traffic exists?" | "Does my policy cover all traffic?" |

#### Analysis Categories

- **Matched Flows** (green): Traffic that matches an ALLOW rule — expected behavior
- **Unexpected Blocks** (red): Traffic that matches a DENY rule — would break active connections
- **Unmatched Flows** (yellow): Traffic with no matching rule — default-deny would block it
- **Coverage %**: Percentage of observed flows covered by ALLOW rules

#### Technical Reuse

- Compiler: `compileHostPolicy()` with `logOnlyMode: true`
- Executor: `deployLogOnlyPolicy()`, `restoreAuditSession()`, `retrieveAuditLogs()`, `cleanupAuditSessionArtifacts()` from audit-ssh.ts
- Log Parser: `aggregateFirewallLogFile()` (stream parse into flows plus a bounded sample, same caps as learning sessions)
- Background Job: Expired test sessions auto-stopped every 1 minute

### Docker Swarm and Docker-published ports

Swarm nodes are managed as ordinary hosts over SSH; there is no Docker API integration. Host columns `swarm_cluster`, `swarm_role`, `swarm_addr`, `swarm_encrypted_overlay` and `docker_published_ports` (migration 036) feed the compiler through `apps/api/src/services/swarm.ts` (`getDockerCompileInput`), which every `compileHostPolicy` call site spreads into its input: the peers are the other enabled hosts with the same swarm name, addressed by `swarm_addr` or the management IP.

- The compiler puts the Swarm cluster ports (2377/tcp on managers, 7946/tcp+udp, 4789/udp, optionally ESP) into the baseline of the input chain (`SEGMENTRA-IN`, or the nftables `input` chain), ahead of the policy rules.
- With `docker_published_ports` the forward chain (`SEGMENTRA-FWD`, or the nftables `forward` chain) gets the inbound rules again, matched on `conntrack --ctstate DNAT --ctorigdstport` (nft: `ct status dnat`, `ct original proto-dst`), then an exemption for Docker's own bridges and a default verdict. All of these only match packets leaving through a Docker bridge (`docker0`, `docker_gwbridge`, `br-*`; nft: a `published_ports` chain jumped to per bridge), so other DNAT traffic on the host (gateway port forwards, libvirt) is left to the FORWARD rules. Docker publishes ports with NAT, so that traffic is forwarded and never reaches `INPUT`.
- The iptables script keeps a second jump `DOCKER-USER -> SEGMENTRA-FWD` (only when the fragment carries `segmentra:published_default`), because Docker re-inserts its own `DOCKER-USER` / `DOCKER-INGRESS` jumps at the top of `FORWARD` whenever a service publishes a port. Apply, remove, backup/restore and persistence (the saved file declares `DOCKER-USER`, since `iptables-restore` runs before Docker adopts it) manage that jump, and drift detection reports a missing jump as "not present".
- firewalld hosts reject both settings and UFW hosts reject published-port enforcement at compile time.

See [docker-swarm.md](docker-swarm.md) for settings, limitations and what is not tested, and `tests/swarm-lab/` for the Docker Desktop lab.

### Kubernetes Microsegmentation

Kubernetes NetworkPolicy management through the K8s API (`apps/api/src/services/k8s-client.ts`, a small HTTPS client without extra dependencies).

Current state (see also [kubernetes.md](kubernetes.md)):

- **Clusters**: cluster records (API server URL, auth type, CNI, namespace) with credentials stored encrypted in `secret_store` (types `K8S_CREDENTIALS`, `TLS_CA_CERT`, AES-256-GCM like SSH/LDAP secrets; never returned by the API). A kubeconfig is parsed in memory per call; file paths, exec plugins and auth providers are refused. API server addresses in the link-local/cloud-metadata ranges are blocked. **Test connection** checks the credentials; workload **Sync** (discovery) is not implemented (`501`). Workloads are registered by hand
- **Tag mapping**: workloads (namespace, kind, name, pod labels) are registered with `POST /k8s/clusters/:id/workloads` and mapped to Segmentra tags (`POST /k8s/workloads/:id/map-tag`). A TAG rule source yields `ipBlock` peers for the tag's hosts plus `namespaceSelector` + `podSelector` peers for its workloads
- **Generate NetworkPolicy**: `POST /k8s/clusters/:id/deploy-policy` translates an `APPROVED`/`DEPLOYED` policy version into an **Ingress-only** NetworkPolicy manifest (`ipBlock` sources, ports); OUT, FORWARD, ICMP and other rules that cannot be expressed are skipped with warnings; an inbound DENY before an overlapping ALLOW is applied as `ipBlock.except` or refused with `422 deny_not_expressible` (never widened), and an empty result needs `allowDenyAll: true`. The manifest (labelled `app.kubernetes.io/managed-by: segmentra`) is stored in `k8s_network_policies` with its warnings. `POST /k8s/clusters/:id/network-policies/:npId/apply` (server-side apply, optional dry run), `/check` (drift: `IN_SYNC` / `DRIFTED` / `MISSING`) and `/remove` act on the cluster; rows move through `GENERATED`, `APPLIED`, `FAILED`, `REMOVED` and `SUPERSEDED` (older rows of the same name once a newer one is applied). Apply and remove refuse to touch a same-named policy that lacks the managed-by label
- **Concurrency and recovery**: apply and remove of one cluster/namespace/name are serialised with an advisory lock; delete sends UID and resourceVersion preconditions. An apply whose response was lost is reconciled by reading the live object back. Remove works on the `APPLIED` record, or on a `FAILED` record whose live object's `segmentra.io/record-id` annotation names it
- **kubeconfig clusters**: the stored server URL and TLS mode follow the kubeconfig; a kubeconfig with `insecure-skip-tls-verify` is shown as not verified (`effective_tls_skip_verify`), and a mismatch found on use is corrected and audited (`K8S_CLUSTER_CONNECTION_SYNC`)

### OT/IoT Microsegmentation

Passive traffic discovery and upstream enforcement for devices that cannot run agents.

#### Architecture

```
┌─────────────────┐     NetFlow/sFlow     ┌──────────────────┐
│ Network Switches │ ──────────────────► │ Flow Collectors  │
│ (SPAN/Mirror)    │                      │ (Segmentra)      │
└─────────────────┘                      └────────┬─────────┘
                                                   │ Observed Flows
                                                   ▼
                                         ┌──────────────────┐
                                         │ IoT Asset        │
                                         │ Inventory        │
                                         │ + Fingerprinting │
                                         └────────┬─────────┘
                                                   │ Policy Rules
                                                   ▼
┌─────────────────┐     SSH (ACLs)       ┌──────────────────┐
│ IoT/OT Devices  │ ◄────────────────── │ Enforcement      │
│ (PLC, HMI, etc) │  (via switch/gw)    │ Points           │
└─────────────────┘                      └──────────────────┘
```

- **Separate from Hosts**: `iot_assets` table is distinct from `hosts` — fundamentally different devices
- **Zone Model**: Text field for Purdue levels, flexible for non-standard OT network layouts
- **Gateway enforcement (implemented)**: a Linux host in inventory (typically tagged `iot-gateway`) is assigned as the gateway of one or more assets (`iot_asset_gateways`). Policies for the gateway can contain `FORWARD` rules with an explicit destination (`destination_type` `CIDR|TAG|VLAN|HOST|IOT_ASSET`). On the gateway, forwarded traffic **to a protected asset** is dropped unless a `FORWARD` rule allows it; other routed traffic passes unchanged. See [Generated firewall rules](#generated-firewall-rules) and [iot.md](iot.md)
- **Flow collectors / enforcement points**: records and ACL texts can be stored; Segmentra does not run a NetFlow/sFlow listener or push ACLs to switches
- **Baseline**: Snapshot current traffic as "allowed" for anomaly detection

### Policy Expiry

Optional time-limited deployments that automatically expire after a specified date.

#### How It Works

1. When creating a deployment, optionally set **Expires At** and **On Expiry** action (`expiresAt`, `expiryAction`)
2. A background job (`services/deployment-expiry.ts`, primary instance only) runs every minute; each expired deployment is claimed atomically (`expired = false → true`, `expiry_started_at` and a heartbeat set) so it is processed once
3. The chosen action runs as "system" (no actor in the audit log). When it finishes, the deployment's status becomes `EXPIRED`, the result is stored in `deployments.expiry_outcome` (per host in `deployment_hosts.expiry_*`), and the audit event and the `POLICY_EXPIRED` notification are written, in that order
4. An action interrupted by an API restart is resumed at startup (`recoverInterruptedExpiries`), and a claim whose lease ran out is resumed by a later tick. `REMOVE` skips hosts already `REMOVED` or `SKIPPED`; `REVERT` reuses a revert deployment it already created
5. A 24-hour warning notification (`POLICY_EXPIRING_SOON`) is sent before expiry (once per deployment, claimed through `deployments.expiring_soon_notified_at`)

#### Expiry Actions

| Action | Behavior |
|--------|----------|
| **Notify Only** (`NOTIFY_ONLY`) | Notification only; the rules stay active on the hosts. |
| **Remove** (`REMOVE`) | Over SSH, removes Segmentra's `table inet segmentra` or `SEGMENTRA-*` chains (and jumps) from every host that still runs this deployment's policy; other tools' rules are untouched. Hosts are then unmanaged (drift status `unknown`). |
| **Revert** (`REVERT`) | Creates and starts a new system deployment (`revert_of_deployment_id`) of the version that was applied on the hosts before the expiring one (the latest host row `SUCCEEDED` and not removed by an expiry, whatever the status of its deployment, e.g. `EXPIRED` or `CANCELLED`), to the hosts that ran it. No new approval is needed, but that version must still be `APPROVED` or `DEPLOYED`. |

Failed REMOVE/REVERT actions are recorded and notified but not retried automatically; an expired deployment cannot be retried with `retry-failed`.

#### Use Cases

- Temporary vendor access (30-day window)
- Maintenance window policies (remove restrictive rules after maintenance)
- Compliance-driven reviews (force policy expiry to ensure periodic review)

### Notification System

Multi-channel alerting for security events and operational changes.

#### Supported Channels

| Channel Type | Configuration | Example |
|-------------|---------------|---------|
| **Slack** | `{ "webhookUrl": "https://hooks.slack.com/services/..." }` | Posts formatted messages with color-coded severity |
| **Webhook** | `{ "url": "https://...", "authHeader": "Bearer ..." }` | POSTs JSON payload to any HTTP endpoint |
| **Email** | `{ "to": "admin@company.com" }` (or a list) | Plain-text mail through the SMTP server of `SEGMENTRA_SMTP_URL` / `SEGMENTRA_SMTP_FROM` (`services/email.ts`); STARTTLS is required for `smtp://` unless `SEGMENTRA_SMTP_ALLOW_PLAINTEXT=true`. Without SMTP configured, sends are logged as `FAILED` with that reason |

#### Event Types

| Event | Triggered When |
|-------|---------------|
| `POLICY_SUBMITTED` | Policy version submitted for approval |
| `POLICY_APPROVED` | Policy version approved |
| `POLICY_REJECTED` | Policy version rejected |
| `DEPLOYMENT_STARTED` | Deployment execution begins |
| `DEPLOYMENT_COMPLETED` | Deployment finishes successfully |
| `DEPLOYMENT_FAILED` | Deployment fails |
| `COMPLIANCE_DRIFT` | Host firewall rules don't match deployed policy |
| `POLICY_EXPIRING_SOON` | Deployment within 24 hours of expiry |
| `POLICY_EXPIRED` | Deployment has expired |
| `EXCESSIVE_RULES_DETECTED` | Security audit found critical/high findings |
| `AUDIT_RESTORE_FAILED` | A Firewall Learning session or policy test could not restore the host's rules (`body.kind`: `learning` or `policy_test`; sent at the 3rd failed attempt and every 10th after) |
| `FIREWALL_SESSION_STARTED` | A Firewall Learning session or policy test put hosts into log-only mode (with the host count) |

`COMPLIANCE_DRIFT` is sent by the scheduled drift detection (one per run, for hosts that became drifted; on-demand checks do not notify), and `POLICY_OUT_OF_DATE` by the out-of-date policy check (one per run, for hosts that became outdated).

#### Design

- **Fire-and-forget**: Notification failures never block core operations (logged but not thrown)
- **Delivery**: the channels of one event are sent in parallel, each with a 25 s deadline and one retry after 2 s for timeouts, network errors, HTTP 429 and 5xx
- **Outbound URL checks**: webhook/Slack URLs that resolve to loopback, link-local or cloud metadata addresses are refused unless `SEGMENTRA_ALLOW_PRIVATE_WEBHOOKS=true`
- **Deduplication**: Expiry warnings are sent once per deployment
- **Full log**: Every notification attempt is recorded in `notification_log` with status tracking; `notification_log`, `integration_events` and `security_audit_results` (except the newest scan) older than `SEGMENTRA_OPERATIONAL_LOG_RETENTION_DAYS` (default 180) are deleted by a daily job
- **Rule filters**: `notification_rules.filter` is applied: a JSON object whose keys name fields of the event body (dotted paths reach nested objects); every key must match, an array value matches any element, a missing field never matches. An empty filter matches every event of the rule's type

### Security Posture Audit

On-demand scanning of all deployed policies for excessive permissions and compliance risks.

#### What It Checks

| Category | Severity | What It Detects |
|----------|----------|----------------|
| Wide Open Sensitive Port | Critical | SSH, RDP, database ports open to 0.0.0.0/0 |
| Wide Open All Ports | Critical | All ports open to any source |
| Very Broad Source CIDR | High | Source ranges /0 to /8 (millions of IPs) |
| Any Protocol / Any Port | High | protocol=any with no port restriction |
| ALL_INTERFACES + Broad Source | High | Every interface exposed with wide-open rules |
| Duplicate Rules | Low | Same rule in multiple policy sets |
| Unmanaged Hosts | Medium | Enabled hosts with no successful deployment |
| Stale Policies | Medium | Deployments older than 90 days without update |

#### Auto-Notification

Scans run on demand (`POST /security-audit/scan`, `operator`/`admin`; `GET /security-audit/scan` only returns the latest result); each result is stored in `security_audit_results` and the latest one is shown to all roles. When the scan finds critical or high severity findings, it sends an `EXCESSIVE_RULES_DETECTED` notification to all subscribed channels.

### Role-Based Access Control (RBAC)

Segmentra enforces role-based access control at both the API level (backend) and the UI level (frontend).

#### Roles

| Role | Description |
|------|-------------|
| **viewer** | Read-only access to inventory, policies, deployments, troubleshooting lookups, IoT, Kubernetes, security audit results and the audit log. Cannot create, modify or deploy anything. |
| **operator** | Operational access: manage inventory, tags, tag rules and policies, run deployments, run discovery profiles, troubleshooting tools, Firewall Learning, policy tests, compliance/readiness checks, and manage IoT assets. |
| **approver** | Read access plus approve/reject policy versions and deployments that need approval, render per-host rulesets, and run policy tests (Policy Impact Analysis). Cannot create policies, manage inventory or run deployments. A policy test replaces a host's enforced Segmentra rules with log-only rules for its duration (up to 1440 minutes), and can use a version that is not yet approved, so the approver role is not read-only on hosts. |
| **admin** | Everything, including users, LDAP, SSH credentials and host credential assignment, discovery profiles, integrations, notifications, Kubernetes clusters, flow collectors, enforcement points and system settings. Admin-only inventory fields: management IP, Swarm cluster/role/address, the management VLAN, subnets of VLANs scanned by discovery, and tags/VLANs an SSH credential is scoped to. |

Users can hold several roles; permissions add up.

#### Permission Matrix

The API (`requireRole` calls) is authoritative; the UI hides what a role cannot use.

| Action | Viewer | Operator | Approver | Admin |
|--------|--------|----------|----------|-------|
| **View** dashboard, inventory, policies, deployments, templates | Yes | Yes | Yes | Yes |
| **View** troubleshoot lookups, IoT, K8s, topology (API), discovery profiles/runs | Yes | Yes | Yes | Yes |
| **View** security audit results and the audit log | Yes | Yes | Yes | Yes |
| **View** flow collectors | Yes | Yes | Yes | Yes |
| **View** pending approvals (Approvals page) | - | - | Yes | Yes |
| **Create/edit** hosts, tags, VLANs, interfaces, tag rules | - | Yes | - | Yes |
| **Assign** an SSH credential to a host (`sshCredentialId`) | - | - | - | Yes |
| **Create/edit** discovery profiles | - | - | - | Yes |
| **Run** discovery profiles | - | Yes | - | Yes |
| **Create/edit** policy sets, versions, rules, templates, topology views | - | Yes | - | Yes |
| **Submit** policy versions for approval | - | Yes | - | Yes |
| **Approve/reject** policy versions (not your own, unless self-approval is turned on) | - | - | Yes | Yes |
| **Render** per-host ruleset preview | - | Yes | Yes | Yes |
| **Create/start/pause/resume/stop/retry** deployments | - | Yes | - | Yes |
| **Approve** deployments that need approval (high risk, or targets outside the policy set scope; not your own, unless self-approval is turned on) | - | - | Yes | Yes |
| **Check** compliance (drift) and host readiness | - | Yes | - | Yes |
| **Run** Firewall Learning and communication simulation | - | Yes | - | Yes |
| **Run** policy tests (Policy Impact Analysis) | - | Yes | Yes | Yes |
| **Generate/apply** policy recommendations | - | Yes | - | Yes |
| **Manage** IoT assets and gateway assignments | - | Yes | - | Yes |
| **Sync** K8s clusters, map workloads, generate/apply/check/remove NetworkPolicy | - | Yes | - | Yes |
| **Record** ACLs on enforcement points | - | Yes | - | Yes |
| **Run** security audit scans | - | Yes | - | Yes |
| **Manage** K8s clusters, flow collectors, enforcement points | - | - | - | Yes |
| **Manage** users (create, edit, delete, reset password) | - | - | - | Yes |
| **Configure** LDAP/AD settings and AD group mapping | - | - | - | Yes |
| **Manage** SSH credentials | - | - | - | Yes |
| **Manage** integrations (SIEM, SOAR, etc.) | - | - | - | Yes |
| **Configure** notifications | - | - | - | Yes |
| **Configure** deployment executor, management VLAN | - | - | - | Yes |

#### Enforcement

- **API Level**: Routes use `requireAuth` (JWT validation) and `requireRole(...)` (on the route or the whole router). Unauthorized requests return 401 (no or invalid token) or 403 (insufficient role). Exceptions: `/health`, `/auth/login`, `/auth/logout` and `/admin/bootstrap` need no token; `/dashboard/stats` and `/auth/me` need only a valid token.
- **UI Level**: The sidebar navigation hides links the user cannot access. Route-level `RequireRole` components block direct URL access and show an "Access Denied" message.
- **Authentication**: JWT tokens (HS256; 12 h for local users, `SEGMENTRA_LDAP_TOKEN_TTL_MINUTES` for directory users, default 60 minutes) are stored in browser localStorage (`segmentra_token`) and sent as `Authorization: Bearer <token>`. They contain `sub` (username) and `roles`, but `requireAuth` re-reads the user's roles and `is_active` from the database on every request: role changes apply immediately and a deactivated user is rejected while deactivated. Tokens carry the user's `token_version`; logout, a password change and an admin password reset bump it, which revokes all of the user's existing tokens (change-password returns a fresh token for the current session). Directory group membership and account state are only checked at login, so a user removed in the directory keeps access until the token expires: deactivate leavers in Segmentra too.
- **Separation of Duties**: Nobody (admins included) can approve a policy version they created, edited or submitted, or a deployment they created that needs approval. An admin can lift this for small teams with the `allow_self_approval` setting (Admin → Approvals, off by default; the approver or admin role is still needed and each self-approval is marked `selfApproved` in the audit log). Admins are outside this control in practice: an admin can create a second account with the approver role, or reset another approver's password, and approve with it (both leave `USER_CREATE` / `USER_PASSWORD_RESET` audit events). Operators can start Firewall Learning (log-only rules for up to 1440 minutes) and remove a previous backend's rules without approval.

#### Local Users vs LDAP Users

| Feature | Local Users | LDAP Users |
|---------|------------|------------|
| **Created by** | Admin via Admin page | Automatically on first LDAP login |
| **Password stored** | bcrypt hash in `users.password_hash` | Not stored — authenticated against AD |
| **Roles assigned** | Manually by admin | Via AD group → role mappings |
| **Password reset** | Admin resets via UI | User resets in Active Directory |
| **Displayed as** | "Local" in user list | "LDAP" in user list |

---

## Firewall Backend Configuration

Segmentra supports multiple firewall backends to accommodate different Linux distributions and system configurations. Each host can be configured with a specific firewall backend, and the system automatically handles mixed environments during deployments.

### Firewall Backend Options

- **`auto`**: Detected over privileged SSH during the deployment's checking phase (same check as **Check Readiness**); active firewalld/UFW take precedence over installed nftables/iptables. The result is stored on the host. Detection failure fails the host's deployment; two active managers are an error. Hosts without a backend value are treated as `auto`.
- **`nftables`**: Uses nftables directly, with a dedicated Segmentra table.
- **`iptables`**: Uses iptables (legacy Linux firewall). Required for older systems that don't support nftables.
- **`firewalld`**: Uses permanent native policies and ordered rich rules, requiring the native policy API and nftables backend. Supports all-interface rules; unsupported interface scopes and learning mode fail before changing rules.
- **`ufw`**: Uses marked blocks in UFW's IPv4/IPv6 before-rules framework. Requires active UFW with IPv6 enabled; learning mode is rejected.

See [native firewall managers](firewall-managers.md) for permanent storage, boot-service verification, rollback/removal, drift handling, native verdict semantics, and test scope.

### How Mixed Backend Deployments Work

When deploying policies to multiple hosts with different firewall backends (e.g., 200 hosts where 10 use `iptables` and 190 use `nftables`), Segmentra handles this automatically:

1. **Individual Policy Compilation**: Each host's policy is compiled separately based on its configured `firewall_backend` field:
   - Hosts with `nftables` (or `auto` detected as nftables) → `.nft` file
   - Hosts with `iptables` → `.iptables` file (IPv4) plus `.ip6tables` (IPv6) when needed
   - Hosts with `firewalld` → `.firewalld.json` manifest containing permanent native policy XML
   - Hosts with `ufw` → `.ufw.json` manifest containing both family before-rule fragments

2. **Separate Policy Files**: Each host receives its own policy file with the appropriate format:
   - `hostname.nft` for nftables hosts
   - `hostname.iptables` for iptables hosts
   - `hostname.firewalld.json` / `hostname.ufw.json` for native-manager hosts

3. **Unified Deployment**: All hosts are included in a single deployment operation:
   - The Ansible inventory includes all hosts regardless of backend
   - Each host's inventory entry points to its specific policy file format
   - The playbook applies each host's file with the matching tool (`nft -f`, or `iptables-restore --noflush` / `ip6tables-restore --noflush`); the SSH Direct executor does the same per host
   - Native managers use the one-shot Python helper; Ansible delegates to `apply-manager.yml`, while SSH Direct uploads and executes the same native artifact

4. **Independent Status Tracking**: Each host's deployment status is tracked independently, so you can see which hosts succeeded or failed regardless of their firewall backend.

### Example: Mixed Environment Deployment

```
Deployment: Policy Set "Web Servers" v2
Target: 200 hosts (mixed backends)

Bundle Contents:
├── host_rules/
│   ├── web-01.nft          (nftables host)
│   ├── web-02.nft          (nftables host)
│   ├── web-03.iptables     (iptables host)
│   ├── web-04.nft          (nftables host)
│   └── ... (197 more files)

Ansible Inventory:
[all]
web-01 ansible_host=... segmentra_policy_file=/bundles/xxx/host_rules/web-01.nft
web-02 ansible_host=... segmentra_policy_file=/bundles/xxx/host_rules/web-02.nft
web-03 ansible_host=... segmentra_policy_file=/bundles/xxx/host_rules/web-03.iptables
web-04 ansible_host=... segmentra_policy_file=/bundles/xxx/host_rules/web-04.nft
...
```

**Result**: All 200 hosts receive the correct firewall rules for their backend type in a single deployment operation, with no conflicts or manual intervention required.

### Best Practices

- **Use `auto` for most hosts**: the backend is detected on the first deployment (or readiness check) and stored.
- **Set `iptables` explicitly**: Only when you know a host requires iptables (older systems, compatibility requirements).
- **Set `nftables` explicitly**: When you want to ensure nftables is used even if the system might support both.
- **Use native `firewalld`/`ufw` on manager-controlled hosts**: preserve native boot persistence instead of adding a conflicting raw boot service. Remove any old raw Segmentra policy before switching.

### Generated Firewall Rules

Segmentra only manages its own objects, so rules of Docker, Kubernetes, fail2ban or admins are left alone:

- **nftables**: one table, `table inet segmentra` (IPv4 + IPv6). Each apply deletes and recreates only that table. Chains: `input` (policy `drop`; loopback, established/related, the management SSH baseline and the policy rules accept), `output` (policy `accept`; loopback and established/related are accepted first, so OUT rules filter only new connections) and, only when the host has `FORWARD` rules or protected devices, `forward` (policy `accept`, traffic to protected devices is dropped unless a rule allows it). A drop in Segmentra's table is final; an accept does not override drops in other tables.
- **iptables**: an `iptables-restore --noflush` fragment that replaces only the chains `SEGMENTRA-IN`, `SEGMENTRA-OUT` and (when forwarding is filtered) `SEGMENTRA-FWD`; the executor inserts jumps at the top of `INPUT`, `OUTPUT` and `FORWARD`. "Allow" in these chains is `RETURN` (back to the built-in chain, so later rules of other tools still apply); only Segmentra's final `DROP` in `SEGMENTRA-IN` (and drops to protected devices in `SEGMENTRA-FWD`) is terminal. `SEGMENTRA-OUT` and `SEGMENTRA-FWD` end with `RETURN`. Built-in chain policies are not changed. IPv6 uses a separate `ip6tables` fragment.
- **Baseline**: loopback, established/related and SSH to the host's port from the management VLAN subnet (from anywhere if no management VLAN is set) are always allowed before policy rules, and on IPv6 also DHCPv6 client replies (`fe80::/10` udp 547 → 546) and neighbour discovery. In the output chain (`SEGMENTRA-OUT` on iptables) loopback and established/related come first as well.
- **Order and stable text**: rules are ordered by `orderIndex`, then rule id; set elements, protected destinations and Swarm peers are sorted, and Docker-published-port rules use one `ct original proto-dst` rule per port or range. `$` is removed from rule comments.
- **Backups/restores** (rollback, lockout auto-revert, Firewall Learning, policy tests, `scripts/restore-previous-policy.sh`) cover only this table / these chains and jumps. Hosts last deployed by an older version that replaced the whole iptables `filter` table are restored that way once; redeploying moves them to the chain design.

### Reboot persistence

Native firewalld/UFW deployments use permanent manager configuration and require successful boot-service and live-state verification; persistence failure triggers rollback. The following distribution-specific shell-script behavior describes the raw nftables/iptables backends. See [native firewall managers](firewall-managers.md) for the native-manager paths.

Deployments load rules into the running kernel only; persistence uses the **distribution's own mechanism**, so nothing of Segmentra runs at boot. The host scripts (`segmentra-nft.sh` / `segmentra-iptables.sh`, modes `persist`, `unpersist`, `check`; shared shell in `packages/executor/src/persist-scripts.ts`) detect the distribution from `/etc/os-release` (`ID` / `ID_LIKE`) and copy Segmentra's **live** state into the boot configuration:

| | Debian / Ubuntu | RHEL family (RHEL, Rocky, Alma, CentOS Stream, Fedora) |
|---|---|---|
| nftables | `/etc/nftables.d/segmentra.nft` + one `include` line in `/etc/nftables.conf`; `systemctl enable nftables` | `/etc/nftables/segmentra.nft` + one `include` line in `/etc/sysconfig/nftables.conf`; `systemctl enable nftables` unless firewalld is active/enabled |
| iptables | Segmentra's lines merged into `/etc/iptables/rules.v4` / `rules.v6` (iptables-persistent); `systemctl enable netfilter-persistent` | merged into `/etc/sysconfig/iptables` / `ip6tables` (iptables-services); `systemctl enable iptables ip6tables` unless firewalld is active/enabled |

- The nft file is `nft -s list table inet segmentra` behind `add table inet segmentra` + `delete table inet segmentra`, so it can be loaded at boot or repeatedly. A missing `nftables.conf` is created with only a shebang and the include (no `flush ruleset`).
- The iptables merge replaces only `:SEGMENTRA-IN/OUT/FWD` declarations, `-A SEGMENTRA-*` rules and the `-A INPUT/OUTPUT/FORWARD -j SEGMENTRA-*` jumps in the `*filter` section (jumps first in their chains); every other line stays byte-identical. Docker/Kubernetes chains are never written by Segmentra.
- A boot file is validated before it is written (`nft -c -f`, `iptables-restore --test`); one that does not load is never written, and persistence then reports `not_persisted` with the warning `boot_file_invalid`. A previous Segmentra nft boot file that does not load is removed with its include line (`boot_file_removed`), so `nftables.conf` still loads at boot.
- Services are only enabled, never started/restarted. Packages are never installed and firewalld is never disabled: missing pieces are reported as warnings (`firewalld_active`, `no_nftables_service`, `iptables_persistent_missing`, `iptables_services_missing`, `unsupported_distro`).
- **When:** SSH Direct persists after the reachability check and the cancelled auto-revert (the final state); the auto-revert, the apply-failure rollback, Firewall Learning / policy-test restores and `scripts/restore-previous-policy.sh` re-sync it to the restored state; expiry REMOVE removes it. Firewall Learning persists the enforced policy at session start, and a live log-only policy is never persisted, so a reboot during a session comes back enforced. The Ansible playbook runs the same `persist` step (and re-syncs in its `rescue`); the API then records the status with a read-only `check`.
- **Reporting:** `SshExecutionResult.persistence` → `deployment_hosts.persistence_*` ("Survives reboot" column on the deployment page); readiness returns `persistence: { distro, method, available, status, warnings, notes }`; compliance returns `persistence: { status, state: in_sync|differs|missing|none|learning, method, warnings }` and notes when the boot configuration differs from compliant running rules.

### Async Deployment Execution

Deployment execution is fully asynchronous with real-time progress tracking.

#### Flow

1. **POST /deployments/:id/start** returns `202 Accepted` immediately
2. Execution runs in the background via `setTimeout(async () => {...}, 0)`
3. Progress is tracked in `deployments.progress` (JSONB column)
4. UI polls `GET /deployments/:id` and displays a progress bar

#### Phases

| Phase | Description | Progress Bar Color |
|-------|------------|-------------------|
| `queued` | Reset by retry-failed, waiting for start | - |
| `starting` | Initializing deployment | - |
| `checking` | Pre-flight SSH checks (backend auto-detection) | Amber |
| `deploying` | Pushing firewall rules to hosts | Green |
| `complete` | All hosts processed | Green (100%) |
| `failed` | Execution error | Red |

#### Progress JSON Format

```json
{
  "phase": "checking",
  "checked": 5,
  "totalToCheck": 20,
  "deployed": 0,
  "totalToDeploy": 20,
  "currentHost": "web-prod-03.acme.corp",
  "warnings": []
}
```

#### Stop/Pause Behavior

The SSH executor checks between hosts whether it should continue. **Pause** stops before the next host and leaves the remaining hosts `PENDING` (deployed on **Resume**); **Stop** marks the remaining hosts `SKIPPED`. A host that is being deployed always finishes and records its real result. With the Ansible executor the playbook run is not interrupted: on Stop only `PENDING` hosts become `SKIPPED`, and hosts the playbook is running get the result from its recap. A paused deployment whose hosts have all finished is finalized.

On SIGTERM/SIGINT the API stops accepting requests and jobs, gives running hosts `SEGMENTRA_SHUTDOWN_GRACE_MS` (default 5000) to finish without starting new ones, then records the rest (running hosts: "outcome unknown"; hosts never started: not deployed, retry), finalizes the run, removes its decrypted secrets, stops the SIEM listener and closes the database pools; it exits hard after another 20 s.

#### Canary / Progressive Rollout (SSH Direct)

Hosts are deployed one by one in hostname order:

- **CANARY**: the first `canarySize` hosts (default 1) are the canary; if one of them fails, the remaining hosts are not deployed
- **PROGRESSIVE**: hosts go in batches of `batchSize` (default 5); if a host fails, the rollout stops at the end of that batch
- **FULL**: all hosts, no gate

Hosts not deployed because of a halted rollout are `SKIPPED` with a "Rollout halted:" message and are picked up again by `retry-failed`. The Ansible executor ignores these gates.

### Login Security

#### Rate Limiting

The login endpoint (`POST /api/auth/login`) implements in-memory rate limiting. Every attempt is counted before the password check, so a concurrent burst cannot run more checks than the limit:
- **Per client IP**: 10 failed attempts per **15-minute window**. A successful login refunds its own attempt but does not clear failures recorded against other usernames from the same address. After that: `429 too_many_attempts` ("Too many failed login attempts. Please try again in 15 minutes.")
- **Per username** (case-insensitive, whether or not the account exists): after 5 failures every further attempt waits an exponentially growing backoff (30 s, 1 min, … at most 15 min); a successful login clears it. A guessed username therefore also blocks the real user for up to 15 minutes
- `429` responses carry a `Retry-After` header. Both counters are kept in memory (at most 50,000 keys each, pruned) and are lost on a restart
- The client IP is `req.ip`; behind a reverse proxy set `TRUST_PROXY` to the number of proxy hops (`1` behind the bundled nginx) or the proxies' addresses, never `true` (it trusts any `X-Forwarded-For`; a warning is logged at startup)

Logins are audited with the source IP: `LOGIN_SUCCESS`, `LOGIN_FAILED` (with a reason: `invalid_credentials`, `account_disabled`, `no_roles`, `local_collision`, `ldap_error`), `LOGIN_RATE_LIMITED`, plus `LOGOUT`, `PASSWORD_CHANGE`, `LDAP_USER_PROVISIONED` and `LDAP_ROLES_SYNCED`. Failed and rate-limited attempts are collapsed: the first event of a key is written at once, later ones within 60 s become one row with a `count`. `LOGIN_FAILED` stores the attempted username, which every role can read in the audit log. Passwords are never logged.

#### Username Enumeration Prevention

All login failure cases return the same generic error response:
```json
{ "error": "invalid_credentials", "message": "Invalid username or password" }
```

This prevents attackers from distinguishing between:
- Non-existent username
- Disabled account
- Wrong password
- No roles assigned
- LDAP not configured

#### Token Storage

JWT tokens are stored in browser `localStorage`. This is a common pattern but means any XSS vulnerability could steal tokens. For high-security deployments, consider:
- Short token expiry (12 hours for local users, set in `apps/api/src/services/jwt.ts`; directory users `SEGMENTRA_LDAP_TOKEN_TTL_MINUTES`, default 60)
- Content Security Policy (CSP) headers to mitigate XSS
- Regular security audits of frontend dependencies

---

## Troubleshooting

### Communication Simulation

`POST /troubleshoot/simulate-communication` (`operator`, `admin`; UI: **Troubleshoot**) predicts whether traffic between two IP addresses would be allowed by the policies currently enforced. It is a guidance tool, not a packet-level replay.

#### How Simulation Works

1. **Input**: `sourceIp`, `destIp` (IPv4 or IPv6), `protocol` (`tcp`, `udp`, `icmp`; default `tcp`), optional `destPort`
2. **Host resolution**: finds inventory hosts whose management IP equals the source / destination IP
3. **Enforced policy**: for each managed host, the version of its most recent successful deployment (`deployment_hosts.status = 'SUCCEEDED'`, version still `APPROVED`/`DEPLOYED`) — each deployment replaces Segmentra's whole table, so only that version counts
4. **Source host (outbound)**: `OUT`/`BOTH` rules are evaluated in `order_index` order, first match wins; default accept
5. **Destination host (inbound)**: the management SSH baseline is applied first (tcp to the host's SSH port from the management VLAN, or from anywhere if none is configured); then `IN`/`BOTH` rules, first match wins; default drop
6. **Gateway (forwarded)**: if the destination is an IoT asset assigned to a gateway host, that gateway's `FORWARD` rules are evaluated (first match wins) and traffic no rule allows is dropped. The simulator assumes the traffic is routed through the gateway
7. **Result**: blocked if any side denies, with the deciding rule, all matching rules and explanatory notes. Hosts that are not in inventory or have no deployed policy are treated as not filtering

Rule matching resolves `CIDR`, `TAG`, `VLAN` and `HOST` sources to addresses at simulation time. A rule with ports only matches when a destination port is given.

**Limitations**:
- Interface scoping is not modeled (rules are evaluated as if they applied to every interface)
- Connection state (established/related) and rules of other tools on the host are not modeled
- Only hosts whose management IP equals the given address are recognized

#### Use Cases

- **Pre-deployment Validation**: Test if a new policy would block critical communication paths
- **Connectivity Troubleshooting**: Determine why two hosts cannot communicate
- **Policy Audit**: Verify that deployed policies match intended security posture

### Compliance & Drift Detection Issues

#### Compliance Check Fails with SSH Error
**Symptom**: Compliance check returns "error" status with SSH connection failure

**Causes**:
- No SSH credential applies to the host (none assigned, none matching its host/tag/VLAN scope and no global credential)
- Host is unreachable or SSH port incorrect
- SSH key authentication failure
- Host firewall blocking SSH access

**Solutions**:
1. Check the host's **SSH credential** column in Inventory → Hosts (`effective_credential`) and the credentials in Admin → SSH Credentials
2. Test SSH manually: `ssh -i <key> user@host`
3. Check host `ssh_port` configuration matches actual port
4. Verify host is reachable: `ping <host_ip>`
5. Check host firewall isn't blocking SSH from Segmentra server

#### Compliance Shows "Unknown" Status
**Symptom**: Host shows "Unknown" compliance status

**Causes**:
- Host has never had a successful deployment
- The last successful deployment was made by an older version (baseline without the `v2:` prefix, or no `applied_live_hash`)
- The policy was removed by an expiry `REMOVE` action

**Solutions**:
1. Deploy (or redeploy) a policy to the host successfully
2. Check deployment history for the host

#### Compliance Shows "Drifted" Status
**Symptom**: Host shows "Drifted" status (hash mismatch)

**Causes**:
- Manual changes to `table inet segmentra` or the `SEGMENTRA-*` chains (or their jumps) on the host
- Segmentra's table/chain or jump was deleted (e.g. `nft flush ruleset`, firewall service restart)
- Policy was rolled back manually (e.g. `scripts/restore-previous-policy.sh`)

Rules other tools add outside Segmentra's table/chains do not cause drift, with one exception on iptables: an ACCEPT ahead of Segmentra's jump in `INPUT` or `FORWARD` makes the status `drifted` with `reason: 'bypass_possible'`, because it can let traffic past the policy. Review the listed rules and remove them or move them below Segmentra's jump.

**Solutions**:
1. Review current rules on host: `sudo nft list table inet segmentra` or `sudo iptables-save | grep SEGMENTRA`
2. Compare to expected policy: Use policy render endpoint
3. Redeploy the policy to restore compliance
4. Investigate what caused the drift (manual changes, other tools, etc.)

### Host Readiness Issues

#### Readiness Check Fails: sudo errors
**Symptom**: Readiness check shows `sudoAccess: false`; `sudoError` and the error text say why. The same messages appear on failed deployments ("sudo failed: …").

| `sudoError` | Error text (abridged) | Fix |
|---|---|---|
| `password_required` | sudo on this host requires a password for "user", but the SSH credential is set to "sudo without password" | Set the credential's *Privilege escalation* to *sudo with the login password* / *sudo with a separate password*, or give the account `NOPASSWD: ALL` |
| `wrong_password` | sudo rejected the configured sudo password (incorrect password) | Update the credential's sudo password (or the login password for *sudo with the login password*) |
| `tty_required` | sudo on this host requires a terminal (sudoers "Defaults requiretty") | Add `Defaults:<user> !requiretty` to a file in `/etc/sudoers.d/` |
| `not_permitted` | "user" is not allowed to run "sh" as root via sudo | Give the account full sudo rights (`ALL`); a list of firewall commands is not enough |

**Other checks**:
1. Verify on the host as the SSH user: `sudo -k -S -p '' sh -c 'id -u'` (enter the password; prints `0`) or `sudo -n sh -c 'id -u'` for passwordless sudo
2. Example sudoers entries (`/etc/sudoers.d/segmentra`): `segmentra_user ALL=(ALL) ALL` (sudo with password) or `segmentra_user ALL=(ALL) NOPASSWD: ALL`

#### Readiness Check Fails: "SSH connection failed: … Permission denied (publickey) (the key was rejected or its passphrase is wrong …)"
**Cause**: the key is not authorized for the user, or the stored key passphrase no longer matches (e.g. the key was re-encrypted). Passphrases are validated when a credential is saved; update it with `PUT /ssh-credentials/:id` `{ passphrase }`.

#### Readiness Check Shows "nf_tables kernel module not loaded"
**Symptom**: Warning about kernel module (but may still work)

**Causes**:
- Kernel module not loaded (but may load on demand)
- Older kernel without nftables support

**Solutions**:
1. Check if module loads automatically: `modprobe nf_tables`
2. If nftables works, this is just a warning (can be ignored)
3. If nftables doesn't work, use iptables backend instead

### Safety Check Issues

#### Deployment Blocked: "SSH access would be blocked"
**Symptom**: FULL mode deployment fails with safety check error

**Causes**:
- Policy rules don't include SSH allow rule from management VLAN
- Management VLAN not configured
- Policy has DENY rules that block management CIDR before ALLOW rules

**Solutions**:
1. Verify management VLAN is configured: `GET /api/admin/management-vlan-setting`
2. Review policy rules - ensure SSH allow rule exists for management CIDR
3. Check rule ordering - DENY rules before ALLOW rules will block
4. Use CANARY or PROGRESSIVE mode if you need to test (warns but allows)
5. Review compiled policy: `GET /api/policy-versions/:id/render/host/:hostId`

#### Safety Check Warning: "Your IP may be blocked"
**Symptom**: Warning that current user's IP would be blocked

**Causes**:
- Policy has DENY rules matching user's source IP
- User is deploying from outside management VLAN

**Solutions**:
1. Verify you're deploying from management network
2. Review DENY rules in the policy
3. Consider using CANARY mode to test safely
4. Ensure management VLAN CIDR includes your IP

### Scheduled Deployment Issues

#### Scheduled Deployment Not Starting
**Symptom**: Deployment with `scheduled_at` never starts

**Causes**:
- `scheduled_at` is still in the future (the UI sends the browser's local time)
- The deployment needs approval (high risk or targets outside the policy set scope, `requires_approval`) and has not been approved yet
- The API process is not running, or this process is not the primary instance (the scheduler runs only in the primary; look for the instance-lock warning in the logs)
- It started more than `SEGMENTRA_SCHEDULE_MAX_LATENESS_MINUTES` late or its creator is inactive or deleted: then it is `FAILED` with a message, an audit event and a `DEPLOYMENT_FAILED` notification

**Solutions**:
1. Check API logs for `[Scheduled Deployments]` lines
2. Approve the deployment (`approver`/`admin`, not its creator)
3. Start it manually if needed: `POST /api/deployments/:id/start`

#### Scheduled Deployment Starts Immediately
**Symptom**: Deployment starts even though `scheduled_at` should be in the future

**Causes**:
- The time was interpreted in a different time zone than intended (the API requires an explicit offset; a time up to 60 s in the past is accepted and starts at the next scheduler tick)
- Someone used **Start** (`POST /deployments/:id/start` also starts `SCHEDULED` deployments)

**Solutions**:
1. Check `scheduled_at` in the deployment details
2. Check the audit log for `DEPLOYMENT_STARTED`

### Deployment Issues

#### Host Timeout
**Symptom**: Hosts show `FAILED` status with message "Deployment timeout: Host did not respond within N minutes"

**Causes**:
- Network connectivity issues
- SSH connection problems
- Host is overloaded or unresponsive
- Firewall blocking SSH access

**Solutions**:
1. Verify SSH connectivity: `ssh -i <key> user@host`
2. Check host is responsive: `ping <host_ip>`
3. Verify SSH credentials are correct
4. Check firewall rules on target host aren't blocking SSH
5. Review execution logs: `GET /executions/:executionId/logs`

#### Deployment Fails Immediately
**Symptom**: Deployment fails immediately with no host-level failures

**Causes**:
- No SSH credential applies to one of the hosts
- Ansible container not running (if using Ansible executor)
- Bundle generation failure
- Invalid policy version (not APPROVED or DEPLOYED)

**Solutions**:
1. Check the **SSH credential** column in Inventory → Hosts and Admin → SSH Credentials (a global credential is the fallback for every host)
2. Verify Ansible container is running: `docker ps | grep ansible-runner`
3. Check API logs for bundle generation errors
4. Verify policy version status is APPROVED or DEPLOYED

#### Partial Success (Some Hosts Fail)
**Symptom**: Deployment shows `PARTIAL` status with some hosts succeeded and some failed

**Causes**:
- Host-specific issues (SSH, permissions, firewall backend mismatch)
- Network issues affecting subset of hosts
- Host-specific configuration problems

**Solutions**:
1. Review individual host status in deployment details
2. Check host messages for specific error details
3. Verify SSH access to failed hosts
4. Check firewall backend configuration matches host capabilities
5. Review execution logs for specific hosts

### Policy Issues

#### Policy Won't Approve
**Symptom**: Policy version stuck in `PENDING_APPROVAL` or approval fails

**Causes**:
- The approver created, edited or submitted the version (separation of duties, `403 cannot_approve_own_changes`; not refused when `allow_self_approval` is on)
- User doesn't have approver/admin role
- `409 version_changed`: the version was resubmitted after the approver loaded it; reload and review again

**Solutions**:
1. Verify approver has `approver` or `admin` role
2. Have someone who did not work on the version approve it
3. Review rejection reason if rejected

#### Policy Rules Not Applying
**Symptom**: Rules are defined but not appearing in rendered output

**Causes**:
- Interface scope mismatch
- Source type resolution issues
- Rule order/index problems

**Solutions**:
1. Use preview endpoint: `GET /policy-versions/:versionId/render/host/:hostId`
2. Verify interface scope matches host interfaces
3. Check source type values (tag/VLAN IDs, host IDs)
4. Verify rule order_index values

### Authentication Issues

#### LDAP Login Fails
**Symptom**: Cannot login with LDAP credentials

**Causes**:
- LDAP not enabled
- Incorrect LDAP URL or credentials
- AD group mapping not configured
- User filter not matching

**Solutions**:
1. Verify LDAP is enabled in Admin → LDAP / Active Directory Settings
2. Test LDAP connection with `ldapsearch` or similar tool
3. Check AD group mappings in Admin → AD Group → Role Mapping
4. Verify user filter matches your LDAP structure
5. Check API logs for LDAP connection errors

#### Local User Login Fails
**Symptom**: Cannot login with local user credentials

**Causes**:
- User doesn't exist
- Password incorrect
- User is inactive (`is_active=false`)
- Rate limited: `429` after 10 failed attempts per IP in 15 minutes, or after 5 failures for the username (backoff up to 15 minutes, `Retry-After` header)

**Solutions**:
1. Verify user exists: Check `users` table
2. Reset the password in Admin → Local Users (or `POST /api/admin/users/:id/reset-password`)
3. Check `is_active` flag in database

### Database Issues

#### Migration Failures
**Symptom**: Database migrations fail on startup

**Causes**:
- Database connection issues
- Existing schema conflicts
- Migration version conflicts

**Solutions**:
1. Verify `DATABASE_URL` is correct
2. Check PostgreSQL is running and accessible
3. Review migration files in `packages/db/migrations/`
4. Check migration history: `SELECT * FROM pgmigrations;`
5. Local dev only: `SEGMENTRA_RESET_DB=1 ./start.sh dev` wipes the Docker volumes (data loss)

### Performance Issues

#### Slow Deployments
**Symptom**: Deployments take a long time to complete

**Causes**:
- Large number of hosts
- Network latency
- Sequential execution (SSH Direct executor)
- Host response time

**Solutions**:
1. Use the Ansible executor for parallel execution (no canary/progressive gates)
2. Use FULL mode or a larger batch size if rollout gates are not needed
3. Check network connectivity and latency
4. Monitor host resource usage
5. Consider canary deployments for large changes

---

## Configuration Details

### Environment Variables

The API validates these in `apps/api/src/lib/env.ts`:

- `NODE_ENV` — `production` enables strict checks (longer `JWT_SECRET`, unsafe defaults refused, generic error messages)
- `PORT` (default `8080`) — API server port
- `DATABASE_URL` (**required**) — PostgreSQL connection string
- `JWT_SECRET` (**required**; min 32 chars when `NODE_ENV=production`, 16 otherwise; known placeholder values are refused in production) — Secret for JWT token signing
- `SEGMENTRA_KEK_B64` (required in production by the API and container entrypoint) — Canonical base64 of a 32-byte key for AES-256-GCM secret encryption, validated at API startup. In development, if not provided, the key is derived from `JWT_SECRET`, so rotating `JWT_SECRET` breaks stored secrets. Set it before storing secrets.
- `SEGMENTRA_BOOTSTRAP_TOKEN` (optional) — Enables `POST /api/admin/bootstrap`, which creates a local admin while no active local admin exists (first install or recovery)
- `BUNDLES_DIR` (default `./data/bundles`; `/bundles` in Docker) — Directory where deployment bundles/logs are written
- `ANSIBLE_RUNNER_CONTAINER` (default `segmentra-ansible-runner`) — Name of the Ansible runner container
- `CORS_ORIGIN` (optional) — Comma-separated HTTP(S) browser origins without paths or wildcards. Empty grants no cross-origin access in production (same-origin nginx access works); development allows all origins.
- `TRUST_PROXY` (optional; `1` in docker-compose) — Express `trust proxy` value when running behind a reverse proxy: the number of proxy hops or the proxies' addresses; `true` trusts any `X-Forwarded-For` and is warned about at startup
- `SEGMENTRA_LDAP_TOKEN_TTL_MINUTES` (default `60`, 5–720) — lifetime of directory (LDAP) users' tokens; local users keep 12 h
- `SEGMENTRA_POLICY_STALENESS_INTERVAL_MINUTES` (default `10`, `0` = off) — out-of-date policy check
- `SEGMENTRA_TEMPLATE_AUTO_UPDATE_INTERVAL_MINUTES` (default `5`, `0` = off) — automatic updates of project templates that an admin switched on (`services/blueprint-auto-update.ts`)
- `SEGMENTRA_DRIFT_CHECK_INTERVAL_MINUTES` (off by default, 5–10080) — scheduled drift detection
- `SEGMENTRA_EXPIRY_REMOVE_ADMIN_ONLY` (default off) — `true`: only admins create deployments with expiry action `REMOVE` (`403 expiry_remove_requires_admin`)
- `SEGMENTRA_METRICS_TOKEN` (optional, at least 16 characters) — turns on `GET /api/metrics`
- `SEGMENTRA_SMTP_URL`, `SEGMENTRA_SMTP_FROM`, `SEGMENTRA_SMTP_ALLOW_PLAINTEXT` — SMTP for email notification channels

Read elsewhere:

- `HOST` (API, `index.ts`) — listen address. Default: all interfaces when `NODE_ENV=production` or inside a container, otherwise `127.0.0.1` and `::1`
- `SEGMENTRA_DB_POOL_MAX` (default `20`), `SEGMENTRA_DB_CONNECTION_TIMEOUT_MS` (default `30000`) (`db/pool.ts`) — size of the shared query pool and how long a request waits for a connection
- `SEGMENTRA_HOST_LOCK_TIMEOUT_MS` (default 30 min), `SEGMENTRA_HOST_LOCK_POOL_MAX` (default `20`) (`services/host-lock.ts`) — per-host advisory lock wait and the separate lock pool
- `SEGMENTRA_INSTANCE_LOCK_RETRY_MS` (default 30 s), `SEGMENTRA_INSTANCE_LOCK_RECONNECT_MS` (default 5 s) (`services/instance-lock.ts`) — how often a non-primary process retries the primary lock, and the reconnect delay of the lock connection
- `SEGMENTRA_HOST_DEPLOYMENT_TIMEOUT_MS` (`lib/deployment-status.ts`) — overrides the stale-host timeout (≥ 1 minute)
- `SEGMENTRA_SCHEDULE_MAX_LATENESS_MINUTES` (default `60`, `0` = no limit) — a scheduled run started later than this fails
- `SEGMENTRA_SHUTDOWN_GRACE_MS` (default `5000`) — how long SIGTERM/SIGINT waits for running deployment hosts
- `SEGMENTRA_LEARNING_MAX_HOSTS` (default `50`) — hosts per Firewall Learning start
- `SEGMENTRA_SESSION_LOG_MAX_BYTES` (default 50 MB), `SEGMENTRA_SESSION_MAX_FLOWS` (default `20000`), `SEGMENTRA_SESSION_MAX_ENTRIES` (default `500`) (`services/log-parser.ts`) — caps for collected session logs
- `SEGMENTRA_OPERATIONAL_LOG_RETENTION_DAYS` (default `180`) — retention of `notification_log`, `integration_events` and `security_audit_results`
- `SEGMENTRA_SSH_MAX_OUTPUT_BYTES` (`packages/executor`, default 32 MiB) — per-stream cap on SSH command output; a truncated live read is refused rather than hashed

- `SEGMENTRA_KNOWN_HOSTS` (`packages/executor`) — SSH known_hosts file (host keys accepted on first use, `accept-new`); default `~/.ssh/known_hosts`
- `SEGMENTRA_SSH_COMMAND_TIMEOUT_MS` (`packages/executor`) — overall per-command SSH timeout, default 300000 (5 minutes)
- `SEGMENTRA_ASKPASS_DIR` (`packages/executor`) — directory for the temporary askpass helper used for key passphrases / passwords (default: OS temp dir; it never contains a secret)
- `SEGMENTRA_ALLOW_PRIVATE_WEBHOOKS` (API) — `true` allows webhook/Slack URLs that resolve to loopback, link-local or cloud metadata addresses
- `SEGMENTRA_ADMIN_PASSWORD` (`packages/db/scripts/seed-roles.js`) — password for the initial `admin` user; in production no default admin is created without it
- `SEGMENTRA_SKIP_MIGRATIONS` (`infra/app/docker-entrypoint.sh`) — `1` skips migrations and seeding at container start
- `SEGMENTRA_DB_HOST`, `SEGMENTRA_DB_PORT`, `SEGMENTRA_DB_USER`, `SEGMENTRA_DB_PASSWORD`, `SEGMENTRA_DB_NAME` (`infra/app/docker-entrypoint.sh`) — when `DATABASE_URL` is empty, the entrypoint builds it from these with URL-encoding and removes `SEGMENTRA_DB_PASSWORD` from the API's environment; an explicit `DATABASE_URL` wins

See [installation.md](installation.md#environment-variables) for the full table including the compose and launcher variables (`POSTGRES_PASSWORD`, `DB_PORT`, `API_BIND`, `WEB_PORT`, `DOCKER_GID`, `SEGMENTRA_RESET_DB`, ...).

### Background Jobs

Started in `apps/api/src/index.ts` (all in-process `setInterval` timers), only in the **primary instance**: the process that holds a PostgreSQL session advisory lock on a dedicated connection (`services/instance-lock.ts`). Before accepting requests the primary runs restart recovery: removes decrypted secrets left by interrupted runs (`sweepStaleSecrets`), fails and finalizes deployments left `RUNNING` ("outcome unknown"; leftover `ansible-playbook` processes of such runs are stopped), resumes interrupted expiry actions (`recoverInterruptedExpiries`), clears stale learning-session restore leases (`clearStaleAuditRestoreLeases`) and fails discovery runs with a stale heartbeat. It also starts the SIEM audit listener and encrypts plaintext integration/notification configs once. At startup every process decrypts one stored secret to check `SEGMENTRA_KEK_B64` (`verifyKekAtStartup`) and logs a clear error when it fails.

| Job | Interval | What it does |
|-----|----------|--------------|
| Stale host timeout | 2 min | Marks hosts `RUNNING` longer than the stale-host timeout (default ≥ 60 min, `SEGMENTRA_HOST_DEPLOYMENT_TIMEOUT_MS`) as `FAILED` and finalizes their deployments (`checkAndTimeoutStaleHosts`) |
| Scheduled deployments | 1 min | Starts due `SCHEDULED`/`QUEUED` deployments with `scheduled_at <= now()` that need no (or have) approval (`processScheduledDeployments`) |
| Firewall Learning sessions | 1 min | Restores hosts and collects/parses logs of expired learning sessions (`services/audit-scheduler.ts`) |
| Tag rules | 5 min | Re-evaluates all enabled auto-tagging rules (`services/tag-rule-engine.ts`) |
| Policy expiry | 1 min | Processes expired deployments (NOTIFY_ONLY / REMOVE / REVERT) and sends 24 h warnings (`services/deployment-expiry.ts`) |
| Inventory discovery | 1 min | Starts runs of due discovery profiles (claimed with `SKIP LOCKED`); at startup, runs left `RUNNING` by a previous process are marked `FAILED` (`services/discovery.ts`) |
| Policy test sessions | 1 min (and at start) | Restores hosts and collects logs of expired policy test sessions; failed restores are retried with backoff; tests interrupted while `DEPLOYING` are restored |
| Operational log retention | daily (and at start) | Deletes `notification_log`, `integration_events`, `security_audit_results` and finished `discovery_runs` rows older than `SEGMENTRA_OPERATIONAL_LOG_RETENTION_DAYS` (the newest 20 runs of every discovery profile are kept) (`pruneOperationalLogs` in `services/notifications.ts`) |
| Out-of-date policies | `SEGMENTRA_POLICY_STALENESS_INTERVAL_MINUTES` (default 10 min, `0` = off) | Recompiles the version each host runs with today's inventory and records hosts whose rules would change (`services/policy-staleness.ts`); never deploys |
| Scheduled drift detection | `SEGMENTRA_DRIFT_CHECK_INTERVAL_MINUTES` (off by default) | Read-only drift check of every host with a deployed policy (`services/drift-monitor.ts`) |

A single API instance is the supported topology. A second process on the same database does not take the primary lock: it serves requests, logs a warning and retries every `SEGMENTRA_INSTANCE_LOCK_RETRY_MS` (default 30 s); when the primary dies it takes over, runs the recovery and starts the jobs. Per-deployment owner locks keep a process from recovering runs another live process is executing.

### Docker Compose Configuration

`docker-compose.yml` defines four services:

- **segmentra-db**: PostgreSQL 16 (`postgres:16.16`), published on `127.0.0.1:${DB_PORT:-15432}`, with a healthcheck
- **segmentra-ansible-runner**: `container_name: segmentra-ansible-runner`, used by the Ansible executor via `docker exec`
- **segmentra-app**: API server (non-root, `NODE_ENV=production`, runs migrations + seed on start), published on `${API_BIND:-127.0.0.1}:${API_PORT:-8080}`, with the Docker socket mounted for the Ansible executor; healthcheck on `/api/health` (which checks the database), `stop_grace_period: 20s` for the graceful shutdown. In production with no user and no `SEGMENTRA_BOOTSTRAP_TOKEN`, the entrypoint exits with a FATAL message after the seed
- **segmentra-web**: nginx serving the UI and proxying `/api/`, published on `${WEB_PORT:-80}`, with a healthcheck
- **Logging**: every service uses the `json-file` driver with rotation (10 MB × 5)
- **Volumes**: `segmentra_pgdata`, `segmentra_bundles` (`/bundles` in the API and runner), `segmentra_ansible_ssh`, `segmentra_ssh_known_hosts`

`docker-compose.hardened.yml` is an override for production (`docker compose -f docker-compose.yml -f docker-compose.hardened.yml up -d --build`): no Docker socket and no Ansible runner (SSH Direct only), read-only root filesystems, all capabilities dropped (a few added back per image), `no-new-privileges`, PID/memory limits, and only nginx published. See [security.md](security.md#hardening-a-production-install).

### Security Considerations

1. **Docker Socket Mount**: The app container mounts `/var/run/docker.sock` for the Ansible executor. This is root-equivalent on the Docker host; use the SSH Direct executor and the hardened compose override to avoid it.
2. **Secret Encryption**: SSH keys, key passphrases, SSH/sudo passwords and LDAP passwords are encrypted using AES-256-GCM. Store `SEGMENTRA_KEK_B64` securely.
3. **JWT Tokens**: Tokens expire after 12 hours (directory users: `SEGMENTRA_LDAP_TOKEN_TTL_MINUTES`, default 60). Logout and password changes revoke them. Store `JWT_SECRET` securely.
4. **SSH Credentials**: Use a dedicated account, not root, with full sudo rights — sudo with a password (stored encrypted, sent on stdin) or `NOPASSWD` (see [security.md](security.md)).
5. **LDAP**: Use LDAPS (port 636) for secure LDAP connections in production.

### Secret Storage & Encryption

Segmentra encrypts sensitive data stored in the database: SSH private keys, key passphrases, SSH login passwords, sudo passwords and LDAP bind passwords.

#### Encryption Architecture

**Storage Flow**:
- When creating an SSH credential or LDAP setting, sensitive data (private keys, passphrases, passwords) is passed to `createSecret()` service function
- `createSecret()` calls `encryptBlob()` which encrypts the data using **AES-256-GCM** (Galois/Counter Mode)
- The encrypted blob is stored in the `secret_store` table in the `encrypted_blob` column (bytea type)
- Reference tables (`ssh_credentials`, `ldap_settings`) only store UUID references (`private_key_secret_id`, `passphrase_secret_id`, `password_secret_id`, `sudo_password_secret_id`, `bind_password_secret_id`) to the encrypted secrets
- The actual sensitive data is never stored in plaintext in the database

**Encryption Algorithm**:
- **Algorithm**: AES-256-GCM (Advanced Encryption Standard, 256-bit key, Galois/Counter Mode)
- **Key Size**: 256 bits (32 bytes)
- **IV (Initialization Vector)**: 12-byte random IV generated for each encryption (ensures same plaintext produces different ciphertext)
- **Authentication Tag**: 16-byte authentication tag for integrity verification (prevents tampering)
- **Format**: `[1-byte version][12-byte IV][16-byte tag][ciphertext...]`
- **Implementation**: Uses Node.js `crypto.createCipheriv()` and `crypto.createDecipheriv()` with AES-256-GCM

**Key Encryption Key (KEK)**:
- **Primary Method**: Uses `SEGMENTRA_KEK_B64` environment variable
  - Must be a 32-byte (256-bit) key, base64-encoded
  - Example generation: `openssl rand -base64 32`
  - This is the **Key Encryption Key (KEK)** used to encrypt/decrypt all secrets
- **Development Fallback**: If `SEGMENTRA_KEK_B64` is not set, derives a key from `JWT_SECRET` using SHA-256
  - **Warning**: This fallback is less secure and should **never be used in production**
  - The derived key is deterministic (same JWT_SECRET = same encryption key), which reduces security
  - Intended only for development/testing environments

**Retrieval & Usage**:
- When secrets are needed (e.g., for SSH deployments), `readSecretPlaintext()` retrieves the encrypted blob from `secret_store`
- Calls `decryptBlob()` to decrypt using the same KEK
- Decrypted data is only held in memory temporarily
- For SSH operations, key files (as stored, so passphrase-protected keys stay encrypted) are written to a temporary directory in `os.tmpdir()` with mode 0600 and removed after use; passwords, passphrases and sudo passwords stay in memory and are passed via `sshpass`, an askpass helper or `sudo -S` on stdin, never on a command line
- Output returned from hosts is scrubbed of the credential's secrets before it is stored
- Keys are never logged or exposed in API responses

#### Security Features

- **Encryption at Rest**: All sensitive data is encrypted before being stored in the database
- **Strong Algorithm**: AES-256-GCM provides authenticated encryption (confidentiality + integrity)
- **Unique IVs**: Each encryption uses a random IV, ensuring identical plaintext produces different ciphertext
- **Key Separation**: The encryption key (KEK) is stored separately (environment variable), never in the database
- **Temporary File Handling**: Decrypted keys are only written to temporary files that are automatically cleaned up
- **No Plaintext Storage**: The database never contains unencrypted sensitive data
- **Immutable Keys**: a private key cannot be replaced via `PUT` (create a new credential instead); passwords, the sudo password and the key passphrase can be changed

#### Production Recommendations

1. **Set SEGMENTRA_KEK_B64**: Always set this environment variable in production
   ```bash
   # Generate a secure 32-byte key
   export SEGMENTRA_KEK_B64=$(openssl rand -base64 32)
   ```

2. **Secure Key Storage**: Store `SEGMENTRA_KEK_B64` securely:
   - Use a secrets management system (HashiCorp Vault, AWS Secrets Manager, etc.)
   - Never commit to version control
   - Rotate periodically (requires re-encrypting all secrets)

3. **Key Rotation**: To rotate the KEK:
   - Generate new KEK
   - Decrypt all secrets with old KEK
   - Re-encrypt with new KEK
   - Update `SEGMENTRA_KEK_B64` environment variable
   - Restart API server
   - Compliance reports keyed with the old KEK (HMAC) then show an integrity mismatch that names this cause

4. **Database Security**: Ensure PostgreSQL database is:
   - Accessible only to the API server
   - Using encrypted connections (SSL/TLS)
   - Backed up securely (encrypted backups)
   - Protected by network firewalls

5. **Access Control**: Limit access to:
   - Database containing encrypted secrets
   - Environment variables containing KEK
   - API server that can decrypt secrets
   - Admin users who can create/manage SSH credentials

#### Implementation Details

- **Service**: `apps/api/src/services/secrets.ts` - Secret creation and retrieval
- **Crypto**: `apps/api/src/services/crypto.ts` - AES-256-GCM encryption/decryption; a failed decryption raises `SecretDecryptError` (`code: 'secret_decrypt_failed'`) with a clear message instead of OpenSSL's text
- **Database Table**: `secret_store` - Stores encrypted blobs
- **Reference Tables**: `ssh_credentials`, `ldap_settings` - Store UUID references to secrets

### Current v1 Limitations

- `CANARY` / `PROGRESSIVE` rollout gates only apply to the SSH Direct executor; the Ansible executor deploys all target hosts in one playbook run.
- Baseline management SSH access comes from the subnet of the VLAN in `system_settings.management_vlan_id` (`/admin/management-vlan-setting`, read through `services/management-vlan.ts`). If no management VLAN is configured, the SSH port is allowed from any source so hosts cannot be locked out. A setting that points to a missing VLAN, or to a VLAN without a usable subnet, is an error (`management_vlan_invalid`): deployments, renders and session starts refuse instead of falling back to any source.
- Approved versions resolve TAG, VLAN, HOST and IoT-asset sources and destinations when they are compiled (deployment, retry, expiry REVERT, render). Inventory changes after approval (a host added to a tag, a changed management IP or VLAN subnet) therefore change the effective rules without a new approval; the audit log shows only the inventory change.
- A single API instance is supported. Further processes on the same database stay standby for the background jobs (see [Background Jobs](#background-jobs)); they are not a load-balancing setup.
- SSH Direct runs sequentially (one host at a time); Ansible runs hosts in parallel.
- The stale-host timeout is global (`SEGMENTRA_HOST_DEPLOYMENT_TIMEOUT_MS`), not per host or per deployment.
- No rollback button: rollback happens automatically on failure (and via the lockout auto-revert with SSH Direct); `scripts/restore-previous-policy.sh` restores a host manually.
- Firewall backend `auto` is detected over privileged SSH before compilation; active native managers take precedence. Detection failure fails the host instead of guessing. The detected backend is stored on the host.
- Drift detection requires SSH access and sudo. Hosts without an applicable SSH credential cannot be checked.
- Scheduled deployments use a simple datetime comparison: no recurrence or calendar rules.
- SSH credentials: no per-environment scope and no fallback to another credential when the chosen one fails (see [SSH credential resolution](#ssh-credential-resolution)).
- Kubernetes: workload sync is not implemented (`501`); workloads are registered by hand. NetworkPolicies are generated from approved versions and applied, checked and removed with the cluster's stored credentials (see [Kubernetes Microsegmentation](#kubernetes-microsegmentation)). Email notifications, SOAR and vulnerability integrations are not implemented.
- **High-risk policy detection**: see [High-Risk Policy Detection](#high-risk-policy-detection).

---

## Additional Resources

- **API Documentation**: See API endpoints section above
- **Database Schema**: See database schema section above
- **Deployment Flow**: See deployment executors section above
- **Policy Compilation**: See `packages/compiler/src/compile.ts` for policy rendering logic
- **Ansible Playbook**: See `infra/ansible-runner/playbooks/apply-firewall.yml` for deployment playbook
