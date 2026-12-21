# Compliance evidence reports

## Overview

A compliance report is a **point-in-time snapshot of the evidence Segmentra holds**, mapped to the controls of four frameworks. It answers the questions an assessor asks about network segmentation and firewall management: are the hosts covered by a policy, who approved the changes (and were they a different person from the author), what was deployed and what failed, who has access, how old are the credentials, what does the audit trail show, and which IoT assets are not protected by a gateway.

It is **evidence, not a verdict.** The mapping shows which of Segmentra's data supports a control and where attention is needed. It is not an audit opinion, an assessment or a certification, and it does not cover controls outside Segmentra (physical, personnel, encryption, outbound filtering and so on). The control references and the one-line summaries are paraphrased: confirm them against the current standard text with your assessor.

| Framework | Controls mapped |
|---|---|
| PCI DSS v4.0 | 1.2.1, 1.2.2, 1.2.7, 1.3.1, 1.3.2, 6.5.1, 8.2.6, 10.2.1 |
| ISO/IEC 27001:2022 (Annex A) | A.8.20, A.8.22, A.8.9, A.8.32, A.5.3, A.8.2, A.8.15, A.8.16 |
| SOC 2 (Trust Services Criteria) | CC6.1, CC6.3, CC6.6, CC7.2, CC8.1 |
| HIPAA Security Rule | 164.312(a)(1), 164.312(b), 164.312(c)(1), 164.308(a)(1)(ii)(D), 164.308(a)(4), 164.312(e)(1) |

## How it works

```
 hosts, policy versions, approvals, deployments,       ┌─────────────────────────────┐
 users, credentials, audit log, IoT, Kubernetes,  ───▶ │ 1 collect evidence for the  │
 Docker Swarm, latest security scan                    │   period (SQL, no SSH)      │
                                                       │ 2 turn it into measurements │
 optional: read every managed host over SSH  ───────▶  │   with a status each        │
 and compare live rules with the last deployment       │ 3 evaluate each control     │
                                                       │ 4 store the snapshot with   │
                                                       │   SHA-256 + HMAC, audit it  │
                                                       └──────────────┬──────────────┘
                                                                      ▼
                                      read it as JSON, a printable HTML page, or CSV datasets;
                                      every read recomputes the HMAC and hash and shows "verified" or "MISMATCH"
```

1. **Collect.** For the chosen period (default: the last 90 days) the report gathers inventory and coverage, change control, deployments, the latest security audit scan, the audit trail, access, credentials, IoT/OT assets, Kubernetes and Docker Swarm. This is read from Segmentra's database and does not touch any host.
2. **Measure.** The evidence becomes named measurements, each with a status: **OK**, **Attention**, **Info**, **Not assessed** (the check behind it was not run for this report, for example the live drift check) or **No data** (nothing to measure, for example no enabled hosts: coverage is then empty, not 0 % or 100 %). See the table below.
3. **Evaluate controls.** Each control lists the measurements that support it. A control is:
   - **Evidence** when all of them are OK or informational;
   - **Attention** when any needs attention;
   - **Not assessed** / **No data** when a measurement the control requires was not assessed or had nothing to measure (or none of its measurements had data). Such a control is never shown as Evidence. Required measurements: coverage for PCI 1.2.1, ISO A.8.22, SOC 2 CC6.6 and HIPAA 164.312(a)(1) (PCI 1.2.1 also needs policy sets reviewed); the live drift check for PCI 1.3.1, ISO A.8.20, ISO A.8.9 and HIPAA 164.312(c)(1) (1.3.1 and A.8.20 also need coverage, A.8.9 stale hosts). Without the live drift check these are therefore *Not assessed*;
   - **Partial** for the audit-logging controls (PCI 10.2.1, ISO A.8.15, HIPAA 164.312(b) and 164.308(a)(1)(ii)(D)) when no authentication events were recorded in the period (measurement *Authentication and account events*: `LOGIN_SUCCESS`, `LOGIN_FAILED`, `LOGIN_RATE_LIMITED`, `LOGOUT`, `PASSWORD_CHANGE`, `BOOTSTRAP_ADMIN_CREATED`, `LDAP_USER_PROVISIONED`, `LDAP_ROLES_SYNCED`, `LDAP_SETTINGS_UPDATE`, `AD_GROUP_ROLE_MAP_ADD`, `AD_GROUP_ROLE_MAP_DELETE`, `EXECUTOR_SETTING_UPDATE`, `MANAGEMENT_VLAN_UPDATE`), with the gap stated;
   - **Not covered** when Segmentra cannot provide evidence for it at all (with the reason stated: for example PCI 1.3.2 outbound restriction, ISO A.8.16 traffic monitoring, HIPAA 164.312(e)(1) transmission security).

   Framework summaries count each status (`evidence`, `attention`, `gap`, `partial`, `notAssessed`, `noData`). The notes of PCI 1.3.1 and SOC 2 CC6.6 describe what Segmentra recorded as deployed; they do not claim a default-deny inbound posture.
4. **Store.** The snapshot is saved unchanged with the SHA-256 of its canonical JSON and an HMAC-SHA256 of the same content (`content_hmac`), keyed with a key derived (HKDF) from `SEGMENTRA_KEK_B64`, and the generation is written to the audit log (`COMPLIANCE_REPORT_GENERATE`, with the source IP). Reports have no update or delete route, and a database trigger rejects `UPDATE` and `DELETE` on `compliance_reports` (the one exception is PostgreSQL clearing `generated_by` when the generating user is deleted).
5. **Read.** JSON, a stand-alone HTML page and CSV datasets are produced from the stored snapshot. Every read recomputes the HMAC and the hash and reports whether the stored content is intact. Reports stored before the HMAC existed are verified with their SHA-256 and marked **legacy integrity**. After the KEK is changed, keyed reports show a mismatch (the message names this cause).

## Using it

**Web UI.** Compliance Report in the sidebar (under Security Audit).
1. Choose the frameworks and the period. **Thresholds and live check** sets what counts as stale, overdue or inactive (below).
2. **Generate report.** The report opens: header with period, hash and integrity status, the disclaimer, summary cards (red when something needs attention), one table per framework (control, requirement summary, status, the evidence behind it), and lists of hosts without a deployed policy and IoT assets without a gateway.
3. **Open printable report** shows a stand-alone page; use the browser's print dialog to **Save as PDF**. **JSON** downloads the stored report. **CSV dataset** downloads one table for spreadsheets: controls, measurements, hosts, changes, deployment failures, inactive users, SSH credentials, IoT assets, and the **full audit events** of the period.
4. **Stored reports** lists every earlier report; **Open** shows it again, with its integrity re-checked.

**API** (`/api/compliance/reports`)

| Request | Role | Purpose |
|---|---|---|
| `POST /` | operator, approver, admin | Generate and store. Body (all optional): `title`, `frameworks` (`pci-dss-4`, `iso-27001-2022`, `soc2`, `hipaa`), `from`, `to` (ISO timestamps), `staleDays`, `reviewDays`, `credentialMaxAgeDays`, `inactiveUserDays`, `liveDrift`. `liveDrift` needs operator or admin, and only one live drift check runs at a time (`409 live_drift_in_progress`). Returns `{ id, sha256, summary }` |
| `GET /?limit=&before=` | every role | List the stored reports, newest first: `limit` 1 to 500 (default 200), `before` = the `nextCursor` of the previous page. The list shows the title, period, summary and author from table columns, which the integrity values do not cover; open a report to have it checked |
| `GET /:id?format=json` | every role | The report with `integrity: { sha256, verified, algorithm, legacy, sha256Matches, hmacMatches, message }` (`algorithm` is `hmac-sha256`, or `sha256` for legacy reports). `summary`, `period` and `generatedBy` are taken from the checked content. For non-admins the role counts are removed as well, including the detail text of the *Active user accounts* measurement |
| `GET /:id?format=html` | every role | Stand-alone printable page (served with `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'`, and the page repeats that policy in a `<meta>` element, because the UI opens it as a `blob:` URL where the header does not apply; no scripts) |
| `GET /:id?format=csv&dataset=controls\|metrics\|hosts\|changes\|deployment_failures\|users_inactive\|credentials\|iot_assets\|audit_events` | every role | One CSV table. Cells that start with `=`, `+`, `-` or `@` are prefixed so spreadsheets do not evaluate them |

The period is limited to three years. `audit_events` is rebuilt from the append-only audit log for the report's period (the report itself stores aggregates and the lists below, not every event), and a report's own generation event is written after its period ends, so it is not in its own list. The `audit_events` CSV holds at most 20000 rows and ends with a `NOTE` row that states the cap (or the truncation) and that the dataset is regenerated from the audit log and not covered by the report's SHA-256/HMAC. The HTML page states the same hash scope.

## What is measured

| Measurement | Status is "Attention" when |
|---|---|
| Enabled hosts under a deployed policy (%) | any enabled host has no successful deployment (or its policy was removed by the expiry action); *No data* without enabled hosts |
| IoT assets protected (%) | an enabled IoT asset is not in the `PROTECTED` coverage state (no gateway, no IP, not deployed or deploy pending); *No data* without enabled IoT assets |
| IoT assets allowing cleartext services | a protected asset is reachable on a cleartext service such as Modbus/TCP (port matching only) |
| Hosts not deployed for more than *staleDays* (default 90) | any |
| Policy sets approved within *reviewDays* (default 180) | any policy set has no approval in that time |
| Versions approved in the period; high-risk versions approved | information only |
| Versions approved by someone who edited or submitted them | any (Segmentra refuses these while the self-approval setting is off, so a non-zero value needs explaining) |
| Separation of duties: self-approved policy versions and deployments in the period | the self-approval setting (Admin) is on now, or any approval in the period was recorded as self-approved (`POLICY_APPROVE` / `DEPLOYMENT_APPROVED` audit events with `selfApproved: true`). The detail also says how often the setting was changed in the period (`APPROVAL_SETTING_UPDATE`). Counts only, so it is shown to every role. It is attached to the same controls as the measurement above (PCI 1.2.2 and 6.5.1, ISO A.8.32 and A.5.3, SOC 2 CC8.1, HIPAA 164.308(a)(4)). Reports generated before this measurement existed do not have it and still verify |
| Approvals waiting more than 7 days | any |
| Deployments with failed hosts in the period | any; also shows total deployments and automatic rollbacks |
| Days since the last security audit scan; critical or high findings in it | no scan, older than 30 days, or any critical/high finding |
| Audit events in the period | none (the detail counts distinct users and administrative or credential events, matched by the real action names) |
| Authentication and account events in the period | none (see the audit-logging controls above; releases before this measurement existed did not record logins) |
| Active accounts; administrator accounts | information; more than 5 administrators |
| Accounts without a login for more than *inactiveUserDays* (default 90) | any |
| SSH credentials whose secret is older than *credentialMaxAgeDays* (default 365) | any |
| Enabled IoT/OT assets without a protecting gateway | any |
| Kubernetes clusters with TLS verification disabled; Kubernetes policies drifted at the last check (per cluster, namespace and name the `APPLIED` record, which owns the live object, otherwise the newest; a manifest that was only generated later does not hide it) | any |
| Docker Swarm nodes managed | information |
| Live drift check | any host differs from its last deployment or cannot be read; *Not assessed* when not run, *No data* when no host with a deployed policy was checked |

"Under a deployed policy" means Segmentra recorded a successful deployment for the host. It is **not verified against the host** unless the live drift check is enabled, which reads every managed host over SSH (a few at a time, so it is slow on large inventories) and compares its live rules with the last deployment, exactly like the Compliance check on the Inventory page. Each host is read under its firewall lock: a host with a deployment or a log-only session in progress is not read and is recorded as `unknown` ("busy"), never as drifted. An `unknown` host makes the drift measurement *Attention*.

## Limitations

- **Segmentra only knows its own data.** Hosts that are not in the inventory are invisible to the report. A control is "supported" by evidence, not proven: an assessor decides.
- **A snapshot, not a history.** Drift, coverage and the security scan are as of the generation time (the audit trail, approvals and deployments cover the period). To show a trend, generate reports regularly and keep them; Segmentra does not schedule them.
- **Lists are capped at 500 rows** per table (the summary counts are exact). Use the CSV datasets and the audit-event export for the rest.
- **The HMAC is not a signature.** It detects that a stored report was altered by someone with database access but without the KEK; whoever holds `SEGMENTRA_KEK_B64` can recompute it (legacy reports only have the unkeyed SHA-256). For evidence that must resist that, export the HTML/JSON and sign or store it elsewhere. Changing the KEK makes keyed reports show a mismatch.
- **Outbound traffic, traffic monitoring and transmission security are not covered** and are shown as "Not covered" with the reason.

## Tested, and not tested yet

**Tested.** On 2026-11-16, against a running API with an empty database: `no_data` / `not_assessed` statuses, HMAC verification, the trigger refusing `UPDATE` and `DELETE`, a report without HMAC verifying as legacy, the HTML and CSV notes, and deleting the generating user. Before that, `npm run test:integration:compliance` (35 checks against the real API): generation, the integrity check and tamper detection (a stored report edited in the database is reported as not intact in JSON and HTML, and verifies again when restored), validation, roles, immutability, a fixture of an unmanaged host and IoT assets with and without a gateway reflected in the counts, the lists and the control statuses, period scoping, thresholds, HTML escaping of hostile names and the Content-Security-Policy, CSV formula neutralisation, and the audit-event dataset. In Chrome: signing in, the page, generating a report, the rendered report, the printable report and the CSV downloads.

**Not tested yet**
- **`npm run test:integration:compliance` after its tamper step was changed for the trigger and HMAC** (not re-run).
- **The live drift check inside a report** (the code path reuses the Compliance check; only its role restriction was tested). Run it on a small inventory first.
- **Large inventories** (thousands of hosts or many thousands of audit events) for generation time and the 500-row caps.
- **Saving the printable report as PDF** in different browsers, and printing layout.
- **Typing into the generate form in a browser session**: real keystrokes did not reach the title field in the automated browser used for testing (the page accepted the same input programmatically); try it by hand.
- The correctness of the **control mapping text** against the current official standards: it is paraphrased and unreviewed by an assessor.

## Not supported yet

- Scheduled or automatic generation, and delivery by email.
- Server-side PDF and digitally signed reports.
- Other frameworks (NIST CSF, CIS Controls, NIS2, DORA, ...), and custom control mappings.
- Reports scoped to a subset of hosts, for example only the hosts of a cardholder-data environment (by tag or VLAN).
- Continuous evidence of allowed and blocked connections (firewall logs) and outbound restrictions.
