# Segmentra User Guide

This guide walks through every step of using Segmentra — from initial setup to deploying firewall policies across your Linux fleet. It covers both deployment executors (SSH Direct and Ansible), firewall learning, policy testing, and the newer capabilities like auto-tagging, templates, integrations, Kubernetes, and OT/IoT.

---

## Table of Contents

1. [Prerequisites](#1-prerequisites)
2. [Initial Setup](#2-initial-setup)
3. [Building Your Inventory](#3-building-your-inventory)
4. [Auto-Tagging with Rules](#4-auto-tagging-with-rules)
5. [Creating Firewall Policies](#5-creating-firewall-policies)
6. [Using Rule Set Templates](#6-using-rule-set-templates)
7. [Visual Topology Design](#7-visual-topology-design)
8. [Approval Workflow](#8-approval-workflow)
9. [Deploying Policies](#9-deploying-policies)
10. [How SSH Direct Deployment Works](#10-how-ssh-direct-deployment-works)
11. [How Ansible Deployment Works](#11-how-ansible-deployment-works)
12. [Firewall Learning (Traffic Discovery)](#12-firewall-learning-traffic-discovery)
13. [Policy Auto-Recommendations](#13-policy-auto-recommendations)
14. [On-Device Policy Testing](#14-on-device-policy-testing)
15. [Troubleshooting & Simulation](#15-troubleshooting--simulation)
16. [Compliance & Drift Detection](#16-compliance--drift-detection)
17. [Integrations](#17-integrations)
18. [Kubernetes Microsegmentation](#18-kubernetes-microsegmentation)
19. [OT/IoT Microsegmentation](#19-otiot-microsegmentation)
20. [Policy Expiry](#20-policy-expiry-time-limited-deployments)
21. [Notifications](#21-notifications)
22. [Security Posture Audit](#22-security-posture-audit)
23. [Background Jobs](#23-background-jobs)

---

## 1. Prerequisites

### On the Segmentra Server

- **Node.js 20.19+ or 22.12+**
- **Docker Desktop** (for PostgreSQL; also for Ansible executor if used)
- **PostgreSQL** (via Docker Compose or external)
- `ssh` and `scp` commands available (included in the Docker container; needed for SSH Direct executor)

### On Target Linux Hosts

- **SSH access** with a dedicated user (not root, since most distros disable root SSH), using a private key (optionally passphrase-protected) or a password. No agent is installed on the host.
- **Full sudo rights**, with or without a password. Segmentra runs its scripts as `sudo sh -c '…'`, so a sudo rule limited to firewall commands is not enough:
  ```bash
  # /etc/sudoers.d/segmentra — sudo asks for a password (set "Privilege escalation" on the credential)
  segmentra_user ALL=(ALL) ALL
  # or passwordless (service account; choose "sudo without password")
  segmentra_user ALL=(ALL) NOPASSWD: ALL
  ```
  Do not enable `Defaults requiretty` for this account. Restrict where it can log in from (see [security.md](security.md#checklist)).
- **No SSH connection rate limit for Segmentra's address.** The SSH Direct executor opens a new connection for every step, about a dozen per host deployment within a minute or two. A limit such as `ufw limit ssh`, an iptables `recent`/`hashlimit` rule, fail2ban or a low sshd `MaxStartups` can refuse some of them; the deployment then fails on that host and the previous rules are put back. Exempt the address Segmentra connects from (for `ufw`: `ufw allow from <segmentra-ip> to any port 22 proto tcp` above the `limit` rule).
- **`scp` on the host.** Policy files are uploaded with `scp`. Segmentra first uses the SFTP subsystem (OpenSSH's default) and, when the host has none (minimal or appliance images), tries once more with the original scp protocol (`scp -O`), which needs only the `scp` program on the host.
- One supported backend: **nftables**, **iptables**, **firewalld**, or **UFW**. `auto` prefers an active firewalld/UFW manager before raw tools.
- Native firewalld/UFW require **Python 3.6 or later** (`python3`), **systemd**, and an already active manager. Firewalld requires the policy API and nftables backend; UFW requires `IPV6=yes` and both IPv4/IPv6 save/restore tools. See [native firewall managers](firewall-managers.md).
- **rsyslog** installed for firewall learning/audit on raw nftables/iptables. Native-manager learning/log-only mode is not yet supported.
- **For rules that survive a reboot** (Segmentra never installs packages or disables firewalld; see [Persistence across reboots](coexistence-and-persistence.md#persistence-across-reboots)):

  | Distribution | nftables backend | iptables backend |
  |---|---|---|
  | Debian, Ubuntu | `nftables` package (`nftables.service`; Segmentra enables it) | `iptables-persistent` package (`netfilter-persistent.service`) |
  | RHEL, Rocky, AlmaLinux (Fedora, CentOS Stream) | `nftables` package (`nftables.service`) and **firewalld disabled** | `iptables-services` package (`iptables` / `ip6tables.service`) and **firewalld disabled** |

  This table covers raw nftables/iptables persistence. With firewalld active, use the native `firewalld` backend instead of a conflicting raw boot service. Native firewalld writes permanent policy XML; UFW writes marked IPv4/IPv6 before-rule blocks. Both verify boot-service enablement and saved/live state, and roll back on persistence failure. Raw persistence on other distributions is unsupported; native manager support depends on its prerequisites, not this distribution table.

---

## 2. Initial Setup

### Step 1: Start Segmentra

**Linux/macOS:**
```bash
./install.sh --development
./run.sh --start --development
```

**Windows (PowerShell):**
```powershell
.\install.ps1 --development
.\run.ps1 -start -development
```

This starts PostgreSQL (port 15432), runs migrations, seeds roles, creates the default admin user, and starts the API (port 8080) and UI (port 5173).

### Step 2: Login

Open `http://localhost:5173` and login with:
- **Username:** `admin`
- **Password:** `admin123` (development default; if `SEGMENTRA_ADMIN_PASSWORD` was set when the database was first seeded, use that instead. Production installs use the `SEGMENTRA_ADMIN_PASSWORD` from `.env`.)

Change the password immediately after first login: **Change password** in the sidebar (every local user has it) asks for the current and the new password. A new password needs at least 12 characters in a production install (8 in development), at most 72 bytes, and must differ from the current one. Changing it ends your other sessions; the dialog keeps the current one.

### Step 3: Configure the Deployment Executor

Go to **Admin** in the sidebar.

Under **Deployment Executor**, choose:
- **Ansible** (recommended) — requires the `segmentra-ansible-runner` Docker container
- **SSH Direct** — lightweight, no Ansible dependency

The hardened Docker override (`docker-compose.hardened.yml`) does not start the Ansible runner, so choose **SSH Direct** there (see [installation.md](installation.md)).

### Step 4: Add SSH Credentials

In **Admin → SSH Credentials**, create a credential:
- **Name:** e.g., "Global SSH Key"
- **Username:** The sudo-capable user on target hosts (e.g., `segmentra`)
- **Private Key:** Paste the private key (OpenSSH or PEM format), plus its **passphrase** if it has one (checked when saving)
- **Privilege escalation:** *sudo without password*, *sudo with the login password* (password credentials only) or *sudo with a separate password* (enter the sudo password)
- **Applies to:** which hosts use the credential automatically:
  - *All hosts (global)*: the default for every host without a more specific credential (the newest global one wins);
  - *Hosts with tag* / *Hosts in VLAN* / *A specific host*: pick the tag, VLAN or host;
  - *Not assigned (manual use)*: never chosen automatically; use it in a discovery profile or assign it to hosts explicitly.
- **Priority** (optional): breaks ties when several credentials match at the same level, e.g. a host with two tags that each have a credential. Higher wins.

For each host Segmentra uses: the credential assigned to the host (Inventory → edit host → *SSH credential*, admins only) → a credential for that host → for one of its tags → for its VLAN → the global one. The **SSH credential** column in Inventory → Hosts shows the result for every host, e.g. `demo-boxes (global)` or `web-creds (tag web)`. Use **Edit** in the credential list to change a credential's name, scope or priority (and, for password credentials, the password) without re-entering the key; **Delete** is refused while a discovery profile uses the credential or hosts are assigned to it.

Example: keep one global credential for most servers, and add a credential for the tag `web` for the web servers that use a different account. Only hosts tagged `web` switch to it.

Keys, passphrases and passwords are encrypted at rest using AES-256-GCM. The sudo password is sent to `sudo -S` on standard input, never on a command line (see [security.md](security.md#how-secrets-are-used-when-connecting-to-hosts)).

### Step 5: (Optional) Configure Management VLAN

In **Admin → Management VLAN (Baseline SSH Access)**, select the VLAN used for SSH management access (the VLAN needs a subnet, and not `0.0.0.0/0` or `::/0`). This enables:
- Automatic SSH baseline rules in compiled policies (SSH from the management VLAN subnet is always allowed)
- Safety guardrails that prevent deployments from locking out administrators

Without a management VLAN, SSH is allowed from any source so hosts cannot be locked out. Once set, only an admin can change the management VLAN's subnet, and the VLAN cannot be deleted while it is the management VLAN (`409 management_vlan_in_use`). If the setting points to a VLAN that no longer has a usable subnet, deployments, renders and session starts are refused with `management_vlan_invalid` until an admin fixes it.

---

## 3. Building Your Inventory

### Step 1: Create Tags

Go to **Inventory → Tags** tab and create tags that describe your server roles:
- `web-server`, `db-server`, `app-server`, `monitoring`, `dmz`, etc.

Tags are the primary way to group hosts for policy targeting. Tag names are trimmed and unique ignoring case. A tag (or VLAN) cannot be deleted while policy or template rules, or an SSH credential's scope, reference it (`409`). Assigning or removing a tag or VLAN that an SSH credential is scoped to (on a host, in bulk, by CSV import or through a tag rule) needs an admin (`403 credential_scope_change_requires_admin`), because it changes which credential a host uses.

### Step 2: Create VLANs

Go to **Inventory → VLANs** tab and add your network VLANs:
- **VLAN Tag:** The 802.1Q tag number (e.g., 100)
- **Name:** Descriptive name (e.g., "Production Data")
- **Subnet:** CIDR notation (e.g., `10.0.100.0/24`) — used for management baseline and CIDR matching. Changing the subnet of a VLAN that a discovery profile scans needs an admin, and such a VLAN cannot be deleted

### Step 3: Add Hosts

Go to **Inventory → Hosts** tab. Long lists are paged: a bar below the table shows the range ("Showing 51 to 100 of 203 hosts"), First/Previous/Next/Last, and **Rows per page** (25, 50, 100 or 250; the server pages the hosts, so filters apply to the whole inventory). The **VLANs** tab and the **Policy Sets** page have the same bar (10, 25, 50 or 100 rows).

**Individual hosts:**
- Click **+ Add Host**
- Enter hostname, management IP, SSH port (default 22)
- *SSH listen port on the host (optional)* (admins only): fill it in only when Segmentra reaches the host through a port forward (NAT gateway, bastion), so the SSH port above is not the port sshd listens on. The management SSH rule then opens the listen port; empty means the same as the SSH port
- Select firewall backend (`auto`, `nftables`, `iptables`, `firewalld`, or `ufw`)
- **Docker** section: mark the host as a Docker Swarm node (swarm name, manager/worker, address; these three fields are admin-only) so the cluster ports between the nodes are always allowed, and optionally apply your inbound rules to Docker-published ports (they never reach the INPUT chain, so ordinary rules do not restrict them). The published-ports switch and *encrypted overlay* can only be changed by an admin. iptables and nftables only; see [docker-swarm.md](docker-swarm.md)
- Assign VLAN and tags. Hostnames are unique ignoring case. Operators can rename a host as long as it stays in the same project; a new name that moves it to another project needs an admin (`403 project_change_requires_admin`), because "Same project only" rules follow the project
- *SSH credential* (admins only): leave *Automatic (by credential scope)* or assign a credential explicitly

**Bulk import via CSV:**
- Click **Bulk Import** and upload a CSV file with the header `hostname,mgmt_ip,ssh_port,vlan,tags,firewall_backend,enabled` (`vlan` = VLAN name or tag number, `tags` = comma-separated tag names; only `hostname` is required). Header names must be these columns (case, spaces and `-` versus `_` do not matter); other columns are ignored and listed in the result, and a duplicated column is refused. For an existing host, a missing column or an empty cell keeps the stored value; `enabled` must be a valid boolean
- `firewall_backend` accepts `auto`, `nftables`, `iptables`, `firewalld`, and `ufw`.

### Step 4: Add Network Interfaces

For hosts with multiple NICs, add interfaces through the API (there is no UI for this yet): `POST /api/hosts/:id/interfaces` with
- **name:** e.g., `eth0`, `ens192`, `bond0`
- **role:** e.g., `management`, `data`, `backup`, `storage`, `dmz`
- **ip address:** (optional)

Interface roles are used when policies target specific interface roles instead of all interfaces. Interface names are unique per host, and a host has at most one primary interface (marking a new one demotes the old one). When an approved or pending policy version that applies to the host uses an interface role or name scope, only an admin can add or delete an interface with that role or name, or change its role, name or enabled state (`403 interface_in_approved_policy`); address, VLAN and the primary flag stay free.

A host cannot be deleted while a learning or policy-test session is running on it (`409 host_has_active_session`).

### Step 5: Verify Host Readiness

Click **Check Readiness** on a host row to verify:
- The selected backend is installed and accessible; native-manager prerequisites and active state are verified
- sudo works with the credential's privilege escalation setting (`sudo -n` or `sudo -S` with the sudo password) and runs `sh` as root; a wrong sudo password, a missing password, `requiretty` or an account not allowed to run `sh` as root are reported as specific errors
- The `nf_tables` kernel module is loaded (for nftables; a warning only)
- Firewall backend is auto-detected if set to `auto`, preferring active firewalld/UFW; conflicting active managers or failed detection stop deployment

The result is shown as a short summary: a headline (**Ready to deploy**, **Ready to deploy, with notes** or **Not ready**), the firewall in use, and one titled finding per issue in plain words (for example *Rules are lost on reboot*, *Ansible needs Python*). Anything that blocks a deployment is red, notes that need your attention are amber and informational ones grey. The raw technical messages are under **Technical details**.

### Step 6: (Optional) Discover Hosts Automatically

Instead of adding hosts by hand, use **Inventory → Discovery**:

1. Click **+ New Discovery Profile** (admin).
2. Add one or more **target sets**: an SSH credential (existing, or a new one added inline), the networks to scan (IPv4 CIDRs and/or VLAN subnets) and the SSH port.
3. Choose a schedule (manual only, or every N minutes/hours) and the tag for new hosts (default `new-server`).
4. Click **Run Now** (operator/admin) or wait for the schedule.

Saving a profile records the subnets its VLAN targets resolve to. If an admin later changes such a VLAN's subnet, runs are refused (`409 discovery_targets_changed`; scheduled runs end FAILED) until an admin opens the profile and saves it again.

A run TCP-probes the SSH port on every address, logs in read-only with the target set's credential, and imports hosts that are not in inventory yet; existing hosts are left untouched. Each imported host is assigned the credential that logged in. Credentials added inline are stored as *Not assigned* unless you make them global, so they never change the credential of other hosts. The run history shows per-address results (imported, already present, login failed and why).

Limits: IPv4 only, at most a /20 (4096 addresses) per network and 8192 addresses per run; one run per profile at a time. A running run refreshes a heartbeat every 30 seconds; at startup and in the scheduler only runs whose heartbeat is older than two minutes (or that are older than six hours) are marked FAILED.

---

## 4. Auto-Tagging with Rules

Instead of manually tagging every host, create rules that automatically assign tags based on host attributes.

### Step 1: Create a Tag Rule

Go to the **Inventory → Auto-Tagging** tab:

1. Click **+ Create Tag Rule**
2. **Name:** e.g., "Tag web servers by hostname"
3. **Target Tag:** Select the tag to assign (e.g., `web-server`)
4. **Criteria:**
   - Field: `hostname`
   - Operator: `matches` (regex)
   - Value: `^web-.*`
   - Logic: `AND` or `OR` for multiple conditions

Use **Preview Matches** to see which hosts the criteria match before saving. When you save, the rule is applied right away.

### Step 2: Evaluate the Rule

Click **Evaluate** on a rule to run it against all hosts again. The result shows how many hosts matched.

### Step 3: Review Matches

Click the rule to see which hosts matched and received the tag. Tags assigned by rules are stored with `source: rule`; manually assigned tags are never overwritten or removed by rules.

### Automatic Evaluation

A background job evaluates all enabled rules every 5 minutes. **Run All Rules Now** runs all rules immediately.

### Example Rules

| Rule Name | Condition | Tag |
|-----------|-----------|-----|
| Web servers | hostname matches `^web-.*` | `web-server` |
| Production hosts | environment equals `production` | `production` |
| VLAN 100 hosts | vlan_tag equals `100` | `prod-data` |
| Red Hat family | os_family matches `^(rhel\|centos\|rocky)$` | `rhel-family` |
| Monitoring subnet | mgmt_ip in_cidr `10.0.50.0/24` | `monitoring` |

---

## 5. Creating Firewall Policies

### Step 1: Create a Policy Set

Go to **Policy Sets** in the sidebar and click **+ Create Policy Set**:

- **Name:** e.g., "Web Server Firewall" (unique ignoring case)
- **Scope Type:**
  - `TAG` — applies to all hosts with a specific tag
  - `VLAN` — applies to all hosts in a VLAN
  - `HOST_LIST` — applies to explicitly selected hosts
- **Scope Target:** Select the tag, VLAN, or hosts

The scope is also checked at deployment: targets outside it need a deployment approval (see [Deploying Policies](#9-deploying-policies)).

### Step 2: Create a Policy Version

Click **Edit rules** on the policy set, in the Policy Sets list or on its page. The first time this makes version 1 as a DRAFT. Later it opens the draft you are working on, or, when the newest version is already approved or deployed (and therefore frozen), makes a new DRAFT with the same rules so you can change them; the frozen version stays on the servers until the new one is approved and deployed. In the list, the arrow in front of a policy set shows all its versions with their status and next step. (**+ Empty version** starts a version without rules; **New draft from this** on an older version copies that one.) On the version page, set the **Interface Scope (Policy Level)** and click **Update Interface Scope**:
  - `INTERFACE_ROLE` (recommended) — e.g., apply only to `data` interfaces
  - `ALL_INTERFACES` — apply to every interface on the host
  - `INTERFACE_NAME` — apply to specific named interfaces (e.g., `eth0`)

Individual rules can override the interface scope.

**New versions start with "All interfaces".** Hosts found by Discovery have no interfaces recorded, and an interface-role scope can only be evaluated on a host that has interfaces with that role. Choose "Interface Role" or "Interface Name" only for hosts whose interfaces you have recorded. (Versions created before this default changed may still carry the old role `data`; on a host without interfaces they now fail with the message below until you create a new version with "All interfaces" or record the host's interfaces.)

**A scope must match something.** For a role scope, the host needs an *enabled* interface with that role; for a name scope the names must be listed. If a scope matches no interface on a host, compiling for that host **fails with a clear error** instead of widening the rule to all interfaces (which would silently make an interface-restricted rule apply everywhere). Fix the host's interfaces or the scope, then deploy again.

### Step 3: Add Rules

Add firewall rules to the version. Each rule specifies:

| Field | Options | Example |
|-------|---------|---------|
| **Direction** | IN, OUT, BOTH, FORWARD (through a gateway) | `IN` |
| **Action** | ALLOW, DENY | `ALLOW` |
| **Protocol** | tcp, udp, icmp, any | `tcp` |
| **Ports** | Single, comma-separated, or range (stored without leading zeros: `00080` becomes `80`) | `80,443` or `8000-9000` |
| **Source Type** | CIDR, TAG, VLAN, HOST | `TAG` |
| **Source Value** | IP/CIDR or entity ID | Select "app-server" tag |
| **Destination Type / Value** | FORWARD rules only: IoT device, CIDR, VLAN, TAG, HOST | an IoT device |
| **Log Mode** | NONE, LOG, LOG_RATE_LIMITED. LOG writes a kernel log line for every packet the rule decides (prefix `SEGMENTRA: ALLOW|DENY <comment>: `, before the verdict); LOG_RATE_LIMITED caps it at 5 lines/s (burst 10). On nftables and iptables the log rule precedes the verdict rule, so the rate limit never changes the verdict; on firewalld it is the rule's own log element. | `NONE` |
| **Comment** | Free text | "Allow HTTPS from app tier" |

FORWARD rules filter traffic routed *through* a host, such as an IoT/OT gateway; see [iot.md](iot.md).

### Step 4: Preview Compiled Output

There is no render button in the UI. Operators, approvers and admins can call `GET /api/policy-versions/:versionId/render/host/:hostId` to see the nftables/iptables rules or native firewalld/UFW artifact generated for one host. It returns:
- The compiled ruleset text
- SHA-256 hash of the output
- Which firewall backend will be used

In **Inventory → Hosts**, **View Visualization** shows a diagram of the policies that apply to a host.

### Rule Evaluation Order

Rules are evaluated in `order_index` order. Each rule of a version has its own order index: a second rule with the same index is refused (`409 duplicate_order_index`), and **+ Add Rule** proposes the next free one. The compiled output follows:
1. Baseline rules (loopback, established/related, management SSH, DHCPv6 client replies; the output chain also starts with loopback and established/related accepts, so outbound DENY rules only affect new connections)
2. User-defined rules (in order_index order)
3. Default deny for **inbound** traffic. Outbound traffic is allowed unless an OUT rule denies it, and forwarded traffic is only filtered for devices protected by a gateway.

Segmentra only manages its own rules: on nftables the table `inet segmentra`, on iptables the chains `SEGMENTRA-IN`, `SEGMENTRA-OUT` (and `SEGMENTRA-FWD` for forwarding), reached by jumps from `INPUT` / `OUTPUT` / `FORWARD`. In those chains an ALLOW returns to the built-in chain (`RETURN`) instead of accepting, so other tools' rules (Docker, fail2ban, Kubernetes) are left alone and still apply.

Firewalld uses reserved native policy objects; UFW uses marked blocks in its before-rules files. Native allows can be terminal within the manager, and existing administrator rules can still affect other traffic. Firewalld non-forward rules require `ALL_INTERFACES`; native learning/log-only mode is rejected. See [native semantics and limits](firewall-managers.md#rule-semantics-and-limits).

---

### Layering: a shared baseline under several policy sets

Each deployment writes a host's whole Segmentra ruleset, so without layering every policy set has to repeat the rules all servers need (SSH from the bastion, monitoring). With layering you keep those in one policy set and let the others build on it:

1. Create the baseline policy set, add its rules and get a version approved, as for any other set.
2. On another policy set, choose it under **Builds on** (when creating the set, or on the set's page) and get a version of that set approved.

From then on a deployment of the second set puts both on the hosts as one ruleset: the baseline's newest approved version first, then the set's own rules. How it behaves:

- **Order.** Baseline rules are evaluated first, so a baseline DENY cannot be overridden by the set. In Active Rules they are listed as "base".
- **Approvals.** Nothing new: the baseline and the set are each approved as before. The base a set builds on is part of what an approval covers, so after changing **Builds on**, the set's approved versions answer `version_changed_since_approval` until a version is approved again (clone the current one and submit it). The approver sees it: the Approvals list and the version page say "Builds on *name* v*n* (*k* rules)" and show the base rules on request. Whoever changes **Builds on** (or the set's scope) is recorded as an editor of the set's versions that are not approved yet and cannot approve them.
- **High-risk rules in the baseline.** A deployment needs the deployment approval when its own version *or* the baseline version it uses is high-risk for the targets. The reason names the baseline.
- **Changing the baseline.** Approve a new baseline version. Nothing is deployed automatically: within minutes the Dashboard lists the hosts of every set built on it as out of date, and **Redeploy** brings them up to date with a normal deployment.
- **One version per deployment.** The baseline version is fixed when the deployment is created and shown on its page; retries and resumes use the same one. An expiry REVERT puts back the previous deployment's rules with the baseline version it had.
- **Limits.** One level only (a baseline cannot build on another set). The link is not part of policy-as-code documents or the configuration backup yet: set it again after an import. Kubernetes manifests, the IoT coverage view, the excessive-rules audit and recommendation de-duplication look at each set's own rules only.

### Add-on policies: extra rules per tag, VLAN or list of servers

A server gets its whole Segmentra ruleset from one policy. So when a server already has a policy (for example the one a project template generated for `pgsql01`) and you deploy a second policy to it, the second one replaces the first. An **add-on policy** is how you give servers extra rules **on top of** the policy they already have.

Example. The project template gives every `pgsql01` "tcp 5432 from the `worker-1` of the same project". Some servers, in any project, are monitored and carry the tag `monitored`. They also need "tcp 9100 from 10.99.0.5".

1. **Policy Sets → + Create Policy Set**: name it "Monitoring", choose the scope (tag `monitored`) and tick **Additive: add this policy along with any other rules the servers run**.
2. Add the rule in a version and have it approved, as for any policy.
3. Nothing is deployed at that moment. Within about ten minutes the servers with the tag are listed as **out of date** (Dashboard, and "Keep the servers up to date" on a project template).
4. Deploy those servers manually with their own policy after changing add-on membership. The add-on rules are part of that deployment.

A `pgsql01` with the tag then has both rules; a `pgsql01` without it has only the first. The project template itself is not touched and does not need to know about the add-on.

How it behaves:

- **Never deployed by itself.** An add-on policy has no Deploy button and `POST /api/deployments` answers `409 addon_policy_not_deployable`. A server that has no policy of its own gets nothing from an add-on.
- **Order.** Baseline rules first, then the server's own policy, then the add-on rules (several add-ons in name order). An add-on can therefore add access but cannot override a rule of the policy it is added to, whatever order numbers that policy uses. In Active Rules the rules are marked "add-on: name".
- **Renaming.** Because the names decide the order when several add-ons apply to a server, only an admin can rename an add-on policy that has an approved version (`403 addon_rename_requires_admin`).
- **Approvals.** Nothing new. The add-on is approved like any policy version, and the deployment that carries it is an ordinary deployment. As with any tag or VLAN scope, a server that entered the add-on's scope **after** the add-on version was approved needs the deployment approval, and the reason names the add-on. The Approvals list marks the version as "Add-on policy". Whoever turns the switch on or off, or changes the scope, cannot approve the set's versions that are not approved yet.
- **High-risk rules in an add-on.** An add-on is never deployed by itself, so its rules are judged with the deployments that carry them: a deployment whose targets get a high-risk add-on version needs the deployment approval, like the same rule in an ordinary policy. For eligible automatic deployments, such as a first deployment to a new host, the project template creates the deployment and leaves it waiting for approval.
- **Changes reach the servers by redeployment.** A new approved add-on version, a server that gets or loses the tag, turning the switch off: each makes the affected servers out of date, and one normal deployment of their own policy brings them up to date. Removing the tag and redeploying removes the add-on rules.
- **One version per deployment.** Which add-on versions a deployment uses is fixed when it is created and shown on its page. An expiry REVERT puts back the previous deployment's rules with the add-ons it had.
- **The switch is part of the approval.** Turning **Add-on policy** on or off on a policy set with approved versions makes them answer `version_changed_since_approval` until a version is approved again (clone the current one and submit it). A policy set that was already deployed by itself cannot become an add-on (`409 addon_policy_has_deployments`): create a new policy set for the add-on rules.
- **Limits.** An add-on has no base and cannot be a base, and a policy set generated by a project template cannot be one. Previewing or testing an add-on version by itself shows its own rules only. The switch is not part of policy-as-code documents or the configuration backup yet: set it again after an import. Kubernetes manifests, the IoT coverage view, the excessive-rules audit and recommendation de-duplication look at each policy set's own rules only.

### Project templates: one list of who may talk to whom, for every project

**Policies → Templates → Project Templates** is the simple way to use projects. Instead of creating tags, auto-tagging rules and one policy set per role by hand, you write one list and Segmentra creates them.

A project template always means **inside the same project**. With the line "worker-1 to pgsql01, tcp 5432", the `pgsql01` of each project accepts only the `worker-1` of its own project.

**1. Who may talk to whom.** One line per allowed communication:

| From | To | Protocol | Ports |
|---|---|---|---|
| Server `worker-1` | Server `pgsql01` | TCP | 5432 |
| Server `worker-1` | Server `worker-2` | TCP | 8080 |
| Outside address `10.99.0.5` | Server `pgsql01` | TCP | 9100 |

- A **server** is named by its hostname up to the first dot: `worker-1.customer.country.project1` is `worker-1`. The field suggests the names that exist in your inventory.
- A name ending in `*` means any ending: `worker-*` covers `worker-1`, `worker-2` and so on. A server must match one name only, so `worker-*` and `worker-1` cannot be used in the same project template.
- **Outside address** is for something fixed outside the projects, for example a monitoring server or a SOC collector.
- Everything inbound that is not listed is blocked on the servers named in the list. Segmentra's own management SSH always stays open. A server that appears only in the From column gets a policy that allows nothing in.

**2. Which projects.** Tick the projects the project template applies to, or choose "All projects, including ones added later". Hosts without a project are not covered by project templates.

**3. Policies.** After **Save**, click **Generate policies**. Segmentra creates, per server name, a tag `bp-<name>`, an auto-tagging rule that gives the tag to every server with that name, and a policy set `<blueprint>: <name>` with a draft version. Nothing is active yet. Then:

- **Submit drafts for approval** submits every draft version.
- **Approve waiting versions** (approver or admin) approves them through the normal approval. As everywhere, you cannot approve a version you created, edited or submitted yourself, unless **Allow users to approve their own changes** is on (see [Approval Constraints](#approval-constraints)).
- **Create deployments** creates one deployment per server name for the servers in the selected projects. They are only created: start each one on the Deployments page, where the readiness check and, if needed, the deployment approval apply as usual.

**4. Keep the servers up to date.** A firewall holds addresses, not names. When a server joins or leaves a project, the policies stay the same, but firewalls must be written again. Example: project 1 has `worker-1` (10.0.0.1) and `pgsql01`, whose firewall allows port 5432 from 10.0.0.1. You add a second worker, 10.0.0.2. Now two firewalls are behind: the new worker has no rules, and `pgsql01` still lists only 10.0.0.1.

This card finds those servers and says why each needs a deployment:

| Shown as | Meaning |
|---|---|
| New server: it has no rules yet | The server joined a selected project and has its tag, but nothing was deployed to it |
| Out of date | The approved version compiles to other rules for this server than the ones deployed: a server it talks to joined, left or changed address, or a setting its rules depend on changed (the management VLAN, the server's own SSH port, interfaces or Docker settings, a Segmentra upgrade). From the out-of-date check, which runs every 10 minutes; **Check again now** runs it at once |
| The baseline or an add-on policy changed since this server was deployed | Out of date because a newer version of the baseline or of an add-on policy was approved (or an add-on now applies to it, or no longer does). Deploying rolls out those rule changes |
| Has no rules from this project template yet (it runs "...") | The server's current policy comes from another policy set. Deploying replaces it |
| Runs v1; a newer version is approved | A newer version of its policy was approved and not yet deployed here |
| Waiting for auto-tagging | A new server that has not received its tag yet (a few minutes at most) |

**Deploy to these N servers** creates one deployment per policy for exactly these servers and starts it. New servers go into a deployment of their own, because a server that joined after the policy was approved needs a deployment approval; that deployment is only created and waits under Approvals, as does any deployment of a high-risk policy. Servers that already have an open deployment are not deployed twice. Nothing is ever deployed without this click: Segmentra does not change a firewall on its own.

**Automatic updates (optional, admin only).** At the bottom of card 4 an admin can turn on **Automatic updates** for this project template. Segmentra then does the click by itself every five minutes, with these limits:

- Only **new servers** and **out-of-date servers** are handled. *New* means a server with no policy at all, or one that runs another generated policy of this same project template. *Out of date* means the approved version compiles to other rules today: usually a server joined, left or changed address, but also a changed management VLAN, a changed setting of the server itself (SSH port, interfaces, Docker) or a Segmentra upgrade that changes the generated rules. The limit per run below bounds all of these.
- **Temporary policies and removed rules need a person.** Automatic updates skip hosts whose latest successful deployment has an expiry date or was removed on expiry. A manual deployment can put them back under automatic management. Queued automatic deployments repeat this check after taking the host lock.
- **Add-on history.** From migration 070, Active Rules and deployment history use the ordered add-ons recorded for each host. Joining, leaving or reordering add-ons requires a manual refresh. Older deployments with add-ons have no per-host record. Active Rules labels the estimate based on today's inventory and automatic refresh waits for a manual deployment. A fresh preview uses current membership.
- **Rule changes are never deployed automatically.** A newer policy version, a new **baseline** version and a new **add-on** version always need a person: a server whose last deployment used another baseline version or other add-on versions than a deployment would use today is left alone, and the last run's result names it. The same goes for a server whose current policy comes from a **policy set outside this project template** (for example a temporary incident policy, or another project template that covers the same server): automatic updates never replace it. The button above still offers these servers, because there a person decides.
- **Approvals are never skipped.** Every automatic deployment is created through the same checks as a manual one. One that needs approval (a new server that joined after the policy was approved, a high-risk policy) is only created; it waits under Approvals and is then started by a person. One that needs no approval starts within a minute.
- **A limit per run** ("At most N servers per run", default 20, at most 500). When more servers than that would change, nothing is deployed and the card says so, because that many changes at once usually mean a mistake (a wrong hostname pattern, a bulk import). Use the button after checking.
- **No retries.** A server whose last deployment of the version failed or was cancelled is left to you.
- The deployments are created **in the name of the admin who turned it on**, and the audit log marks them as automatic (`PROJECT_BLUEPRINT_AUTO_UPDATE`, and `automatic` on `DEPLOYMENT_CREATED`). If that admin is deactivated or loses the admin role, the automatic runs stop until an admin turns them on again.
- It is off for every project template until an admin turns it on, and **Turn off** stops it at once. `SEGMENTRA_TEMPLATE_AUTO_UPDATE_INTERVAL_MINUTES` sets the interval (default 5; 0 disables automatic runs on the whole installation).

What this means for security: with automatic updates on, adding or renaming a server in the inventory can open that project's firewalls to it without a second person looking. Turn it on only where the inventory itself is controlled.

**5. Check the projects.** The last card lists, per project, the names in the list that have no server there and the servers there that the list does not name. Look at it before deploying.

**Changing the list.** Edit the lines, save, and click **Generate policies** again. Only the server names whose rules changed get a new draft version; it must be approved and deployed like the first one. Servers keep their current rules until then.

**Adding a project or a server.** Add the servers to the inventory with the usual names. They get their tags automatically, and card 4 then lists them and the servers whose lists must be updated. Tick the new project in the project template (not needed with "All projects") and click **Create deployments**. Because the servers joined after the versions were approved, these deployments need the usual deployment approval.

**Baseline policy.** If every server should also get some common rules (monitoring, backup, jump host), put those rules in an ordinary policy set, have it approved, and choose it in the project template's **Baseline policy** field. Every policy the project template generates then builds on it: a server gets the baseline's rules first and the project template's rules after them, in one deployment. The baseline must have an approved version before deployments can be created. If you choose another baseline later (or none), click **Generate policies** again: approvals given before the change no longer count, so the page creates new drafts with the same rules to submit and approve. A policy set that a project template uses as its baseline cannot be deleted.

**Large inventories.** A project template makes one policy per server name, not per server or per project: 3000 servers in 300 projects with the same 7 names are 7 policies. Use `worker-*` instead of listing `worker-1`, `worker-2`, ... The project list has a search box with "Tick the N found"; the Policies table shows a count per server name with a **Show** button; the check card lists only the projects with something to look at. On **Policy Sets**, filter by **Project** (the policy sets whose scope contains a server of that project), by **Made by** (by hand, or a project template) and by **Versions** (deployed, approved, waiting for approval, draft, rejected, nothing approved yet).

**What to know**

- The generated policy sets are ordinary policy sets, marked "Generated from a Project Template". Do not edit their rules by hand: the next Generate adds a new draft with the project template's rules.
- **Extra rules for some servers** (monitoring, backup) do not belong in the project template. Write them as an [add-on policy](#add-on-policies-extra-rules-per-tag-vlan-or-list-of-servers) for a tag, VLAN or list of servers: its rules are added on top of the generated policy and survive every Generate.
- One server gets its rules from one policy set. If a server is covered by two project templates, or by a project template and a hand-made policy set, the one deployed last replaces the other.
- A line between two servers creates only the inbound rule on the destination. Segmentra does not restrict outbound traffic unless a policy contains a deny rule, so nothing is needed on the source.
- Removing a name from the list does not delete its policy set or change any firewall. The screen lists such policy sets under "No longer in the list".
- Deleting a project template deletes only the list. The policy sets, tags and auto-tagging rules it generated stay.
- A version that is high-risk by the normal rules (for example a line without ports) makes its deployment need approval, as for any policy.
- Project templates are not included in the configuration backup or in policy as code. The policy sets they generated are.

### Projects: one policy for many projects with the same layout

Use this when you run several copies of one layout (one per customer, country or project) whose servers have look-alike names but different addresses: `worker-1.customer.country.project1`, `worker-2.customer.country.project1`, `pgsql01.customer.country.project1`, `barman.customer.country.project1`, and the same again for `customer.country2.project1` and `customer.country.project2`. The communication inside each copy is always the same, and copies must not reach each other.

A rule that allows "from tag `worker`" normally means every host with that tag, in every project. With **Same project only** ticked on the rule's tag source, each host gets only the workers of **its own project**. So the policy is written and approved once and serves every project.

**How a host gets its project.** By default it is everything after the first dot of the hostname: `worker-1.customer.country.project1` and `pgsql01.customer.country.project1` are both in project `customer.country.project1`; `worker1.customer.country.project2` is in `customer.country.project2`. The Inventory shows each host's project under its name. An admin can change the pattern under **Admin → Projects** (with a preview of the result for the current hostnames).

**Reviewing the projects before you deploy.** **Inventory → Projects** lists every project with the number of hosts and the roles (tags) found in it; click a project to see its hosts, their addresses, tags, the **current policy** of each (the policy whose rules are on the server now: the last one deployed to it, with its baseline) and whether the project came from the hostname or was set by hand. Hosts without a project are listed separately. A project with a single host is marked, because it is usually a misspelled name. **Show in Hosts list** opens the Hosts tab filtered to that project (the Hosts tab also has a **Filter by Project** box). Projects are not stored anywhere: the list is read from the hostnames each time, so it always shows exactly what a deployment will use.

**A server that is not part of any project.** Not every server belongs to a project: `server.example.org` only shares a domain with 500 others. With the default pattern such servers would all appear as one project named after the domain. Either make the pattern stricter under Admin (for example `^[^.]+\.([^.]+\.[^.]+\.[^.]+)$`, which needs three parts after the server name), or choose **Not part of a project** in the host form's Project dropdown (admin). Such a server has no project whatever its hostname looks like; project templates and "Same project only" rules do not cover it. It can be changed later on the host.

**Discovery.** A discovery profile has **Project of the hosts found**: *Automatic* (read from each hostname), *Not part of a project*, an existing project, or a new one. It is written to each host the profile imports and can be changed on the host afterwards; hosts already in the inventory are not touched.

**A host whose name does not show its project.** In the host form, an admin picks the project in the **Project** dropdown: *Automatic* (read it from the hostname, the normal choice), one of the existing projects, or *Add a new project...* to type a name. Picking from the list avoids spelling differences. Project names are stored in lower case, so `Project1` and `project1` are the same project; `project1` and `projekt1` are two different projects, which the Projects tab makes visible.

**Setting it up**

1. **Roles from names.** Create one tag per role (`worker`, `pgsql`, `barman`) and an auto-tagging rule for each (Inventory → Auto-Tagging), for example hostname matches `^worker-?[0-9]+\.` → `worker`, `^pgsql` → `pgsql`, `^barman\.` → `barman`.
2. **One policy set per role**, scoped to the role tag. In each, add the rules with a tag source and tick **Same project only**:

   | Policy set (scope) | Rule |
   |---|---|
   | `workers` (tag `worker`) | ALLOW tcp/xxx from tag `worker`, same project only |
   | `postgres` (tag `pgsql`) | ALLOW tcp/5432 from tag `worker`, same project only |
   | `barman` (tag `barman`) | ALLOW tcp/xxx from tag `pgsql`, same project only |

3. Traffic from fixed places outside the project (monitoring, the SOC) goes in a baseline policy set that these sets **build on** (see Layering above), with ordinary CIDR sources.
4. Check **Inventory → Projects**: every project should show the hosts and roles you expect.
5. Submit, get each version approved, deploy.

**Day to day**

- **A new project:** add or discover its servers. They get their role tags and their project from their names. Create a deployment of the already approved versions for them; no new policy and no new rule approval. (A host that joined a tag after the version was approved needs the usual deployment approval.)
- **A server added to an existing project:** the other servers of that project are listed under **Out-of-date policies** on the Dashboard, because their rules do not contain the new address yet. **Redeploy…** brings them up to date. Servers of other projects are not affected.
- **Changing the template:** edit the rule in a new version, get it approved once, deploy it to all projects.

**What to know**

- The option exists on **tag** sources only, and compares the project of the tagged host with the project of the host the rule is deployed on.
- A host **without a project** (its name does not match the pattern and no project was set by hand) gets no addresses for such a rule: the rule allows nothing there. It never falls back to "every host with the tag".
- The project comes from the hostname, so **renaming a host moves it to another project's rules at the next deployment**. Nothing changes on a firewall by itself: the affected hosts are listed as out of date. The same holds when an admin changes the pattern or a host's project; both are in the Audit Log.
- Ticking or clearing the option changes the rule, so it needs a new approved version like any other rule change.
- Preview, safety check, policy tests, the connection simulation and Active Rules all resolve the source for the host in question. **Search by IP** lists such rules for an address without checking the project, and says so.
- Kubernetes generation skips these rules with a warning (a namespace has no project).

---

## 6. Using Rule Set Templates

A rule set template is a named list of firewall rules, nothing more. It is not tied to servers or tags and is never deployed itself. You use it while writing a policy: **Add from templates** copies the rules of one or more templates into the draft. The screen is **Policies → Templates → Rule Set Templates** (it was called Templates, or Policy Templates, before).

Typical templates: "Monitoring" (the ports your monitoring needs), "Backup", "Web server standard".

Which tool for which job:

| You want | Use |
|---|---|
| A policy for all servers with a tag | A policy set (Policy Sets) |
| Policies for the servers of a project, by hostname | A [project template](#project-templates-one-list-of-who-may-talk-to-whom-for-every-project) |
| Ready-made rules to copy into policies you write | A rule set template |
| Rules that are the same everywhere and follow every change | A baseline policy set ("Builds on") |

### Step 1: Create a Template

Go to **Templates → Rule Set Templates** in the sidebar:

1. Click **+ New Template**
2. **Name:** e.g., "Web Server Standard"
3. **Category:** (optional) e.g., "Application Servers"

The new template opens at once so you can add its rules. A template has no tag and no servers: the policy you add its rules to decides where they apply.

### Step 2: Add Template Rules

Add rules (same fields as policy rules, including FORWARD rules with a destination):
- Allow TCP 80,443 IN from 0.0.0.0/0
- Allow TCP 53 OUT to DNS servers
- Allow TCP 443 OUT for package updates

### Step 3: Add the rules to a policy

Open a DRAFT (or REJECTED) version of any policy set and click **+ Add from templates**. Tick one or more templates and confirm:

- The rules are **copied** to the end of the version's rule list, in the order of the templates. From then on they are ordinary rules: edit, reorder or delete them.
- A rule the version already has is not added twice (the same direction, action, protocol, ports, source, destination, interface scope and logging). This also applies when two templates contain the same rule.
- A rule whose tag, VLAN, host or IoT asset no longer exists is left out, and the message says so.
- Changing a template later does not change policies that already copied from it. If rules must stay identical everywhere, put them in a baseline policy set instead.
- Everyone who wrote one of the templates is recorded as an editor of the version, so none of them can approve it.

The version is then submitted, approved and deployed like any other.

### Templates made with an older release

Earlier releases let a template carry a target tag, an "auto-apply" switch and a "Generate policy" (Instantiate) button that created a policy set straight from the template. These are no longer on the screen: a template is only a list of rules. A template that still has auto-apply on keeps creating a DRAFT policy set when a server gets its tag, and the list shows it in red with a **Turn off** button. The API calls (`POST /policy-templates/:id/instantiate`, `targetTagId`, `autoApply`) still exist for scripts.

---

## 7. Visual Topology Design

Design policies visually by drawing network flows between groups.

### Step 1: Create a Topology View

Go to **Topology** in the sidebar:
1. Click **+ New View** and give it a name

### Step 2: Auto-Discover (Optional)

Click **Auto-Discover from Inventory** to automatically populate:
- Nodes from tags with hosts and VLANs with hosts
- Edges from currently deployed policy rules

### Step 3: Add Flows

Define connections between groups:
- **Source:** TAG:web-server
- **Target:** TAG:db-server
- **Protocol:** TCP
- **Ports:** 5432
- **Action:** ALLOW

This represents "web servers are allowed to connect to database servers on port 5432".

### Step 4: Generate Policies

Click **Generate Policies** to create a policy set from the visual design. Flows drawn in the UI are bidirectional, so each becomes:
- An OUT rule enforced on the source side (web-server → db-server:5432)
- An IN rule enforced on the target side (db-server ← web-server:5432)

All rules go into one `HOST_LIST` policy set with a DRAFT version, and every host that takes part receives every rule. Split the design into several views if you need per-group isolation.

---

## 8. Approval Workflow

### Step 1: Submit for Approval

On the policy set page, click **Submit for Approval** next to the DRAFT version (or **Resubmit for Approval** for a REJECTED one). A dialog asks for a **reason / description** (optional, up to 1000 characters): what changed and why, for example a ticket number. For a resubmission the dialog also shows why the version was rejected. When you send it, the system automatically:
- Evaluates high-risk patterns (broad source ranges, ALL_INTERFACES scope, sensitive ports)
- Flags the version as high-risk if applicable
- Refuses the submission (`400 version_not_submittable`, with the list of problems) when a rule no longer passes validation, a TAG/VLAN/HOST source or FORWARD destination no longer exists, or an interface-name/role scope is empty
- Asks for confirmation before submitting a version without rules (`empty_version`; confirmed with `allowEmpty: true`)
- Changes status from DRAFT to PENDING_APPROVAL
- Stores your reason with the version; the approver sees it, and it is written to the audit log

### Step 2: Review and Approve

Go to **Approvals** in the sidebar (a number next to it counts the versions waiting for review). The page lists every pending version; clicking a row does nothing, so nothing opens by accident.

| Column | Description |
|--------|-------------|
| **Policy Set** | Name of the parent policy set |
| **Version** | Version number, with a **HIGH RISK** badge when the high-risk evaluator flagged it |
| **Rules** | Number of rules in the version |
| **Requested By** | The user who sent it for approval |
| **Requested** | When, with relative time |
| **Reason** | The reason the author typed (or the change summary) |

**Actions per row:**

- **Approve**: approves the version; a version marked **HIGH RISK** asks once before it is approved straight from the list. The page sends the submission time it showed (`expectedSubmittedAt`) and a fingerprint of what it showed (`expectedReviewToken`: the rules, the base policy set, the add-on setting and the policy set's scope); if the version was resubmitted or any of these changed since, the approval is refused (`409 version_changed`) and the list reloads. Both are optional for API clients (`review_token` comes with `GET /api/policy-versions/pending-approval` and, for a waiting version, `GET /api/policy-versions/:id`). The approval stores a hash of the approved rules (`approved_rules_hash`).
- **Reject**: opens a dialog asking for the **reason for rejection** (required). The author sees it and can fix and resubmit.
- **View Rules**: opens a dialog with the version's rules (direction, action, protocol, ports, source and destination by name, "same project only", the interfaces a rule applies to, logging, comment), the servers the policy set is for, who asked and why, and **Approve** / **Reject** buttons. When the policy set builds on a base policy set or is an add-on policy, a box above the rules says so and shows the base rules. A collapsible **Impact analysis** compares the version with an earlier approved or deployed one on sample hosts (new allows, removed allows, new denies, removed denies per host). **Open full page** goes to the version page.

### Step 3: The author finds out

- **Dashboard**: the card **Your approval requests** lists your versions of the last 30 days as waiting, approved (who and when, "ready to deploy") or rejected (who, when and the reason).
- **Menu**: a red number next to **Policy Sets** counts your rejected versions that still need a fix (a rejected version is not counted once a newer version of the same policy set is waiting, approved or deployed). In the policy set list, the **Versions** column shows a red **Rejected** badge on each policy set that has rejected versions; open it to see the reasons.
- **Policy set page and version page** show the status, your reason and the rejection reason.
- **Webhooks and email-style integrations**: `POLICY_APPROVED` and `POLICY_REJECTED` can be subscribed to under Notifications (see [Notifications](#21-notifications)).

### The audit trail

Every submission, approval and rejection is an Audit Log entry with the complete picture: policy set and version, who created it, **who requested** and **when**, the author's **reason**, **who decided**, **when**, the decision and, for a rejection, the **rejection reason** (`POLICY_SUBMIT`, `POLICY_APPROVE`, `POLICY_REJECT`). The **Audit Log** page shows them as readable lines (filter by Action to list only approvals); the raw JSON is under *Raw details*.

### Approval Constraints

- Nobody can approve their own changes: the approver must not be the creator, the submitter or anyone who edited the version (separation of duties). This applies to admins too. A small team can turn this off, see below.
- Changing a policy set's base (**Builds on**), its add-on setting or its scope counts as editing its versions that are not approved yet (draft, rejected, waiting).
- For versions generated by a project template, whoever created the template or changed its lines or baseline since the policy set's last approved version was generated counts as an editor too, whoever clicked **Generate**. Changes that were already part of an approved version do not count, so two people can keep working: one changes the template and generates, the other approves.
- Several ALLOW rules from the same internet-wide source that together open more than 10,000 ports are high-risk, like one rule with all those ports.

### Small teams: approving your own changes

By default every approval needs a second person. A team that does not have one can turn that off: **Admin → Approvals → Allow users to approve their own changes (small teams)** (admin only, off by default).

- **Off:** a policy version, and a deployment that needs approval (high-risk, or hosts outside the policy set's scope), must be approved by someone who did not write it.
- **On:** the person who wrote it may approve it. The approval steps stay the same; only the "not your own" rule is lifted.
- **Roles are not merged.** Approving still needs the `approver` or `admin` role. For one person to create, approve and deploy, give that user `operator` and `approver` (or `admin`). A user with only `operator` still cannot approve.
- **It stays visible.** Each such approval is marked `selfApproved` in the Audit Log (`POLICY_APPROVE`, `DEPLOYMENT_APPROVED`) and so reaches a SIEM. Changing the setting is an Audit Log entry too (`APPROVAL_SETTING_UPDATE`).
- **Turning it off again** restores the rule at once, also for versions that are still waiting: who created and edited them is recorded in both modes.
- The Approvals page marks your own waiting changes ("Your own change").

With this on, one account can change firewalls alone. See [Security](security.md) before using it where a four-eyes control is expected.
- Only users with `approver` or `admin` roles can approve or reject
- Only DRAFT and REJECTED versions can be edited; APPROVED, DEPLOYED and PENDING_APPROVAL versions can be archived
- Admins can create accounts and reset passwords, so an admin can in practice act as a second approver; separation of duties does not protect against an admin acting alone (both actions are in the audit log)
- Tags, VLANs, hosts and IoT assets in rules are resolved when the version is compiled, not at approval. Adding a host to a tag, changing a VLAN subnet or a management IP changes the addresses an approved version allows on its next deployment, retry or expiry revert, without a new approval
- Version numbers are never reused within a policy set, even after a version is deleted

---

## 9. Deploying Policies

### Step 1: Create a Deployment

Go to **Deployments** and click **+ Create Deployment**:

1. **Policy Version:** pick an APPROVED or DEPLOYED version from the list (shown as `<policy set> v<n> (<status>)`)
2. **Deployment Mode** (a short explanation of the chosen mode is shown under the picker, and a tooltip on the mode in the list and next to the Mode filter):
   - `FULL` — all target hosts
   - `CANARY` — the first hosts by hostname (**Canary Size**, default 1) are deployed first; if one of them fails, the remaining hosts are not deployed
   - `PROGRESSIVE` — hosts are deployed in batches (**Batch Size**, default 5); if a host fails, the rollout stops at the end of that batch

   `FULL` deploys every host even if some fail. Canary and progressive gates apply to the SSH Direct executor only; the Ansible executor deploys all hosts in one run. Hosts that were not deployed because the rollout halted are marked SKIPPED and can be deployed later with **Retry Failed Hosts**.
3. **Target Type:** Tag, VLAN or specific hosts (only enabled hosts are included)
4. **Schedule Deployment:** (optional) start at a future time (e.g., maintenance window); a background job starts it automatically when it is due. Through the API the time needs a timezone offset (`2026-12-01T22:00:00+01:00`), and a time in the past is refused (`400 scheduled_at_in_past`). A run that is due more than `SEGMENTRA_SCHEDULE_MAX_LATENESS_MINUTES` (default 60; `0` = no limit) late, for example after the API was down, fails with an audit entry and a `DEPLOYMENT_FAILED` notification, and so does a run whose creator has been deactivated or deleted
5. **Policy Expires At / On Expiry:** (optional) see [Policy Expiry](#20-policy-expiry-time-limited-deployments)

The deployments list can be filtered by search text, mode, status, **Created by** (the user who created the deployment), tag, VLAN and date; hover the mode in the list, or **what is this?** next to the Mode filter, for what canary, progressive and full mean.

If the policy version is high-risk (for example broad sources or many targets), or the targets include hosts outside the policy set's scope, the deployment needs a second person: an approver or admin clicks **Approve** on the deployment before it can be started. The reason is shown after creating the deployment and on the deployment page. The scope is checked again at **Start**.

On the policy set page, each version shows where it is in use: **Active on N hosts**, or *Not active (superseded or removed)*.

### Step 2: Safety Check

When the deployment is created, Segmentra automatically:
- Compiles the policy for each target host
- Checks that SSH access from the management VLAN is preserved in the compiled ruleset
- In **FULL mode**: refuses to create the deployment if SSH access would be lost
- In **CANARY/PROGRESSIVE**: warns but allows it (the warnings are shown after creating the deployment)

### Step 3: Start the Deployment

Click **Start**. Depending on your configured executor, one of two paths executes (see below). Running deployments can be paused, resumed and stopped. Stopping marks hosts that have not started as SKIPPED; hosts already running finish and keep their real outcome. If hosts failed, open the deployment and click **Retry Failed Hosts**: only failed hosts (and hosts skipped by a halted canary/progressive rollout) are redeployed; hosts that succeeded are left alone.

---

## 10. How SSH Direct Deployment Works

When the executor is set to **SSH Direct**, Segmentra connects to each host individually using SSH/SCP from the API server.

### What Happens on Each Host (Step by Step)

Every root step runs as one `sudo sh -c '…'` with the credential's privilege escalation setting.

```
Segmentra API Server                              Target Host
─────────────────────                             ───────────

1. mkdir -p /var/backups/segmentra (0700)  ─────► Backup directory

2. command -v nft  (or iptables-restore)   ─────► Check that the tool for the
                                                  policy's backend is installed

3. Back up Segmentra's own state only:     ─────► /var/backups/segmentra/
   nftables: table inet segmentra                   nft.ruleset.<timestamp>
   iptables: SEGMENTRA-IN/OUT(/FWD) chains          iptables.<timestamp> (+ ip6tables.<timestamp>)
             and their jumps                        (full iptables-save kept as <file>.full)
   (deployment aborts if the backup fails, and also, before anything
    is changed, if the backup would not load again: nft -c /
    iptables-restore --test)

4. scp compiled policy → ~/.segmentra-*.policy ─► Upload to the SSH user's home

5. install -m 600 → /etc/segmentra.policy  ─────► Root-owned policy file
                                                  (/etc/segmentra.policy6 for IPv6 iptables)

6. Schedule an automatic revert            ─────► systemd-run timer (or nohup sleep)
   (default 120 s)                                 restores the step-3 backup

7. Apply:                                  ─────► nft -f /etc/segmentra.policy
                                                  (replaces only table inet segmentra)
                                                  or iptables-restore --noflush of the
                                                  SEGMENTRA chains + INPUT/OUTPUT jumps
   If apply FAILS: restore the backup immediately

8. Open a NEW SSH connection               ─────► Reachability check
   If the host is unreachable, the scheduled revert restores the backup (lockout protection)

9. Cancel the scheduled revert             ─────► Deployment confirmed
   Save the boot file (validated first; an
   invalid one is not written) and keep the
   newest 10 backups of each kind
```

### Key Details

- **Sequential execution**: Hosts are processed one at a time, in hostname order (this is what makes the canary/progressive gates possible)
- **Scoped**: only Segmentra's own table/chains are backed up, replaced and restored; other tools' rules (Docker, Kubernetes, fail2ban) are never flushed or replaced
- **SSH host keys**: trust-on-first-use — `StrictHostKeyChecking=accept-new` with the known_hosts file from `SEGMENTRA_KNOWN_HOSTS` (default `~/.ssh/known_hosts`); a changed host key fails the connection
- **All commands use `sudo`**: The SSH user doesn't need to be root, but needs full sudo rights. Each root step is one `sudo sh -c '…'` (`sudo -n` without a password, `sudo -k -S -p ''` with the password on stdin)
- **Missing tool**: If the tool for the policy's backend (`nft` or `iptables-restore`) is missing on the host, the deployment fails for that host before anything is changed
- **Automatic rollback**: If `nft -f` or `iptables-restore` fails, the backup is restored at once; if the host stops answering after the apply, the scheduled revert restores it. The deployment records a rollback only when the immediate restore succeeded or the scheduled revert is known to have finished
- **Keys**: the SSH executor writes decrypted keys to a private temp directory of the API process, never to the bundle, and removes them after the host (leftovers of a crashed process are removed at the next start)
- **Timeout**: Hosts that don't finish within the stale-host timeout (default 60 minutes or more, `SEGMENTRA_HOST_DEPLOYMENT_TIMEOUT_MS`) are marked as FAILED by a background job; deployments interrupted by an API restart are failed and finalized at startup (hosts that were running are recorded as "outcome unknown"; check them before retrying)

### SSH Direct Pros and Cons

| Pros | Cons |
|------|------|
| No Ansible dependency | Sequential (one host at a time) |
| Lightweight | No built-in parallelism |
| Works anywhere with SSH | Simpler error handling |
| No Docker socket needed | |

---

## 11. How Ansible Deployment Works

When the executor is set to **Ansible**, Segmentra generates a deployment bundle and executes an Ansible playbook inside the `segmentra-ansible-runner` Docker container.

### Architecture

```
┌──────────────────────────────────┐
│  Segmentra API Container         │
│                                  │
│  1. Compile policy per host      │
│  2. Write bundle to /bundles/    │
│     - inventory.ini              │
│     - host_rules/<host>.nft|     │
│       .iptables (+ .ip6tables)   │
│     - .secrets/ keys, host_vars/ │
│       (written once the host     │
│       locks are held, deleted    │
│       after the run)             │
│  3. Execute:                     │
│     docker exec                  │
│       segmentra-ansible-runner   │
│       ansible-playbook           │
│       -i /bundles/.../inventory.ini
│       /runner/playbooks/         │
│         apply-firewall.yml       │
│                                  │
│  (via Docker socket)             │
└──────────┬───────────────────────┘
           │ /var/run/docker.sock
           ▼
┌──────────────────────────────────┐
│  Docker Daemon                   │
└──────────┬───────────────────────┘
           │
           ▼
┌──────────────────────────────────┐
│  segmentra-ansible-runner        │
│                                  │
│  - Reads inventory.ini           │
│  - Reads host_rules/*            │
│  - Runs the playbook on all      │
│    hosts in one run (Ansible     │
│    runs hosts in parallel)       │
│                                  │
│  For each host:                  │
│    1. Create backup dir          │
│    2. Detect nft / iptables      │
│    3. Back up Segmentra's state  │
│    4. Copy policy file           │
│    5. Apply rules                │
│    6. Rollback on failure        │
└──────────────────────────────────┘
           │ SSH
           ▼
┌──────────────────────────────────┐
│  Target Hosts (Linux fleet)      │
└──────────────────────────────────┘
```

### Deployment Bundle Structure

```
/bundles/<deploymentId>/
├── inventory.ini          # Ansible inventory with per-host variables (no secrets)
├── manifest.json          # Deployment metadata
├── ansible.<runId>.stdout.log  # Ansible stdout of one run (a retry writes its own pair)
├── ansible.<runId>.stderr.log  # Ansible stderr of that run
├── .secrets/              # Private key files (0600), only during the run
├── host_vars/<host>.yml   # ansible_password / ansible_become_password (0600), only during the run
└── host_rules/
    ├── webserver01.nft       # Compiled nftables policy for webserver01
    ├── webserver02.nft       # Compiled nftables policy for webserver02
    ├── dbserver01.iptables   # Compiled iptables policy for dbserver01
    └── dbserver01.ip6tables  # IPv6 rules for dbserver01 (when present)
```

Bundle files are mode 0600 and directories 0700; `bundle_hash` covers the manifest and every rule file. Key files and `host_vars` are deleted as soon as the playbook finishes, and any left by a crashed process are removed at the next API start. Passphrase-protected keys are loaded into an `ssh-agent` inside the runner; the passphrase is never written to disk (see [security.md](security.md#how-secrets-are-used-when-connecting-to-hosts)).

### Generated Inventory File

```ini
[all]
webserver01 ansible_host=10.0.1.10 ansible_user=segmentra ansible_port=22 ansible_ssh_private_key_file=/bundles/abc123/.secrets/<key file> ansible_become=yes ansible_become_method=sudo segmentra_policy_file=/bundles/abc123/host_rules/webserver01.nft
dbserver01 ansible_host=10.0.2.10 ansible_user=segmentra ansible_port=2222 ansible_connection=ssh ansible_become=yes ansible_become_method=sudo segmentra_policy_file=/bundles/abc123/host_rules/dbserver01.iptables segmentra_ip6_policy_file=/bundles/abc123/host_rules/dbserver01.ip6tables
```

(`dbserver01` uses a password credential; its password is in `host_vars/dbserver01.yml`, not in the inventory.)

A host whose name ends in `.yml`, `.yaml` or `.json` cannot be deployed with the Ansible executor: Ansible would read another host's settings file for it (a host `db1.yml` would get the passwords of `db1`). Such a host fails with a message, the other hosts of the deployment go on. Rename the host or use SSH Direct.

### What the Playbook Does

The playbook (`infra/ansible-runner/playbooks/apply-firewall.yml`) runs these tasks on each host:

For `firewalld`/`ufw`, it delegates to `apply-manager.yml`: install the one-shot Python helper, take a scoped backup, schedule a systemd rollback, apply permanent native configuration, reconnect, verify persistence, and cancel the rollback only on success. The steps below describe the raw nftables/iptables path.

1. **Generate timestamp** for backup filenames
2. **Validate policy file** (fail early if not provided)
3. **Create backup directory** (`/var/backups/segmentra`, mode 0700)
4. **Detect firewall backend** (`nft` / `iptables-restore`) and fail on a backend mismatch
5. **Back up Segmentra's own state** (`table inet segmentra`, or the `SEGMENTRA-IN/OUT(/FWD)` chains for iptables and ip6tables)
6. **Copy policy file** to `/etc/segmentra.policy` (mode 0600; `/etc/segmentra.policy6` for IPv6)
7. **Apply rules** (`nft -f`, replacing only `table inet segmentra`, or the iptables chains and their `INPUT`/`OUTPUT`(/`FORWARD`) jumps)
8. **On failure: rollback** from this run's backup and fail with an error message
9. **Lockout protection**: an unattended revert (systemd-run timer, otherwise a `nohup` watchdog) is armed before the apply and cancelled only after a fresh SSH connection through the new rules succeeds; the revert script removes itself when it fires or is cancelled
10. **Retention**: keep the newest 10 backups of each kind in `/var/backups/segmentra`

Both the raw and the native-manager Ansible paths check reachability after applying, and revert by themselves if the host cannot be reached. All Ansible backends ignore canary/progressive gates.

How a host's result is read from the run:

- **Succeeded**: the run's summary shows no failure for the host, and the playbook printed its "applied" line for it. The second part matters when the run stops early: if every host of one batch fails or becomes unreachable, Ansible ends the playbook, and the hosts of the batches after it are reported as **Not deployed: the Ansible run stopped before it reached this host**. Retry deploys them.
- **Failed, previous rules back**: the apply or the connection check failed and the rollback (or the unattended revert) restored the previous state. Also a host that failed before anything was changed (wrong password, host down, missing tool).
- **Outcome unknown**: the host failed or became unreachable after its unattended revert was armed and Segmentra cannot confirm that the previous rules are back (rollback failed, revert lost or not finished, connection lost during the apply). The host is treated as possibly running the new rules, as with SSH Direct: a drift check tells, and a policy expiry still acts on it. When a host drops out like this, Segmentra keeps the host locked until its unattended revert has had time to fire (up to 3 to 4 minutes after the run), so a retry cannot be rolled back by it.

A revert timer that disappeared before it could be cancelled (the host rebooted right after the apply) is reported as lost, by both executors, never as cancelled.

### Ansible Pros and Cons

| Pros | Cons |
|------|------|
| Parallel execution across hosts | Requires Docker container |
| Built-in rollback block/rescue | Requires Docker socket access (not available with the hardened override) |
| Industry-standard tooling | No canary/progressive gates |
| | More complex setup, slightly slower startup |

---

## 12. Firewall Learning (Traffic Discovery)

This workflow supports raw nftables/iptables only. Firewalld/UFW learning and log-only policy-test sessions are not yet supported; attempts are rejected without changing the enforced permanent ACL. Ordinary policy simulation and drift/compliance still work with native managers.

Firewall Learning discovers what traffic actually flows to/from a server, so you can write accurate policies without guessing.

### How It Works (Agentless)

The key insight: **the Linux kernel is the sensor**. Every Linux server has netfilter built in. Segmentra SSHes in and temporarily reconfigures it to log-new-connections/block-nothing mode.

### Step-by-Step

1. Go to **Troubleshoot** in the sidebar (operator or admin)
2. Scroll to **Firewall Learning**
3. Select one or more hosts
4. Set the duration (e.g., 60 minutes)
5. Click **Start Audit**

One start takes at most `SEGMENTRA_LEARNING_MAX_HOSTS` hosts (default 50). Every start sends a `FIREWALL_SESSION_STARTED` notification to subscribed channels and is written to the audit log. Hosts with backend `auto` are detected first (and the detected backend is stored); if detection fails, that host's session fails without changes on the host.

### What Happens on the Host

```
Time 0:00  ─── Segmentra SSHes into the host
               1. Back up Segmentra's own state (scoped, like a deployment):
                  /var/backups/segmentra/nft.audit-backup.<ts>
                  (or iptables.audit-backup.<ts>, with an IPv6 backup)
                  An unloadable backup stops the start with no change

               2. Configure rsyslog:
                  Create /etc/rsyslog.d/99-segmentra-audit.conf
                  Route kernel-facility messages containing "FW-AUDIT" to
                  /var/log/segmentra-audit-<host>-<ts>.log (mode 0600)
                  Restart rsyslog

               3. Deploy a log-only policy into Segmentra's own table/chains
                  (table inet segmentra, or SEGMENTRA-IN/OUT/FWD):
                    new connections are logged with prefix "FW-AUDIT: ..."
                    (at most 100/s per rule, burst 500) and all traffic is accepted;
                    loopback and established traffic are not logged
                    (iptables: IPv4 and IPv6)

               Result: new connections are logged, NOTHING is blocked; other tools' rules are untouched

Time 0:01-0:59 ─── Normal traffic flows, the kernel logs it:

               FW-AUDIT: ALLOW: catch-all: IN=eth0 SRC=10.0.1.50 DST=10.0.2.10 PROTO=TCP SPT=44312 DPT=443
               ...

Time 1:00  ─── Background job detects the session expired
               1. SSH in and restore Segmentra's previous state from the backup
                  (if the restore fails, the session stays RUNNING and is retried;
                   after repeated failures a notification is sent)

               2. Retrieve the log file (at most SEGMENTRA_SESSION_LOG_MAX_BYTES,
                  default 50 MB; the file is removed from the host afterwards)

               3. Clean up the rsyslog config and restart rsyslog

               4. Parse logs into structured flows (only kernel-format lines;
                  at most SEGMENTRA_SESSION_MAX_FLOWS flows, default 20000,
                  and a sample of SEGMENTRA_SESSION_MAX_ENTRIES entries, default 500).
                  Once the rules are restored the session completes even if
                  collecting or parsing the log fails (shown as a log warning):
                  10.0.1.50 → 10.0.2.10 : TCP/443   (1,247 packets, IN)
                  10.0.2.10 → 10.0.1.100 : TCP/5432  (892 packets, OUT)
```

A running session can also be cancelled from **Active Audit Sessions**, which restores the rules right away. If a deployment succeeded on the host after the session started, the restore is skipped (so the newer rules stay) and only the session's files are removed.

Automatic restores, restore failures and recovery of an interrupted start are written to the audit log (`FIREWALL_LEARNING_AUTO_RESTORE`, `FIREWALL_LEARNING_RESTORE_FAILED`, `FIREWALL_LEARNING_INTERRUPTED_RECOVERY`).

### Viewing Results

After the session completes:
1. Go to **Troubleshoot → Firewall Learning**
2. Select the completed session
3. View communication flows grouped by source/destination/port with packet counts

The session list is paged (`GET /api/troubleshoot/audit/sessions?limit=&offset=&hostId=`, default 50, at most 200) and contains no log data; flows and entries of a session are read page by page from `GET /api/troubleshoot/audit/sessions/:id/logs`.

---

## 13. Policy Auto-Recommendations

After a firewall learning session, generate policy rule recommendations automatically.

### Step 1: Complete a Learning Session

Run a Firewall Learning session as described above and wait for it to complete.

### Step 2: Generate Recommendations

Recommendations are API-only for now (there is no Recommendations page in the UI): `POST /api/recommendations/generate` (operator/admin) with `auditSessionId` and `hostId` of a completed learning session, then list them with `GET /api/recommendations`.

The engine:
1. Takes each observed traffic flow
2. Resolves source IPs to Segmentra entities (TAG > VLAN > HOST > CIDR fallback)
3. Groups flows by destination port
4. Calculates confidence scores (higher for known ports like 80/443/22, frequent flows, both endpoints in inventory)
5. Deduplicates against already-deployed rules

### Step 3: Review Recommendations

Each recommendation shows:
- The proposed rule (direction, protocol, port, source)
- Confidence score (0-100%)
- Number of observed flows supporting the recommendation
- The entity it resolved to (e.g., `TAG:web-server` instead of raw IP)

### Step 4: Accept or Reject

Accept or reject each recommendation (`POST /api/recommendations/:id/accept` or `/reject`). Accepted recommendations can then be applied (`/apply`) as rules in a DRAFT policy version that goes through the normal approval workflow.

---

## 14. On-Device Policy Testing

Test a specific policy against real traffic before enforcing it.

### Step 1: Start a Policy Test

Go to **Policy Impact Analysis** in the sidebar (operator, approver or admin):
1. Click **+ Start Policy Test**
2. Select a **Policy Version**. Operators can test APPROVED or DEPLOYED versions; approvers and admins can also test DRAFT or PENDING_APPROVAL versions (e.g. while reviewing). Such a test replaces the host's enforced rules with log-only rules for its duration without any approval
3. Select a **Target Host** (one running test per host)
4. Set **Duration (minutes)** (1 to 1440, default 30)

### Step 2: What Happens

The system deploys the policy in log-only mode (same mechanism as firewall learning: nothing is blocked), collects the traffic log and restores the original rules when the timer expires. **Peek Logs** shows the traffic collected so far; **Stop & Collect** ends the test early. The start sends a `FIREWALL_SESSION_STARTED` notification. If the automatic restore fails, it is retried with a growing delay (2, 4, 8 … up to 60 minutes; **Stop** retries at once), an `AUDIT_RESTORE_FAILED` notification is sent at the third failure and every tenth after, and the failure is shown on the session (`restore_error`). Restores, restore failures and interrupted-start recovery are audited (`POLICY_TEST_AUTO_RESTORE`, `POLICY_TEST_RESTORE_FAILED`, `POLICY_TEST_INTERRUPTED_RECOVERY`).

The session list (`GET /api/policy-test/sessions?limit=&offset=`, default 50, at most 200) contains no log data; entries and flows are read page by page from `GET /api/policy-test/sessions/:id` or `GET /api/policy-test/sessions/:id/logs`.

### Step 3: Analyze Results

Click **Analyze** after the test has been collected (only a COLLECTING or COMPLETED test can be analyzed; otherwise `409 not_analyzable`). If the version's rules changed since the test started, the result says so (`rulesChangedSinceTest`). The analysis shows:

| Category | Meaning | Color |
|----------|---------|-------|
| **Matched Flows** | Traffic that matches an ALLOW rule — expected | Green |
| **DENY Rule Hits** | Active traffic that matches a DENY rule — would be blocked | Red |
| **Unmatched Flows** | Traffic with no matching rule — default-deny would block it | Yellow |

**Coverage percentage** = matched flows / total flows (empty when no flows were recorded)

### When to Use

- Before deploying a new policy to production
- When modifying existing policies and want to verify nothing breaks
- To identify missing ALLOW rules before enforcement

### Difference from Firewall Learning

| | Firewall Learning | Policy Testing |
|---|---|---|
| **Goal** | Discover what traffic exists | Validate a specific policy |
| **Input** | No policy (observe everything) | A policy version |
| **Output** | List of traffic flows | Gap analysis report |
| **Question** | "What communicates?" | "Does my policy cover everything?" |

---

## 15. Troubleshooting & Simulation

### Communication Simulation

Go to **Troubleshoot → Simulate Communication**:

1. Enter **Source IP** and **Destination IP**
2. Optionally set **Source Port**, **Destination Port**, and **Protocol**
3. Click **Simulate**

The system analyzes all deployed policies on both the source and destination hosts and reports:
- Whether communication would be **blocked** or **allowed**
- Which specific rules match
- The blocking/allowing rule details

A host or gateway with an active learning or policy-test session is treated as accepting everything, with a note, because its enforced rules are replaced for the session.

The simulation works from Segmentra's records, not from the host. Tags, VLANs and host addresses are read from today's inventory, while a host keeps the addresses it was deployed with until it is redeployed. When that can make a difference the result says **Not certain** (API: `uncertain: true`) and a note names the reason: the host's deployed rules are out of date, or a later deployment failed after its rules may already have been applied. Other notes say what is not evaluated: FORWARD rules on gateways for destinations that are not registered IoT devices, ports published by Docker containers, and which host was used when several share one management address.

### Policy Lookup (Search Tools)

- **Search by IP**: Find all policy rules that reference a specific IP address. A rule counts as deployed on a host when it is in the host's deployed version, in that deployment's base policy or in an add-on policy the host is in scope of (the list says which). Hosts whose deployed rules are out of date are marked
- **Host Policies**: View all policies deployed to a specific host
- **Policy Version Hosts**: See which hosts have a specific policy version deployed

---

## 16. Compliance & Drift Detection

Detect when hosts have been manually modified after a deployment.

### How It Works

1. Right after a successful deployment, Segmentra reads Segmentra's own live state from the host and stores its hash (`v2:` fingerprint)
2. The compliance check SSHes into the host and reads the same state again: `table inet segmentra` (nftables) or the `SEGMENTRA-IN/OUT` chains and their jumps (iptables). Rules of other tools (Docker, Kubernetes, fail2ban) are not part of the hash
3. It hashes the current state and compares it to the stored hash. The jumps from `INPUT`/`OUTPUT`/`FORWARD` must be exactly the unconditional jump Segmentra installs: a jump with a match condition (source, interface, protocol, ...) filters only part of the traffic and is reported as drift, as is an unconditional `ACCEPT`/`DROP`/`REJECT` placed ahead of the jump (the jump would never run). Other tools' conditional rules ahead of it (fail2ban, Docker) are not drift, except on iptables when an `ACCEPT` ahead of the jump in `INPUT` or `FORWARD` (other than loopback or established-only) lets traffic skip Segmentra's rules: the status is then **drifted** with `reason: bypass_possible` and the rules listed in `bypassRules`
4. Status: **compliant** (match), **drifted** (mismatch), **unknown** (never deployed, or last deployed by an older version that hashed the whole ruleset — redeploy once), or **error** (SSH failure). While a learning or policy-test session runs on the host, the result says so (`activeSession`)

### Using Compliance Checks

- **Per-host**: In Inventory → Hosts, click **Check Compliance** on a host
- **Bulk**: Select multiple hosts and click **Check Compliance (N)**
- **API**: `GET /api/compliance/hosts/:hostId` or `POST /api/compliance/hosts/bulk`

### Scheduled Drift Detection

Off by default. Set `SEGMENTRA_DRIFT_CHECK_INTERVAL_MINUTES` (5 to 10080) on the API and the same read-only check runs for every host with a deployed policy, two hosts at a time. The Dashboard card **Firewall drift** (operators and admins) lists the drifted hosts with the time of the last run, and **Check now** runs it immediately. A host that becomes drifted gets a `COMPLIANCE_DRIFT_DETECTED` audit entry, and one `COMPLIANCE_DRIFT` notification is sent per run; `COMPLIANCE_DRIFT_RESOLVED` is recorded when it is compliant again. Hosts with a deployment or a log-only session in progress are skipped for that run. A host the check could not read (SSH unreachable, broken credential, nothing to compare with) is never shown as freshly checked: the card lists it under **Could not be checked** with the reason and its last real result, `GET /api/compliance/drift` returns these hosts as `unreadable`, and the run that first fails to read a host writes one `COMPLIANCE_DRIFT_UNREADABLE` audit entry and names the host in that run's `COMPLIANCE_DRIFT` notification. Such hosts are not counted as drifted. Nothing is repaired automatically: redeploy to put the rules back.

### Out-of-Date Policies

Drift is about someone changing the rules on a host. A policy is **out of date** when nobody touched the host but the inventory moved on: rules that name a tag, a VLAN or a host are turned into addresses when a deployment is compiled, so a server added to the `web` tag afterwards is not in the rules of the hosts deployed before.

Every 10 minutes (`SEGMENTRA_POLICY_STALENESS_INTERVAL_MINUTES`, `0` turns it off) Segmentra recompiles the version each host runs with today's inventory and compares the result with what was deployed. No host is contacted. The Dashboard card **Out-of-date policies** lists the affected hosts by policy version:

1. Review the list (newly affected hosts also get a `POLICY_OUT_OF_DATE` audit entry and notification).
2. Click **Redeploy…** on a version. This creates a normal deployment of the same approved version for those hosts.
3. Open the deployment and **Start** it, as for any deployment (approval rules apply as usual).

Segmentra never redeploys by itself. A host is also listed after a base policy set got a newer approved version (see [Layering](#layering-a-shared-baseline-under-several-policy-sets)), after the management VLAN changed, and after a Segmentra upgrade that changes the compiled rules.

**API**: `GET /api/compliance/outdated`, `GET /api/compliance/drift`, and `POST .../run` on either to check now.

---

## 17. Integrations

Go to **Integrations** in the sidebar (admin only) and click **+ New Integration**. Two types are functional:

| Type | What it does |
|------|-------------|
| **SIEM (Syslog Forwarder)** | Forwards audit events to a syslog receiver over TCP (default for new integrations) or UDP. Config: `{"host": "siem.company.com", "port": 514, "protocol": "tcp", "facility": 13, "severity": 6}`. Over UDP Segmentra cannot tell whether events arrive, so lost events are never resent; the Integrations page marks UDP integrations "UDP: delivery not confirmed". Integrations created before this release without a `protocol` keep using UDP. Every Audit Log entry (deployments, SSH credentials, users and roles, approvals, inventory, LDAP, integrations, ...) is forwarded at least once to every enabled SIEM integration (a duplicate after a crash carries the same `eventId`); see [security.md](security.md) for how it works. |
| **Threat Intelligence (AbuseIPDB)** | **Sync** downloads the AbuseIPDB blacklist into Segmentra's threat-intel entries. Config: `{"apiKey": "...", "confidenceMinimum": 90, "maxResults": 100, "expiryDays": 7, "autoBlock": false}`. The entries are shown under **Threat Intelligence**. With `autoBlock: true` and `autoBlockPolicySetId`, new malicious IPs are added as DENY rules to a DRAFT version of that policy set (an open auto-block draft is reused; IPs already blocked are skipped), which still needs approval and deployment. Accepted ranges: `confidenceMinimum` 25–100, `maxResults` 1–10000, `expiryDays` 1–365. |

**SOAR** and **Vulnerability DB** are listed as *planned* and cannot be selected. **Test** checks the connection (for SIEM it sends a test message), **Sync** runs the threat-intel download, and the event log shows each test and sync. API keys and tokens are masked in API responses. When an integration's destination host changes, its secrets must be entered again (`400 secrets_required_for_new_destination`). A URL is shown masked (`https://host/••••`): send it back unchanged to keep the stored one, or type the full URL; an edited masked URL is refused (`400 masked_url_edited`; the same for notification channels).

---

## Compliance reports

**Compliance Report** in the sidebar produces a point-in-time evidence report for an assessor, mapped to PCI DSS v4.0, ISO/IEC 27001:2022, SOC 2 and the HIPAA Security Rule. It is evidence from Segmentra's data, not an audit opinion; see [compliance-reports.md](compliance-reports.md) for what is measured and the limitations.

1. Choose the frameworks and the period (default 90 days). Under *Thresholds and live check* you can change what counts as stale, overdue or inactive, and (operator or admin) also read every managed host over SSH to compare its live rules with the last deployment (slow).
2. Press **Generate report**. The report opens with its hash and integrity status, summary cards (red where something needs attention), a table per framework (control, status **Evidence** / **Attention** / **Not covered**, and the evidence behind it), and the hosts without a deployed policy and IoT assets without a gateway.
3. **Open printable report** and the browser's print dialog give a PDF; **JSON** and the **CSV dataset** list (controls, hosts, changes, deployment failures, inactive users, SSH credentials, IoT assets, full audit events) are for spreadsheets and archives.
4. Earlier reports stay under **Stored reports** and cannot be changed or deleted; opening one re-checks its integrity.

## API tokens and metrics

**API tokens** let scripts and CI call the API without a password. Open **API tokens** in the sidebar, give the token a name, choose an expiry (7 days to 1 year, default 90 days) and optionally **read-only**, and copy the token: it is shown once. Send it as `Authorization: Bearer sgm_…`.

- A token acts as its user, with the roles that user has at that moment. A read-only token can only read.
- No token can reach user administration, system settings, SSH credentials or token management.
- Revoke a token on the same page; an admin can revoke anyone's. Only local users (not LDAP users) can create tokens.

**Metrics:** with `SEGMENTRA_METRICS_TOKEN` set, `GET /api/metrics` returns Prometheus counts (hosts, deployments and versions per status, drifted and out-of-date hosts) to a scraper that sends that value as a bearer token. Details in [security.md](security.md#api-tokens).

## Policy as code

A policy set can be exported to, and imported from, a YAML or JSON document (tags, VLANs, hosts and IoT assets by name), for Git, CI and copying policies between instances. An import only ever creates a **DRAFT** version: nothing is approved or deployed by it. The format, the rules of the comparison and the limitations are in [policy-as-code.md](policy-as-code.md).

**Import a policy (operator or admin)**
1. Open **Policy Sets** and press **Import YAML/JSON**.
2. Paste the document or pick a `.yaml`, `.yml` or `.json` file.
3. Press **Check (dry run)**. Green: what would happen and the rules that would be added (`+`) or removed (`-`). Red: every problem with its path; fix the document and check again. Nothing is written yet.
4. Press **Import as DRAFT**. The policy set is created, or gets a new DRAFT version if the rules differ; if they are the same you are told that nothing changed.
5. Open the policy set, press **Submit for Approval**, and ask a different user to approve it under **Approvals**. You cannot approve a version you imported, unless **Allow users to approve their own changes** is on (Admin → Approvals).

**Export.** Open a policy set and press **Export YAML** or **JSON** on a version.

**Command line, for CI.** `node scripts/segmentra-policy.mjs export | plan | apply` (see the docs for the connection settings and exit codes). `plan --detailed-exitcode` exits 2 when something would change.

## 18. Kubernetes Microsegmentation

Generate Kubernetes NetworkPolicy manifests from Segmentra policies and apply them to the cluster from Segmentra (with stored credentials), or apply them yourself with `kubectl` or a CI/CD pipeline.

### Step 1: Register a Cluster

Go to **Kubernetes** in the sidebar:
1. Click **+ Add Cluster** (admin)
2. Enter the **API Server URL** (e.g., `https://k8s-api.example.com:6443`)
3. Select **Auth Type**: Kubeconfig, Service Account, Bearer Token, or a cloud login (**Amazon EKS**, **Google GKE**, **Azure AKS**; implemented but not yet tested against real cloud accounts), and the cluster's **CNI Plugin**
4. For EKS/GKE/AKS also enter the cluster's API server URL and CA certificate, and fill the cloud fields (AWS access key and region, Google service-account key, or Azure tenant/client/secret); Segmentra mints short-lived tokens itself, no cloud CLI needed. For the other types, to apply from Segmentra, paste the **kubeconfig** (with inline token or client certificate; it carries the API server URL and CA) or the **bearer token** (plus the API server CA certificate). They are stored encrypted and never shown again; an admin can replace or remove them later, here or in **Admin → Kubernetes Credentials** (next to the SSH credentials). **Test connection** verifies them. See [kubernetes.md](kubernetes.md) for the minimal RBAC the account needs

Workload discovery is not implemented. On the **Workloads** tab, **+ Add workload** registers a workload with its pod labels, and the **+ tag** selector maps it to a Segmentra tag. A rule whose source is that tag then selects those pods by label.

### Step 2: Generate NetworkPolicy

1. Select the cluster and click **Generate NetworkPolicy**
2. Pick an APPROVED or DEPLOYED policy version, the namespace and a policy name
3. Segmentra builds an **Ingress-only** NetworkPolicy from the version's inbound ALLOW rules (IN/BOTH; sources are resolved to `ipBlock` CIDRs, ports are kept; outbound rules are not emitted because egress is not restricted). ICMP, FORWARD and outbound rules are skipped with a warning. An inbound DENY is not emitted itself but is subtracted from the later ALLOW rules it overlaps (`ipBlock.except`, or the peer is dropped); a DENY that cannot be subtracted exactly refuses generation with `422 deny_not_expressible` instead of widening the policy (see [kubernetes.md](kubernetes.md))
4. On the **Network Policies** tab use **Apply** (create or update on the cluster; **Dry run** validates first), **Check** (detects drift against the live policy) and **Remove**. Or use **Copy kubectl apply** / **Download JSON** and apply it yourself. Segmentra refuses to overwrite or delete a same-named policy it did not create. **Remove** also works on a FAILED record when the live policy carries that record's annotation

---

## 19. OT/IoT Microsegmentation

Protect devices that can't run agents — PLCs, HMIs, sensors, cameras, medical devices — by enforcing rules on a Linux **gateway** host that routes their traffic. The full walkthrough is in [iot.md](iot.md); the gateway itself is set up as described in [gateway-setup-guide.md](gateway-setup-guide.md).

### Step 1: Add the Gateway to Inventory

Add the Linux host that routes traffic to the devices, and give it the system tag `iot-gateway`.

### Step 2: Register IoT Devices

Go to **OT/IoT** in the sidebar, **Assets** tab:
1. Click **+ Add IoT Asset**
2. Enter name, type, criticality, IP address, MAC, vendor, model and VLAN / zone
3. Assign the device to its gateway(s) (**+ Assign gateway...**). The **Gateways** tab lists the gateways and the devices they protect.

Once a device is assigned to a gateway, forwarded traffic **to** that device is dropped on the gateway unless a FORWARD rule allows it; other routed traffic is not affected.

### Step 3: Create FORWARD Rules and Deploy

Create a policy set scoped to the gateway (for example the `iot-gateway` tag) and add rules with direction **FORWARD (through gateway)** and a destination (IoT device, CIDR, VLAN, tag or host). Approve and deploy it like any other policy. On nftables the rules go into the `forward` chain of `table inet segmentra`; on iptables into `SEGMENTRA-FWD`.

Flow collectors, enforcement points (switch ACLs) and traffic baselines exist only as API endpoints (`/api/flow-collectors`, `/api/enforcement-points`, `POST /api/iot-assets/:id/baseline`); they have no UI.

---

## 20. Policy Expiry (Time-Limited Deployments)

### When to Use

- Temporary vendor access (e.g., "allow vendor SSH for 30 days")
- Maintenance window policies (e.g., "open port 8080 during maintenance, auto-remove after")
- Compliance-driven review cycles (e.g., "expire every 90 days to force re-review")

### How to Set It

1. Go to **Deployments** → **+ Create Deployment**
2. Fill in policy version, targets, mode as usual
3. Set **Policy Expires At** to the desired expiry date/time
4. Choose **On Expiry**:
   - **Notify Only** — sends an alert; the rules stay active (default)
   - **Remove** — automatically removes Segmentra's rules (`table inet segmentra`, or the `SEGMENTRA-*` chains and their jumps) from every host that still runs this deployment's policy. A host marked `REMOVED` has had its live rules removed. If boot cleanup fails or cannot be verified, the deployment reports `REMOVE_PARTIAL` with a `bootUnverified` count. Check the saved rules before rebooting. A host that is **disabled** in the inventory is not contacted: its result is *Failed* with "host is disabled; temporary rules were not removed", and the notification lists it, because the temporary rules may still be in place there
   - **Revert** — automatically redeploys each host's most recent eligible earlier policy, even from another policy set,, as a new system-created deployment (no new approval, but that version must still be APPROVED or DEPLOYED). While a revert is pending, archiving its main, baseline or add-on versions is blocked

### What Happens Automatically

- **24 hours before expiry**: A `POLICY_EXPIRING_SOON` notification is sent to subscribed channels
- **At expiry** (checked every minute): the deployment is marked expired, the expiry action runs, and a `POLICY_EXPIRED` notification is sent. The per-host result of REMOVE is shown in the **On Expiry** column of the deployment's hosts table
- **Audit trail**: the warning, the expiry and the action are logged as audit events (actor *system*)
- **Interrupted actions**: the deployment is claimed first and marked `EXPIRED` only when the action has finished; a REMOVE or REVERT interrupted by an API restart is resumed at startup (hosts already handled are skipped), and a claim whose process died is taken over after its lease

### Limitations

- If a REMOVE or REVERT action fails on a host, the error is recorded and a notification is sent, but it is **not retried** automatically (only an interrupted action is resumed). **Retry Failed Hosts** is refused on an expired deployment.
- REVERT only redeploys to hosts that actually ran the previous version; other hosts keep the expired policy and are listed in the notification.

### Manually Restoring the Previous Ruleset

Before every deployment, Segmentra's own state on each host is backed up to `/var/backups/segmentra/`. To roll back by hand (for example after a NOTIFY_ONLY expiry), prefer deploying the previous policy version through Segmentra (below). To restore a backup directly, use `scripts/restore-previous-policy.sh` from the repository:

```bash
# Restore the most recent backup on each host
./scripts/restore-previous-policy.sh --hosts hosts.txt --user segmentra --latest

# Restore a specific backup (e.g. nft.ruleset.2026-03-18T11-46-05-9f3a1c2b); the random part may be left out
./scripts/restore-previous-policy.sh --hosts hosts.txt --user segmentra --timestamp 2026-03-18T11-46-05

# Show what would be done
./scripts/restore-previous-policy.sh --hosts hosts.txt --user segmentra --latest --dry-run
```

Options: `--hosts` (one IP or hostname per line), `--user` (SSH user with sudo), `--timestamp` or `--latest`, `--key` (private key), `--port` (default 22), `--dry-run`.

The script restores only Segmentra's own state (`table inet segmentra`, or the `SEGMENTRA-IN/OUT(/FWD)` chains and their jumps) with the same host scripts the executor uses. It never flushes the ruleset, so rules of Docker, Kubernetes or fail2ban are not touched. Backup files look like this:

```
-rw------- 1 root root 2048 Mar 18 11:46 nft.ruleset.2026-03-18T11-46-05-9f3a1c2b
-rw------- 1 root root 1892 Mar 15 09:00 iptables.2026-03-15T09-00-12-04be77d1
```

Do not restore these files with `nft flush ruleset` / `nft -f` or a plain `iptables-restore`: that would replace other tools' rules too.

### Alternative: Deploy the Previous Policy Version via Segmentra

Instead of restoring backups, create a new deployment in Segmentra using the previous policy version:

1. Go to **Deployments** → **+ Create Deployment**
2. Select the **previous policy version** (the one that was active before the expired deployment)
3. Target the same hosts

This is the recommended approach for production environments as it keeps the full audit trail.

---

## 21. Notifications

### Setting Up

1. Go to **Notifications** in the sidebar (admin only)
2. Click **+ New Channel** and choose:
   - **Slack** — provide an incoming webhook URL
   - **HTTP Webhook** — provide an endpoint URL and optional auth header (Segmentra POSTs JSON)
   - **Email** — provide the recipients (`{"to": "secops@example.com"}`, or a list). Messages are plain text and go through the SMTP server set on the API with `SEGMENTRA_SMTP_URL` and `SEGMENTRA_SMTP_FROM`; without those, sends are logged as failed with that reason
3. Click **Send Test** to verify connectivity
4. Under **Event Subscriptions**, click **+ Add Event** to choose which events trigger notifications on this channel

The three policy events carry the approval trail: `POLICY_SUBMITTED` has the author's `reason` and `submittedBy`/`submittedAt`; `POLICY_APPROVED` has `approvedBy`/`approvedAt`, `requestedBy`/`requestedAt` and the author's reason as `requestReason`; `POLICY_REJECTED` has `rejectedBy`/`rejectedAt`, the rejection reason as `reason`, and the same `requestedBy`/`requestedAt`/`requestReason`.

Available events: `POLICY_SUBMITTED`, `POLICY_APPROVED`, `POLICY_REJECTED`, `DEPLOYMENT_STARTED`, `DEPLOYMENT_COMPLETED`, `DEPLOYMENT_FAILED`, `COMPLIANCE_DRIFT`, `POLICY_EXPIRING_SOON`, `POLICY_EXPIRED`, `EXCESSIVE_RULES_DETECTED`, `AUDIT_RESTORE_FAILED` (a learning or policy-test restore failed; `kind` says which), `FIREWALL_SESSION_STARTED` (a learning or policy-test session put hosts into log-only mode). `COMPLIANCE_DRIFT` is sent by scheduled drift detection (once per run, for hosts that drifted or could not be checked), so it needs `SEGMENTRA_DRIFT_CHECK_INTERVAL_MINUTES`. A subscription's optional filter (API) is applied: a JSON object whose keys name fields of the event body (dotted paths such as `host.name`); every key must match, an array value matches any of its elements, and an empty filter matches every event of the type.

Channels are sent in parallel, each within 25 seconds, with one retry after 2 seconds for timeouts, network errors, HTTP 429 and 5xx. Channel updates and deletions and subscription changes are audited (`NOTIFICATION_CHANNEL_UPDATE`, `NOTIFICATION_CHANNEL_DELETE`, `NOTIFICATION_RULE_ADD`, `NOTIFICATION_RULE_DELETE`).

Webhook URLs pointing to loopback, link-local or cloud-metadata addresses are refused unless `SEGMENTRA_ALLOW_PRIVATE_WEBHOOKS=true` (RFC1918 addresses are allowed). Webhook URLs and auth headers are masked in API responses. When a channel's URL points to a different host, its secrets must be entered again (`400 secrets_required_for_new_destination`); masked values are never sent to a new destination.

### Example Configuration

**Slack channel for operations:**
- Subscribe to: DEPLOYMENT_STARTED, DEPLOYMENT_COMPLETED, DEPLOYMENT_FAILED

**Webhook to SIEM:**
- Subscribe to: POLICY_APPROVED, POLICY_EXPIRED, EXCESSIVE_RULES_DETECTED

---

## 22. Security Posture Audit

### Running a Scan

1. Go to **Security Audit** in the sidebar
2. Click **Run Security Scan** (operator or admin; `POST /api/security-audit/scan`). `GET /api/security-audit/scan` and `/latest` only return the latest result and never start a scan
3. Review findings grouped by severity (critical → high → medium → low)
4. Click severity cards to filter
5. Each finding shows the affected policy, rule details, and remediation guidance

### What It Checks

| Finding | Severity | Example |
|---------|----------|---------|
| Sensitive port open to any source | Critical | Port 22 (or RDP, databases, ...) ALLOW from any source |
| All ports open to any | Critical | Protocol=any, ports=* from 0.0.0.0/0 (not ICMP: allowing ping from any source is not reported) |
| Broad CIDR source | High | ALLOW from 10.0.0.0/8 (16M IPs) |
| Any-protocol rule | High | Protocol=any with no port restriction |
| ALL_INTERFACES + broad | High | Every interface exposed with wide-open rules |
| Unmanaged hosts | Medium | Hosts with no policy ever deployed, or whose policy was removed when it expired |
| Stale policies | Medium | Last deployment > 90 days ago |
| Duplicate rules | Low | Same rule in multiple policy sets |

The scan reads the policy versions that are on hosts now (whatever their status: archiving a version does not remove its rules from the hosts), including their base and add-on policies, plus the newest approved version of every policy set. Older approved versions that are on no host are not scanned, so one rule is not reported once per old version.

---

## 23. Background Jobs

Segmentra runs several background jobs automatically:

| Job | Interval | Purpose |
|-----|----------|---------|
| **Stale deployment timeout** | 2 min | Marks hosts as FAILED if stuck in RUNNING longer than the stale-host timeout |
| **Scheduled deployments** | 1 min | Starts deployments scheduled for the current time |
| **Expired audit sessions** | 1 min | Restores firewall rules and collects logs when learning sessions expire |
| **Tag rule evaluation** | 5 min | Re-evaluates all enabled auto-tagging rules against hosts |
| **Deployment expiry** | 1 min | Runs the expiry action (notify / remove / revert) for expired deployments, sends 24h expiry warnings |
| **Discovery scheduler** | 1 min | Starts discovery runs whose schedule is due (at startup, runs whose heartbeat is stale are marked FAILED) |
| **Policy test expiry** | 1 min | Restores the original rules and collects logs for test sessions past their end time (retried with backoff if the restore fails), and restores tests whose start was interrupted |
| **Out-of-date policies** | 10 min (`SEGMENTRA_POLICY_STALENESS_INTERVAL_MINUTES`) | Recompiles the version each host runs with today's inventory and flags hosts whose deployed rules would change; newly flagged hosts get an audit entry and one `POLICY_OUT_OF_DATE` notification per run. No host is contacted |
| **Project template automatic updates** | 5 min (`SEGMENTRA_TEMPLATE_AUTO_UPDATE_INTERVAL_MINUTES`) | Only for project templates where an admin turned them on: creates deployments for new servers and out-of-date address lists. Approvals still apply |
| **Scheduled drift detection** | off unless `SEGMENTRA_DRIFT_CHECK_INTERVAL_MINUTES` is set | Reads the live rules of every host with a deployed policy over SSH (read-only) and compares them with the last deployment; newly drifted hosts get an audit entry and one `COMPLIANCE_DRIFT` notification per run |
| **Operational log retention** | daily (and at start) | Deletes notification log, integration event and security-audit result rows older than `SEGMENTRA_OPERATIONAL_LOG_RETENTION_DAYS` (default 180; the newest scan is kept) |

These jobs run as `setInterval` callbacks in the API process — no external scheduler needed. Only one API process per database runs them (the *primary instance*, holding a PostgreSQL advisory lock): it also runs restart recovery (interrupted deployments, expiry actions, session restore leases, discovery runs, leftover secrets) and the SIEM forwarder. A second process on the same database serves requests, logs a warning and takes over if the primary stops. A single API instance is the supported setup.

---

## Quick Reference: Deployment Executor Comparison

| Feature | SSH Direct | Ansible |
|---------|-----------|---------|
| **Execution** | Sequential (one host at a time) | Parallel (all hosts in one playbook run) |
| **Connection** | Direct SSH from API server | Docker exec → Ansible → SSH to hosts |
| **Dependencies** | `ssh` + `scp` (+ `sshpass` for passwords) | Docker container + Docker socket |
| **Rollback on apply failure** | Automatic (restore this run's backup) | Automatic (block/rescue) |
| **Lockout protection** | Scheduled auto-revert, cancelled after a reachability check | Same (unattended revert armed before the apply, cancelled after a fresh SSH connection) |
| **Canary / progressive gates** | Yes | No (all hosts at once) |
| **Logging** | Combined stdout/stderr files, one pair per run | Ansible-format logs, one pair per run |
| **Setup** | Minimal (works with the hardened compose override) | Requires `segmentra-ansible-runner` container |

---

## Quick Reference: Policy Lifecycle

```
                    ┌─────────┐
                    │  DRAFT  │ ← Edit rules / Add from templates
                    └────┬────┘
                         │ Submit for Approval
                         ▼
                ┌──────────────────┐
                │ PENDING_APPROVAL │
                └───────┬──┬──────┘
                        │  │
              Approve   │  │  Reject
                        │  │
                        ▼  ▼
               ┌──────────┐ ┌──────────┐
               │ APPROVED │ │ REJECTED │──► Edit → Resubmit
               └────┬─────┘ └──────────┘
                    │ Deploy
                    ▼
               ┌──────────┐
               │ DEPLOYED │
               └──────────┘

APPROVED, DEPLOYED and PENDING_APPROVAL versions can be moved to ARCHIVED (read-only).
```

---

## Quick Reference: What Happens on a Target Host

```
Before Segmentra:                After Segmentra:
─────────────────                ────────────────

Existing rules (Docker, etc.)  →  unchanged; Segmentra adds table inet segmentra
                                   (or SEGMENTRA-IN/OUT/FWD chains + jumps)
                                 /etc/segmentra.policy (compiled rules)
No backups                     →  /var/backups/segmentra/
                                   nft.ruleset.2026-03-16T14-30-25
                                   nft.ruleset.2026-03-15T09-00-00
                                   ... (timestamped backups)
```

**Files created on target hosts:**
- `/etc/segmentra.policy` — Current active policy (0600); `/etc/segmentra.policy6` — IPv6 rules on iptables hosts
- `/var/backups/segmentra/` — Backup directory (0700). Before anything is changed, each backup is checked to load again (`nft -c` / `iptables-restore --test`); a host whose current Segmentra state cannot be backed up loadably is refused. The newest 10 backups of each kind (`nft.ruleset`, `iptables`, `nft.audit-backup`, `iptables.audit-backup`, `revert-fired`, ...) are kept, older ones are deleted after each deployment
- `/var/backups/segmentra/nft.ruleset.<timestamp>` — nftables backups (`table inet segmentra` only)
- `/var/backups/segmentra/iptables.<timestamp>` / `ip6tables.<timestamp>` — iptables backups (Segmentra chains; the full `iptables-save` is kept as `<file>.full`)
- `/var/backups/segmentra/nft.audit-backup.<ts>` / `iptables.audit-backup.<ts>` — backups taken at the start of a learning or policy-test session (iptables: IPv4 and IPv6)
- `/var/backups/segmentra/revert-fired.<ts>` — marker (with `.rc`) written when the unattended lockout revert of a deployment fired; its revert script `revert-fired.<ts>.sh` deletes itself when it fires or is cancelled
- `/var/backups/segmentra/segmentra-nft.sh`, `segmentra-iptables.sh` — helper scripts used for unattended restores (they are never run at boot)
- Reboot persistence, written into the distribution's own files (see [Persistence across reboots](coexistence-and-persistence.md#persistence-across-reboots)):
  - nftables: `/etc/nftables.d/segmentra.nft` (Debian/Ubuntu) or `/etc/nftables/segmentra.nft` (RHEL family), plus one `include` line (with a `# managed by Segmentra` marker) at the end of `/etc/nftables.conf` or `/etc/sysconfig/nftables.conf`
  - iptables: Segmentra's chains and jumps merged into `/etc/iptables/rules.v4` / `rules.v6` (Debian/Ubuntu) or `/etc/sysconfig/iptables` / `ip6tables` (RHEL family); all other lines are left unchanged
  - every boot file is validated (`nft -c` / `iptables-restore --test`) before it is written; an invalid one is not written and the deployment reports persistence as not persisted (`boot_file_invalid`)
  - `/var/backups/segmentra/persist/` — previous version of each of those files before Segmentra changed it
- `/var/log/segmentra-audit-<host>-<ts>.log` — Firewall learning / policy-test logs (mode 0600, with `.offsets` and `.selftest` companions; removed once the log was collected after the session's rules were restored)
- `/etc/segmentra-audit.policy` (`.policy6`) — log-only rules of a running session (temporary)
- `/etc/rsyslog.d/99-segmentra-audit.conf` — Rsyslog config (temporary, during sessions only; matches kernel-facility messages containing `FW-AUDIT`)

### Interpreting monitoring results

- Policy Impact Analysis uses the SSH listen port when configured, falling back to the connection port. Swarm peer exceptions apply to inbound and outbound traffic before policy rules. Reanalysis compares the current baseline, main and add-on rules with those captured at test start. The saved results retain the change warning.
- A learning session or policy test leaves the previous drift check intact. A new read failure after a planned session triggers one alert. Repeated failures are grouped until a successful check clears the error.
- The dashboard's next seven days include running deployments and paused or cancelled deployments where rules may still be applied to a host. A stopped rollout that never applied rules is excluded.
