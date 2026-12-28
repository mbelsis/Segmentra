# Tests

This directory contains security regression checks and the Docker-based integration test flow for Segmentra's SSH deployment path.

## Tools the tests need

The unit and regression tests (`node --test tests/*.test.mjs`) need only Node.js and a build. The integration tests need more:

| Tool | Needed by | Install on macOS (Homebrew) |
|---|---|---|
| **Docker** (Docker Desktop on macOS) | every integration test and lab | [docker.com](https://www.docker.com/products/docker-desktop/) |
| **VirtualBox** | `npm run test:integration:expiry-vm` (policy expiry with real kernel reboots on virtual machines) | `brew install --cask virtualbox` |
| **Vagrant** | `npm run test:integration:expiry-vm` (creates and starts the VirtualBox machines) | `brew install --cask vagrant` |
| **kind** | `npm run test:lab:k8s` and `npm run test:integration:k8s` (a Kubernetes cluster in Docker) | `brew install kind` |
| kubectl | `npm run test:integration:k8s` only (the lab does not need it) | `brew install kubectl` |
| cilium-cli | `npm run test:integration:k8s -- cilium` only | `brew install cilium-cli` |

Notes:

- The VirtualBox and Vagrant installers ask for an administrator password, and macOS may ask you to allow VirtualBox's system software under **System Settings → Privacy & Security**. Check with `VBoxManage --version` and `vagrant --version`: a `VBoxManage` command left behind by an older installation prints "No such file or directory" until VirtualBox is installed again.
- The first `expiry-vm` run downloads the virtual machine images (Debian 12 and Rocky 9, arm64 on Apple silicon); allow extra time and a few gigabytes of disk.
- On Linux, install the same tools from your distribution or from each project's own packages.
- A test whose tool is missing fails at its first step with the tool's name; the other tests are not affected.

## Overview

Segmentra includes a Docker-based integration test for the SSH deployment path. If you want to validate a new local version of the app, you can run the starter script from the repository root:

```bash
npm run test:integration:ssh-docker
```

This builds the current code, starts a temporary API + PostgreSQL + 3 target-container environment, deploys sample firewall ACLs through the real API using both SSH password and SSH key authentication, verifies the resulting `iptables` state, and runs live `ping` checks between the targets. For full details, see [What This Integration Test Does](#what-this-integration-test-does).

Integration tests that run against the development API (`review-fixes`, `race`, `sessions`, `round3`, `iot`, `compliance`, `policy-code`, `k8s`, `swarm`) leave their hosts in the database. Since one SSH target (management IP + SSH port) belongs to one host, they call `tests/lib/release-test-hosts.mjs` before creating a host: hosts named `<test prefix>-<run suffix>` on the same address and port (earlier runs of the same test) are deleted, or disabled with their management IP cleared when they have history; any other host on that target makes the test stop with its name. The `test:lab:*` runner pins its own Docker network to `172.28.83.0/24` (`SEGMENTRA_LABS_NET` to change it), because Docker's automatic /16 can swallow the labs' 172.28.77-80.0/24.

The stack uses the network `172.29.0.0/24` (the addresses below assume it). If Docker refuses with `Pool overlaps with other one on this address space`, another Docker network already covers that range: pick a free /24 with `SEGMENTRA_IT_NET`, given as its first three octets, e.g. `SEGMENTRA_IT_NET=10.77.9 npm run test:integration:ssh-docker`. The compose file and the test's checks both follow it. To find the conflicting network: `docker network inspect $(docker network ls -q) --format '{{.Name}} {{range .IPAM.Config}}{{.Subnet}} {{end}}'`.

`npm run test:installers` unit-tests how the installers' development database settings are worked out from `.env` (no Docker needed).

Unit and regression tests use Node's built-in `node:test` runner: the `tests/*.test.mjs` files import the built `dist` modules and need neither Docker nor a running API (most stub the database). `npm run test:audit-r7` builds and runs the `tests/audit-r7-*.test.mjs` suites (authentication and integrations, compiler and executor, deployments/expiry/scope, inventory); `npm run test:audit-r6` does the same for `tests/audit-r6-*.test.mjs` (authentication, policy lifecycle, deployments, compiler, executor, inventory, audit/reporting, sessions and Kubernetes); `npm run test:deps` runs `tests/deps-zod4.test.mjs` (update schemas without defaults, `.guid()` ids, `z.record` key schemas: the Zod 4 behaviour changes) and `tests/siem-default-tcp.test.mjs` (new SIEM integrations default to TCP, existing ones keep UDP, UDP warnings); `test:audit-r4`, `test:audit-r5`, `test:security` and `test:review-fixes` group earlier suites. A single file runs with `node --test tests/<file>.test.mjs` after `npm run build`.

`npm run test:lab:iot`, `npm run test:lab:swarm`, `npm run test:lab:k8s` and `npm run test:lab:base` run the [test labs](../docs/lab.md) from start to finish on a disposable Segmentra.

Other integration tests need a running Segmentra API: `npm run test:integration:policy-code` (policy as code: export, import, validation, CLI) and `npm run test:integration:compliance` (compliance reports; the tamper check works on the API's database, see below), neither of which needs a lab, `npm run test:integration:review-fixes` (troubleshoot's effective policy, the per-host lock and the restore guard) and `npm run test:integration:race` (a real deployment racing a real learning-session restore in Docker) and `npm run test:review-fixes` (unit tests: unresolved interface scopes and drift hooks, no API needed), and, with Docker Desktop or Docker, `npm run test:integration:k8s -- <kindnet|calico|cilium>` (Kubernetes enforcement on kind clusters) and `npm run test:integration:swarm` (a 3-node Docker Swarm lab). They create their own lab and remove it afterwards; run them against a development stack, because they leave users, hosts and archived policy sets behind.

Suites that read or change the database directly (review fixes, sessions, round 3, IoT, compliance, policy as code) take its address from `SEGMENTRA_TEST_DATABASE_URL`, else `DATABASE_URL`, else the development database, and accept only a database on this machine. Those that use an API that is already running first check that the address leads to that API's own database. They never pick a container by its name.

The audit of 28 December 2026: `npm run test:audit-2026-12-28` (no API or database) and `npm run test:integration:audit-2026-12-28` (Docker; starts and removes its own PostgreSQL, and runs the routes and services that depend on real SQL: approvals and scope, tag rules, project templates, layering, IoT coverage, compliance report, SIEM forwarding, policy expiry with a busy host, demo data removal). CI (`.github/workflows/ci.yml`) runs the build, the lint, all unit tests and this suite for every pull request.

## Native Firewall Manager Checks

Run `npm run test:firewall-managers` for focused compiler/helper regressions and `npm run test:integration:firewall-managers` for disposable Ubuntu Linux containers running actual firewalld and UFW. The latter needs Docker, container NET_ADMIN capability, and local OpenSSH tools. It uses temporary SSH keys and loopback-only published SSH ports to exercise the production readiness, SSH deployment, readback, and auto-detected removal paths. It also checks native reload and container-restart persistence, IPv4/IPv6 traffic enforcement, drift, rollback, post-removal traffic, and preservation of administrator rules. Learning-session and log-only compilation attempts must be rejected without changing the enforced ACL, because native-manager learning is not yet supported. Containers, their test network, temporary keys, and known-host files are removed on completion or failure.

The containers use a test-only systemctl wrapper and native boot loaders on restart. This verifies persistent ACL loading without any Segmentra startup code, but does not substitute for an actual systemd VM/server reboot on each target distribution. See [native firewall managers](../docs/firewall-managers.md).

Run `npm run test:integration:firewall-managers -- --keep` to leave both containers running for Docker Desktop inspection. This retains the test network and temporary SSH keys, writes results into each container's logs and `/var/backups/segmentra/test-results.log`, and redeploys the sample enforced ACL after testing removal. The runner prints the retained resource names and temporary directory; remove those resources when finished. Without `--keep`, resources are cleaned up automatically.

## Kubernetes NetworkPolicy Checks

Run `npm run test:integration:k8s -- <kindnet|calico|cilium> [--keep] [--recreate]` against a running Segmentra API (default `http://localhost:8080/api`, admin `admin`/`admin123`; override with `SEGMENTRA_API`, `SEGMENTRA_ADMIN_USER`, `SEGMENTRA_ADMIN_PASSWORD`). It needs Docker, `kind` and `kubectl`, plus `cilium` (cilium-cli) for the Cilium run and internet access to fetch the Calico manifest.

Segmentra only generates NetworkPolicy manifests, so the test creates a 3-node kind cluster with the chosen CNI, generates policies through the real API, applies them with `kubectl` and probes real pod-to-pod TCP/UDP traffic. It covers CIDR/HOST/TAG/VLAN/`any` sources, comma-separated CIDRs, port lists and ranges, same-node and cross-node clients, selector peers for labelled workloads mapped to a TAG, skipped rules (DENY, ICMP, OUT, unresolvable sources), policy update and removal, and the per-CNI `ipBlock` warning. Run it once per CNI, because enforcement differs: Cilium does not apply `ipBlock` to in-cluster pod traffic, so the test expects those allows to be blocked there while selector peers are allowed. The cluster is deleted afterwards unless `--keep` is given.

The test also drives the cluster-management API: it stores credentials (a kubeconfig with a client certificate, and service-account tokens with read-write and read-only RBAC), tests the connection, applies, drift-checks and removes policies through Segmentra, and verifies that unmanaged same-named policies are never overwritten or deleted and that no credential material is ever returned. Run it against a development or disposable Segmentra stack: it creates users, hosts, tags and policy sets, and because approved policy versions cannot be deleted it archives its versions but leaves those records behind.

## Compliance Report Checks

Run `npm run test:integration:compliance` against a running Segmentra API (same settings as the other integration tests; no Docker lab needed). It builds a small fixture (two hosts without a deployment, IoT assets with and without a gateway, hostile and formula-like names) and checks, through the real API, that the reports reflect it in the counts, the lists and the control statuses, and that a report generated earlier does not change. It also checks generation and validation, roles (a viewer can read but not generate, an approver cannot run the live SSH check), immutability, period scoping and thresholds, the HTML (Content-Security-Policy, escaping) and the CSV datasets (formula neutralisation, the audit-event export). The tamper check asserts that the immutability trigger refuses `UPDATE` and `DELETE`, disables the trigger only while it tampers with a stored report, checks that recomputing the SHA-256 is still caught by the HMAC, and re-enables the trigger. It leaves its users, hosts and IoT assets in the development database. The live drift check inside a report is not covered. See [Compliance Reports](../docs/compliance-reports.md).

## Policy as Code Checks

Run `npm run test:integration:policy-code` against a running Segmentra API (same settings as the other integration tests; no Docker needed). It creates its own users, tags, hosts and policy sets (approved versions cannot be deleted, so it archives its versions and leaves those records behind: run it against a development stack). It checks, through the real API and the `scripts/segmentra-policy.mjs` CLI: that a dry run writes nothing, creating a policy set from a document, idempotency for YAML text, JSON and the `{content}` form, export determinism and the export-import round trip (including FORWARD destinations, log modes and interface scopes), the diff on changes and reordering detection, that an imported version is a DRAFT that needs approval and cannot be approved by the user who imported it, that all validation problems of a document are reported together with their paths, that a different scope is not applied unless asked, permissions (viewer and approver cannot import) and ambiguous names, and the CLI's `plan` / `apply` output and exit codes. See [Policy as Code](../docs/policy-as-code.md).

## OT Gateway Checks

Run `npm run test:integration:ot-gateway [-- --keep]`. It needs only Docker: `tests/ot-gateway-lab/docker-compose.yml` starts its own PostgreSQL and API (port 18081) next to a Debian 12 **gateway** with one leg in an IT network (172.31.10.0/24) and one in an OT network (172.31.20.0/24), two Debian **OT devices** behind it (`plc-1`, `rtu-2`, default route through the gateway) and two IT clients (`hmi`, `eng-ws`, routed to the OT network through the gateway). The gateway forwards with iptables; nothing else sits between the clients and the devices, so the FORWARD rules Segmentra deploys are what decides the traffic.

Through the real API and the SSH executor it checks: readiness on the gateway, two assets assigned to it, ARP discovery from the gateway finding both devices, a tag-scoped policy with FORWARD rules (HMI to the PLC on Modbus, SCADA to the RTU on DNP3, an explicit logged DENY of Modbus to the RTU), the deployed `SEGMENTRA-FWD` chain and its single `FORWARD` jump, and then live TCP and ICMP traffic from the clients through the gateway (allowed ports open, other ports and other clients dropped by the per-device default deny, the DENY counter rising, the devices talking to each other on the OT network unfiltered, SSH to the gateway itself still open), protection coverage with service names and cleartext flags, Active Rules for the gateway, drift after a FORWARD rule is deleted by hand and its repair by redeploying, unassigning a device (default deny stays until the next deployment, then only the explicit DENY remains), and a deployment with a one-minute expiry and the REMOVE action that strips the chain and lets all traffic through again. `--keep` leaves the lab running (`SEGMENTRA_API_URL=http://127.0.0.1:18081 npm run dev -- --port 5175` in `apps/web` points the UI at it); the lab is removed otherwise. Not covered: nftables on the gateway, IPv6 devices, and Firewall Learning of forwarded traffic.

## Policy Expiry Checks

`npm run test:integration:expiry` (add `-- --keep` to leave the stack running) tests time-limited deployments on a disposable Segmentra (`tests/expiry-lab`: API on 18084, three iptables hosts, one nftables host, and a client that sends TCP traffic and receives the notification webhooks). It uses real expiry dates and the real once-a-minute job, and takes about 15 minutes. It checks `NOTIFY_ONLY`, `REMOVE` and a successful `REVERT` against the rules and real traffic, `REVERT` with no previous or an archived version, an unreachable host during `REMOVE` and `REVERT`, the API being down at expiry time, the 24-hour warning, and the webhooks and audit entries. It needs Docker.

`npm run test:integration:expiry-matrix` (add `-- --keep` or `-- --ssh-only`) runs `REVERT` and `REMOVE` with both executors on `tests/expiry-lab/matrix`: containers booting real systemd on Debian 12, Ubuntu 24.04 and Rocky 9 (iptables and nftables), UFW, firewalld, and two gateways with a protected device behind each, API on 18087. It checks real traffic, drift and the boot configuration, and reboots the hosts after each action. A reboot here restarts a container, so its firewall state starts empty and rules can only return through the distribution's own service; it is not a kernel reboot. It takes about 15 minutes, more for the first image build, and mounts the Docker socket into the API container for the Ansible executor.

`npm run test:integration:expiry-vm` (add `-- --keep`) does the same with real kernel reboots on two VirtualBox VMs (`tests/expiry-lab/vm`, Debian 12 and Rocky 9 with SELinux enforcing), each sending real traffic to the other, managed by a disposable Segmentra in Docker. It needs VirtualBox, Vagrant and Docker Desktop on Apple silicon (arm64 boxes, and the VMs are reached through Docker Desktop's host address), and about 3 GB of memory. It takes about 30 minutes, plus about 1.3 GB of box downloads the first time. It destroys and recreates its own Vagrant VMs (`seg-deb`, `seg-roc`, `seg-ubu`) and touches no others.

`-- --lab ubuntu` tests Ubuntu 24.04 with UFW, nftables and iptables. `-- --lab rhel` tests RHEL 9 with firewalld, iptables and nftables on a VM you install yourself, because it needs your own Red Hat login, and which the test keeps. Create a VirtualBox VM `seg-rhel` (ARM, EFI, USB 3 with a USB keyboard and tablet, NAT on the first adapter forwarding `127.0.0.1:22104` to `22104`, the internal network `segmentra-expiry` on the second), and attach the `aarch64` RHEL boot ISO and an ISO labelled `OEMDRV` holding `tests/expiry-lab/vm/rhel/ks.cfg`. In the installer, choose **Connect to Red Hat** and log in, then **Begin Installation**. Replace the public key in `ks.cfg` with one whose private key is at `tests/expiry-lab/vm/rhel/.key/id` (not in git). Remove the ISOs before booting from the disk.

For testing by hand with real addresses from the Mac, create a host-only network (`VBoxManage hostonlynet add --name <name> ...`) and set `SEG_HOSTONLY_NET=<name>` when running `vagrant up` in `tests/expiry-lab/vm`; each VM then gets a third adapter on it, with DHCP.

## Lab Checks

Run `npm run test:lab:iot`, `npm run test:lab:swarm`, `npm run test:lab:k8s` or `npm run test:lab:base`, adding `-- --keep` to leave it running. `tests/labs/run.mjs` starts a disposable PostgreSQL and API (port 18083), runs the lab of `scripts/demo-lab.py` from start to finish, including `check` where a lab has it, then runs `down` and fails if containers, networks, enabled hosts, credentials, assets or Kubernetes clusters remain. It refuses to run while the same lab is up from this folder. See [docs/lab.md](../docs/lab.md).

## Docker Swarm Checks

Run `npm run test:integration:swarm` against a running Segmentra API (same settings as the Kubernetes test) with Docker Desktop or Docker. `tests/swarm-lab/lab.sh up` builds the lab in about 40 seconds: three privileged Docker-in-Docker nodes (one manager, two workers) that also run sshd, an overlay network, an nginx service published on 8080, and two client containers; `lab.sh down` removes it. The test creates and removes its own lab (`--reuse` uses a running one, `--keep` leaves it up).

It registers the nodes with a Swarm profile and published-port enforcement, deploys policies through the real API and SSH executor, and verifies with real traffic that the allowed client reaches the published port on every node while another client is blocked, that the overlay stays healthy without the policy mentioning any Swarm port, that a port published later is blocked without a redeployment (even after Docker re-orders its `FORWARD` jumps), that redeploying is idempotent, that remove, backup and restore handle the `DOCKER-USER` jump and leave Docker's chain alone, how the saved-rules file is rendered, and that each feature makes a difference when switched off. A deployment that fails only with a transient SSH error is retried (the lab runs on a busy VM). `tests/swarm-lab/probe.mjs` is the exploratory version that prints measurements.

`npm run test:swarm-compile` unit-tests the generated iptables and nftables rules without Docker. The lab is one Docker Desktop VM, so a real reboot, multiple machines and Docker daemon restarts are not covered. `lab.sh` removes only its own three `[127.0.0.1]:223x` entries from `~/.ssh/known_hosts` when it is created or removed (the SSH executor records host keys with accept-new). See [Docker Swarm](../docs/docker-swarm.md).

## Security Regression Checks

Run `npm run test:security` from the repository root. This builds the API and its dependencies, then uses Node's built-in test runner without Docker or a database.

The checks cover production encryption-key validation, CORS defaults and origin validation, and bootstrap password hashing and initialization guards. Bootstrap route checks use a mocked database client and verify that the table lock precedes the first-user check; they do not exercise concurrent transactions against PostgreSQL.

Bootstrap requests require a `password` that meets the password policy (at least 12 characters in production, 8 otherwise, at most 72 bytes) alongside the bootstrap `token`, and are refused while an active local admin exists. The resulting admin can log in with that password after its initial JWT expires. Existing users are unaffected; an existing bootstrap account without a password needs an admin password reset.

## What This Integration Test Does

The integration test validates the real application flow from API setup to firewall enforcement on disposable targets.

It does not mock the deployment engine. Instead, it boots a temporary environment and drives the app through its real HTTP endpoints.

The test currently verifies:

- Docker is installed and reachable
- the `alpine:3.20` base image is available
- a temporary PostgreSQL database can be started for Segmentra
- the API container can boot against that database
- the database migrations and seed step complete successfully
- Segmentra can create local users, VLAN settings, hosts, policy sets, policy versions, rules, approvals, and deployments through the real API
- the SSH direct executor can deploy firewall rules using SSH password authentication
- the SSH direct executor can deploy firewall rules using SSH key authentication
- the deployed `iptables` rules inside the targets match the expected ACL shape
- live ICMP traffic between target containers is allowed or blocked according to the deployed rules
- on the Debian target (`target-d`): readiness reports python3, a deployment through the **Ansible executor** (the API runs the playbook with `docker exec` in the `ansible-runner` container; the play recap, the removal of the key material from the bundle, the rules and live TCP/ICMP traffic are checked, and the executor setting is switched back to SSH)
- a **Firewall Learning** session on the Debian target: log-only rules active, real traffic (ICMP, tcp/8080, tcp/9999) captured through rsyslog, the session restored through the API, the expected flows parsed, the enforced rules back and enforcing
- the same session with rsyslog's `/etc/rsyslog.d` include disabled, so the lines have to be collected from the kernel log file (the fallback for hosts without a working rsyslog drop-in)
- a **Policy Impact Analysis** session on the deployed version: logs collected while it runs, stop, analysis (matched flows, flows the default deny would block, no DENY hits), rules restored

## What It Starts

The test stack is defined in [docker-compose.yml](docker-ssh-integration/docker-compose.yml).

It starts these temporary services:

- `db`: PostgreSQL for the test run
- `api`: the Segmentra API container built from the current repo
- `target-a`
- `target-b`
- `target-c`
- `target-d`: a Debian 12 target with rsyslog and python3 (`target-debian/`), for the Ansible executor and the learning / impact-analysis sessions. It runs **privileged** so rsyslog can read the kernel log, and the one-shot `nflog-sysctl` service sets `net.netfilter.nf_log_all_netns=1` on the Docker host kernel (without it the kernel does not emit `iptables -j LOG` lines from a container's network namespace)
- `ansible-runner`: the Ansible runner image from `infra/ansible-runner`, named `segmentra-it-ansible-runner`; the API container mounts the Docker socket for it (as in `docker-compose.yml`)

Each Alpine target container is configured with:

- `iptables`
- OpenSSH server
- `sudo`
- `ping`
- both password and key-based login enabled for the same test user

## How The Test Works

The starter script is [run-docker-ssh-integration.mjs](run-docker-ssh-integration.mjs).

At a high level, it performs these steps:

1. Checks that Docker and Docker Compose are available.
2. Creates an ephemeral SSH keypair under `tests/docker-ssh-integration/.runtime/keys`.
3. Pulls `alpine:3.20` or uses the local cached image if Docker Hub is temporarily unreachable.
4. Builds and starts the temporary Docker stack (the API runs with `NODE_ENV=development` so the seed creates the default `admin` / `admin123` user).
5. Runs DB migrations and seeds the default admin user plus roles.
6. Waits for the API health endpoint to become ready.
7. Logs into the API as `admin`.
8. Creates:
   - an operator user
   - an approver user
   - a management VLAN
   - three hosts mapped to the three target containers
9. Forces the deployment executor setting to `ssh`.
10. Creates three separate host-scoped policies:
    - `target-a` allows ICMP only from `target-b`
    - `target-b` allows ICMP only from `target-c`
    - `target-c` allows no ICMP sources
11. Submits each policy for approval and approves it with a different user.
12. Seeds fake Docker (`DOCKER-USER`) and fail2ban (`f2b-sshd`) chains and jumps in each target, then runs one deployment round with a global SSH password credential.
13. Reads `iptables-save` output inside each target and checks the expected management SSH baseline and ICMP allow rules in `SEGMENTRA-IN`, that the `INPUT`/`OUTPUT` jumps exist exactly once, that the built-in policies are unchanged and that the Docker/fail2ban rules are untouched.
14. Runs real `ping` commands between the containers to confirm the traffic behavior matches the ACL.
15. Runs a second deployment round with a global SSH key credential.
16. Repeats the firewall inspection and live `ping` validation, then checks drift detection: each host is `compliant`, stays `compliant` after Docker chain churn, and is `drifted` once a Segmentra jump is removed.
17. Tears the stack down, unless `--keep` is passed.

## Traffic Behavior That Is Verified

The test intentionally checks both allowed and blocked traffic.

Expected results:

- `target-b -> target-a` ping succeeds
- `target-a -> target-b` ping fails
- `target-c -> target-b` ping succeeds
- `target-b -> target-c` ping fails
- `target-a -> target-c` ping fails

This proves the deployed ACL is directional and not just "host reachable or unreachable".

## How To Run It

If someone only wants to validate a new version of the app, the normal workflow is simply to run the starter script from the repository root. The script builds the current local source tree, boots the temporary Docker environment, runs the full integration scenario, and exits with failure if the new version breaks the tested deployment path.

From the repository root:

```bash
npm run test:integration:ssh-docker
```

If you want to keep the stack alive after the run for manual inspection:

```bash
npm run test:integration:ssh-docker -- --keep
```

## Requirements

You need:

- Docker Engine running
- Docker Compose available through `docker compose`
- enough permissions to build images, create containers, and create Docker networks

The script builds the API image from the current local source tree, so your current code changes are included in the test run.

## How To Tell The Test Completed Successfully

The simplest success signal is the script output.

A successful run ends with this line:

```text
[integration] Docker SSH integration test completed successfully
```

If `--keep` is not used, the script should then tear the stack down automatically.

If `--keep` is used, you should also see:

```text
[integration] Leaving the integration stack running because --keep was passed
```

## How To Confirm Success Manually

If you run with `--keep`, you can verify the result yourself.

### 1. Confirm the containers are up

```bash
docker compose -f tests/docker-ssh-integration/docker-compose.yml -p segmentra-it ps
```

### 2. Confirm the API is reachable

```bash
curl http://127.0.0.1:18080/api/health
```

Expected result: an HTTP 200 response.

### 3. Inspect deployed firewall rules

Example:

```bash
docker compose -f tests/docker-ssh-integration/docker-compose.yml -p segmentra-it exec -T target-a iptables-save
```

You should see:

- `-A INPUT -j SEGMENTRA-IN` and `-A OUTPUT -j SEGMENTRA-OUT` (once each); built-in policies stay `ACCEPT`
- a management SSH allow rule for `172.29.0.0/24` on port `22` in `SEGMENTRA-IN`, which ends with the default `DROP` (allow rules in Segmentra's chains use `-j RETURN`, so the packet goes back to `INPUT`, whose remaining rules and policy still apply)
- host-specific ICMP allow rules (`-j RETURN`) only where expected
- the fake `DOCKER-USER` / `f2b-sshd` chains and their jumps unchanged

### 4. Re-run the live ping checks manually

Examples:

```bash
docker compose -f tests/docker-ssh-integration/docker-compose.yml -p segmentra-it exec -T target-b ping -c 1 -W 1 172.29.0.31
docker compose -f tests/docker-ssh-integration/docker-compose.yml -p segmentra-it exec -T target-a ping -c 1 -W 1 172.29.0.32
```

Expected result:

- the first command succeeds
- the second command fails

## Files Involved

- [tests/run-docker-ssh-integration.mjs](run-docker-ssh-integration.mjs): starter script and test driver
- [tests/docker-ssh-integration/docker-compose.yml](docker-ssh-integration/docker-compose.yml): temporary integration stack
- [tests/docker-ssh-integration/target/Dockerfile](docker-ssh-integration/target/Dockerfile): Alpine SSH target image
- [tests/docker-ssh-integration/target/entrypoint.sh](docker-ssh-integration/target/entrypoint.sh): target runtime configuration
- [tests/docker-ssh-integration/README.md](docker-ssh-integration/README.md): narrower README for this specific stack

## Cleanup

If you ran with `--keep`, clean up manually with:

```bash
docker compose -f tests/docker-ssh-integration/docker-compose.yml -p segmentra-it down -v --remove-orphans
```

## Current Scope

This integration test currently covers the SSH direct deployment path.

It does not currently validate:

- the Ansible executor
- frontend UI flows
- rollback behavior after a failed deployment
- compliance/audit readback flows
- policy testing sessions

Those can be added later as separate integration scenarios rather than overloading this one.

## IoT Checks

Run `npm run test:integration:iot` against a running Segmentra API with Docker available (the unit tests of the parsers run with `npm run test:unit:iot`). It starts a gateway container (sshd, iptables, a real ARP table) and two device containers, then checks through the API: the protocol catalog, the `service:` shorthand in policy documents, passive discovery over SSH and the import of discovered devices, the OUI vendor list, coverage states before and after a real approved deployment, and the compliance report figures. It removes its containers, network, test vendor entry and assets, and leaves its users and policy sets in the development database. It does not cover the complete IEEE OUI file or real devices. See [OT/IoT](../docs/iot.md).

## Review-fix Checks

Regression tests for problems found in a code review. `npm run test:review-fixes` (no API needed, builds first) checks that the compiler refuses an interface scope that matches no interface on iptables, nftables and UFW (it used to widen the rule to all interfaces), and that the drift state treats a conditional or shadowed `INPUT` jump as drift while ignoring other tools' rules. `npm run test:integration:review-fixes` needs a running API: it checks troubleshoot's effective policy (an archived version still counts, expiry `REMOVE` does not), the per-host lock and the "a deployment succeeded since the session started" guard that stops a restore from overwriting a newer deployment. The Kubernetes suite (`npm run test:integration:k8s`) also checks that a superseded or never-applied manifest cannot remove the live policy and that a manifest whose source version was archived cannot be applied. `npm run test:integration:race` (Docker, running API) tests the race for real on a gateway-like container with sshd and iptables: a learning session restores normally; a deployment that succeeds while a session is running is not overwritten by the session's restore (which records `restoreSkipped`); and a deployment and a restore started at the same moment finish without a deadlock and leave the newer policy. With the guard disabled this test fails exactly on the overwrite checks. `npm run test:integration:sessions` (Docker, a migrated database; builds first and starts its own API on port 18095, so stop the dev API meanwhile) covers the second review round: 25 host locks on one connection while 30 ordinary queries still run, and a bounded lock wait; a learning session and a policy test cannot run on the same host (including two learning starts at the same moment); a policy test interrupted while `DEPLOYING` (the API is SIGKILLed as soon as the log-only rules reach the host, plus a deterministic simulation) is restored at startup, by Stop and by the expiry job; and expiry REMOVE/REVERT skips a deployment that an older-created but later-applied deployment replaced, while still removing the one that is live. `npm run test:integration:round3` (Docker, a migrated database; own API on port 18096; the lab container installs nftables with `apk`, so it needs network access) covers the third round: after a host's firewall backend is switched (nftables to iptables and back) the deployment is refused while the previous backend's Segmentra rules are active, `remove-backend-rules` clears them (and refuses the configured backend), then the deployment succeeds; recommendations for an IPv6 client are a `/128`; Policy Impact Analysis predicts the DROP of an `OUT DENY tcp/443 to any` rule and matches comma-separated IPv4/IPv6 lists like the compiler; and, against an in-process fake Kubernetes API (HTTPS), the applied manifest can be removed while a newer one is only generated, while superseded and foreign-owned records still cannot delete the live policy. It waits until the container's iptables and SSH login work: without that wait the first deployment failed in about one run in three ("backend detection failed", "Permission denied") because the container was not ready yet.
