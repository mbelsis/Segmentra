# Segmentra test labs

The test labs build a small working environment with one command: real firewalls and real traffic, added to the inventory, with a sample policy that is really deployed. Use them to try Segmentra, to demonstrate it, or to check a change, without any real servers.

| Lab | Command | What it builds | What it is for |
|---|---|---|---|
| [Base](#the-base-lab) | `up` | Three machines (`test-a`, `test-b`, `test-c`) and a syslog collector | Host firewalls, the sample SIEM, Peek at Logs, Policy Impact Analysis |
| [IoT](#the-iot-lab) | `up --lab iot` | A gateway between an IT and an OT network, three clients, five simulated devices | Devices that cannot run a firewall: FORWARD rules, coverage, discovery |
| [Swarm](#the-swarm-lab) | `up --lab swarm` | A real swarm: three managers, two workers, two published services, two outside clients | Published ports, cluster ports, cluster health |
| [Kubernetes](#the-kubernetes-lab) | `up --lab k8s` | A real `kind` cluster with three nodes, sample pods in three namespaces | NetworkPolicies generated, applied, checked and removed through Segmentra |

The labs can run side by side, and each has its own networks, tag, credential and policy.

**Lab or demo data?** The [demo data](demo-data.md) (`npm run db:demo`) fills the UI with sample hosts, policies, OT devices and deployments, but nothing behind them is real, so nothing can be deployed or tested. The labs have fewer records, but their firewalls and traffic are real. To have both, load the demo data first, because its loader refuses a database that already has other hosts.

> **For testing only.** Some machines are privileged containers, the base lab has a known user password, and the script adds hosts, a policy and a user to the Segmentra it runs against. Do not point it at a production Segmentra.

## Contents

- [What you need](#what-you-need)
- [Test with a lab: the five steps](#test-with-a-lab-the-five-steps)
- [The base lab](#the-base-lab)
  - [Quick start](#quick-start)
  - [What the lab contains](#what-the-lab-contains)
  - [Architecture](#architecture)
  - [The sample policy](#the-sample-policy)
  - [What `up` does, step by step](#what-up-does-step-by-step)
  - [The sample SIEM](#the-sample-siem)
  - [Things to try](#things-to-try)
- [The IoT lab](#the-iot-lab)
- [The Swarm lab](#the-swarm-lab)
- [The Kubernetes lab](#the-kubernetes-lab)
- [Commands and options](#commands-and-options)
- [What the labs change](#what-the-labs-change)
- [Limits of the labs](#limits-of-the-labs)
- [Troubleshooting](#troubleshooting)
- [Where the files are](#where-the-files-are)

## What you need

- Segmentra on the same computer, started as shown in the [quick start](#quick-start). The full setup is in [installation.md](installation.md).
- Docker, running, with Linux containers.
- Python 3.8 or newer: `python3` on macOS and Linux, `python` or `py` on Windows. The script uses only the standard library, so there is nothing else to install.
- Internet access the first time, to download the base images and packages.
- For the Swarm lab, about 500 MB of free memory for Docker. The base and IoT labs use much less.
- For the Kubernetes lab, [`kind`](https://kind.sigs.k8s.io/docs/user/quick-start/#installation), about 1 GB of free memory for Docker, and about 1 GB of disk for its node image. `kubectl` is not needed on your computer.

## Test with a lab: the five steps

Every lab works the same way. The examples use the IoT lab; use `--lab swarm` or `--lab k8s` for those labs, or leave out `--lab` for the base lab.

**1. Start Segmentra**, from the repository folder, and wait until http://localhost:8080/api/health answers:

```bash
./start.sh dev      # macOS or Linux: keeps running, so use a second terminal for the next steps
start.bat dev       # Windows: opens the API and UI in their own windows (PowerShell: .\start.bat dev)
```

**2. Build the lab.** This adds it to the inventory, deploys its policy, and checks real traffic against it. It ends with `Ready. Every result matches the policy.`

```bash
python3 scripts/demo-lab.py up --lab iot --set-executor-ssh     # macOS or Linux
python scripts\demo-lab.py up --lab iot --set-executor-ssh      # Windows (or: py scripts\demo-lab.py ...)
```

`--set-executor-ssh` is needed because the API runs outside Docker in development mode, and it changes the setting for all deployments on this install. On a [production install](#using-a-production-install-instead), leave it out. The Kubernetes lab never needs it, because Segmentra talks to the cluster's API server instead of using SSH.

**3. Send the traffic again** whenever you like. It prints the result for each flow and marks anything that differs from the policy with `(!)`:

```bash
python3 scripts/demo-lab.py traffic --lab iot
```

**4. Test Segmentra's features** (IoT, Swarm and Kubernetes labs). This runs real scenarios against the lab and prints `PASS` or `FAIL` for each one, ending with the total. It changes the lab while it runs, then restores it, so do not change the lab's hosts or policy in the meantime:

```bash
python3 scripts/demo-lab.py check --lab iot
```

| Lab | Checks | Time |
|---|---|---|
| IoT | 29 | A few minutes |
| Swarm | 33 | About six minutes |
| Kubernetes | 28 | A few minutes |

**5. Look at it in Segmentra, then remove it.** Each lab's section says what to look at. When you have finished:

```bash
python3 scripts/demo-lab.py down --lab iot        # add --remove-images to remove the images too
```

On Windows, write all of these as `python scripts\demo-lab.py ...`.

To run steps 2 to 5 on a disposable Segmentra instead of yours, use `npm run test:lab:iot`, `npm run test:lab:swarm` or `npm run test:lab:k8s`. Each builds its own database and API, runs the lab from start to finish, and fails if `down` leaves anything behind. `npm run test:lab:base` does the same for the base lab. Your own install is not touched, but a lab that is already up from this folder has to be removed first, because the container names are fixed.

## The base lab

Three machines with their own firewalls, a sample policy between them, and a syslog collector receiving Segmentra's Audit Log as a sample SIEM.

### Quick start

#### 1. Start Segmentra in development mode

From the repository folder:

| System | Command | What happens next |
|---|---|---|
| macOS or Linux | `./start.sh dev` | Keeps running in this terminal. Leave it open and use a second terminal for the lab |
| Windows | `start.bat dev` in Command Prompt, `.\start.bat dev` in PowerShell | Opens the API and the UI in their own windows. Leave those open and carry on in the first one |

Wait until the API answers. The address http://localhost:8080/api/health should open in a browser. The UI is at http://localhost:5173, and the development login is `admin` / `admin123`.

#### 2. Start the lab

**macOS or Linux** (in a second terminal, in the repository folder):

```bash
python3 scripts/demo-lab.py up --set-executor-ssh
```

**Windows** (Command Prompt or PowerShell, in the repository folder):

```bat
python scripts\demo-lab.py up --set-executor-ssh
```

If Windows says `python` was not found, use `py` instead: `py scripts\demo-lab.py up --set-executor-ssh`.

`--set-executor-ssh` is needed because the API runs outside Docker, so Ansible cannot reach the machines. It changes the deployment setting for all deployments on this install, and `down` does not undo it. If the setting is already SSH, the flag changes nothing.

#### Using a production install instead

If you installed with `./install.sh --production` or `.\install.ps1 --production`, Segmentra is already running in Docker, and the Ansible runner can reach the machines, so you do not need the flag. The script finds the API and the admin password in `.env`:

```bash
python3 scripts/demo-lab.py up        # Windows: python scripts\demo-lab.py up
```

#### 3. See the result

The first run takes a minute or two, because it builds the image. It ends with the result of the traffic and a line saying whether it matches the policy:

```
After the policy
  from    to      ping          ssh           telnet        curl
  test-a  test-b  ok            ok            blocked       ok
  test-a  test-c  ok            ok            blocked       ok
  test-b  test-a  blocked       blocked       blocked       ok
  test-b  test-c  blocked       blocked       blocked       ok
  test-c  test-a  blocked       blocked       ok            blocked
  test-c  test-b  blocked       blocked       ok            blocked

Ready. Every result matches the policy.
```

When you have finished, remove the lab:

```bash
python3 scripts/demo-lab.py down --remove-images        # Windows: python scripts\demo-lab.py down --remove-images
```

This removes the machines, the collector, the network and the lab's images. Leave out `--remove-images` to keep the images, so the next `up` starts faster.

The rest of this guide writes commands the macOS and Linux way. On Windows, replace `python3 scripts/demo-lab.py` with `python scripts\demo-lab.py`.

To stop Segmentra afterwards: on macOS or Linux, press Ctrl+C in its terminal. On Windows, close the API and UI windows. The database keeps running in Docker until you run `docker compose down`.

### What the lab contains

**In Docker**

| Item | Name | Details |
|---|---|---|
| Images | `test-a`, `test-b`, `test-c`, `test-syslog` | The same Debian 12 image under four names |
| Containers | `test-a`, `test-b`, `test-c` | Addresses `.11`, `.12` and `.13` on the lab network |
| Container | `test-syslog` | The sample SIEM, address `.20`, listening for syslog on port 514 over TCP and UDP |
| Network | `segmentra-demo-lab` | `172.28.77.0/24` by default |

**Services on every machine**

| Service | Port | Used for |
|---|---|---|
| SSH | 22 | Segmentra's management login (account `segmentra`, key only, passwordless sudo) |
| SSH | 2222 | The sample `ssh` traffic (account `demo`, password `demo`, no sudo) |
| Telnet | 23 | The sample `telnet` traffic |
| Web page | 80 | The sample `curl` traffic; the page says `Hello from <machine>` |
| rsyslog | | Reads the kernel log, where firewall log lines land |

**In Segmentra**

| Item | Name |
|---|---|
| Hosts | `test-a`, `test-b`, `test-c`, using the iptables backend |
| Tag | `demo-lab` |
| SSH credential | `demo-lab-credential`, scoped to the tag, so it is never chosen for any other host |
| Policy set | `Demo lab policy`, applied to the three hosts |
| User | `demo-lab-approver`, switched off except while approving |
| Integrations | `demo-lab-siem-tcp` and `demo-lab-siem-udp`, under **Integrations**, both pointing at `test-syslog` |

### Architecture

#### Production install: the API runs in Docker

The script connects the API and the Ansible runner to the lab network, so they reach the machines directly on port 22.

```
  Your computer
  +----------------------------------------------------------------------------+
  |  scripts/demo-lab.py                                                       |
  |     |  HTTP (127.0.0.1:8080)             |  docker exec (sample traffic)   |
  |     v                                    |                                 |
  |  +-----------------+  +----------------+ |                                 |
  |  | segmentra-app   |  | ansible-runner | |                                 |
  |  | (API)           |  |                | |                                 |
  |  +--------+--------+  +-------+--------+ |                                 |
  |           |   SSH, port 22    |          |                                 |
  |  =========+===================+==========|===== segmentra-demo-lab ======  |
  |           |                   |          |      172.28.77.0/24             |
  |     +-----+------+   +--------+---+   +--+---------+                       |
  |     |  test-a    |   |  test-b    |   |  test-c    |                       |
  |     |  .11       |<->|  .12       |<->|  .13       |                       |
  |     +------------+   +------------+   +------------+                       |
  |           ping, ssh (2222), telnet (23), curl (80)                         |
  +----------------------------------------------------------------------------+
```

#### Development mode: the API runs outside Docker

On Docker Desktop your computer cannot reach container addresses directly. So each machine publishes its management port on `127.0.0.1`, and the inventory uses those ports:

| Machine | Address in the inventory |
|---|---|
| `test-a` | `127.0.0.1`, port 22201 |
| `test-b` | `127.0.0.1`, port 22202 |
| `test-c` | `127.0.0.1`, port 22203 |

The collector is published too, on `127.0.0.1:15514`, so the API can reach it. The API refuses a loopback SIEM destination unless `SEGMENTRA_ALLOW_PRIVATE_WEBHOOKS=true`; the development start scripts (`start.sh`, `run.sh`, `start.bat`, `run.ps1`) set it, so start the API with it when you start it another way. Nothing is published beyond `127.0.0.1`, and everything else stays inside the lab network. The script chooses the mode itself: if a container publishes the API's port, it is a Docker install.

#### How the firewall sees the traffic

Each container has its own network stack, so its firewall rules are real and independent: `iptables` inside `test-b` decides what reaches `test-b`.

The sample traffic comes from real clients run inside the machines with `docker exec`. So `test-a -> test-b` is an actual packet leaving `test-a` and being judged by the firewall on `test-b`. The script tests what the service answers, not just whether a port is open: `ssh` must return the target's hostname, `telnet` must show a login prompt, and `curl` must return the target's page.

#### How the logs reach Segmentra

```
  packet --> iptables rule with logging --> kernel log --> kmsg-forward.py --> rsyslog
                                                                                 |
       Peek at Logs / Policy Impact Analysis <-- SSH <-- /var/log/kern.log <-----+
```

Containers share one kernel, which creates two lab-only details:

- Kernels do not log firewall lines from containers by default. The script turns on `net.netfilter.nf_log_all_netns`, and `down` puts the old value back.
- The kernel log holds the lines of all three machines. A small program on each machine, `kmsg-forward.py`, passes on only its own: packets arriving for it, and packets it sends. That makes each machine's log look like a real server's. It reads `/dev/kmsg` because rsyslog's usual kernel input reads `/proc/kmsg`, which gives each line to only one reader, so the machines would steal each other's lines.

### The sample policy

The policy is enforced on all three machines, so what matters is who the traffic comes from.

| Order | Action | Protocol and port | From | Comment in the logs | Why it is there |
|---|---|---|---|---|---|
| 5 | ALLOW | tcp/22 | Lab network | none (logging off) | Keeps Segmentra's management login working |
| 10 | ALLOW | icmp | `test-a` | `ping-a` | Only `test-a` may ping |
| 20 | ALLOW | tcp/2222 | `test-a` | `ssh-a` | Only `test-a` may use ssh |
| 30 | ALLOW | tcp/80 | `test-a` | `web-a` | The web page is open to `test-a`... |
| 31 | ALLOW | tcp/80 | `test-b` | `web-b` | ...and to `test-b` |
| 40 | ALLOW | tcp/23 | `test-c` | `telnet-c` | Only `test-c` may use telnet |
| 50 | DENY | tcp/23 | `test-b` | `no-telnet` | An explicit denial, to see in the logs |
| | deny | everything else | anyone | `default` | The default deny |

That gives this result:

| Traffic | Allowed from | Blocked from |
|---|---|---|
| ping | `test-a` | `test-b`, `test-c` |
| ssh (port 2222) | `test-a` | `test-b`, `test-c` |
| telnet | `test-c` | `test-b` (rule 50), `test-a` (default deny) |
| curl | `test-a`, `test-b` | `test-c` (default deny) |

The rules log at a limited rate of 5 lines per second per rule, with short bursts of up to 10. The default deny is limited the same way, so the logs show that a kind of traffic was blocked, not necessarily every packet.

**Why ssh uses port 2222.** With no management network configured, Segmentra keeps port 22 open from everywhere, so that a host can never be locked out. A policy cannot block it, and changing that global setting could affect your other hosts. A separate port lets the policy decide without touching anything else.

### What `up` does, step by step

1. **Checks.** Docker is running, Segmentra answers, the login works, and no existing host called `test-a`, `test-b` or `test-c` would be overwritten.
2. **Chooses the mode.** Works out whether the API runs in Docker, and whether the current executor can reach the machines. If not, it stops here, before creating anything.
3. **Builds and starts the machines.** Image, network and containers, using a newly generated SSH key.
4. **Connects the API** and the Ansible runner to the lab network (production install only).
5. **Turns on container firewall logging** (`nf_log_all_netns`).
6. **Fills the inventory.** Tag, credential and hosts.
7. **Connects the sample SIEM.** Starts `test-syslog` and registers it as an integration over each protocol.
8. **Runs the traffic** with no policy, to show that everything is open.
9. **Creates and approves the policy.** Segmentra requires a second person to approve a change, so the script switches on `demo-lab-approver`, approves as that user, and switches it off again.
10. **Deploys the policy** through the normal deployment flow, including the second approval for a deployment Segmentra rates high risk, and the readiness check every host goes through before its first policy. The script accepts the check's note that rules are lost on reboot, because containers have no boot to survive.
11. **Runs the traffic again** and compares every result with the policy. Any difference is marked `(!)`, and the script exits with an error.
12. **Checks the sample SIEM.** Sends a connectivity test over each protocol, and confirms that it and the deployment's Audit Log entries arrived over both.

`up` is safe to run again. It reuses what exists and deploys the policy again.

### The sample SIEM

`test-syslog` stands in for a real SIEM. It is rsyslog, set to write every message exactly as it arrived, one file per protocol: `/var/log/siem/tcp.log` and `/var/log/siem/udp.log`. Segmentra treats it like any other syslog destination, so what you see here is what a real SIEM would get.

```bash
python3 scripts/demo-lab.py siem --by-action
```

**What it receives: the Audit Log.** Every entry, such as a policy approved, a deployment started or a user changed, goes out as one RFC 5424 message:

```
<110>1 2026-11-03T06:29:45.123Z segmentra segmentra-audit - - [audit@segmentra action="HOST_CREATE" actor="admin" entityType="host" entityId="242d2bb0-..." eventId="9f1c..." sourceIp="127.0.0.1"] HOST_CREATE by admin on host:242d2bb0-...
```

**What it does not receive: firewall logs.** The accepted and denied lines in Peek at Logs stay on each host. Segmentra has no firewall log forwarding yet.

Good to know:

- **Your other integrations are unaffected.** Every enabled SIEM integration gets every message, so a real SIEM you have configured keeps working. The sample one just receives the same entries.
- **It also receives the recent past.** When a SIEM is first enabled, Audit Log entries from the last 60 minutes that were never forwarded are sent too, so the first count can be higher than what the lab itself did.
- **UDP cannot confirm delivery.** That is how UDP works, and why the lab tests both. In **Integrations**, the **Test** button sends a test message and says so for UDP.
- **A message can arrive twice.** Delivery is at least once: after an API crash between sending and recording, the entry is sent again with the same `eventId`, and the timestamp is the time of the Audit Log entry.
- **If the collector is down,** events are kept and sent again within about a minute of it returning, as long as they are less than 60 minutes old and no other SIEM accepted them. Try it with `docker stop test-syslog`, then `docker start test-syslog`.

### Things to try

#### See accepted and denied traffic

1. Run `python3 scripts/demo-lab.py traffic`.
2. In Segmentra, open **Inventory**, then **Actions > Peek at Logs** on `test-b`.
3. Use the **Accepted** and **Denied** filters. The **Rule** column shows which rule decided, or `default` for the default deny.

Compare `test-b` with `test-c`. Telnet from `test-b` appears on `test-c` as denied by `no-telnet`, and ping from `test-c` appears on `test-b` as denied by `default`.

#### Test a policy before enforcing it

1. Open **Policy Impact Analysis** and start a test with `Demo lab policy` on `test-b`.
2. Run `python3 scripts/demo-lab.py traffic`. Results to `test-b` that the policy normally blocks now succeed and are marked `(!)`, and the command exits with 1. That is correct: a log-only test blocks nothing.
3. Click **Stop & Collect**, then **Analyze**, to see which flows the policy covers and which it would block.

#### Run a test with traffic flowing

Keep traffic going while you work in the UI:

```bash
python3 scripts/demo-lab.py traffic --repeat 20 --interval 30
```

#### Change the policy

Create a new version of `Demo lab policy` in the UI, for example allowing ping from `test-b`, then have it approved and deploy it. Remember that `traffic` always compares with the original sample policy in the script, so your change will show as `(!)`.

#### See the Audit Log reach the SIEM

1. In Segmentra, change something: approve a policy, or add a tag.
2. Run `python3 scripts/demo-lab.py siem --last 5`. The action is there within a few seconds.
3. Open **Integrations** to see `demo-lab-siem-tcp` and `demo-lab-siem-udp`, and press **Test** on one.

#### Look at what is on a machine

```bash
docker exec test-b iptables-save | grep SEGMENTRA      # the deployed rules
docker exec -it test-b bash                            # a shell on the machine
```

Also useful: **Inventory > Actions > Active Rules** shows the rules a host should have next to the ones it actually has. Remove a rule by hand and **Check Compliance** reports the drift.

## The IoT lab

A second lab, for what cannot run a firewall of its own: a Linux gateway between an IT and an OT network, with simulated industrial devices behind it. The gateway filters what it routes to them. It can run next to the base lab.

```bash
python3 scripts/demo-lab.py up --lab iot          # add --set-executor-ssh when the API runs outside Docker
python3 scripts/demo-lab.py traffic --lab iot     # real requests, compared with the policy
python3 scripts/demo-lab.py check --lab iot       # test Segmentra's IoT features against the lab
python3 scripts/demo-lab.py status --lab iot
python3 scripts/demo-lab.py down --lab iot        # --remove-images also removes the image
```

On Windows, write these as `python scripts\demo-lab.py up --lab iot`, and so on.

```
 IT network 172.28.78.0/24                               OT network 172.28.79.0/24
 iot-hmi     .50                 iot-gw                  iot-plc      .11  Modbus 502, S7 102
 iot-eng     .51  <--------->  .2      .2  <--------->   iot-rtu      .12  DNP3 20000, Modbus 502
 iot-office  .52               routes and filters        iot-sensor   .13  MQTT 1883
                                                         iot-camera   .14  RTSP 554, HTTP 80
                                                         iot-printer  .15  JetDirect 9100, not registered
```

The clients reach the OT network through the gateway, and the devices use it as their default route, so all traffic between the networks crosses its firewall. A passing test means a device answered a real protocol request, not just that a port was open.

Only `iot-gw` joins the inventory as a host, with the system tag `iot-gateway`. Four devices are registered as IoT assets assigned to it. The printer is left out on purpose.

### The sample policy

| Device and service | hmi | eng | office |
|---|---|---|---|
| plc, Modbus | allowed | blocked | blocked |
| plc, S7 | blocked | allowed | blocked |
| rtu, DNP3 | allowed | blocked | blocked |
| rtu, Modbus | blocked by an explicit rule | same | same |
| sensor, MQTT | allowed | allowed | blocked |
| camera, RTSP | allowed | blocked | blocked |
| camera, HTTP | blocked | blocked | allowed |
| printer, JetDirect | open | open | open |

Three more flows are checked. Ping from the HMI to the PLC is blocked. A PLC calling into the IT network is blocked by an explicit rule, because the default deny only covers traffic *to* a protected device. PLC to RTU works, for the reason below.

### Run it

```bash
python3 scripts/demo-lab.py up --lab iot --set-executor-ssh     # leave out the flag on a production install
python3 scripts/demo-lab.py check --lab iot
```

`up` shows the traffic before and after the policy, ending with:

```
After the policy
  device    service     hmi           eng           office
  plc       modbus      ok            blocked       blocked
  plc       s7          blocked       ok            blocked
  rtu       dnp3        ok            blocked       blocked
  rtu       modbus      blocked       blocked       blocked
  sensor    mqtt        ok            ok            blocked
  camera    rtsp        ok            blocked       blocked
  camera    http        blocked       blocked       ok
  printer   jetdirect   ok            ok            ok

  hmi to plc, ping (ICMP):                       blocked
  plc to office, http (a device calling IT):     blocked
  plc to rtu, modbus (same network, no gateway): ok

Ready. Every result matches the policy.
```

`check` ends with `29 of 29 checks passed`.

### Look at it in Segmentra

- **OT/IoT > Coverage:** four of four devices protected, and what is allowed to reach each one.
- **OT/IoT > Discovery:** choose `iot-gw` and select **Discover devices**. The printer appears as a new device, and the four registered devices are recognised.
- **Inventory > Actions > Peek at Logs** on `iot-gw`: run `traffic` first, then set **Direction** to `FORWARD`. Denied rows name the rule that stopped them: `protected` is the default deny, `no-modbus-r` and `ot-no-it` are the explicit rules. Use the **Destination** box to follow one device, for example `172.28.79.11`.
- **Policy Impact Analysis:** start a test of `IoT lab policy` on `iot-gw`, run `traffic`, stop it and analyze. Nothing is blocked during the test, so results marked `(!)` are expected.

### What it shows

- **Registering is what protects a device.** The printer stays open to everyone, because a gateway only default-denies devices assigned to it.
- **A gateway only filters what it routes.** PLC to RTU stays on the OT network and never reaches `iot-gw`. Separating devices on one network takes VLANs or a switch.
- **Discovery lists both sides of the gateway.** On **OT/IoT > Discovery**, the printer appears as new, and so do the IT clients and, when the API runs in Docker, the API container, because all of them are in the gateway's neighbour table.

### What `check` tests

`check` changes the lab while it runs, then restores it. It covers:

- traffic against the policy, the readiness check and compliance
- **Coverage**, including cleartext protocols and the explicit deny
- **Discovery**, with registered devices recognised and the printer found
- **Peek at Logs**, with allowed, default-deny and explicit-deny lines for routed traffic
- **Drift**: it removes a rule by hand, confirms the HMI really lost access, then redeploys
- **Policy Impact Analysis** in log-only mode, on routed flows
- taking a device off the gateway, redeploying, and putting it back

`npm run test:lab:iot` runs `up`, `check`, `traffic` and `down` on a disposable Segmentra (API on port 18083), then verifies that nothing is left behind. It refuses to run while the same lab is up from this folder, because the container names are fixed. It has passed on macOS with the API in Docker using SSH, with the API outside Docker using SSH, and on a production install using Ansible.

### What it adds and leaves behind

It uses the networks `segmentra-iot-it` and `segmentra-iot-ot` (`--subnet` and `--ot-subnet` choose other free ranges), the image `segmentra-lab-machine`, the tag `demo-lab-iot`, a credential scoped to that tag, the state file `.demo-lab-iot.json`, and port 22211 on 127.0.0.1 when the API runs outside Docker. After `down`, Segmentra keeps its history, so `iot-gw` stays disabled and `IoT lab policy` stays archived; `up` reuses them. The assets and the credential are removed.

### Limits

The devices are small simulators that answer one request. They test firewall rules, not how real equipment behaves, and they do not run the protocols' full logic. All machines share one kernel, and the gateway uses iptables only.

## The Swarm lab

A real Docker Swarm: three managers and two workers, each with its own Docker daemon and firewall, running two published services, with two clients outside the cluster. It can run next to the other labs.

```bash
python3 scripts/demo-lab.py up --lab swarm        # add --set-executor-ssh when the API runs outside Docker
python3 scripts/demo-lab.py traffic --lab swarm   # real requests to every node, compared with the policy
python3 scripts/demo-lab.py check --lab swarm     # test Segmentra's Swarm features against the lab
python3 scripts/demo-lab.py status --lab swarm    # includes the cluster's own view of its nodes
python3 scripts/demo-lab.py down --lab swarm      # --remove-images also removes the images
```

On Windows, write these as `python scripts\demo-lab.py up --lab swarm`, and so on.

```
 Network 172.28.80.0/24

 Managers  swarm-m1 .11   swarm-m2 .12   swarm-m3 .13     Services, 3 replicas each, on any node:
 Workers   swarm-w1 .14   swarm-w2 .15                      web    published on 8080
 Clients   swarm-client-a .50   swarm-client-b .51          admin  published on 8081
```

**Why three managers.** A swarm needs a majority of its managers to keep working. Two managers cannot lose either one, so they are less fault-tolerant than one. Three can lose one, and `check` shows it.

**What it needs.** Each node runs Docker inside Docker. `up` takes a few minutes, more the first time because of the image builds. The containers use about 500 MB of memory once running.

### The sample policy

| Client | web (8080) | admin (8081) |
|---|---|---|
| `swarm-client-a` | allowed | blocked |
| `swarm-client-b` | blocked | allowed |

The result is the same on all five nodes, because the routing mesh accepts a published port on every node, including nodes with no replica. The policy mentions no cluster ports: Segmentra adds them for the nodes that share a Swarm name.

### Run it

```bash
python3 scripts/demo-lab.py up --lab swarm --set-executor-ssh     # leave out the flag on a production install
python3 scripts/demo-lab.py check --lab swarm
```

`up` shows the traffic before and after the policy, ending with:

```
After the policy
  node        a: web         a: admin       b: web         b: admin
  swarm-m1    ok             blocked        blocked        ok
  swarm-m2    ok             blocked        blocked        ok
  swarm-m3    ok             blocked        blocked        ok
  swarm-w1    ok             blocked        blocked        ok
  swarm-w2    ok             blocked        blocked        ok

The cluster still works: 5 of 5 nodes Ready, 3 of 3 managers reachable, overlay 9 of 9 requests

Ready. Every result matches the policy.
```

`check` ends with `33 of 33 checks passed`. To see the cluster's own view of its nodes and services, run `python3 scripts/demo-lab.py status --lab swarm`.

### Look at it in Segmentra

- **Docker Swarm:** the cluster `demo-lab` with its five nodes, their roles and addresses, and whether each is up to date.
- **Inventory > Actions > Active Rules** on a node: the cluster ports Segmentra added for its peers, which the policy never mentions. Compare a manager with a worker: only managers open 2377.
- **Inventory > Actions > Peek at Logs** on a node: run `traffic` first. Refused requests appear under the rule `published`, and allowed ones under `web-client-a` or `admin-client-b`. The destination is Docker's internal address, such as `172.18.0.2:8080`, because Docker has already rewritten it. Use the **Source** box to follow one client, for example `172.28.80.51`.

### What it shows

- **Published ports bypass normal host rules.** With enforcement switched off, a client the policy does not allow gets through, because Docker's NAT sends the traffic past the `INPUT` chain.
- **A default-deny policy can break a swarm quietly.** Without the Swarm profile, the overlay network fails while nodes can still look healthy.
- **New services are covered.** A service published after the deployment is blocked until a policy allows it, with no redeployment.
- **A restarted machine needs its rules back.** A restarted container comes back with no firewall rules and rejoins the cluster. Segmentra reports it as drifted, and a deployment restores it. A real server normally reloads its saved rules at boot, which this lab cannot test.

### What `check` tests

`check` changes the lab for a while and restores it. It covers:

- traffic on every node, the routing mesh, overlay traffic and cluster health
- the **Docker Swarm** page data: the cluster, its managers and its workers
- generated rules: the manager port only on managers and only from peers, and Segmentra first in Docker's `DOCKER-USER` chain
- a service published after the deployment
- **Peek at Logs**, with denied published ports, the refused client, and allowed published traffic under its rule's name
- **Drift**, by removing the jump from `DOCKER-USER` on one node
- **Policy Impact Analysis** on a worker, with the cluster staying healthy
- the two controls above, with enforcement off and with the Swarm profile off
- losing a manager, then restarting it

`npm run test:lab:swarm` runs `up`, `check`, `traffic` and `down` on a disposable Segmentra and verifies that nothing is left behind. It has passed on macOS with the API in Docker using SSH, with the API outside Docker using SSH, and on a production install using Ansible.

### What it adds and leaves behind

It uses the network `segmentra-swarm` (`--subnet` chooses another free range), the images `segmentra-lab-swarm-node`, `segmentra-lab-web` and `segmentra-lab-machine`, the tag `demo-lab-swarm`, a credential scoped to that tag, the state file `.demo-lab-swarm.json`, and ports 22221-22225 on 127.0.0.1 when the API runs outside Docker. After `down`, Segmentra keeps its history: the hosts stay disabled, without their Swarm name so the Swarm page no longer lists the cluster, and `Swarm lab policy` stays archived. `up` reuses them.

### Limits

All nodes share one kernel, so reboots and boot-time rule loading are not tested. The nodes use iptables on Docker 27. The limits in [docker-swarm.md](docker-swarm.md#not-tested-yet) apply: Segmentra does not filter traffic between containers, and log-only tests do not cover published ports.

## The Kubernetes lab

A real Kubernetes cluster in Docker, created with `kind`. Segmentra registers it with its credentials, turns a normal approved policy into a NetworkPolicy, and applies it through the API server. The cluster's network plugin enforces it. It can run next to the other labs, and it uses its own cluster name, `segmentra-lab`, so any other `kind` cluster you have is left alone. Your current `kubectl` context does not change.

```bash
python3 scripts/demo-lab.py up --lab k8s          # add --cni calico to use Calico instead of kindnet
python3 scripts/demo-lab.py traffic --lab k8s     # real HTTP requests between pods, compared with the policy
python3 scripts/demo-lab.py check --lab k8s       # test Segmentra's Kubernetes features against the lab
python3 scripts/demo-lab.py status --lab k8s      # includes the pods and NetworkPolicies
python3 scripts/demo-lab.py down --lab k8s
```

On Windows, write these as `python scripts\demo-lab.py up --lab k8s`, and so on.

```
 Cluster segmentra-lab: 1 control plane, 2 workers

 lab-shop      orders pod   api 8080, metrics 9100     gets the policy
 lab-open      orders pod   api 8080, metrics 9100     no policy: the comparison
 lab-clients   frontend, monitoring, intruder          on both workers, so traffic crosses nodes
```

**Which network plugin.** The default, `kindnet`, comes with `kind` and needs no extra download. `--cni calico` installs Calico from its project's site. To change plugin, run `down` first. Cilium is not offered here, because it ignores `ipBlock` rules for traffic between pods, so the sample policy's rule by address would not work. `npm run test:integration:k8s -- cilium` covers Cilium, and it needs `cilium-cli`.

### The sample policy

A NetworkPolicy from Segmentra covers a whole namespace, so everything in `lab-shop` is denied unless a rule allows it.

| Client | api (8080) | metrics (9100) | How the rule names it |
|---|---|---|---|
| `frontend` | allowed | blocked | A tag mapped to the workload, which becomes a label selector |
| `monitoring` | blocked | allowed | The pod's address, which becomes an `ipBlock` |
| `intruder` | blocked | blocked | No rule |

### Run it

```bash
python3 scripts/demo-lab.py up --lab k8s
python3 scripts/demo-lab.py check --lab k8s
```

`up` shows the traffic before and after the policy, ending with:

```
After the policy
  namespace   service   frontend      monitoring    intruder
  lab-shop    api       ok            blocked       blocked
  lab-shop    metrics   blocked       ok            blocked
  lab-open    api       ok            ok            ok
  lab-open    metrics   ok            ok            ok

Ready. Every result matches the policy.
```

`check` ends with `28 of 28 checks passed`.

### Look at it in Segmentra

- **Kubernetes:** select the cluster `demo-lab-k8s` by its name.
- **Workloads:** the `frontend` pod, its label and the tag it is mapped to.
- **Network Policies:** `lab-shop-policy` as **Applied**. Use **Check** to compare it with the cluster, **View** to read the manifest, and **Dry run** to validate without changing anything. After running `check`, older records appear here as **Superseded**, along with a **Generated** record called `handmade` from the safety test.

### What it shows

- **Prefer labels to addresses.** A restarted pod gets a new address. A rule by label keeps working with no new policy, while a rule by address stops matching. Running `up` again creates a new policy version with the current address of `monitoring`.
- **Default deny starts when a policy selects a pod.** `lab-open` has no policy, so everything reaches it.
- **Changes on the cluster are noticed.** A policy edited or deleted by hand is reported as drifted or missing, and applying again repairs it.
- **Segmentra stays in its lane.** It will not overwrite or delete a policy it did not create.

### What `check` tests

`check` changes the lab while it runs, then restores it. It covers:

- traffic, the connection to the API server, and that stored credentials are never returned
- the generated manifest: label selector, `ipBlock`, whole-namespace scope, the managed-by label
- **Drift**: a policy edited by hand and one deleted by hand, both repaired by applying again
- **Safety**: dry run, an older manifest refused, and a policy Segmentra did not create left alone
- a read-only service account: applying is refused, and the failure is recorded
- the warning about `ipBlock` when a cluster is marked as Cilium
- a restarted pod still allowed by its label, and access lost when the tag is taken off the workload
- removing the policy through Segmentra, then applying it again

`npm run test:lab:k8s` runs `up`, `check`, `traffic` and `down` on a disposable Segmentra and verifies that nothing is left behind. Add `-- --cni=calico` to use Calico. It has passed on macOS with `kindnet` and with Calico on a disposable install, and with `kindnet` with the API outside Docker and on a production install.

### What it adds and leaves behind

It uses the `kind` cluster `segmentra-lab`, the tag `demo-lab-k8s`, the cluster record `demo-lab-k8s` with its stored credentials, and the state file `.demo-lab-k8s.json`. On a production install, the API container is connected to Docker's `kind` network, which every `kind` cluster on the computer shares. `down` disconnects it. After `down`, the cluster and its record are gone, while `Kubernetes lab policy` stays archived and the tag stays because that policy uses it. `up` reuses both. The `kindest/node` image stays, because other `kind` clusters may use it. `up` also works after Docker restarts, and creates a new policy version if pod addresses changed.

### Limits

It is one local cluster on `kind`, tested with `kindnet` and Calico. Cloud logins (EKS, GKE, AKS) and other network plugins are not part of the lab. See [kubernetes.md](kubernetes.md#not-tested-yet). NetworkPolicies from Segmentra cover whole namespaces and ingress only.

## Commands and options

Every command takes `--lab base`, `--lab iot`, `--lab swarm` or `--lab k8s`. The default is `base`.

| Command | Base | IoT | Swarm | Kubernetes |
|---|---|---|---|---|
| `up` | Yes | Yes | Yes | Yes |
| `traffic` | Yes | Yes | Yes | Yes |
| `check` | No | Yes | Yes | Yes |
| `siem` | Yes | No | No | No |
| `status` | Yes | Yes | Yes | Yes |
| `down` | Yes | Yes | Yes | Yes |

### `up`

| Option | Meaning |
|---|---|
| `--api-url URL` | The Segmentra API. Default: `http://127.0.0.1:<API_PORT from .env, or 8080>/api` |
| `--username NAME` | Segmentra admin user. Default: `admin` |
| `--password PASSWORD` | Its password (see below) |
| `--subnet CIDR` | Network for the machines, a free /24. Defaults: base `172.28.77.0/24`, IoT (its IT network) `172.28.78.0/24`, Swarm `172.28.80.0/24` |
| `--ot-subnet CIDR` | IoT lab: the OT network behind the gateway, a free /24. Default: `172.28.79.0/24` |
| `--cni NAME` | Kubernetes lab: the network plugin, `kindnet` (default) or `calico` |
| `--set-executor-ssh` | Switches deployments to the SSH executor. A global setting, needed only when Ansible cannot reach the machines |

The password is taken from the first of these that works: `--password`, the environment variable `SEGMENTRA_ADMIN_PASSWORD`, `.env`, the development default. If none works, the script asks.

### `traffic`

Runs the sample traffic and checks it against the policy. Exits with 1 if any result differs.

| Option | Meaning |
|---|---|
| `--repeat N` | How many rounds. Default: 1 |
| `--interval SECONDS` | Time between rounds. Default: 10 |

### `check`

Tests Segmentra's features against the running lab, and exits with 1 if any check fails. Accepts `--api-url`, `--username` and `--password`, like `up`. It changes the lab while it runs. If it is stopped halfway, run `up` for that lab again to put things back.

### `siem`

Shows how many messages the sample SIEM received over each protocol, and the newest ones.

| Option | Meaning |
|---|---|
| `--last N` | How many of the newest messages to show. Default: 15 |
| `--by-action` | Also counts the messages per action |

### `status`

Shows whether the lab is set up, how it is connected, and the state and address of each machine and the collector.

### `down`

Accepts `--api-url`, `--username` and `--password`, like `up`.

| Option | Meaning |
|---|---|
| `--remove-images` | Also removes the images `test-a`, `test-b`, `test-c` and `test-syslog` |

## What the labs change

This describes the base lab. The [IoT](#what-it-adds-and-leaves-behind), [Swarm](#what-it-adds-and-leaves-behind-1) and [Kubernetes](#what-it-adds-and-leaves-behind-2) labs each list what they add.

**On your computer**

- Creates `.demo-lab.json` in the repository folder, holding the lab's private SSH key. It is ignored by git, and readable only by you on macOS and Linux. `down` deletes it.
- In development mode, the machines' host keys are added to the `known_hosts` of the user running the API. `down` does not remove these lines.

**In Docker**

- Creates the images, containers and network listed above.
- Connects the API and Ansible runner containers to the lab network. `down` disconnects them.
- Sets `net.netfilter.nf_log_all_netns=1` on the kernel that runs your containers. On Linux that is your computer's own kernel. `down` restores the previous value.

**In Segmentra**

`down` removes what it can. Segmentra keeps deployment history on purpose, so some items stay:

| Item | After `down` |
|---|---|
| SSH credential | Deleted |
| Running policy tests | Stopped |
| Hosts | Disabled, because they have deployment history |
| Policy set | Archived, because approved versions cannot be deleted |
| User `demo-lab-approver` | Stays, switched off. A user with history (here: approvals and audit entries) cannot be deleted, only deactivated |
| SIEM integrations | Deleted |
| Tag `demo-lab` | Stays while the hosts use it |
| Deployments and audit log | Stay |

Running `up` again reuses the hosts and creates a new policy version. Nothing else changes: not the management network, and not the executor unless you pass `--set-executor-ssh`, which `down` does not undo.

## Limits of the labs

- **Not a real server.** Containers share a kernel and have no boot process, so a policy surviving a reboot, for example, is not tested here.
- **iptables only.** The machines use the iptables backend. nftables, firewalld and UFW are not part of the labs.
- **Base lab: hosts only.** Traffic is judged by the rules on the receiving host. Gateways and FORWARD rules are in [the IoT lab](#the-iot-lab).
- **Segmentra must be on the same computer** as Docker, because the containers need to reach it directly.
- **Audit Log only.** The sample SIEM shows that the Audit Log is forwarded. Firewall log lines are not forwarded at all.
- **Windows** has not been tested yet. The script is written to work there, but all the labs have only been run on macOS.

## Troubleshooting

| Message or symptom | What it means | What to do |
|---|---|---|
| `command not found: python` on macOS or Linux | The command there is `python3` | Use `python3 scripts/demo-lab.py ...` |
| `can't open file ... scriptsdemo-lab.py` | The Windows backslash was used on macOS or Linux | Use a forward slash: `scripts/demo-lab.py` |
| `Docker is installed but not running` | The Docker daemon is not answering | Start Docker and try again |
| `Cannot reach Segmentra at ...` | The API is not running, or is on another port | Start it with `./start.sh dev` or `start.bat dev`, or use `--api-url` |
| `Could not log in to Segmentra` | No password worked | Use `--username`, and `--password` or `SEGMENTRA_ADMIN_PASSWORD` |
| `Deployments currently use the ansible executor...` | Ansible cannot reach the machines from this setup | Add `--set-executor-ssh`, or change the executor under Admin |
| `A container called test-a already exists...` | Something of yours has that name, and the lab will not touch it | Rename or remove it |
| `Your inventory already has a host called test-a...` | A host of yours has that name, without the `demo-lab` tag | Rename it |
| `The sample SIEM did not receive the events over: ...` | The API could not deliver to the collector | Check the API's log for `[SIEM]` lines, and that `test-syslog` is running with `status` |
| Nothing under **Integrations** | The lab is not up on this Segmentra, or you ran `down`, which removes them | Run `up` against the Segmentra you are looking at |
| `Could not create the network on ...` | The range overlaps another network | Choose another with `--subnet` |
| `Host key verification failed` | The image was rebuilt from scratch, so a machine has a new host key | Remove the old entry from the `known_hosts` of the user running the API, then run `up` again |
| A deployment fails with `ansible_failed: permission denied ... docker.sock` | The API has no access to the Docker socket | Check `DOCKER_GID` in `.env`. The installer normally sets it |
| Results marked `(!)` in `traffic` | A result differs from the sample policy | Expected during a log-only test or after you change the policy. Otherwise, check the host's **Active Rules** |
| `traffic` shows results marked `(!)` after Docker restarted | Containers have no boot process: each machine clears its firewall when it starts, and the kernel logging setting is reset | Run `up` again (with the same `--lab`) to deploy the policy and turn logging back on |
| Peek at Logs is empty | The traffic has not run yet, or the policy was deployed before default-deny logging existed | Run `traffic`, then **Refresh**. Otherwise run `up` to deploy again |
| `FAIL` lines from `check` | A scenario did not behave as expected | The line says what failed. Run `up` for that lab to restore it, then `check` again. If it fails again, look at the host's **Active Rules** and the API's log |
| `check` was stopped halfway | The lab may still be changed: a rule removed, a device unassigned, a manager stopped | Run `up` for that lab again |
| `The ... lab is already up from this folder` from `npm run test:lab:...` | The test uses the same container names as your lab | Run `down` for that lab first |
| `The Kubernetes lab needs kind` | `kind` is not installed | [Install it](https://kind.sigs.k8s.io/docs/user/quick-start/#installation), then run `up --lab k8s` again |
| `A kind cluster called segmentra-lab already exists` | The lab did not create that cluster from this folder | Remove it with `kind delete cluster --name segmentra-lab` if it is not needed |
| `could not turn on container firewall logging` | The kernel setting could not be changed | The policy still works, but logs may stay empty. Check that Docker can run privileged containers |
| `down` warns that Segmentra was not cleaned up | Segmentra could not be reached | The machines are still removed. Disable the hosts and archive the policy by hand |

## Where the files are

| File | Purpose |
|---|---|
| `scripts/demo-lab.py` | The command line |
| `scripts/demolab/` | The labs: `common.py` is shared, `base.py`, `iot.py`, `swarm.py` and `k8s.py` are one lab each |
| `tests/labs/` | Runs a lab from start to finish on a disposable Segmentra |
| `infra/demo-lab/iot-device.py` | The simulated devices and the client that probes them |
| `infra/demo-lab/swarm-node.Dockerfile`, `swarm-entrypoint.sh`, `swarm-web.Dockerfile` | The Swarm lab's nodes and sample service |
| `infra/demo-lab/Dockerfile` | The machines' image |
| `infra/demo-lab/entrypoint.sh` | What starts inside each machine: accounts and services |
| `infra/demo-lab/kmsg-forward.py` | Passes each machine's own firewall lines to rsyslog |
| `infra/demo-lab/syslog-receiver.sh` | Runs the sample SIEM in `test-syslog` |
| `.demo-lab.json`, `.demo-lab-iot.json`, `.demo-lab-swarm.json`, `.demo-lab-k8s.json` | Each running lab's state, not in git |
