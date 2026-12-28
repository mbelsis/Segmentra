# Segmentra Installation Guide

---

## Development or production mode?

**Development mode runs the app directly on your machine so you can work on the code. Production mode runs everything in Docker with generated secrets.** It's the same application either way, but it's built, run and secured differently.

| | Development | Production |
|---|---|---|
| **Where it runs** | API and UI run on the machine with Node; only PostgreSQL is in Docker | Everything is in Docker: database, API, nginx web server and Ansible runner |
| **What you need** | Docker and Node.js 20.19+ or 22.12+ | Docker only |
| **UI address** | `http://localhost:5173` (Vite dev server) | `http://127.0.0.1` on port 80 (nginx), from the server itself only unless you chose otherwise: see [Reaching the UI after a production install](#reaching-the-ui-after-a-production-install) |
| **API address** | `localhost:8080` | `127.0.0.1:8080`; browsers reach it through nginx at `/api` |
| **Admin login** | `admin` / `admin123` by default | Random password, printed once and saved in `.env` |
| **Secrets** | Generated JWT secret in `.dev-jwt-secret`; the encryption key is derived from it, unless you set one or `.env` has one | Random JWT secret and encryption key in `.env`; the API won't start without them |
| **Database password** | `segmentra`, or the one in `.env` if a production install wrote one | Random on a new install |
| **Migrations and seed** | Run by the install and run scripts | Run by the API container each time it starts |
| **`NODE_ENV`** | Not set to `production` | `production`, which turns on stricter checks such as refusing default JWT secrets |
| **Lifetime** | Stops with the terminal session; `./run.sh --start --development` (Windows: `.\run.ps1 --start --development`) rebuilds and starts it again | Containers run in the background until stopped |

**Which one to use:**

- **Development:** only if you're changing Segmentra's code.
- **Production:** for trying or actually using the app, even on a laptop.

"Production" doesn't mean hardened: the UI is plain HTTP and the API container mounts the Docker socket by default. Before exposing it, read [Security hardening](#security-hardening).

**On Windows:** to try or use Segmentra, run `.\install.ps1 --production`. To work on the code, use native development mode or WSL2. See [Windows](#windows).

### Windows

Results of tests on Windows 11 with Docker Desktop and PowerShell 5.1:

- **Production (`.\install.ps1 --production`) works end to end.** That covers install, the UI, deployments with the Ansible runner, readiness, drift, live rules and SIEM forwarding.
- **Native development mode (`.\install.ps1 --development`, then `start.bat dev` or `.\run.ps1 -start -development`) works from a normal terminal on the desktop.** The API, the UI and the demo lab work, including deployments with the API's own SSH (`python scripts\demo-lab.py up --set-executor-ssh`: the policy was deployed and live traffic matched it). The API calls Windows' own `ssh.exe` there. Some limits remain:
  - There is no `sshpass`, so credentials with a login password don't work.
  - There is no askpass helper, so passphrase-protected keys don't work. Use keys without a passphrase.
  - The Ansible runner isn't started.
  - Started over an SSH login with no desktop session, `ssh.exe` ran each remote command and then never exited, so every host failed after the 5-minute SSH timeout. Start development mode from a desktop terminal.
- **WSL2** runs the Linux scripts with Linux `ssh` and `sshpass`, without these limits.

#### Development in WSL2

1. In an administrator PowerShell, install WSL with Ubuntu, then restart if asked:
   ```powershell
   wsl --install -d Ubuntu
   ```
2. In Docker Desktop, open **Settings → Resources → WSL integration**, turn it on for Ubuntu, and click **Apply & restart**. In the Ubuntu terminal, `docker version` should now show the server.
3. In the Ubuntu terminal, clone the repository into the Linux file system, for example `~/Segmentra`, **not** under `/mnt/c`. Files on `/mnt/c` ignore `chmod`, so `ssh` refuses the key files Segmentra writes for deployments. File watching is also slow there.
   ```bash
   cd ~ && git clone <repository URL> Segmentra && cd Segmentra
   ./install.sh --development      # offers to install Node.js with apt
   ./run.sh --start --development
   ```
4. Open `http://localhost:5173` in a Windows browser. WSL2 forwards `localhost` to Ubuntu. The demo lab works from the same terminal: `python3 scripts/demo-lab.py up`.

This uses only the Linux scripts that are tested on Linux and macOS. WSL2 itself hasn't been tested with Segmentra yet.

#### Native development mode details

- `run.ps1` and `start.bat` keep the host keys of managed hosts in `data\ssh\known_hosts` in the checkout, not in your `%USERPROFILE%\.ssh\known_hosts`. Set `SEGMENTRA_KNOWN_HOSTS` to use another file.
- Windows limits a command line to 32,767 characters, and some deployment steps carry the host scripts (tens of KB). On Windows, SSH commands longer than 8,000 characters are therefore sent to the host on stdin and run from there, instead of as an `ssh` argument.
- On Windows a new file inherits its folder's permissions, and Win32-OpenSSH refuses a private key that other accounts can read ("Bad permissions"). This happens, for example, for a checkout under `C:\` instead of your user folder. Segmentra therefore restricts the key files it writes to the current user with `icacls`.

---

## Quick Start

### Automated Installation

**Linux/macOS:**
```bash
# Development
./install.sh --development

# Production
./install.sh --production

# Production with the hardened override (no Docker socket, read-only containers,
# only nginx published; requires the SSH Direct executor)
./install.sh --production --hardened

# Production, UI published on every network interface over plain HTTP (first install only)
./install.sh --production --listen-all
```

`--hardened` records `COMPOSE_FILE=docker-compose.yml:docker-compose.hardened.yml` in `.env`. Docker Compose reads that variable by itself, so every later `docker compose` command, `./run.sh --start|--stop|--status --production` and `scripts/segmentra-backup.sh` keep using the override; a plain `docker compose up -d` no longer silently recreates the containers without it. An existing install switches with `./run.sh --start --production --hardened` (records the same line). If the running API container is hardened but `.env` has no `COMPOSE_FILE`, `run.sh` keeps the override for that command and tells you to record it.

**Windows (PowerShell):**
```powershell
# Development
.\install.ps1 --development

# Production
.\install.ps1 --production
```

`--hardened` is not available in `install.ps1` yet; `--listen-all` is. For what has been tested on Windows, see [Windows](#windows).

#### Reaching the UI after a production install

The UI speaks plain HTTP: Segmentra does not terminate TLS. A first `--production` install therefore publishes it on `127.0.0.1` only (the installer writes `WEB_BIND=127.0.0.1` to `.env`), so it does not open from another machine until you choose one of these:

- **A TLS reverse proxy on the same server** (recommended): see [TLS / reverse proxy](#tls--reverse-proxy). Nothing in `.env` has to change.
- **An SSH tunnel**, for a first look or a one-person setup: `ssh -L 8081:127.0.0.1:80 <user>@<server>`, then open `http://localhost:8081` on your own machine.
- **`--listen-all`** on the first install, or later `WEB_BIND=0.0.0.0` in `.env` followed by `docker compose up -d segmentra-web`: the UI is published on every interface over plain HTTP. Logins, sessions and the SSH keys and passwords typed into the UI then cross the network unencrypted, so use this only on a trusted management network or behind a TLS proxy on another machine. The installer's final message warns about it.

The installer writes `WEB_BIND` only on a first install (no database volume yet) and only when neither `.env` nor the environment sets it. It never changes an existing `WEB_BIND`, and an install made before this rule has no `WEB_BIND` line and keeps the compose default, all interfaces, when it is upgraded or the installer is run again. The final message prints the address that works.

`--production` generates `JWT_SECRET`, `SEGMENTRA_KEK_B64`, `POSTGRES_PASSWORD` and `SEGMENTRA_ADMIN_PASSWORD` into `.env` (kept if already present) and prints the initial admin password. Back up `.env`: losing `SEGMENTRA_KEK_B64` makes stored SSH/LDAP secrets unrecoverable.

If PowerShell says scripts are disabled or "not digitally signed", allow them for this window only and unblock the downloaded files, then run the installer again:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
Get-ChildItem -Recurse -Include *.ps1 | Unblock-File
```

### Prerequisite checks

Both installers check the prerequisites for the chosen mode first and report everything that is missing. Anything that changes the machine is offered, not done silently.

| Prerequisite | Needed for | If it is missing |
|---|---|---|
| Docker and the Compose plugin | Both modes | Never installed. The installer prints where to get them and stops before changing anything. |
| Docker not running | Both modes | Offers to start it (Docker Desktop, or `systemctl start docker`) and waits up to 2 minutes. |
| No permission to use Docker | Both modes | Explains the group to join and stops before changing anything. |
| Node.js 20.19+ or 22.12+ and npm | Development | Offers to install with Homebrew, apt, dnf/yum or winget. If the distribution only has an older version, it asks separately before adding the third-party NodeSource repository (Node.js 22). |
| `ssh`, `sshpass` | Development, optional | Offered on Linux; otherwise a warning. Password-based SSH credentials need `sshpass`. Production mode includes both in the API image. |

> **macOS development: prefer key-based SSH credentials.** When the API runs natively on a Mac (`./start.sh dev`), password credentials can fail intermittently: `sshpass` on macOS sometimes never sends the password, and the host's sshd then shows `Permission denied` or `Failed none ... [preauth]`. This happens mostly with lab machines reached through Docker Desktop's published ports. Use SSH key credentials for local labs, or run the API in Docker (`docker compose up -d`). Production is not affected: the API image runs on Linux, where password credentials were tested end to end.

Docker is never installed for you, because it needs admin rights, may need a reboot, and Docker Desktop has licence terms. If Docker can't be reached, you see Docker's own error message. On Windows the installer also finds Docker Desktop when `docker` isn't on `PATH`, waits if its engine is still starting, and stops if it is in Windows containers mode.

Options for `install.sh` and `install.ps1`:

- `--yes` (`-y`) accepts every offer. Without it, and without a terminal to ask on, the installer declines and stops if something required is still missing.
- `--check` only prints the report and changes nothing. It exits with 0 if everything required is in place and 1 otherwise.
- `--listen-all` (with `--production`, first install only) publishes the UI on every network interface instead of `127.0.0.1`; see [Reaching the UI after a production install](#reaching-the-ui-after-a-production-install).
- Without `--production`, an install is a **development** install (default `admin` / `admin123`, no `.env` secrets); the installer says so when it starts.

If Node.js comes from a version manager such as `nvm`, an install can't replace the version your shell uses. The installer then stops and asks you to switch to one of these versions yourself.

### Reinstalling and switching modes

A database belongs to the `.env` that created it: that file holds its password and the key that encrypts the credentials stored in it. Docker Compose names the database volume after the folder, so a fresh copy in a folder with the same name finds the old database.

- **`--production` with an existing database and no matching `.env`** stops without changing anything. Copy your earlier `.env` into this folder to keep the data, or run `docker compose down -v` to delete the data and start over.
- **If the API does not become healthy within 2 minutes**, the installer shows its last log lines and exits with an error instead of reporting success.
- **Production, then development in the same folder** works: the development scripts use the database password and the secret key from `.env`. Stop the production stack first, because both use the same ports. **After a hardened install** the development scripts can't reach the database, because hardened mode does not publish its port. Turn the override off for that one command; the variable takes precedence over `.env`, which stays as it is:

  ```bash
  ./run.sh --stop --production
  COMPOSE_FILE=docker-compose.yml ./start.sh dev
  ```

  Put the same `COMPOSE_FILE=docker-compose.yml` in front of `./run.sh --start --development` if you use that instead. Going back needs nothing extra: `./run.sh --start --production` reads `.env` and recreates the containers hardened. Development then works on the production data, so take a [backup](backup-restore.md) first.

#### Moving from development to production

A development install has no `.env`, so `--production` stops. Starting over with `docker compose down -v` is the simple way. To keep the data, write these to `.env` first, then run `--production`:

```
POSTGRES_PASSWORD=segmentra
JWT_SECRET=<openssl rand -hex 32>
SEGMENTRA_KEK_B64=<openssl rand -base64 32>
```

What happens to the development data on the first production start:

- **Admin password.** The API container checks every active local admin at each production start (`packages/db/scripts/check-production-accounts.js`, run by the entrypoint after the seed). An admin whose password is still the development default `admin123` gets the `SEGMENTRA_ADMIN_PASSWORD` from `.env` instead (`--production` generates one into `.env` and prints it at the end), and its sessions end. Without a usable `SEGMENTRA_ADMIN_PASSWORD` (at least 12 characters, not `admin123`) the container refuses to start and says so in `docker compose logs segmentra-app`. An admin whose password was changed is never touched, so an existing production install is never blocked by this check.
- **Demo users.** Active demo users of `npm run db:demo` (fixed ids, published password) are disabled at each production start, with a message in the API log. Remove the demo dataset with `npm run db:demo -- --remove` before the move to be rid of the sample data as well.
- **Database password.** The database keeps its development password `segmentra`. The API starts with it but logs a warning on every start, and the installer prints one: change it as described in [Changing the database password](#changing-the-database-password).
- **Secrets.** SSH and LDAP secrets stored during development become unreadable with the new `SEGMENTRA_KEK_B64`, so enter them again.

To run the account check by hand against any database (it only reports outside production unless `--enforce` is given): `DATABASE_URL=... node packages/db/scripts/check-production-accounts.js`.

#### Changing the database password

The database password is set only when the `segmentra_pgdata` volume is first created; changing `POSTGRES_PASSWORD` in `.env` afterwards does not change it. To change it on a running install:

```bash
docker compose exec segmentra-db psql -U segmentra -d segmentra   # DB_USER / DB_NAME if you changed them
segmentra=# \password segmentra                                     # type the new password twice, then \q
```

Then set the same value as `POSTGRES_PASSWORD=` in `.env` and run `docker compose up -d` (it recreates `segmentra-app` with the new password). The development scripts read the password from `.env` too. Use a random value (`openssl rand -hex 16`); characters such as `@`, `:` or `/` are fine, the entrypoint URL-encodes them.

### Running the Application

**Linux/macOS:**
```bash
./run.sh --start --development    # Start dev environment
./run.sh --stop --development     # Stop dev environment
./run.sh --start --production     # Start production
./run.sh --stop --production      # Stop production
./run.sh --status --development   # Check service status
```

**Windows (PowerShell):**
```powershell
.\run.ps1 -start -development
.\run.ps1 -stop -development
.\run.ps1 -start -production
.\run.ps1 -stop -production
.\run.ps1 -status -development
```

`--stop --development` only stops this folder's API and UI, not other projects' processes.

### Default Login

- **Development:** `admin` / `admin123` (created by the seed when `SEGMENTRA_ADMIN_PASSWORD` is not set; change it after first login)
- **Production:** `admin` / the `SEGMENTRA_ADMIN_PASSWORD` value (min. 12 characters). `./install.sh --production` generates one into `.env` and prints it. With `NODE_ENV=production` the seed never creates the `admin123` default; use `SEGMENTRA_BOOTSTRAP_TOKEN` instead if you only use LDAP.

The seed runs on every API container start, but it creates `admin` only on a **fresh database** (the `users` table is empty). Once any user exists it logs `Initial admin bootstrap skipped` and ignores `SEGMENTRA_ADMIN_PASSWORD`, so deleting or renaming `admin` (a common hardening step, after creating your own admin account) is permanent and a restart never brings it back with the password kept in `.env`. You can remove `SEGMENTRA_ADMIN_PASSWORD` from `.env` after the first start. To recover when no **active local** admin is left (for example the only local admin's password is lost, or every local admin was deactivated), set `SEGMENTRA_BOOTSTRAP_TOKEN`, restart, and call `POST /api/admin/bootstrap` with a username that does not exist yet (an existing name, including the lost `admin`, gives `409 username_taken`). While an active local admin exists the endpoint answers `409`. Remove the token afterwards.

The dev scripts (`start.sh`, `run.sh`, `run.ps1`, `start.bat`) generate a random JWT secret once into the untracked file `.dev-jwt-secret` when `JWT_SECRET` is not set. They also install/refresh dependencies when `package-lock.json` or a `package.json` changed, then migrate, seed and build before starting.

---

## Development Installation (Manual Steps)

For developers who want to understand each step or customize the setup.

### Prerequisites

- **Node.js 20.19+ or 22.12+** — [https://nodejs.org](https://nodejs.org)
- **Docker Desktop** — For PostgreSQL (and optionally Ansible runner)
- **npm** — Included with Node.js

### Step 1: Install Dependencies

```bash
npm install
```

### Step 2: Start PostgreSQL

```bash
docker compose up -d segmentra-db
```

This starts PostgreSQL on port **15432** with persistent storage.

### Step 3: Build Workspaces

```bash
npm run build
```

### Step 4: Run Database Migrations

**Linux/macOS:**
```bash
export DATABASE_URL="postgres://segmentra:segmentra@127.0.0.1:15432/segmentra"
npm run db:migrate
```

**Windows (PowerShell):**
```powershell
$env:DATABASE_URL = "postgres://segmentra:segmentra@127.0.0.1:15432/segmentra"
npm run db:migrate
```

Some migrations only create a unique index when the existing data has no duplicates (for example case-insensitive user, host, tag, credential and policy set names). Otherwise they print a `WARNING` listing the duplicates and continue; `npm run db:migrate` also ends with a banner for every such index that is still missing (migrations 042, 046, 047 and 053). To create one, resolve the duplicates, then run the `CREATE UNIQUE INDEX` statement that `npm run db:migrate` prints for the missing index (in a Docker install the same banner is in `docker compose logs segmentra-app` at every start; run the statement with `docker compose exec segmentra-db psql -U segmentra -d segmentra`). Running the migrations again does not create it: a migration that has run is not run a second time. See [upgrade notes](upgrade-notes.md).

### Step 5: Seed Default Data

```bash
npm run db:seed
```

This creates:
- The four RBAC roles (viewer, operator, approver, admin)
- The protected system tags (`iot-gateway`, `bastion`)
- An `admin` user, only on a fresh database (the `users` table is empty), with the password from `SEGMENTRA_ADMIN_PASSWORD`, or **admin / admin123** in development when it is unset (a warning is printed). With `NODE_ENV=production` and no `SEGMENTRA_ADMIN_PASSWORD`, no admin user is created.

Migrations are plain `.sql` files in `packages/db/migrations`; `npm run db:migrate` runs `packages/db/scripts/migrate.js`, which also cleans up duplicate `pgmigrations` rows left by older releases (that shipped a `.js` wrapper next to every `.sql` file).

### Step 6: Start the API

**Linux/macOS:**
```bash
export DATABASE_URL="postgres://segmentra:segmentra@127.0.0.1:15432/segmentra"
export JWT_SECRET="$(openssl rand -hex 32)"   # or reuse the value in .dev-jwt-secret
npm run dev -w apps/api   # runs apps/api/dist — run `npm run build` first
```

**Windows (PowerShell):**
```powershell
$env:DATABASE_URL = "postgres://segmentra:segmentra@127.0.0.1:15432/segmentra"
$env:JWT_SECRET = "<at least 32 random characters>"   # or reuse the value in .dev-jwt-secret
npm run dev -w apps/api   # runs apps/api/dist — run `npm run build` first
```

API listens on **http://localhost:8080**.

### Step 7: Start the UI

```bash
cd apps/web
npm run dev
```

UI listens on **http://localhost:5173**.

### Step 8 (Optional): Import Demo Data

```bash
npm run db:demo                 # load the sample dataset
npm run db:demo -- --remove     # delete it again
```

It uses the local development database, including the password from `.env` if there is one. Only load it through `npm run db:demo`: the loader is what enables the demo users (the SQL file alone creates them disabled). What the dataset contains and when the loader refuses to run is in [Demo data](demo-data.md).

### Step 9 (Optional): Start Ansible Runner

The default deployment executor is **Ansible**, which requires the Ansible runner container. If you plan to test deployments:

```bash
docker compose up -d segmentra-ansible-runner
```

Alternatively, switch to the **SSH Direct** executor in the UI: **Admin → Deployment Executor → SSH Direct**.

---

## Production Installation

### Prerequisites

- **Docker Engine** + **docker compose** (v2)
- Linux host recommended
- Network access from Segmentra to managed hosts (SSH, port 22)
- On managed hosts: an account with full sudo rights and a supported backend: **nftables**, **iptables**, **firewalld**, or **UFW**. Raw reboot persistence needs Debian/Ubuntu `nftables` or `iptables-persistent`, or RHEL-family `nftables`/`iptables-services` without conflicting firewalld. Native firewalld/UFW require Python 3, systemd, and an already active manager: firewalld needs the native policy API and nftables backend; UFW needs IPv6 enabled and both family save/restore tools. Native ACLs are saved in the manager's permanent files and its boot service is enabled and verified; persistence failures roll back deployment. Segmentra never installs target packages or disables firewalld. See [target prerequisites](guide.md#on-target-linux-hosts), [native firewall managers](firewall-managers.md), and [Persistence across reboots](coexistence-and-persistence.md#persistence-across-reboots).

### Docker Architecture

Production runs 4 containers:

| Container | Purpose | Port |
|-----------|---------|------|
| `segmentra-web` | Nginx serving the React UI + API proxy | **80** |
| `segmentra-app` | Express API (Node.js, runs as non-root `node` user) | 8080 (bound to 127.0.0.1) |
| `segmentra-db` | PostgreSQL 16 | 15432 (bound to 127.0.0.1) |
| `segmentra-ansible-runner` | Ansible playbook executor | — (no port) |

```
┌──────────────┐     ┌──────────────┐     ┌──────────────┐
│  Browser     │────►│ segmentra-web│────►│ segmentra-app│
│              │ :80 │ (nginx)      │/api/│ (Express API)│
└──────────────┘     └──────────────┘     └──────┬───────┘
                                                  │
                                    ┌─────────────┼──────────────┐
                                    │             │              │
                              ┌─────▼─────┐ ┌────▼─────┐ ┌─────▼──────┐
                              │segmentra- │ │segmentra-│ │  Target    │
                              │db         │ │ansible-  │ │  Hosts     │
                              │(postgres) │ │runner    │ │  (SSH)     │
                              └───────────┘ └──────────┘ └────────────┘
```

### Step 1: Configure Environment

`./install.sh --production` (or `.\install.ps1 --production`) creates `.env` for you with random values and keeps any values already present. To do it manually, create a `.env` file in the project root (never commit it):

```env
# REQUIRED — at least 32 random characters (the API refuses shorter/default secrets in production)
# Generate: openssl rand -hex 32
JWT_SECRET=

# REQUIRED — 32 random bytes, base64. Encrypts SSH keys/passwords and LDAP bind passwords.
# Generate: openssl rand -base64 32
# Set it BEFORE storing any secrets and back it up: changing or losing it makes stored
# secrets undecryptable. (If unset, the key would be derived from JWT_SECRET — the
# Docker image refuses to start without it.)
SEGMENTRA_KEK_B64=

# Database password (used when the database volume is first created)
POSTGRES_PASSWORD=

# Initial "admin" user password (min. 12 characters). Without it no admin user is created.
SEGMENTRA_ADMIN_PASSWORD=

# Group that owns /var/run/docker.sock on the host (Linux: stat -c %g /var/run/docker.sock;
# Docker Desktop: 0). Lets the non-root API user run `docker exec` for the Ansible executor.
DOCKER_GID=

# Optional
# CORS_ORIGIN=https://segmentra.example.com
# SEGMENTRA_BOOTSTRAP_TOKEN=
# API_PORT=8080
# API_BIND=127.0.0.1
# WEB_PORT=80
# WEB_BIND=127.0.0.1      # written by the installer on a first install. Without the line compose publishes the UI on
#                         # every interface (0.0.0.0) over plain HTTP; see "Reaching the UI after a production install"
# DB_PORT=15432
```

> **Security notes**
> - PostgreSQL and the API are published on `127.0.0.1` only. Browsers reach the API through the nginx container (`/api/` proxy). If you set `API_BIND=0.0.0.0`, review `TRUST_PROXY` (compose sets `1`, which trusts one proxy hop).
> - **Docker socket:** `segmentra-app` mounts `/var/run/docker.sock` because the Ansible executor runs `docker exec segmentra-ansible-runner ansible-playbook ...`. Access to the Docker socket is **equivalent to root on the Docker host**. The SSH Direct executor does not need it — if you only use SSH Direct, remove the socket mount and the `group_add` entry from `docker-compose.yml`.
> - JWT tokens of local users are valid for 12 hours, those of LDAP users for `SEGMENTRA_LDAP_TOKEN_TTL_MINUTES` (default 60). Role changes take effect on the next request (roles are re-read from the database). Deactivating a user, changing or resetting a password and logging out end **all** sessions of that user (reactivating the account does not make old tokens valid again).

### Step 2: Build and Start

```bash
docker compose up -d --build
```

This builds the images and starts the services. The API waits for the database healthcheck, and its entrypoint builds a URL-encoded `DATABASE_URL` from `SEGMENTRA_DB_HOST`/`PORT`/`USER`/`PASSWORD`/`NAME` (set by `docker-compose.yml` from `POSTGRES_PASSWORD`, `DB_USER`, `DB_NAME`; an explicit `DATABASE_URL` wins), validates `JWT_SECRET` / `SEGMENTRA_KEK_B64`, runs the database migrations and the seed (roles, system tags, initial admin) on **every start**, then launches the API. Set `SEGMENTRA_SKIP_MIGRATIONS=1` in `.env` to skip this. In production, when no user exists after the seed (no `SEGMENTRA_ADMIN_PASSWORD`) and `SEGMENTRA_BOOTSTRAP_TOKEN` is not set, the entrypoint stops with a `FATAL` message instead of starting an API nobody can log in to. Then, also with `SEGMENTRA_SKIP_MIGRATIONS=1`, it checks for accounts with a published password (active demo users are disabled; a local admin still on `admin123` gets `SEGMENTRA_ADMIN_PASSWORD`, or the start is refused, see [Moving from development to production](#moving-from-development-to-production)) and warns when the database password is empty or the development default `segmentra`. `SEGMENTRA_ADMIN_PASSWORD` is removed from the environment before the API starts.

`segmentra-app` has a healthcheck on `/api/health` (which also checks the database; `503` when it is unreachable) and `segmentra-web` one on `/`. All services log through Docker's `json-file` driver with rotation (10 MB × 5 files). `segmentra-app` gets `stop_grace_period: 20s` so a running deployment can record its hosts on `docker compose stop`.

Check progress with:

```bash
docker compose logs -f segmentra-app
```

For production, consider the hardened override, which removes the Docker socket and makes the containers read-only (requires the SSH Direct executor):

```bash
./install.sh --production --hardened        # or, by hand:
echo 'COMPOSE_FILE=docker-compose.yml:docker-compose.hardened.yml' >> .env
docker compose up -d --build
```

Prefer `COMPOSE_FILE` in `.env` over passing `-f ... -f ...` by hand: with `-f` every later command must repeat both files, and one plain `docker compose up -d` undoes the hardening. In the hardened API container `/tmp` stays `noexec`; the `SSH_ASKPASS` helper for passphrase-protected SSH keys lives on its own small exec tmpfs (`/run/segmentra-askpass`, mode 0700, owned by the `node` user, `SEGMENTRA_ASKPASS_DIR` points to it).

See [security.md](security.md#hardening-a-production-install).

### Step 3: Access the UI

On the server itself open **http://127.0.0.1** (port 80) and log in as `admin` with the `SEGMENTRA_ADMIN_PASSWORD` value. From another machine, see [Reaching the UI after a production install](#reaching-the-ui-after-a-production-install). With a hand-written `.env` that has no `WEB_BIND` line the UI is published on every interface over plain HTTP: set `WEB_BIND=127.0.0.1` unless that is what you want.

The nginx container proxies `/api/*` requests to the backend automatically.

### Demo data

Do not load the demo dataset into a production installation. It is for development and evaluation installs only and is loaded with `npm run db:demo` (see the development steps above and [Demo data](demo-data.md)); that loader refuses `NODE_ENV=production`, a database that is not on localhost and a database that already has real users or hosts. To evaluate Segmentra with sample data, use a development install (`./install.sh --development`).

### Building the Docker Images

`docker compose up -d --build` builds all three images from this repository. You don't need Node.js on the Docker host: everything is compiled inside the images.

| Image (compose service) | Dockerfile | Build context | What it contains |
|---|---|---|---|
| `segmentra-app` | `infra/app/Dockerfile` | repository root | Multi-stage: builds the TypeScript workspaces (shared, compiler, executor, api), then a slim non-root runtime (`node` user) with production dependencies, the DB migrations and seed, `ssh`/`scp`/`sshpass` for the SSH executor and the Docker CLI for the Ansible executor. The entrypoint checks secrets, runs migrations and the seed, then starts the API. Build arg `NODE_IMAGE` (default `node:22.23.5-trixie-slim`); the Docker CLI comes from `docker:28.5.2-cli`. The web image builds on the same Node image and serves with `nginx:1.30.6-alpine`; the database is `postgres:16.16`. |
| `segmentra-web` | `infra/web/Dockerfile` | repository root | Builds the React UI with Vite (API base URL `/api`) and serves it with nginx, which also proxies `/api/` to `segmentra-app`. |
| `segmentra-ansible-runner` | `infra/ansible-runner/Dockerfile` | `infra/ansible-runner` | `python:3.12.16-slim-trixie` + `ansible-core` 2.21.6 (managed hosts need Python 3.9 or later for this executor; use SSH Direct for older hosts such as RHEL/CentOS 8 platform-python 3.6 or Ubuntu 20.04), `openssh-client` and `sshpass`, the `apply-firewall.yml` playbook and its helper scripts. Host keys are trusted on first use and kept on a volume. |

`.dockerignore` keeps `node_modules`, build output, `.env`, keys and local data out of the build context, so secrets are never baked into an image.

Useful commands:

```bash
# Build (or rebuild) all images without starting them
docker compose build

# Rebuild a single image after changing its code, then restart only that service
docker compose build segmentra-app
docker compose up -d segmentra-app

# Force a clean rebuild (ignore the build cache)
docker compose build --no-cache

# Build the API image on its own, e.g. to push to a registry
docker build -f infra/app/Dockerfile -t registry.example.com/segmentra-app:1.0.0 .
docker build -f infra/web/Dockerfile -t registry.example.com/segmentra-web:1.0.0 .
docker build -t registry.example.com/segmentra-ansible-runner:1.0.0 infra/ansible-runner
```

If you push images to a registry, replace the `build:` entries in `docker-compose.yml` with `image:` references on the target host, and keep the same environment variables and volumes.

### Upgrading to a New Version

```bash
git pull                       # get the new version
docker compose up -d --build   # rebuild changed images and recreate their containers
docker compose logs -f segmentra-app
```

- **Database migrations run automatically** when `segmentra-app` starts. New tables and columns are created; existing data is kept. Back up the database first (see [Database Backup](#database-backup)).
- Volumes (database, deployment bundles, SSH known_hosts) and `.env` are kept across rebuilds. **Don't regenerate `.env`**: a new `SEGMENTRA_KEK_B64` would make stored SSH and LDAP secrets unreadable.
- Managed hosts are not changed by an upgrade. New firewall behaviour (for example chain-based iptables rules) applies to a host the next time a policy is deployed to it; until then the drift check and the rendered rules can differ from what the host runs.
- `docker compose up -d --build` recreates `segmentra-app`, which interrupts deployments and sessions in progress: hosts still running are recorded as "outcome unknown" and can be retried. Upgrade when nothing is deploying.
- Read the [upgrade notes](upgrade-notes.md) for the release you install: they list migration warnings, compiled-rule changes and new defaults.

---

## Managing Services

### Start/Stop

```bash
# Start all production services
docker compose up -d

# Stop all services (data persists)
docker compose stop

# Stop and remove containers (data persists in volumes)
docker compose down

# Stop and delete all data (destructive!)
docker compose down -v
```

### View Logs

```bash
# All services
docker compose logs -f

# Specific service
docker compose logs -f segmentra-app
docker compose logs -f segmentra-web
```

### Database Backup

```bash
./scripts/segmentra-backup.sh dump                 # -> backups/segmentra-<timestamp>.sql.gz (mode 600)
docker compose stop segmentra-app
./scripts/segmentra-backup.sh restore backups/segmentra-<timestamp>.sql.gz
docker compose up -d segmentra-app                 # runs pending migrations
```

Use the script, not `pg_dump ... > file` and `psql ... < file` by hand: loading a dump into a database that already has the tables fails statement by statement, still exits 0 and leaves a mix of old and new rows. The script checks the file, replaces the database in one transaction and leaves it untouched when anything fails. Keep a copy of `.env` with every dump. Details, the rebuild on another server and what no backup contains: [backup-restore.md](backup-restore.md).

### Database growth

A daily job deletes operational logs older than `SEGMENTRA_OPERATIONAL_LOG_RETENTION_DAYS` (notification log, integration events, security scan results). The same job removes the bundle directory (`BUNDLES_DIR/<deployment id>`: compiled rule files, inventory, run logs) of deployments that ended longer ago than that; the deployment itself, its hosts and its audit events stay, only its log output is then empty. Two things are kept for good, on purpose:

- **The Audit Log** (`audit_events`). Segmentra never deletes audit events, and has no setting to do so. It grows with every login, change, approval and deployment (one event each, several per deployment), so its size follows how busy the installation is.
- **Firewall Learning and policy test sessions** (`firewall_audit_sessions`, `policy_test_sessions`) keep their collected flows and a sample of log lines, bounded per session by `SEGMENTRA_SESSION_MAX_FLOWS` and `SEGMENTRA_SESSION_MAX_ENTRIES`.

To see what takes the space: `docker compose exec segmentra-db psql -U segmentra -d segmentra -c "SELECT relname, pg_size_pretty(pg_total_relation_size(relid)) FROM pg_statio_user_tables ORDER BY pg_total_relation_size(relid) DESC LIMIT 10"`. To archive the Audit Log, forward it to a SIEM (Integrations) and keep the full database dumps ([backup-restore.md](backup-restore.md)); both hold every event. Plan disk space for the database volume and the dumps accordingly.

### Reset Database

```bash
docker compose down -v
docker compose up -d        # production: the API re-runs migrations + seed on start
# development: ./run.sh --start --development (or npm run db:migrate && npm run db:seed)
```

---

## Configuration Reference

### Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `DATABASE_URL` | Yes | — | PostgreSQL connection string |
| `JWT_SECRET` | Yes | — | JWT signing secret. Min. 32 chars when `NODE_ENV=production` (16 in dev); known placeholder values are refused in production |
| `SEGMENTRA_KEK_B64` | Prod: yes | — | 32 random bytes, canonical base64 (`openssl rand -base64 32`). Key for AES-256-GCM encryption of SSH keys/passwords and LDAP passwords. **Fallback (development):** if unset, the key is derived from `JWT_SECRET` (SHA-256), so rotating `JWT_SECRET` breaks stored secrets. Set it explicitly in production and before storing secrets; changing it later requires re-entering all secrets. The API validates it at startup and refuses to start without it in production |
| `NODE_ENV` | No | — | `production` enables strict checks: JWT length, KEK required in Docker, no default admin password (set by the Docker image) |
| `PORT` | No | `8080` | API server port |
| `BUNDLES_DIR` | No | `./data/bundles` | Directory for deployment bundles (`/bundles` in Docker, shared with the Ansible runner) |
| `ANSIBLE_RUNNER_CONTAINER` | No | `segmentra-ansible-runner` | Container used with `docker exec` by the Ansible executor |
| `CORS_ORIGIN` | No | Same-origin only in production; allow all in development | Comma-separated HTTP(S) browser origins without paths or wildcards; set for cross-origin UI access |
| `TRUST_PROXY` | No | — | Express `trust proxy` setting when behind a reverse proxy, so client IPs are correct for login rate limiting and audit: the number of proxy hops (`1` for the bundled nginx, one more per extra proxy) or the proxies' addresses (`loopback`, a CIDR). Do not use `true`: it trusts any `X-Forwarded-For` value, so clients can choose their address and bypass the rate limits (a warning is logged at startup). docker-compose sets `1` (nginx) |
| `SEGMENTRA_KNOWN_HOSTS` | No | `~/.ssh/known_hosts` | known_hosts file for SSH connections (SSH executor, readiness checks, firewall learning). New hosts are trusted on first use (`StrictHostKeyChecking=accept-new`); a changed host key is rejected |
| `SEGMENTRA_ALLOW_PRIVATE_WEBHOOKS` | No | `false` | `true` allows notification webhooks to loopback, link-local and cloud-metadata addresses (blocked by default; RFC1918 ranges are always allowed). The same check applies to SIEM destinations. The development start scripts (`start.sh dev`, `run.sh`, `start.bat dev`, `run.ps1`) set it to `true` when it is unset and `NODE_ENV` is not `production`, so the demo lab's local syslog collector works; production installs never set it |
| `SEGMENTRA_BOOTSTRAP_TOKEN` | No | — | Enables `POST /api/admin/bootstrap` while no active local admin exists; requires `token`, optional `username` (not already taken), and `password` (password policy below) |
| `SEGMENTRA_ADMIN_PASSWORD` | Prod: yes | `admin123` (dev only) | Password for the initial `admin` user created by the seed (min. 12 chars in production) |
| `SEGMENTRA_SSH_COMMAND_TIMEOUT_MS` | No | `300000` | Per-command SSH timeout |
| `SEGMENTRA_ASKPASS_DIR` | No | OS temp dir | Directory for the short-lived `SSH_ASKPASS` helper used with passphrase-protected keys (the helper never contains a secret) |
| `SEGMENTRA_SKIP_MIGRATIONS` | No | `0` | Docker only: `1` skips migrations + seed in the API entrypoint |
| `SEGMENTRA_DB_HOST` / `_PORT` / `_USER` / `_PASSWORD` / `_NAME` | No | — | Docker only: the entrypoint builds a URL-encoded `DATABASE_URL` from them when `DATABASE_URL` is unset (set by `docker-compose.yml`) |
| `HOST` | No | loopback outside production | Listen address of the API. Default: `127.0.0.1` and `::1` outside production; all interfaces with `NODE_ENV=production` or inside a container |
| `SEGMENTRA_LDAP_TOKEN_TTL_MINUTES` | No | `60` | Session lifetime of LDAP users (5–720); local users keep 12 hours |
| `SEGMENTRA_LOGIN_USER_MAX_FAILURES` | No | `50` | Login attempts allowed per username across all client addresses in a sliding 15 minutes (10–100000), against guessing spread over many addresses. The stricter backoff after 5 failures applies per username **and** address, so nobody elsewhere can lock a user out |
| `SEGMENTRA_SIEM_CATCHUP_MINUTES` | No | `1440` | How far back (minutes, 5–43200) the SIEM catch-up sweep sends events that were not forwarded yet. Older unsent events are reported once as a `SIEM_FORWARDING_GAP` audit event |
| `SEGMENTRA_K8S_PROTECTED_NAMESPACES` | No | (empty) | Comma-separated Kubernetes namespaces that, like `kube-system`, `kube-public` and `kube-node-lease`, only admins may generate or apply NetworkPolicies into |
| `SEGMENTRA_DB_POOL_MAX` | No | `20` | Maximum connections of the API's query pool |
| `SEGMENTRA_DB_CONNECTION_TIMEOUT_MS` | No | `30000` | How long a request waits for a pool connection |
| `SEGMENTRA_HOST_LOCK_TIMEOUT_MS` | No | `1800000` | How long an operation waits for a host that another deployment or session holds |
| `SEGMENTRA_HOST_LOCK_POOL_MAX` | No | `20` | Connections reserved for host locks |
| `SEGMENTRA_HOST_LOCK_MAX_WAITERS` | No | `5` | Operations that may wait for one host at a time; the next one is refused at once instead of queueing |
| `SEGMENTRA_HOST_DEPLOYMENT_TIMEOUT_MS` | No | at least 60 min | When a host that reports nothing is marked timed out (default derived from the SSH and Ansible timeouts) |
| `SEGMENTRA_SCHEDULE_MAX_LATENESS_MINUTES` | No | `60` | A scheduled deployment that would start later than this after its time fails with an audit event and a notification (`0` = no limit) |
| `SEGMENTRA_SHUTDOWN_GRACE_MS` | No | `5000` | On SIGTERM/SIGINT, how long running deployment hosts may finish before they are recorded as interrupted |
| `SEGMENTRA_INSTANCE_LOCK_RETRY_MS` | No | `30000` | How often a second API process retries to become the primary instance |
| `SEGMENTRA_INSTANCE_LOCK_RECONNECT_MS` | No | `5000` | How soon the primary reconnects its lock connection after losing it |
| `SEGMENTRA_SSH_MAX_OUTPUT_BYTES` | No | 32 MiB | Per-stream cap on the output of one SSH command; a live ruleset larger than this cannot be hashed |
| `SEGMENTRA_SESSION_LOG_MAX_BYTES` | No | 50 MB | Bytes of a learning / policy-test log that are downloaded and parsed (the rest is marked truncated) |
| `SEGMENTRA_SESSION_MAX_FLOWS` | No | `20000` | Distinct flows kept per session |
| `SEGMENTRA_SESSION_MAX_ENTRIES` | No | `500` | Parsed log entries kept per session as a sample |
| `SEGMENTRA_LEARNING_MAX_HOSTS` | No | `50` | Hosts one Firewall Learning start may put into log-only mode |
| `SEGMENTRA_OPERATIONAL_LOG_RETENTION_DAYS` | No | `180` | Daily deletion of older `notification_log`, `integration_events` and `security_audit_results` rows (the newest scan is kept) |
| `SEGMENTRA_EXPIRY_REMOVE_ADMIN_ONLY` | No | `false` | `true`: only admins can create a deployment whose expiry action is **Remove** (operators get `403 expiry_remove_requires_admin`); Notify Only and Revert are unaffected |
| `SEGMENTRA_POLICY_STALENESS_INTERVAL_MINUTES` | No | `10` | How often Segmentra checks for hosts whose deployed rules are out of date (database and compiler only, no host is contacted); `0` turns it off, at most `1440` |
| `SEGMENTRA_TEMPLATE_AUTO_UPDATE_INTERVAL_MINUTES` | No | `5` | How often project templates with automatic updates turned on (admin, per project template) deploy to new servers and out-of-date address lists. `0` = never run automatically. 1–1440. |
| `SEGMENTRA_DRIFT_CHECK_INTERVAL_MINUTES` | No | off | Scheduled drift detection: a read-only SSH check of every host with a deployed policy, this often (5 to 10080 minutes). Not set or `0`: only the on-demand checks run |
| `SEGMENTRA_METRICS_TOKEN` | No | off | Turns on `GET /api/metrics` (Prometheus text format, counts only) for scrapers that send this value as a bearer token; at least 16 characters |
| `SEGMENTRA_SMTP_URL` | No | - | SMTP server for email notification channels: `smtp://user:pass@host:587` (STARTTLS required) or `smtps://host:465`. Options in the query string that change TLS (such as `?ignoreTLS=true`) are ignored; use `SEGMENTRA_SMTP_ALLOW_PLAINTEXT` |
| `SEGMENTRA_SMTP_FROM` | No | - | Sender address of notification emails, e.g. `Segmentra <segmentra@example.com>` |
| `SEGMENTRA_SMTP_ALLOW_PLAINTEXT` | No | `false` | `true` lets `smtp://` send without STARTTLS, for a relay on a trusted network that offers no TLS |

**Password policy** (admin create and reset, change-password, bootstrap, and the seed's `SEGMENTRA_ADMIN_PASSWORD`): at least 12 characters with `NODE_ENV=production`, 8 otherwise, at most 72 bytes; a new password must differ from the current one. Every user can change their own password in the UI (sidebar → *Change password*); 5 wrong current passwords within 15 minutes are answered with `429`. New local usernames may contain ASCII letters, digits and `. _ @ -`.

**Single API instance.** Run one `segmentra-app` per database. A second API process does not break the first: it serves requests, logs a warning and runs no background jobs, recovery or SIEM forwarding until the first one stops (it takes over within `SEGMENTRA_INSTANCE_LOCK_RETRY_MS`).

**Docker install: where these come from.** Put the variables in `.env` next to `docker-compose.yml` (or export them in the shell that runs `docker compose`), then run `docker compose up -d segmentra-app`. Compose does not hand the whole `.env` to the API container: `docker-compose.yml` names each variable it passes on in the `environment:` list of `segmentra-app`. Every optional `SEGMENTRA_*` variable in the table is named there and reaches the API when it is set; one that is not set stays unset, so the default applies. Four are fixed by the image or the compose files and are not read from `.env`: `NODE_ENV`, `PORT`, `HOST` and `BUNDLES_DIR`; `ANSIBLE_RUNNER_CONTAINER` and `SEGMENTRA_KNOWN_HOSTS` are fixed in `docker-compose.yml`, and `SEGMENTRA_ASKPASS_DIR` only by the hardened override. A variable that is not in that list (a new one in a later release, or one of your own) needs a line there. To check what the container gets: `docker compose config`, or `docker compose exec segmentra-app env`.

docker-compose also reads `POSTGRES_PASSWORD` (or legacy `DB_PASSWORD`), `DB_USER`, `DB_NAME`, `DB_PORT`, `API_PORT`, `API_BIND`, `WEB_PORT`, `WEB_BIND`, `COMPOSE_FILE` (hardened mode) and `DOCKER_GID` (group owning `/var/run/docker.sock`).

The local dev scripts also read `SEGMENTRA_DATABASE_URL` (custom database URL instead of the local container; `start.sh`, `run.sh`, `run.ps1`) and `SEGMENTRA_RESET_DB=1` (`start.sh` / `start.bat`: wipe the Docker volumes before starting — data loss).

### Deployment Executors

Segmentra supports two executors for deploying firewall rules to hosts:

| Executor | Setup | Best For |
|----------|-------|----------|
| **Ansible** (default) | Requires `segmentra-ansible-runner` container; managed hosts need Python 3.9+ | Production — parallel execution; rollback on failure and lockout auto-revert |
| **SSH Direct** | No extra dependencies | Hardened installs (no Docker socket); lockout auto-revert and canary/progressive rollouts |

Switch in: **Admin → Deployment Executor**. With the hardened override (`docker-compose.hardened.yml`) the Ansible runner is not started, so select **SSH Direct** before the first deployment. See the [executor comparison in the user guide](guide.md#quick-reference-deployment-executor-comparison).

For development without Ansible, either:
- Switch to SSH Direct in the UI
- Or start the runner: `docker compose up -d segmentra-ansible-runner`

### SSH Credentials

Configure in: **Admin → SSH Credentials**

- Use a **sudo-capable account** (not root). Nothing is installed on the hosts (agentless).
- Authentication: a private key (optionally passphrase-protected; the passphrase is checked when you save) or a password
- **Privilege escalation:** *sudo without password*, *sudo with the login password* (password credentials) or *sudo with a separate password*. The account needs **full sudo rights** (e.g. `segmentra ALL=(ALL) ALL`, or `NOPASSWD: ALL` for passwordless): Segmentra runs its scripts as `sudo sh -c '…'`, so a sudoers entry limited to `nft`/`iptables` makes deployments fail. `Defaults requiretty` must not apply to the account.
- The SSH client in the API image must be OpenSSH 8.4 or newer for passphrase-protected keys (the bundled Debian trixie image ships a newer one)
- **Applies to:** all hosts (global), hosts with a tag, hosts in a VLAN, one host, or *not assigned* (only used by discovery or when assigned to a host explicitly). Each host uses its explicitly assigned credential, else a host-, tag-, VLAN- and finally the global credential (highest priority, then newest, within a level); **Inventory → Hosts** shows which one each host uses. See the [user guide](guide.md#step-4-add-ssh-credentials)
- Keys, passphrases and passwords are encrypted at rest with AES-256-GCM (see [security.md](security.md))

---

## Security hardening

Segmentra can change the firewall of every managed host and stores SSH credentials with `sudo` rights on all of them, so a compromised Segmentra means compromised hosts. Before going to production:

- **Use the hardened override:** `./install.sh --production --hardened`, which records it in `.env` so later `docker compose` commands keep using it. By hand: add `COMPOSE_FILE=docker-compose.yml:docker-compose.hardened.yml` to `.env` and run `docker compose up -d --build`. This removes the Docker socket, makes the containers read-only, drops Linux capabilities, sets resource limits and publishes only nginx. It requires the SSH Direct executor.
- **Network:** serve the UI over TLS (reverse proxy) and make it reachable only from a management network or VPN.
- **Managed hosts:** use a dedicated SSH user with keys, restricted to logins from the Segmentra host, and set a management VLAN.
- **Secrets:** `chmod 600 .env` and back it up separately from database backups.
- **People:** use LDAP with MFA at your identity provider, keep few admins, and monitor the audit log (forward it to your SIEM).

The full guide, including what is already hardened and the remaining gaps, is in [security.md](security.md#hardening-a-production-install).

---

## Backup and restore

**Admin → Backup & Restore** exports the whole configuration (inventory, auto-tagging rules, OT/IoT assets, templates, every policy set with all versions and rules, settings) as one JSON file and restores it into any installation, including a fresh one; `./scripts/segmentra-backup.sh dump` takes a full database dump. What each one contains and how a restore behaves is in [backup-restore.md](backup-restore.md).

---

## Security Notes

- **Change the default admin password** immediately after first login
- **Set a strong `JWT_SECRET`** (32+ random characters) — required in production; known defaults are refused
- **Set `SEGMENTRA_KEK_B64`** before storing any secrets, and back it up — otherwise the key is derived from `JWT_SECRET`
- **Set `POSTGRES_PASSWORD`** in `.env` (the compose default `segmentra` is for local development only; it only applies when the volume is first created, see [Changing the database password](#changing-the-database-password); the API logs a warning in production while it is `segmentra`)
- **PostgreSQL port** — published on `127.0.0.1:15432` only; remove the `ports` mapping entirely if you never need host access
- **Docker socket mount** — `/var/run/docker.sock` is root-equivalent and only required for the Ansible executor; if using SSH Direct only, remove the mount and `group_add`. Treat the API container as high-trust when the socket is mounted.
- **SSH host key verification** — trust-on-first-use (`StrictHostKeyChecking=accept-new`) for both the SSH executor (known_hosts at `SEGMENTRA_KNOWN_HOSTS`, persisted in the `segmentra_ssh_known_hosts` volume) and the Ansible runner (`segmentra_ansible_ssh` volume). A host whose key changes is rejected; remove its old entry from known_hosts after a legitimate re-key.
- **JWT token lifetime** — tokens of local users are valid for 12 hours, those of LDAP users for `SEGMENTRA_LDAP_TOKEN_TTL_MINUTES` (default 60). Role changes take effect on the next request. Deactivating a user, changing or resetting a password and logging out end all sessions of that user; reactivating the account does not make old tokens valid again. The lifetimes are set in `apps/api/src/services/jwt.ts`.
- **TLS** — `segmentra-web` serves plain HTTP on port 80: on `127.0.0.1` after a first install with the installer, on all interfaces (`0.0.0.0`) with `--listen-all`, with no `WEB_BIND` in `.env`, or in an install made before the installer wrote that line. Over plain HTTP the login password and every API request's JWT (`Authorization: Bearer ...`) cross the network unencrypted, so in production terminate TLS in front of it, see [TLS / reverse proxy](#tls--reverse-proxy) below
- **Back up** the PostgreSQL volume (`segmentra_pgdata`) regularly

### TLS / reverse proxy

Segmentra does not terminate TLS itself. Put a reverse proxy (nginx, Caddy, HAProxy, Traefik or a load balancer) with a certificate in front of `segmentra-web`:

1. Bind the UI container to localhost only, so the proxy is the only way in. In `.env`:
   ```env
   WEB_BIND=127.0.0.1
   WEB_PORT=8081
   ```
   (`docker compose up -d segmentra-web` to apply). A first install with the installer already has `WEB_BIND=127.0.0.1`; `WEB_PORT` only has to change when the proxy itself needs port 80. If the proxy runs on another machine, set `WEB_BIND` to the address of the server's interface that faces the proxy, not `0.0.0.0`. A rule in the host firewall (UFW, firewalld, an `INPUT` rule) does **not** restrict this port: Docker publishes ports through NAT and the `FORWARD` chain, which those rules never see. To filter by source address as well, put the rule in the `DOCKER-USER` chain, for example `iptables -I DOCKER-USER -i <external interface> -p tcp -m conntrack --ctorigdstport 80 --ctdir ORIGINAL ! -s <proxy address> -j DROP` (use the `WEB_PORT` value and the interface the proxy's traffic arrives on; rules in `DOCKER-USER` are not saved by Docker, so make them persistent the way your distribution does).
2. Proxy `https://segmentra.example.com/` to `http://127.0.0.1:8081/`, pass `Host` and `X-Forwarded-For`, allow request bodies of at least 25 MB and a read timeout of 600 s (long deployments). The 25 MB is for the two large uploads, the backup import (`/api/backup/import`) and the OUI vendor list (`/api/iot-assets/oui`); the bundled nginx accepts 25 MB on exactly those two paths and 2 MB on every other API path (the API itself takes at most 1 MB there, policy-as-code imports included). Minimal nginx example on the host:
   ```nginx
   server {
       listen 443 ssl http2;
       server_name segmentra.example.com;
       ssl_certificate     /etc/letsencrypt/live/segmentra.example.com/fullchain.pem;
       ssl_certificate_key /etc/letsencrypt/live/segmentra.example.com/privkey.pem;
       add_header Strict-Transport-Security "max-age=31536000" always;
       client_max_body_size 25m;
       location / {
           proxy_pass http://127.0.0.1:8081;
           proxy_set_header Host $host;
           proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
           proxy_read_timeout 600s;
       }
   }
   server { listen 80; server_name segmentra.example.com; return 301 https://$host$request_uri; }
   ```
3. Set `CORS_ORIGIN=https://segmentra.example.com`. With two proxies in front of the API (yours + the bundled nginx) set `TRUST_PROXY=2` so login rate limiting and the audit log see the real client IP.

Send HSTS from the TLS proxy only (the bundled nginx speaks HTTP and does not send it). The bundled nginx already sends a Content-Security-Policy (scripts only from the UI's origin, no framing), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer` on the UI's responses, including errors (`infra/web/security-headers.conf`); `/api/` responses carry no SPA CSP (HTML reports served by the API set their own). It resolves `segmentra-app` through Docker's DNS at request time, so recreating the API container does not require restarting `segmentra-web`.

---

## Troubleshooting

### Port Conflicts

If port 80, 8080, or 15432 is already in use, override them in `.env`:
```env
WEB_PORT=3000
API_PORT=9090
DB_PORT=25432
```

### Database Connection Errors

Verify PostgreSQL is running:
```bash
docker compose ps segmentra-db
docker compose logs segmentra-db
```

### Deployment Failures

1. Check SSH credentials are configured: **Admin → SSH Credentials**
2. Verify executor setting: **Admin → Deployment Executor**
3. If using Ansible, verify runner is running: `docker compose ps segmentra-ansible-runner`
4. Open the deployment (**Deployments →** select it): the **Message** column of the hosts table shows each host's result or error. Failed hosts can be redeployed with **Retry Failed Hosts**.
