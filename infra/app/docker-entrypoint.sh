#!/bin/sh
# Segmentra API container entrypoint: validate configuration, run migrations + seed, start the API.
set -eu

fail() {
  echo "[segmentra] FATAL: $*" >&2
  exit 1
}

# DATABASE_URL wins. Otherwise build it from SEGMENTRA_DB_* (docker-compose.yml), URL-encoding
# each part so a password with @ : / # % or spaces works. The password is then removed from the
# environment of the API process (it stays only inside DATABASE_URL).
if [ -z "${DATABASE_URL:-}" ] && [ -n "${SEGMENTRA_DB_HOST:-}" ]; then
  DATABASE_URL="$(node -e '
    const e = process.env;
    const enc = (s) => encodeURIComponent(s).replace(/[!\x27()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
    process.stdout.write("postgres://" + enc(e.SEGMENTRA_DB_USER || "segmentra") + ":" + enc(e.SEGMENTRA_DB_PASSWORD || "") +
      "@" + e.SEGMENTRA_DB_HOST + ":" + (e.SEGMENTRA_DB_PORT || "5432") + "/" + enc(e.SEGMENTRA_DB_NAME || "segmentra"));
  ')" || fail "could not build DATABASE_URL from SEGMENTRA_DB_*."
  export DATABASE_URL
fi
unset SEGMENTRA_DB_PASSWORD

[ -n "${DATABASE_URL:-}" ] || fail "DATABASE_URL must be set."

# The compose default database password "segmentra" (or none) is for local development. It is only warned about, not
# refused: the documented move of a development database to production keeps it (POSTGRES_PASSWORD=segmentra in .env,
# docs/installation.md), and refusing would stop such an install from starting. The password is never printed.
if [ "${NODE_ENV:-}" = "production" ]; then
  db_pw_state="$(node -e '
    try { const pw = decodeURIComponent(new URL(process.env.DATABASE_URL).password || "");
      process.stdout.write(pw === "" ? "empty" : pw === "segmentra" ? "default" : "ok"); }
    catch { process.stdout.write("unknown"); }
  ')" || db_pw_state=unknown
  if [ "$db_pw_state" = "empty" ] || [ "$db_pw_state" = "default" ]; then
    echo "" >&2
    echo "========================================================================" >&2
    if [ "$db_pw_state" = "empty" ]; then
      echo "  [segmentra] WARNING: DATABASE_URL has no database password (fine only when" >&2
      echo "  PGPASSWORD or certificate authentication is used instead)." >&2
    else
      echo "  [segmentra] WARNING: the database password is the published development default \"segmentra\"." >&2
    fi
    echo "  Change it before using this installation for real (docs/installation.md," >&2
    echo "  \"Changing the database password\"): ALTER ROLE ... PASSWORD in PostgreSQL," >&2
    echo "  then the same value as POSTGRES_PASSWORD in .env, then restart." >&2
    echo "========================================================================" >&2
    echo "" >&2
  fi
fi

[ -n "${JWT_SECRET:-}" ] || fail "JWT_SECRET must be set (at least 32 random characters, e.g. 'openssl rand -hex 32')."

if [ "${NODE_ENV:-}" = "production" ] && [ -z "${SEGMENTRA_KEK_B64:-}" ]; then
  fail "SEGMENTRA_KEK_B64 must be set in production (32 random bytes, base64: 'openssl rand -base64 32'). Without it stored secrets are encrypted with a key derived from JWT_SECRET."
fi

if [ "${SEGMENTRA_SKIP_MIGRATIONS:-0}" != "1" ]; then
  echo "[segmentra] Running database migrations..."
  node /app/packages/db/scripts/migrate.js up
  echo "[segmentra] Seeding roles / initial admin..."
  node /app/packages/db/scripts/seed-roles.js

  # In production the seed creates no admin without a valid SEGMENTRA_ADMIN_PASSWORD. An API with
  # no user at all cannot be used, so stop here, unless SEGMENTRA_BOOTSTRAP_TOKEN is set (then the
  # first admin is created through POST /api/admin/bootstrap).
  if [ "${NODE_ENV:-}" = "production" ] && [ -z "${SEGMENTRA_BOOTSTRAP_TOKEN:-}" ]; then
    users="$(node -e '
      const { Client } = require("pg");
      const c = new Client({ connectionString: process.env.DATABASE_URL });
      c.connect().then(() => c.query("SELECT count(*)::int AS n FROM users")).then((r) => { process.stdout.write(String(r.rows[0].n)); return c.end(); })
        .catch((err) => { console.error(err.message); process.exit(1); });
    ')" || fail "could not count the users in the database."
    if [ "$users" = "0" ]; then
      fail "no user exists and the seed created no admin. Set SEGMENTRA_ADMIN_PASSWORD (at least 12 characters) in .env, or SEGMENTRA_BOOTSTRAP_TOKEN to create the first admin through the API, then start the container again."
    fi
  fi
fi

# Accounts with a published password (a development or demo database moved to production): active demo users are
# disabled, and a local admin still on "admin123" gets SEGMENTRA_ADMIN_PASSWORD or the start is refused. Accounts
# whose password was changed are never touched (packages/db/scripts/check-production-accounts.js). Runs with
# SEGMENTRA_SKIP_MIGRATIONS=1 as well: it changes no schema.
if [ "${NODE_ENV:-}" = "production" ]; then
  echo "[segmentra] Checking for accounts with a published password..."
  node /app/packages/db/scripts/check-production-accounts.js ||
    fail "refusing to start with an account that has a published password (see the message above)."
fi

# Only the seed and the account check use the initial admin password: keep it out of the API's environment.
unset SEGMENTRA_ADMIN_PASSWORD

exec "$@"
