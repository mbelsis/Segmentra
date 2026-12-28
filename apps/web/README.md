# Segmentra web UI

The Segmentra user interface: React 19, TypeScript, Vite and React Router. It talks only to the Segmentra API (`apps/api`), under `/api`.

## Run it

From the repository root, `./start.sh dev` starts PostgreSQL, the API and this UI together. To run only the UI against an API that is already up:

```bash
npm install          # once, in the repository root
cd apps/web
npm run dev          # http://localhost:5173
```

The dev server forwards `/api` to `http://localhost:8080`. Set `SEGMENTRA_API_URL` to use another API, for example the Docker lab of the integration test:

```bash
SEGMENTRA_API_URL=http://127.0.0.1:18080 npm run dev -- --port 5174
```

| Command | What it does |
|---|---|
| `npm run build` | Type-checks and builds into `dist/` |
| `npm run lint` | ESLint |
| `npm run preview` | Serves the built files locally |

In production nginx serves `dist/` and forwards `/api` to the API container (`infra/web`).

## Where things are

| Path | Contents |
|---|---|
| `src/App.tsx` | Routes |
| `src/pages/` | One file per screen |
| `src/components/` | Shared parts: the page frame and menu (`AppShell`), dialogs, `RequireAuth` / `RequireRole` |
| `src/lib/api.ts` | The typed API client; every request goes through it |
| `src/lib/auth*.ts(x)` | Session token and the signed-in user |

Hiding a button by role is a convenience only: the API checks every permission itself.

Installation, configuration and the user guide are in [`docs/`](../../docs/).
