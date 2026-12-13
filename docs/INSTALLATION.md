# Installation

> This coding shell cannot access Docker Desktop's Linux Engine named pipe (`permission denied`). Run Compose commands from an interactive PowerShell session that can access Docker. A local Compellio/Anvil TAR v1/v2 run and PostgreSQL trigger check were operator-observed on 2026-12-10; the frontend proxy recovery and authenticated overview still need a fresh live check. See `VERIFICATION-STATUS.md` for the exact boundaries.

## Prerequisites
Docker Engine + Compose v2 (≥ 2.24.4 for the production overlay). For local development without Docker: Python 3.12, Node 22, PostgreSQL 16.

## A. Docker (recommended)
Run Compose commands from the repository root, the directory that contains `docker-compose.yml` and `.env`.

```sh
python3 scripts/generate_secrets.py            # .env with random POSTGRES_PASSWORD and SECRET_KEY (mode 600)
docker compose up --build                      # http://localhost:8080
docker compose logs -f backend worker          # watch the first start (migrations run in the `migrate` service)
```
Startup order: `db` (healthy) → `migrate` (alembic upgrade head, exits) → `backend` (healthy) → `frontend`, with the worker starting after migrations. Check `curl -s localhost:8080/api/health/ready`.

## B. Local development
```sh
# database
docker run -d --name tm-db -e POSTGRES_USER=trustmesh -e POSTGRES_PASSWORD=trustmesh -e POSTGRES_DB=trustmesh -p 5432:5432 postgres:16-alpine
# backend
cd backend && python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements-dev.txt
export DATABASE_URL=postgresql+psycopg://trustmesh:trustmesh@localhost:5432/trustmesh SECRET_KEY=dev-only-secret-do-not-use-in-production-0000
alembic upgrade head
uvicorn app.main:app --reload --port 8000        # API
python -m app.worker                             # in a second terminal: registry worker
# frontend (point only at the TRUSTMESH backend; do not assume a shared port is ours)
cd ../frontend
$env:API_PROXY = "http://127.0.0.1:18000"       # PowerShell; must match the backend port below
$env:ALLOWED_ORIGINS = "http://localhost:5173"
npm install
npm run dev                                      # http://localhost:5173
```

Run the backend on that port with `uvicorn app.main:app --reload --port 18000`. `API_PROXY` is required by the development server: when it is unset, `/api` returns a local `503` and never forwards authentication requests to an assumed `localhost:8000` service. Use a loopback backend URL and confirm it is the TRUSTMESH API before setting the variable. The production Compose/Nginx frontend is not affected.

## First organization and users
Open the UI → **Register** → **Create organization**. Create a second user/organization in a private window to play the other side.
To bootstrap on a deployment with `REGISTRATION_OPEN=false`:
```sh
docker compose exec -e TRUSTMESH_OWNER_PASSWORD='…' backend python -m app.cli create-organization \
  --name "Ministry of Example" --slug ministry-example --owner-email owner@example.org --owner-name "Jane Owner"
```

## Connecting the Compellio registry
For the local BlockJump stack, set these values in `.env`:

```dotenv
COMPELLIO_BASE_URL=http://registry-api:8080
COMPELLIO_READ_PATH_TEMPLATE=/api/v1/TAR/version/{tar_id}:{version}
COMPELLIO_BLOCKCHAIN_RPC_URL=http://ethereum:8545
COMPELLIO_ALLOW_INSECURE_HTTP=true
```

Start TrustMesh and the Compellio Registry, BCBCTI and Anvil services together:

```sh
docker compose --profile compellio-local up --build
```

After changing frontend or proxy configuration, build only the frontend and recreate only that service from the repository root. This avoids rebuilding the Python services and preserves the database and Registry volumes. When the base images are already cached, `--pull=false` allows the frontend build to run without contacting Docker Hub:

```powershell
docker compose --profile compellio-local build --pull=false frontend
docker compose --profile compellio-local up -d --no-deps --no-build --pull never --force-recreate frontend
docker compose --profile compellio-local exec -T frontend nginx -t
```

The optional profile binds the unauthenticated local BCBCTI and Registry to loopback. The application reads the Registry from its compose network; from the host, the Registry is at port `6060`, BCBCTI at `8081`, and Anvil at `8545`. The local sample private key is public and for Anvil only.

Then run a real TAR create/read/on-chain checksum check (this creates one local TAR):

```sh
docker compose exec backend python -m app.cli registry-smoke-test --confirm
```

To exercise the STIX 2.1 / TAXII 2.1 BCBCTI path from the host, first validate the synthetic sample (no network calls), then submit it:

```sh
python -m pip install requests
python scripts/bcbcti_smoke.py docs/examples/stix-indicator.json
python scripts/bcbcti_smoke.py docs/examples/stix-indicator.json --confirm
```

The script polls the BCBCTI status and manifest, reads the exact TAR version, verifies the TAR contract checksum and checks the STIX Artifact SHA-256. See [COMPELLIO-INTEGRATION.md](COMPELLIO-INTEGRATION.md) for hosted settings and exact checks.

## Checks
`make verify` (or `sh scripts/verify_all.sh`) · `make test-backend` · `make frontend-api-smoke` · `cd frontend && npm run typecheck && npm run build` · `make e2e` (stack running, `npx playwright install chromium`). The API-client smoke check runs without a server; E2E checks require browser access to the running local stack.
