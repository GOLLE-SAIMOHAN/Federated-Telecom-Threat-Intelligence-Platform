# Federated Telecom Threat Intelligence Platform

The Federated Telecom Threat Intelligence Platform provides Zero-Trust threat intelligence for telecom operators through scoped operator ingestion and role-protected SOC access. Federated learning shares model updates and sanitized metrics while raw operator datasets stay local, with resulting detections and STIX 2.1 indicators available in the dashboard.

## Architecture & Live vs. Local Stack

| Component | What it does | Live vs. local behavior |
| --- | --- | --- |
| `backend/` | Hardened Node/Express API with Helmet, a CORS allowlist, rate limiting, Bearer JWT authentication, and per-operator `x-operator-key` ingestion. Provides a STIX 2.1 bundle endpoint, threat analyzer, and alert triage, backed by MongoDB or an in-memory fallback when `MONGO_URI` is unset. | Serves health and SOC API routes; MongoDB persistence is used when configured and reachable. |
| `frontend/` | Dark SOC React + Vite dashboard with an in-memory JWT session, backend health retries, live KPIs, threat analysis, alert triage, and a STIX 2.1 feed. | Calls the configured backend API; the JWT remains in React state and clears on logout. |
| `federated-server/` & `operators/` | Coordinator wraps `ml/federated/simulation.py`; four operator configs (`operator_a`–`operator_d`) select scoped API-key environment variables. The reusable client sends sanitized heartbeat or threat aggregates only. | The coordinator runs the local Flower simulation; operator reports contain no raw records or payloads. |
| `docker/docker-compose.yml` | Local multi-service Compose stack for `mongo`, `backend`, and `frontend`, with an optional `federated` profile for the coordinator. | MongoDB persists in a named volume; the coordinator profile expects prepared files in `data/processed`. |

## Quick Start

Use Node.js 20 or newer. Copy the example environment for local development, then replace the JWT, SOC login, and operator-key placeholders:

```powershell
Copy-Item .env.example .env
```

The example `MONGO_URI` uses the Compose hostname `mongo`. For local development, either change it to `mongodb://localhost:27017/federated_telecom` when MongoDB is running locally, or set it to an empty value to use the backend's in-memory fallback.

### Local development

Start the backend in one terminal:

```powershell
Set-Location backend
npm ci
npm start
```

Start the dashboard in a second terminal:

```powershell
Set-Location frontend
npm ci
$env:VITE_API_URL = "http://localhost:3000"
npm run dev
```

Open `http://localhost:5173` and sign in with a user configured in `SOC_USERS` (role `admin` or `analyst`).

### Tests and build checks

Run these from the repository root:

```powershell
Set-Location backend
npm test

Set-Location ..\frontend
npm run build

Set-Location ..
python -m py_compile .\federated-server\src\coordinator.py .\operators\operator_client.py
```

### Docker Compose

From the repository root, start MongoDB, the API, and the Vite dashboard:

```powershell
docker compose -f docker/docker-compose.yml up --build
```

The dashboard is at `http://localhost:5173` and the backend at `http://localhost:3000`. To also run the federated coordinator, use:

```powershell
docker compose -f docker/docker-compose.yml --profile federated up --build
```

The coordinator needs the prepared preprocessing artifact, operator partitions, and test data under `data/processed`.

## Security Notes

Replace placeholder secrets in `.env` before deploying; never commit real credentials. The bundled Compose file currently loads `.env.example` directly, so replace its placeholders too or configure the deployment to use your untracked `.env`. Raw datasets stay local to each operator; only federated model updates and sanitized aggregate reports are shared.
