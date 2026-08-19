# Getting Started

This guide walks from a fresh clone to a running local instance, then covers the Azure setup required to connect to real data sources.

> The fleet runs on the **Microsoft Agent Framework** (`agent-framework-*`
> packages in `backend/requirements.txt`). `LOCAL_MODE=true` needs no Azure and
> no model — it serves canned fixture streams. For what each framework capability
> does and how the fleet uses it, see
> [agent-framework/README.md](agent-framework/README.md).

---

## Prerequisites

| Tool | Minimum Version | Purpose |
|---|---|---|
| Python | 3.12 | Backend runtime |
| Node.js | 20 | Frontend build tool |
| Docker Desktop | Latest | `docker-compose` for local dev |
| Azure CLI | 2.60+ | Azure resource provisioning |
| Git | Any | Clone the repository |
| Azure subscription | — | Required for live data mode |

An Azure subscription with Microsoft Sentinel enabled is required only for live mode. The default `LOCAL_MODE=true` configuration runs entirely without Azure credentials.

---

## Quick Start (No Azure Required)

```bash
# 1. Clone the repository
git clone <repo-url>
cd secops-fleet

# 2. Copy the example env file — defaults are set for LOCAL_MODE
cp .env.example .env

# 3. Start both services
docker-compose up

# 4. Open the UI
# http://localhost:5173

# 5. Verify the backend is healthy
curl http://localhost:8000/api/health
```

Expected response from the health endpoint:
```json
{"status":"ok"}
```

### Verify an SSE Stream

```bash
curl -N -X POST http://localhost:8000/api/chat \
  -H "Content-Type: application/json" \
  -d '{"message": "pull alerts for the last 24 hours"}'
```

Expected output (8 events with ~150 ms between each):
```
event: agent_transfer
data: {"from": "OrchestratorAgent", "to": "TriageAgent"}

event: tool_call
data: {"tool": "query_security_alerts", "args": {"severity": "High", "hours_back": 24}}

event: tool_result
data: {"tool": "query_security_alerts", "result_summary": "Found 3 high-severity alerts"}

event: agent_message
data: {"text": "Analyzing the 3 alerts..."}

event: agent_transfer
data: {"from": "TriageAgent", "to": "ThreatIntelAgent"}

event: tool_call
data: {"tool": "get_risky_users_summary", "args": {}}

event: tool_result
data: {"tool": "get_risky_users_summary", "result_summary": "2 high-risk users identified"}

event: done
data: {"response": "## Executive Summary\n\n..."}
```

### Verify the Threat Hunt SSE Endpoint

The hunt endpoint is separate from the chat endpoint and does not require authentication in LOCAL_MODE:

```bash
curl -N -X POST http://localhost:8000/api/hunt/start \
  -H "Content-Type: application/json" \
  -d '{"objective": "look for lateral movement from a compromised service principal"}'
```

Expected output (multiple events streamed in sequence):
```
data: {"type": "hunt_start", "session_id": "...", "objective": "...", "timestamp": "..."}

data: {"type": "hypothesis_generated", "iteration": 1, "hypothesis": "...", "signals_to_query": ["detect_prompt_injection", "correlate_threat_intel_ip", "detect_service_principal_anomaly"], "rationale": "..."}

data: {"type": "tool_called", "iteration": 1, "tool": "detect_prompt_injection"}

data: {"type": "tool_result", "iteration": 1, "tool": "detect_prompt_injection", "finding_count": 1, "severity": "High", "summary": "..."}

data: {"type": "hypothesis_evaluated", "iteration": 1, "verdict": "confirmed", "confidence": "High", "pivot_to": "...", "summary": "..."}

data: {"type": "ioc_discovered", "ioc_type": "ip", "value": "203.0.113.42", "context": "Seen in iteration 1 evidence"}

data: {"type": "hunt_concluded", "total_iterations": 1, "findings_count": 1, "ioc_count": 1, "report_markdown": "## Hunt Report..."}
```

The hunt panel in the UI (`http://localhost:5173`) provides a visual interface for the same endpoint.

---

## Azure Setup (Live Mode)

The following steps configure the Azure resources needed to connect to real Entra ID, Log Analytics, and Sentinel data.

### Step 1: Create Two Entra ID App Registrations

Two registrations are required: one for the frontend SPA, one for the backend API.

**Backend API registration**

```bash
# Create the backend app registration
az ad app create \
  --display-name "SecOps Fleet Backend" \
  --sign-in-audience AzureADMyOrg

# Note the appId (AZURE_CLIENT_ID) and tenant (AZURE_TENANT_ID) from the output
```

In the Azure portal, on the backend app registration:
1. Go to "Expose an API" > "Add a scope".
2. Set Application ID URI (accept default: `api://{client_id}`).
3. Add scope: `access_as_user`, admin consent required, state: Enabled.

Create a client secret:
```bash
az ad app credential reset \
  --id <backend_app_id> \
  --display-name "secops-fleet-secret"
```

Note the `password` field — this is your `AZURE_CLIENT_SECRET`. Store it in Key Vault, not in `.env`, for any environment above local dev.

**Frontend SPA registration**

```bash
az ad app create \
  --display-name "SecOps Fleet Frontend" \
  --sign-in-audience AzureADMyOrg \
  --spa-redirect-uris "http://localhost:5173/" "https://<your-prod-domain>/"
```

> The redirect URIs must be registered under the **Single-page application (SPA)**
> platform, not **Web**. MSAL browser uses cross-origin token redemption, which
> Entra permits only for SPA clients — a Web registration fails with
> `AADSTS9002326`. Include the trailing slash so the URI matches what MSAL sends.

In the portal, on the frontend registration:
1. Go to "Authentication" > Add platform > Single-page application.
2. Set redirect URI: `http://localhost:5173/` for dev.
3. Enable: Access tokens, ID tokens.
4. Go to "API permissions" > "Add a permission" > "My APIs".
5. Select the backend API and grant `access_as_user`.
6. Click "Grant admin consent for [tenant]".

Record the frontend app's `appId` as `VITE_AZURE_CLIENT_ID`.

### Step 2: Grant Service Principal Permissions

The backend service principal needs application permissions on Microsoft Graph. In the portal, on the backend app registration:

1. Go to "API permissions" > "Add a permission" > "Microsoft APIs" > "Microsoft Graph".
2. Choose "Application permissions" (not Delegated).
3. Add:
   - `AuditLog.Read.All`
   - `IdentityRiskyUser.Read.All`
4. Click "Grant admin consent for [tenant]" — requires a Global Administrator.

Verify the permissions are granted:
```bash
az ad app permission list --id <backend_app_id>
```

### Step 3: Grant Azure RBAC Roles

The backend service principal needs Reader access to Log Analytics and Sentinel.

```bash
# Get the service principal object ID
SP_OID=$(az ad sp show --id <backend_app_id> --query id -o tsv)

# Log Analytics Reader on the workspace
az role assignment create \
  --assignee $SP_OID \
  --role "Log Analytics Reader" \
  --scope "/subscriptions/<sub_id>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<workspace_name>"

# Microsoft Sentinel Reader on the workspace
az role assignment create \
  --assignee $SP_OID \
  --role "Microsoft Sentinel Reader" \
  --scope "/subscriptions/<sub_id>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<workspace_name>"
```

### Step 4: Create an Azure AI Foundry Project

1. In the Azure portal, create an Azure AI Foundry resource (formerly Azure AI Studio).
2. Inside the hub, create a project.
3. Deploy a model: go to "Deployments" > "Deploy base model" > select `gpt-4o`.
4. Note the project endpoint URL from the project overview page.

The endpoint format is:
```
https://<hub-name>.services.ai.azure.com/api/projects/<project-id>
```

The `FoundryClient` uses `DefaultAzureCredential` to authenticate, so the service principal also needs the **Azure AI Developer** role on the Foundry project:

```bash
az role assignment create \
  --assignee $SP_OID \
  --role "Azure AI Developer" \
  --scope "/subscriptions/<sub_id>/resourceGroups/<rg>/providers/Microsoft.MachineLearningServices/workspaces/<foundry_project_name>"
```

### Step 5: Enable Sign-in Log Routing to Log Analytics

In the Azure portal:
1. Go to Entra ID > Monitoring > Diagnostic settings.
2. Click "Add diagnostic setting".
3. Check: `SignInLogs`, `AuditLogs`, `RiskyUsers`, `UserRiskEvents`.
4. Under "Destination details", select "Send to Log Analytics workspace" and choose your workspace.
5. Save. Allow 15 minutes for logs to begin appearing.

---

## Fill In the Environment File

Edit `.env` with the values gathered above:

```bash
# Azure AI Foundry
AZURE_FOUNDRY_PROJECT_ENDPOINT=https://<hub>.services.ai.azure.com/api/projects/<project-id>
AZURE_FOUNDRY_MODEL=gpt-4o

# Service principal (backend)
AZURE_TENANT_ID=<tenant_id>
AZURE_CLIENT_ID=<backend_app_client_id>
AZURE_CLIENT_SECRET=<backend_app_secret>

# Log Analytics
AZURE_LOG_ANALYTICS_WORKSPACE_ID=<workspace_id>

# Sentinel
AZURE_SENTINEL_SUBSCRIPTION_ID=<subscription_id>
AZURE_SENTINEL_RESOURCE_GROUP=<resource_group>
AZURE_SENTINEL_WORKSPACE_NAME=<workspace_name>

# JWT validation — use the backend API's app ID (or its API URI: api://{id})
ENTRA_AUDIENCE=api://<backend_app_client_id>

# Frontend
VITE_AZURE_CLIENT_ID=<frontend_app_client_id>
VITE_AZURE_TENANT_ID=<tenant_id>
VITE_ENTRA_AUDIENCE=api://<backend_app_client_id>

# Set to false to use live Azure data
LOCAL_MODE=false
```

Then start:
```bash
docker-compose up
```

---

## Running Tests

```bash
# Install dev dependencies (run inside the backend directory or Docker container)
cd backend
pip install -r requirements-dev.txt

# Run all tests
pytest

# Run with verbose output
pytest -v

# Run a specific test file
pytest tests/test_auth.py -v

# Run with coverage
pytest --cov=src --cov-report=term-missing
```

The test suite uses `conftest.py` fixtures:
- `local_settings` — sets `LOCAL_MODE=true`, injects test env vars, clears the `get_settings` LRU cache.
- `prod_settings` — sets `LOCAL_MODE=false` for auth validation tests.
- `mock_log_analytics_client` — `AsyncMock` for `LogAnalyticsClient.query()`.
- `local_app_client` — `TestClient` with all Azure SDK constructors patched out.

Tests do not require any Azure credentials. The RSA key pair for JWT tests is generated fresh each test session by `rsa_private_key` and `rsa_public_key` fixtures in `conftest.py`.

---

## Common Issues

**`LOCAL_MODE=true` but getting 401**

The `LOCAL_MODE` flag is read by the backend from the `.env` file. If you changed the env file after the container started, restart the backend:
```bash
docker-compose restart backend
```

**MSAL login loop on the frontend**

If `VITE_AZURE_CLIENT_ID` is set but incorrect, MSAL will redirect repeatedly. Either:
- Set `VITE_AZURE_CLIENT_ID=local-dev-client` to force `LOCAL_MODE` on the frontend, or
- Verify the app registration redirect URI matches exactly: `http://localhost:5173/` (registered under the SPA platform, with the trailing slash)

**"Unable to fetch JWKS" on first request**

The backend fetches JWKS from `https://login.microsoftonline.com/{tenant_id}/discovery/v2.0/keys` on the first authenticated request. If `AZURE_TENANT_ID` is wrong, this will fail with a 401. Verify the tenant ID matches the one in your Entra ID admin portal.

**Sentinel API returns 403**

The service principal is missing the `Microsoft Sentinel Reader` role. Verify the role assignment:
```bash
az role assignment list --assignee <backend_app_client_id> --all -o table
```

**"Token issuer not recognised" in production**

Entra ID issues tokens with either `sts.windows.net` (v1) or `login.microsoftonline.com/.../v2.0` (v2) as the issuer. The backend tries both. If you see this error, check that `AZURE_TENANT_ID` is set correctly and matches the tenant that issued the token.

**docker-compose up fails with port 8000 or 5173 in use**

Stop any process using those ports:
```powershell
# Windows — find what's on port 8000
netstat -ano | findstr :8000
# Kill it
taskkill /PID <pid> /F
```

**Foundry model not found**

Verify the model deployment name matches `AZURE_FOUNDRY_MODEL`. In Azure AI Foundry, the deployment name is separate from the model name. The default in `.env.example` is `gpt-4o` — if your deployment is named differently (e.g., `gpt-4o-deployment`), update the env var.
