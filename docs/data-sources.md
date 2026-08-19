# Data Sources

This document covers the live data sources the agents query — Microsoft Graph API, Azure Log Analytics, Microsoft Sentinel, and Microsoft Defender XDR — plus the LOCAL_MODE fixture data that replaces all of them during local development. The v2 multi-signal correlation and AI-runtime detections add the Defender XDR source, several new Log Analytics tables, and a set of projected/preview tables that degrade gracefully when they are not GA in a workspace.

---

## Microsoft Graph API

**Client:** `backend/src/clients/graph_client.py`
**Tool functions:** `backend/src/tools/graph_tools.py`
**SDK:** `msgraph-sdk` >= 1.5.0, `msgraph-core` for `PageIterator`

### Authentication

`GraphClient` uses `ClientSecretCredential` from `azure-identity`:

```python
from azure.identity import ClientSecretCredential
from msgraph import GraphServiceClient

credential = ClientSecretCredential(
    tenant_id=settings.AZURE_TENANT_ID,
    client_id=settings.AZURE_CLIENT_ID,
    client_secret=settings.AZURE_CLIENT_SECRET.get_secret_value(),
)
self._graph = GraphServiceClient(
    credentials=credential,
    scopes=["https://graph.microsoft.com/.default"],
)
```

This requires a service principal (the backend app registration) with the following **application permissions** (not delegated — this runs without a signed-in user):

| Permission | Used By |
|---|---|
| `AuditLog.Read.All` | `get_signin_logs()`, `get_audit_logs()` |
| `IdentityRiskyUser.Read.All` | `get_risky_users()` |

These must be granted by an Entra ID administrator and consented at the tenant level.

### Endpoints and Pagination

**Sign-in logs**

```
GET /auditLogs/signIns
  ?$filter=createdDateTime ge {start} and createdDateTime le {end}
         [and userPrincipalName eq '{upn}']
  &$top=50
```

Results are paginated. `GraphClient.get_signin_logs()` uses `PageIterator` from `msgraph-core` to follow `@odata.nextLink` tokens automatically:

```python
page_iterator = PageIterator(
    response=result,
    request_adapter=self._graph.request_adapter,
    callback=_page_callback,
)
await page_iterator.iterate()
```

The `_page_callback` is called for each page; it appends items to a list and returns `True` to continue. OData metadata fields (`@odata.*` and internal `_*` keys) are stripped by `_strip_odata()` before returning.

**Risky users (Identity Protection)**

```
GET /identityProtection/riskyUsers
  ?$filter=riskLevel eq 'high'
  &$top=100
```

No pagination implemented (top=100 is sufficient for most tenants). Returns users with `riskLevel`, `riskState`, and `riskLastUpdatedDateTime`.

**Directory audit logs**

```
GET /auditLogs/directoryAudits
  ?$filter=activityDateTime ge {start} and activityDateTime le {end}
         [and category eq '{category}']
  &$top=50
```

`get_privilege_audit_logs()` calls this three times — for categories `"RoleManagement"`, `"ApplicationManagement"`, and `"Policy"` — and merges the results. Pagination is handled by `PageIterator` as above.

### Rate Limits

Microsoft Graph enforces throttling at the service level. The SDK handles `429 Too Many Requests` responses with automatic retry. For typical SOC workloads (investigations, not bulk exports) this is not a practical concern. If you need to export large volumes of sign-in logs, consider using the Log Analytics workspace instead of the Graph API directly.

### KQL Equivalents for Sign-in Logs

If sign-in diagnostic settings have been configured to route to a Log Analytics workspace, the same data is available via the `SigninLogs` table in KQL and can be queried through `safe_query_signin_logs()`. The Graph API and Log Analytics are alternative paths to the same underlying data; the Graph API is used when an exact time range and optional UPN filter are needed, while Log Analytics is used for more complex aggregations (detection patterns).

---

## Azure Log Analytics

**Client:** `backend/src/clients/log_analytics_client.py`
**Tool functions:** `backend/src/tools/log_analytics_tools.py`
**SDK:** `azure-monitor-query` >= 1.4.0, async variant

### Authentication

Uses `DefaultAzureCredential`, which will pick up:
- Service principal credentials (via `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_CLIENT_SECRET` env vars)
- Managed identity (when running on Azure Container Apps)
- Azure CLI login (during local dev, if not in LOCAL_MODE)

The service principal or managed identity needs the **Log Analytics Reader** role on the workspace (resource or resource group scope).

### Query Interface

`LogAnalyticsClient.query(kql, timespan)` is the single method:

```python
result = await self._client.query_workspace(
    workspace_id=self._workspace_id,
    query=kql,
    timespan=timespan,
)
if result.status == LogsQueryStatus.SUCCESS:
    table = result.tables[0]
    return [dict(zip(table.columns, row)) for row in table.rows]
raise RuntimeError(f"Log Analytics query failed: {result.partial_error}")
```

`LogsQueryStatus.PARTIAL` raises `RuntimeError`; the tool functions do not attempt partial result handling.

### KQL Injection Guard

`safe_query_signin_logs()` accepts a user-supplied WHERE clause fragment. The `_guard_kql()` function blocks three patterns:

```python
_BLOCKED_KQL_PATTERNS = ["union", "externaldata", "materialize"]
```

- `union` can join additional tables or external data sources.
- `externaldata` can read data from a URL.
- `materialize` can be used to cache cross-workspace data.

The guard checks for these substrings (case-insensitive) in the WHERE fragment. If matched, it raises `ValueError` before the query is constructed:

```python
def _guard_kql(fragment: str) -> None:
    lower = fragment.lower()
    for pattern in _BLOCKED_KQL_PATTERNS:
        if pattern in lower:
            raise ValueError(f"KQL fragment contains blocked operator: {pattern}")
```

Only the WHERE clause is accepted from the agent — the full query template is hardcoded in the tool function:

```kql
SigninLogs
| where TimeGenerated >= ago({hours_back}h)
| where {where_clause}
| project TimeGenerated, UserPrincipalName, IPAddress, Location, ResultType, ...
| order by TimeGenerated desc
| limit 100
```

The `project` operator limits which columns are returned, preventing the agent from reading columns not intended for it (such as authentication tokens or refresh tokens, if they were present).

**What the guard does not cover:** The guard does not protect against all KQL injection vectors. A sophisticated WHERE clause could use string concatenation to embed operators, or use table-valued functions not in the blocklist. For a higher-security deployment, the WHERE clause should be further restricted to known-safe patterns (e.g., only allow equality comparisons on `UserPrincipalName` and `IPAddress`).

### KQL Examples for Each Detection Scenario

**Impossible Travel**
```kql
SigninLogs
| where TimeGenerated >= ago(24h)
| where UserPrincipalName == "alice@contoso.com"
| project TimeGenerated, UserPrincipalName, IPAddress, Location
| order by TimeGenerated asc
```
Post-process the results to compare locations within the same 60-minute window.

**Brute Force**
```kql
SigninLogs
| where TimeGenerated >= ago(24h)
| where ResultType != 0
| summarize FailureCount=count() by UserPrincipalName, bin(TimeGenerated, 1h)
| where FailureCount > 10
| order by FailureCount desc
```

**Password Spray**
```kql
SigninLogs
| where TimeGenerated >= ago(24h)
| where ResultType != 0
| summarize DistinctUsers=dcount(UserPrincipalName), Failures=count() by IPAddress, bin(TimeGenerated, 1h)
| where DistinctUsers > 5
| order by DistinctUsers desc
```

**MFA Fatigue (used by `query_mfa_events()`)**
```kql
SigninLogs
| where TimeGenerated >= ago(24h)
| where AuthenticationRequirement == "singleFactorAuthentication"
  or (AuthenticationRequirement == "multiFactorAuthentication"
      and AuthenticationDetails has "MFA denied")
| summarize AttemptCount=count(), Users=make_set(UserPrincipalName, 20)
    by bin(TimeGenerated, 1h), IPAddress
| where AttemptCount > 3
| order by AttemptCount desc
```

**Security Alerts**
```kql
SecurityAlert
| where TimeGenerated >= ago(24h)
| where AlertSeverity == "High"
| project TimeGenerated, AlertName, AlertSeverity, Description, Entities, RemediationSteps
| order by TimeGenerated desc
| limit 50
```

### AI-Runtime, Correlation & Hunt Detection Tables

The v2/v3 detections query additional Log Analytics tables beyond `SigninLogs` and
`SecurityAlert`. These are GA tables produced by Azure AI / API Management /
Application Insights diagnostic settings, threat-intel ingestion, and Entra ID
diagnostic routing.

| Table | Source | Key Columns | Used By |
|---|---|---|---|
| `AppGenAIContent` | App Insights GenAI telemetry | `UserId`, `AgentName`, `ServiceName`, `DeploymentName`, `PromptHash`, `PromptText`, `ContentSafetyFlag`, `ContentSafetySeverity`, `ClientIP`, `SessionId` | AITD-001, AITD-002, AITD-005, AITD-007, AITD-008, AITD-014 |
| `AzureDiagnostics` | Cognitive Services / Azure OpenAI resource logs | `httpStatusCode_d`, `resultCode_s`, `statusReason`, `properties_s`, `CallerIPAddress`, `identity_claim_upn_s`, `Resource`, `ResourceProvider` | AITD-002, AITD-003, AITD-004, AITD-007, AITD-009, AITD-011, AITD-013 |
| `ApiManagementGatewayLogs` | API Management gateway | `ApiId`, `OperationId`, `CallerIpAddress`, `ResponseCode`, `BackendResponseCode`, `Url` | AITD-003 |
| `AppTraces` | Application Insights traces | `Message`, `SeverityLevel`, `AppRoleName`, `UserId`, `SessionId`, `PromptHash`, `ClientIP` | AITD-008, AITD-009 |
| `ThreatIntelIndicators` | Threat-intel ingestion (e.g. Defender TI) | `ObservableType`, `ObservableValue`, `ConfidenceScore`, `ThreatType`, `IsActive`, `SourceSystem`, `ValidUntil` | AITD-009 (and the ThreatIntelAgent reader) |
| `AuditLogs` | Entra ID audit log diagnostic routing | `TimeGenerated`, `OperationName`, `Category`, `InitiatedBy_User_UserPrincipalName`, `TargetResources`, `ResourceGroup`, `ResourceType` | AITD-010, AITD-011, AITD-015, AITD-016, AITD-017 |

All detection KQL is hardcoded single-table templates: each rule queries one table
per signal arm with a fixed `project` + `limit`, and correlation happens in Python.
See [detections.md](detections.md) for the per-rule signal map and
[security.md](security.md) for the KQL guard model.

> `AuditLogs` requires Entra ID diagnostic settings to route audit events to your
> Log Analytics workspace (see Workspace Setup below). The HuntAgent rules that
> query `AuditLogs` will return empty results if this routing is not configured.

### Projected / Preview Tables (not GA)

> **Callout:** Three tables are projected/preview signal sources that are **not yet
> GA**. They are gated behind `AI_RUNTIME_PREVIEW_TABLES_ENABLED` and probed at
> query time via `LogAnalyticsClient.table_exists()`. When disabled or absent,
> the rule tool skips that signal arm, marks the finding degraded, caps confidence
> at Medium, and surfaces a caveat — the detection still fires on its GA signals.

| Table | Carries | Used By |
|---|---|---|
| `ASimAgentEventLogs` | Normalised agent runtime events (`EventType`, `EventErrorDetails`, `SrcAgentName`, `ActorUsername`, `SrcIpAddr`, `ModelName`) | AITD-001, AITD-002, AITD-007 |
| `AADAgentRiskEvents` | Entra agent risk events (`AgentDisplayName`, `RiskLevel`, `RiskEvidence`) | AITD-006 |
| `AADRiskyAgents` | Risky-agent summaries (`AgentDisplayName`, `RiskLevel`, `RiskState`, `RiskDetail`) | reserved / fixture-backed |

### Workspace Setup

Entra ID sign-in logs must be routed to your Log Analytics workspace. In the Azure portal:
1. Navigate to Entra ID > Monitoring > Diagnostic settings.
2. Add a diagnostic setting.
3. Check: `SignInLogs`, `AuditLogs`, `RiskyUsers`, `UserRiskEvents`.
4. Set destination to your Log Analytics workspace.

Allow up to 15 minutes for logs to appear after enabling the setting. Retention is configurable (default 30 days in Log Analytics; hot tier).

---

## Microsoft Sentinel

**Client:** `backend/src/clients/sentinel_client.py`
**Tool functions:** `backend/src/tools/sentinel_tools.py`
**HTTP client:** `httpx.AsyncClient` (no async Sentinel management SDK)

### Why httpx Instead of the Management SDK

The `azure-mgmt-securityinsight` SDK (version >= 2.0.0) provides a synchronous client only. The async variant does not exist in the GA release. Rather than wrapping every SDK call with `asyncio.to_thread`, `SentinelClient` calls the ARM REST API directly using `httpx.AsyncClient`. This is the same API the SDK calls; the only difference is that we manage HTTP details ourselves.

### Authentication

`DefaultAzureCredential` acquires an ARM-scoped bearer token:

```python
token = await asyncio.to_thread(
    self._credential.get_token,
    "https://management.azure.com/.default",
)
```

The `get_token()` call is synchronous, so it is wrapped in `asyncio.to_thread`. The token is fetched per-request (the credential handles caching and refresh internally).

The service principal or managed identity needs the **Microsoft Sentinel Reader** role on the Sentinel workspace resource.

### Base URL and API Version

```
https://management.azure.com/subscriptions/{subscription_id}
  /resourceGroups/{resource_group}
  /providers/Microsoft.OperationalInsights/workspaces/{workspace_name}
  /providers/Microsoft.SecurityInsights
```

API version: `2023-02-01` (hardcoded in `sentinel_client.py` as `_API_VERSION`).

### Endpoints Used

**List incidents**
```
GET {base_url}/incidents
  ?api-version=2023-02-01
  &$top=50
  [&$filter=properties/severity eq '{severity}']
```

Returns `{ "value": [...] }`. Each incident has `id`, `name`, and `properties` (title, severity, status, description, createdTimeUtc).

**Get single incident**
```
GET {base_url}/incidents/{incident_id}
  ?api-version=2023-02-01
```

**List threat intelligence indicators**
```
GET {base_url}/threatIntelligence/main/indicators
  ?api-version=2023-02-01
  &$filter=contains(properties/displayName,'{keyword}')
```

Returns `{ "value": [...] }`. Each indicator has `id`, `properties` (displayName, indicatorType, value, confidence, threatTypes).

### Sentinel Workspace Requirements

Microsoft Sentinel must be enabled on the Log Analytics workspace:
1. In the Azure portal, navigate to the workspace.
2. Enable Microsoft Sentinel (this installs the Sentinel solution on the workspace).
3. Configure data connectors: at minimum, **Entra ID** (sign-in logs, audit logs) and **Microsoft Defender for Cloud** (security alerts).
4. Threat intelligence requires a TI platform connector or manual indicator upload.

---

## Microsoft Defender XDR

**Client:** `backend/src/clients/defender_client.py`
**Tool functions:** consumed by `backend/src/tools/ai_runtime_tools.py` and `backend/src/tools/correlation_tools.py`
**HTTP client:** `httpx.AsyncClient` (no async surface for the M365 Defender Advanced Hunting API)

### Why httpx Instead of the Management SDK

Like `SentinelClient`, the Defender XDR Advanced Hunting API has no async management
SDK surface, so `DefenderClient` calls the REST endpoint directly via
`httpx.AsyncClient`. A bearer token is acquired via `ClientSecretCredential` (when
explicit Defender credentials are set) or `DefaultAzureCredential`, wrapped in
`asyncio.to_thread` because the credential `get_token()` call is synchronous.

### Authentication

The token scope is the Defender / M365 security API:

```python
_TOKEN_SCOPE = "https://api.security.microsoft.com/.default"
```

Credentials fall back to the shared `AZURE_*` app registration when the
Defender-specific fields are blank:

- `AZURE_DEFENDER_TENANT_ID` -> falls back to `AZURE_TENANT_ID`
- `AZURE_DEFENDER_CLIENT_ID` -> falls back to `AZURE_CLIENT_ID`
- `AZURE_DEFENDER_CLIENT_SECRET` -> falls back to `AZURE_CLIENT_SECRET`
- `AZURE_DEFENDER_API_BASE` -> defaults to `https://api.security.microsoft.com`

The app registration (or managed identity) needs the **`ThreatHunting.Read.All`**
application permission to run Advanced Hunting queries and read `AlertEvidence`.

### Endpoints and Methods

| Method | What It Does | Underlying API |
|---|---|---|
| `run_hunting_query(kql)` | Runs an Advanced Hunting KQL query | `POST {api_base}/api/advancedhunting/run` |
| `list_ai_security_alerts(category?)` | Returns Defender-for-AI alerts (optionally by category, e.g. `PromptInjection`, `MaliciousModel`) | `AlertInfo` via Advanced Hunting |
| `get_alert_evidence(alert_id)` | Returns `AlertEvidence` rows (file hashes, IPs, accounts) for an alert | `AlertEvidence` via Advanced Hunting |
| `list_threat_intel_indicators(value?)` | Returns active threat-intel indicators | `ThreatIntelIndicators` via Advanced Hunting |

`get_alert_evidence()` validates `alert_id` against `^[A-Za-z0-9\-]+$` before
interpolation. AITD-001/006/008/009 depend on these methods; see
[detections.md](detections.md).

---

## LOCAL_MODE Fixture Data

When `LOCAL_MODE=true`, every client method returns static fixture data instead of contacting Azure. This enables frontend development, integration testing, and demos without any Azure credentials.

### What Each Client Returns

**`GraphClient` (`src/clients/graph_client.py`)**

- `get_signin_logs()`: 3 sign-in events — alice from Lagos (success, SFA), alice from New York (success, MFA), bob from London (failure, error 50126). These are designed to trigger the Impossible Travel and Brute Force detectors.
- `get_risky_users()`: alice and carol flagged as `riskLevel: "high"`, `riskState: "atRisk"`.
- `get_audit_logs()`: 1 event — `admin@contoso.com` added someone to the Global Administrator role.

**`LogAnalyticsClient` (`src/clients/log_analytics_client.py`)**

In `LOCAL_MODE`, queries are now **table-aware**. `_detect_table()` reads the
leading table token of the KQL (all detection templates start with
`TableName\n| where ...`) and selects a matching fixture set from the
`_FIXTURES_BY_TABLE` map. Unknown tables fall back to the original generic
`_FIXTURE_ROWS` to preserve prior behaviour.

The fixtures encode one coherent attack story so the correlation detections fire:

- victim user `carol@contoso.com`; AI identity `secops-genai-agent`
- legit deployments `gpt-4o-prod` / `gpt-4o-mini-prod`; malicious `llama-uploaded-v2`
- APIM API `genai-gateway`
- attacker IP `203.0.113.42` (threat-intel confirmed, confidence 85)
- anomalous new IP `45.155.205.233` (no TI hit)
- a shared injection prompt hash and a malicious model file hash
- clustered on 2026-06-30 ~13:00–13:11Z so "last hour" and "last 24h" both surface it

`_FIXTURES_BY_TABLE` covers `SigninLogs`, `SecurityAlert`, `AppGenAIContent`,
`AzureDiagnostics`, `ApiManagementGatewayLogs`, `AppTraces`, `ThreatIntelIndicators`,
and the three preview tables. `table_exists()` returns `True` for any fixture-backed
table (preview tables only when the preview flag is enabled).

**Projected / preview tables and `AI_RUNTIME_PREVIEW_TABLES_ENABLED`**

The preview tables `ASimAgentEventLogs`, `AADAgentRiskEvents`, and `AADRiskyAgents`
are gated by the `AI_RUNTIME_PREVIEW_TABLES_ENABLED` setting (default `True`). When
the flag is `False`, `query()` returns `[]` for those tables and `table_exists()`
returns `False`, so the rule tools exercise the graceful-degradation path (skip arm,
mark degraded, cap confidence at Medium, surface a caveat). Set the flag to `False`
to simulate a workspace where the preview tables are not yet GA.

**`DefenderClient` (`src/clients/defender_client.py`)**

Returns fixtures matching the same attack story:

- AI security alerts: `PromptInjection` (entity `secops-genai-agent`) and
  `MaliciousModel` (entity `llama-uploaded-v2`), both from source IP `203.0.113.42`,
  account `carol@contoso.com`
- AlertEvidence: an IP/user evidence pair for the injection alert and a File
  evidence row (model file SHA-256) for the malicious-model alert
- Threat-intel indicators: IP `203.0.113.42` (confidence 85) and the malicious
  model file hash (confidence 90), both `IsActive`

`run_hunting_query()` sniffs the KQL for `alertevidence` to choose between the alert
and evidence fixture sets.

**`SentinelClient` (`src/clients/sentinel_client.py`)**

- Incidents: 3 fixtures matching the sign-in patterns (Impossible Travel, Brute Force, MFA Fatigue)
- Threat indicators: 1 fixture — IP `203.0.113.42` flagged as known malicious with confidence 85

**SSE Stream (`src/streaming/sse_router.py` + `src/streaming/fixtures.py`)**

In `LOCAL_MODE`, the SSE scenario is **keyword-selectable**.
`select_fixture_scenario(user_message)` in `fixtures.py` picks one of four
pre-scripted multi-agent investigations from keywords in the request, falling back
to the full multi-signal correlation scenario:

| Keyword(s) in request | Scenario | Fires |
|---|---|---|
| `injection`, `jailbreak` | Prompt-injection campaign | AITD-001, AITD-005 |
| `cost`, `rate`, `abuse` | AI cost / rate-limit abuse | AITD-003 |
| `compromis`, `account` | Compromised account | AITD-007, AITD-009 |
| (anything else) | Full multi-signal correlation | AITD-001..009 |

Each scenario streams agent transfers (Triage → AIRuntime → Correlation →
ThreatIntel → Remediation → Quality), tool calls/results, and a final `done` event
carrying a full Markdown report. Every scenario tells the same coherent attack story
used by the client fixtures, so the trace and the report are internally consistent.

### Extending Fixture Data

To add a new fixture scenario:

1. Add fixture records to the appropriate `_FIXTURE_*` list in the relevant client file. For table-aware Log Analytics fixtures, add the list to `_FIXTURES_BY_TABLE` keyed by table name (in `log_analytics_client.py`).
2. If testing a new SSE event sequence, add a scenario builder in `src/streaming/fixtures.py` and wire its keyword(s) into `select_fixture_scenario()`.
3. Run `docker-compose up` — changes to the mounted `backend/src` volume are picked up automatically by Uvicorn's `--reload`.

---

## Adding a New Data Source

Follow the pattern used by the three existing clients:

1. **Create a client class** in `backend/src/clients/{service}_client.py`:
   - Accept `Settings` in `__init__`
   - Check `settings.LOCAL_MODE` and return fixture data when true
   - Implement async public methods that return `list[dict]`

2. **Add required settings** to `src/config.py`:
   ```python
   MY_SERVICE_ENDPOINT: str = ""
   MY_SERVICE_API_KEY: SecretStr = SecretStr("")
   ```

3. **Add to `.env.example`** with placeholder values.

4. **Create tool functions** in `backend/src/tools/{service}_tools.py`:
   - Use a module-level `_client` variable injected by an `init_{service}_tools(client)` function
   - Return Markdown-formatted strings
   - Apply input guards where user-supplied values are interpolated into queries

5. **Wire at startup** in `src/main.py`:
   ```python
   my_client = MyServiceClient(settings)
   # in lifespan():
   init_my_service_tools(my_client)
   ```

6. **Register with an agent** in `registry.py` by adding the tool functions to the appropriate `_tools` list.
