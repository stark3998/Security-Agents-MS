# Security Considerations

This document describes the security architecture of the SecOps Fleet, the controls in place, their rationale, and what is not yet covered.

---

## Authentication Architecture

The system uses two separate Entra ID app registrations.

```
Browser (MSAL SPA)                    Backend API (FastAPI)
  |                                         |
  | acquireTokenSilent(scopes)              |
  |   scopes = ["api://{backend_id}/access_as_user"]
  v                                         |
Entra ID token endpoint                     |
  |                                         |
  | returns JWT (RS256)                     |
  |                                         |
  | fetch POST /api/chat                    |
  |   Authorization: Bearer {jwt}           |
  +---------------------------------------->|
                                            | validate_token(jwt, settings)
                                            | -> JWKS fetch (24h cache)
                                            | -> kid lookup
                                            | -> RSA public key
                                            | -> jwt.decode(RS256)
                                            | -> issuer check (v1 or v2)
                                            | -> audience check (ENTRA_AUDIENCE)
                                            | -> returns UserContext
```

**Why two registrations?**

A single registration would require the frontend to authenticate as the backend, conflating user identity with service identity. Two registrations enforce separation:

- The **frontend SPA registration** represents the user's browser session. Tokens issued to it identify the user (`upn`, `oid`, `tid`). It has no application permissions and cannot call Microsoft Graph directly.
- The **backend API registration** represents the application service. The service principal has application permissions (`AuditLog.Read.All`, `IdentityRiskyUser.Read.All`) and RBAC roles (Log Analytics Reader, Sentinel Reader). These permissions are exercised without a signed-in user context.

This means a compromised frontend cannot escalate to API-level permissions. The frontend can only request tokens for the `access_as_user` scope, which is only useful for calling the backend's own API.

---

## JWT Validation in Depth

All validation is in `src/auth/jwt_validator.py`.

### JWKS Cache and Key Rotation

The JWKS endpoint is called at most once every 24 hours, using a module-level cache:

```python
_jwks_cache: dict = {}  # {"keys": list[dict], "fetched_at": datetime}
_CACHE_TTL = timedelta(hours=24)
```

On a cache hit within TTL, no network call is made. This limits JWKS fetch latency to the first request after startup or after a 24-hour interval.

Key rotation is handled by treating a kid-miss as a cache invalidation signal. If the `kid` in the token header does not match any cached key, the cache is cleared and the JWKS is re-fetched exactly once. This covers Microsoft's rotation schedule (Entra ID rotates signing keys approximately every 6 weeks with advance notice).

```python
matching = [k for k in keys if k.get("kid") == kid]
if not matching:
    _jwks_cache.clear()
    keys = await _fetch_jwks(tenant_id)
    matching = [k for k in keys if k.get("kid") == kid]
if not matching:
    raise HTTPException(status_code=401, detail="No matching signing key found")
```

### RSA Public Key Construction

JWK public keys are not transmitted as PEM files; they are base64url-encoded modulus (`n`) and exponent (`e`) values. `_jwk_to_public_key()` constructs an RSA public key object directly:

```python
n = int.from_bytes(base64.urlsafe_b64decode(_pad_base64(jwk["n"])), "big")
e = int.from_bytes(base64.urlsafe_b64decode(_pad_base64(jwk["e"])), "big")
return RSAPublicNumbers(e=e, n=n).public_key()
```

This avoids PEM serialisation round-trips and directly constructs the key object that `PyJWT` expects.

### Dual-Issuer Validation

Two issuers are tried in sequence:

```python
v1_issuer = f"https://sts.windows.net/{tenant_id}/"
v2_issuer = f"https://login.microsoftonline.com/{tenant_id}/v2.0"
```

If `InvalidIssuerError` is raised for the first attempt, the second is tried. Any other `PyJWTError` (expired token, invalid audience, signature verification failure) raises `HTTP 401` immediately — there is no retry for non-issuer errors.

This is necessary because MSAL v3+ defaults to the v2 endpoint, but tokens requested for an API registered as v1 (`accessTokenAcceptedVersion: null` in the manifest) will be issued as v1 tokens with the `sts.windows.net` issuer.

### Claims Extraction

After successful decode, `upn` is extracted with a fallback chain:

```python
upn = payload.get("upn") or payload.get("preferred_username") or payload.get("email") or ""
```

`oid` (object ID) is required and raises `HTTP 401` if absent. The `oid` is a stable, immutable identifier for the user in Entra ID; it is the correct field to use as a user identifier, not `upn` (which can be changed).

---

## KQL Injection Prevention

`safe_query_signin_logs()` in `src/tools/log_analytics_tools.py` is the only tool that accepts a user-controlled WHERE clause. The injection guard:

```python
_BLOCKED_KQL_PATTERNS = ["union", "externaldata", "materialize"]

def _guard_kql(fragment: str) -> None:
    lower = fragment.lower()
    for pattern in _BLOCKED_KQL_PATTERNS:
        if pattern in lower:
            raise ValueError(f"KQL fragment contains blocked operator: {pattern}")
```

**What it blocks:**
- `union` — joins multiple tables; could query tables the agent has no business accessing.
- `externaldata` — reads data from an external HTTP endpoint; could exfiltrate data or load a malicious dataset.
- `materialize` — a performance operator that can also be used in cross-workspace join patterns.

**What it does not block:**
- Nested string expressions that evaluate to blocked operators.
- KQL functions not in the blocklist that might have similar capabilities.
- Very long WHERE clauses designed to confuse the parser.

For a higher-assurance deployment, the WHERE clause should be replaced with a structured parameter API (individual fields for `user_upn`, `ip_address`, `time_range`) rather than accepting a raw KQL fragment. The current implementation is appropriate for an internal tool where the LLM generates the WHERE clause and human review is part of the workflow.

The full KQL query template is hardcoded in the tool function. The `project` operator limits the columns returned, and `limit 100` prevents resource exhaustion.

### Correlation Guard Model (v2 detection tools)

The v2 detection tools (`ai_runtime_tools.py`, `correlation_tools.py`) take a
stricter approach than `safe_query_signin_logs`: they **never accept a raw KQL
fragment**. Their guard model has four parts.

**1. Hardcoded single-table templates.** Every detection KQL is a fixed
single-table template authored in code (`AppGenAIContent | where … | project … |
limit …`, `AzureDiagnostics | where … | project …`, etc.). The agent cannot
supply table names, operators, or column lists — only the narrow parameters below.

**2. Narrow parameters, allow-list sanitised.** The only agent-controlled values
are `user` (UPN), `ip`, `sha256`, `status`, `keyword`, and `hours_back`. String
values are validated by `_sanitize_literal(value, kind)` in `formatting.py` before
interpolation. It rejects any value containing a forbidden character
(`' " ; | \ newline carriage-return backtick`) and enforces a per-kind allow-list:

```python
_LITERAL_PATTERNS = {
    "upn":     r"^[A-Za-z0-9._%+\-@]+$",
    "sha256":  r"^[A-Fa-f0-9]{64}$",
    "status":  r"^\d{3}$",
    "generic": r"^[A-Za-z0-9._\-:/@ ]{1,128}$",
}
```

The `ip` kind is validated with `ipaddress.ip_address()`. A failed allow-list
raises `ValueError` (matching the `_guard_kql` raise style), so a malformed value
never reaches the query string. Numeric `status` values are additionally cast via
`int()` before interpolation.

**3. Window caps.** Every tool clamps the lookback with
`_clamp_hours(hours_back) = max(1, min(hours_back, 168))`, so a caller cannot
request an unbounded or excessive time range (168h = 7d). The TI reader caps days
at 30.

**4. `project` + `limit` discipline.** Each template ends with an explicit
`project` (whitelisting the returned columns) and a `limit` (200 for detection
arms, 100 for single-signal readers), preventing column over-exposure and resource
exhaustion.

**`join` / `leftanti` vs. blocked operators.** Because the detection tools build
their own templates, they may use `join` and `leftanti` where the *author* writes
them — these are not exposed to agent input. The dangerous cross-source operators
`union`, `externaldata`, and `materialize` remain blocked by `_guard_kql` on the
one tool that still accepts an agent WHERE fragment (`safe_query_signin_logs`). In
short: author-controlled `join`/`leftanti` is allowed; agent-controlled
`union`/`externaldata`/`materialize` is not.

---

## AI-Runtime Threat Model

The v2 detections defend the generative-AI runtime itself (Azure OpenAI / Foundry
agents / Copilot Studio). Each rule maps a concrete threat to recognised industry
controls — MITRE ATLAS, OWASP LLM Top 10, and NIST AI RMF — so findings are
defensible and traceable. The full catalog is in [detections.md](detections.md);
the threat-to-control mapping is summarised here.

| Threat | MITRE ATLAS | OWASP LLM | NIST AI RMF | Rule ID |
|---|---|---|---|---|
| Prompt injection / jailbreak | AML.T0051, AML.T0054 | LLM01 | MEASURE 2.6, MANAGE 4.1 | AITD-001 |
| Content-safety filter abuse / data leakage | — | LLM01, LLM02 | MEASURE 2.7 | AITD-002 |
| AI cost / rate-limit abuse (wallet attack) | AML.T0034 | — | MANAGE 2.1 | AITD-003 |
| Anomalous source IP for AI user | AML.T0024 | — | MEASURE 2.7 | AITD-004 |
| Coordinated prompt attack | AML.T0051 | LLM01 | MEASURE 2.6 | AITD-005 |
| Malicious / unsanctioned AI model | AML.T0020, AML.T0010 | LLM05 | MAP 1.1, MANAGE 4.1 | AITD-006 |
| Compromised account (AI + identity) | — | LLM06 | MANAGE 4.1 | AITD-007 |
| App telemetry × Defender confirmation | (from alert) | — | MEASURE 2.6, MANAGE 4.1 | AITD-008 |
| Threat-intel IP contacting AI endpoint | AML.T0024 | — | MEASURE 2.7, MANAGE 2.1 | AITD-009 |

Canonical references: MITRE ATLAS (<https://atlas.mitre.org>), OWASP LLM Top 10
(<https://genai.owasp.org/llm-top-10/>), NIST AI RMF
(<https://www.nist.gov/itl/ai-risk-management-framework>).

These tags originate in the rule tools and flow unmodified through the
AIRuntimeAgent, CorrelationAgent, and Orchestrator prompts (all three enforce
"preserve technique IDs verbatim"). Findings sourced partly from projected/preview
tables are marked `degraded` with confidence capped at Medium, so an analyst can
tell a fully-corroborated detection from a partially-corroborated one.

---

## Read-Only Enforcement

The RemediationAgent has no tools registered, as verified in `registry.py`:

```python
remediation_tools: list = []  # read-only advisor — no tools needed
```

The prompt also explicitly prohibits write operations:

```
CRITICAL CONSTRAINT: You do NOT execute any API calls that write, modify, or delete data.
You do NOT disable accounts, revoke tokens, modify policies, or take any active remediation action.
```

Every recommendation is appended with `"— REQUIRES HUMAN APPROVAL"`.

No tool function in `src/tools/` calls any Microsoft Graph write endpoint (such as `PATCH /users/{id}`, `POST /identity/conditionalAccess/policies`, or `DELETE /directory/deletedItems`). The Graph client is read-only by construction: it only calls `GET` endpoints. The Sentinel client is similarly read-only: only `GET` requests are made via `SentinelClient._get()`.

---

## Secrets Management

**Local development:** All secrets are stored in `.env`, which is listed in `.gitignore` and never committed. The `.env.example` file contains only placeholder values.

**Production:** The `.env` file is not used in production. All secrets are stored in Azure Key Vault and referenced via `DefaultAzureCredential` + managed identity. The Container App's managed identity is assigned `Key Vault Secrets User` role on the vault. Secrets are injected as environment variables from Key Vault references in the Container App configuration.

The `AZURE_CLIENT_SECRET` field in `Settings` is typed as `pydantic.SecretStr`:

```python
AZURE_CLIENT_SECRET: SecretStr = SecretStr("")
```

`SecretStr` prevents the secret value from appearing in logs, tracebacks, or `Settings.__repr__()` output. The actual value is accessed only through `.get_secret_value()`, as called in `GraphClient.__init__()`.

---

## CORS Policy

CORS middleware is only applied in `LOCAL_MODE`:

```python
if settings.LOCAL_MODE:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173"],
        allow_methods=["*"],
        allow_headers=["*"],
    )
```

In production, the CORS origin whitelist should be enforced at the Azure API Management or Application Gateway layer, not in the application. Configuring CORS in FastAPI in production would require either hard-coding production origins in the application code (a deployment concern that belongs in infrastructure) or using a wildcard (`*`), which is not appropriate for an authenticated API.

The `LOCAL_MODE` CORS policy is restricted to `http://localhost:5173` — only the Vite dev server origin. It does not use a wildcard.

---

## Principle of Least Privilege

| Service | Identity | Role / Permission | Scope |
|---|---|---|---|
| Microsoft Graph | Service principal | `AuditLog.Read.All` (application) | Tenant-wide (required by Graph) |
| Microsoft Graph | Service principal | `IdentityRiskyUser.Read.All` (application) | Tenant-wide (required by Graph) |
| Log Analytics | Service principal or managed identity | Log Analytics Reader | Workspace resource |
| Microsoft Sentinel | Service principal or managed identity | Microsoft Sentinel Reader | Workspace resource |
| Azure AI Foundry | Service principal or managed identity | Azure AI Developer | Foundry project resource |
| Key Vault (prod) | Managed identity | Key Vault Secrets User | Vault resource |

No write permissions are granted at any level. The Log Analytics and Sentinel roles scope to the specific workspace, not the resource group or subscription.

`AuditLog.Read.All` and `IdentityRiskyUser.Read.All` are Graph application permissions that cannot be scoped below tenant level — this is a Microsoft Graph limitation, not a design choice. These permissions require admin consent and are reviewed as part of the app registration approval process.

---

## What Is Not Yet Covered

**Active remediation approval flow**

The RemediationAgent produces recommendations but there is no mechanism to approve and execute them. A future phase should implement a human-in-the-loop approval workflow: recommendations are stored, a human approves specific items via the UI, and approved actions are executed by a new ExecutionAgent with scoped write permissions (e.g., `User.RevokeSessions.All`, `Policy.ReadWrite.ConditionalAccess`).

**Audit logging of agent actions**

Agent tool calls (which APIs were queried, what data was returned, which user triggered the investigation) are not currently written to a persistent audit log. In a production deployment, structured audit events should be emitted to Azure Monitor or a dedicated audit table in Log Analytics to satisfy compliance requirements.

**Data residency**

Investigation data (sign-in logs, user identities, alert descriptions) flows
through the `FoundryChatClient` to the model as message content. Agents are
created client-side (no server-managed Foundry threads / thread storage), so the
relevant residency surface is the Foundry project's model deployment region. For
tenants with data residency requirements, verify the Foundry project and its
model deployment are in the permitted Azure region. If durable history or
checkpointing is later enabled (e.g. `CosmosHistoryProvider` /
`CosmosCheckpointStorage`), ensure that store is regioned and replicated per
policy.

**Prompt injection via sign-in data**

Sign-in log data retrieved from Graph and Log Analytics is passed as text to the
agents. A malicious user could attempt to inject instructions into a sign-in log
field (e.g. a crafted `userPrincipalName` or `ipAddress`). The Orchestrator runs
a `SecurityGuardMiddleware` that short-circuits runs whose inbound messages match
prompt-injection patterns (see
[agent-framework/05-middleware-and-approval.md](agent-framework/05-middleware-and-approval.md)),
but tool **output** is not yet sanitised before reaching the model. A future
mitigation would wrap tool outputs in a delimited format the model treats as
data, not instructions.

**Token revocation awareness**

The JWKS cache TTL is 24 hours, but the JWT `exp` claim is validated by `PyJWT` on every request. A revoked token will still be accepted until its `exp` passes. There is no integration with Entra ID's token revocation mechanism (Continuous Access Evaluation). For high-security environments, CAE support should be added.

---

## Security Roadmap

| Priority | Item | Notes |
|---|---|---|
| High | Human approval workflow for remediation execution | Approval-gated tools (`@tool(approval_mode="always_require")`) exist behind `ENABLE_APPROVAL_REMEDIATION`; needs an execution path + approval UI |
| High | Audit log of all agent tool calls to Log Analytics | `AuditLoggingMiddleware` logs run start/end; extend to structured events (user, investigation ID, tool, timestamp) shipped to Log Analytics |
| Medium | Structured tool output format (prompt injection mitigation) | Wrap all tool outputs in `<data>...</data>` delimiters |
| Medium | Continuous Access Evaluation (CAE) token support | Requires claims challenge handling in the frontend |
| Medium | Key Vault integration for local dev secrets | Replace `.env` file with Key Vault + `DefaultAzureCredential` even locally |
| Low | Data residency configuration guide | Region selection, storage account geo-replication settings |
| Low | Tighten KQL injection guard | Structured parameter API instead of raw WHERE clause fragment |
