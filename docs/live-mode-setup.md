# Live-Mode Setup — Permissions, Configuration & Learnings

This document records the Azure configuration, identities, RBAC, and app-registration
permissions used to run the SecOps fleet against **real data** (`LOCAL_MODE=false`),
plus the code fixes and operational learnings discovered during setup.

> Secrets are never stored here. `AZURE_CLIENT_SECRET` lives only in the gitignored
> root `.env` (or Key Vault in deployed environments).

---

## 1. Identities

| Thing | Value |
|---|---|
| Tenant (Cloudseclab) | `c8a8cdf0-9270-446b-9930-3d017bf24220` |
| Backend app registration | **DMig-Auth** — appId `735e12ea-c482-4ccd-af90-8e36ecce1e9a` |
| Backend SP object id | `d68f11c9-ee71-4891-afba-32db68c4dba7` |
| Subscription (all resources) | `c49edb83-3b90-4a88-9fed-6b622851c4a6` (US Consulting CSDO AdvisoryCyberLab) |

The backend authenticates as the **service principal** (DMig-Auth). Graph and Defender
data use *application* permissions, which only work with the SP client secret — not a
delegated user login.

---

## 2. Resources (mapped into `.env`)

| Setting | Resource | Resource group | Value |
|---|---|---|---|
| `AZURE_FOUNDRY_PROJECT_ENDPOINT` | `codex-jay-resource` (AI Foundry) | `DMig_group` | `https://codex-jay-resource.services.ai.azure.com/api/projects/codex-jay` |
| `AZURE_FOUNDRY_MODEL` | Model deployment | — | `gpt-5.5` |
| `AZURE_LOG_ANALYTICS_WORKSPACE_ID` | `NFCU-LogAnalytics1` | `NFCU-AI` | `79f4d954-d1de-4def-a201-e5a50081832e` |
| `AZURE_SENTINEL_*` | Sentinel on `NFCU-LogAnalytics1` | `NFCU-AI` | sub `c49edb83…` |
| `AZURE_COSMOS_ENDPOINT` | `dmigdatabase` | `DMig_group` | `https://dmigdatabase.documents.azure.com:443/` |
| `AZURE_KEY_VAULT_URI` | `kv-entraperm-prod` | `rg-dmig` | `https://kv-entraperm-prod.vault.azure.net/` |

> `COSMOS_KEY` in `.env` is **unused** — the code authenticates to Cosmos with
> `DefaultAzureCredential`, never a key. Safe to delete.

---

## 3. RBAC granted to the SP (`d68f11c9…`)

All in subscription `c49edb83…`.

```bash
SP=d68f11c9-ee71-4891-afba-32db68c4dba7
WS=/subscriptions/c49edb83-3b90-4a88-9fed-6b622851c4a6/resourceGroups/NFCU-AI/providers/Microsoft.OperationalInsights/workspaces/NFCU-LogAnalytics1

# Log Analytics + Sentinel (management-plane)
az role assignment create --assignee-object-id $SP --assignee-principal-type ServicePrincipal \
  --role "Log Analytics Reader" --scope $WS
az role assignment create --assignee-object-id $SP --assignee-principal-type ServicePrincipal \
  --role "Microsoft Sentinel Reader" --scope $WS

# Key Vault
az role assignment create --assignee-object-id $SP --assignee-principal-type ServicePrincipal \
  --role "Key Vault Secrets User" \
  --scope /subscriptions/c49edb83-3b90-4a88-9fed-6b622851c4a6/resourceGroups/rg-dmig/providers/Microsoft.KeyVault/vaults/kv-entraperm-prod

# Foundry — BOTH roles needed (Developer to build, Cognitive Services User for inference)
az role assignment create --assignee-object-id $SP --assignee-principal-type ServicePrincipal \
  --role "Azure AI Developer" \
  --scope /subscriptions/c49edb83-3b90-4a88-9fed-6b622851c4a6/resourceGroups/DMig_group/providers/Microsoft.CognitiveServices/accounts/codex-jay-resource
az role assignment create --assignee-object-id $SP --assignee-principal-type ServicePrincipal \
  --role "Cognitive Services User" \
  --scope /subscriptions/c49edb83-3b90-4a88-9fed-6b622851c4a6/resourceGroups/DMig_group/providers/Microsoft.CognitiveServices/accounts/codex-jay-resource

# Cosmos DB — DATA-PLANE RBAC (separate system, not `az role assignment`)
az cosmosdb sql role assignment create --account-name dmigdatabase --resource-group DMig_group \
  --role-definition-id 00000000-0000-0000-0000-000000000002 \
  --principal-id $SP --scope "/"
```

| Role | Scope | Enables |
|---|---|---|
| Log Analytics Reader | NFCU-LogAnalytics1 | KQL queries |
| Microsoft Sentinel Reader | NFCU-LogAnalytics1 | Incidents, threat indicators |
| Key Vault Secrets User | kv-entraperm-prod | Per-project data-source secrets |
| Cosmos DB Built-in Data Contributor | dmigdatabase | Project metadata persistence |
| Azure AI Developer | codex-jay-resource | Build/manage agents |
| **Cognitive Services User** | codex-jay-resource | **Foundry inference (required — clears the 403)** |

> The newer **`Azure AI User`** role does not exist in this subscription; `Cognitive
> Services User` is the correct inference role here.

---

## 4. Application permissions on DMig-Auth (admin-consented)

```bash
APP=735e12ea-c482-4ccd-af90-8e36ecce1e9a
# Microsoft Graph (Application)
az ad app permission add --id $APP --api 00000003-0000-0000-c000-000000000000 \
  --api-permissions b0afded3-3588-46d8-8b3d-9842eff778da=Role dc5007c0-2d7d-4c42-879c-2dab87571379=Role
# Defender / M365 (Microsoft Threat Protection) AdvancedHunting.Read.All
az ad app permission add --id $APP --api 8ee8fdad-f234-4243-8f3b-15c294843740 \
  --api-permissions 7734e8e5-8dde-42fc-b5ae-6eafea078693=Role
az ad app permission admin-consent --id $APP
```

| API | Permission | Enables |
|---|---|---|
| Microsoft Graph | `AuditLog.Read.All` | Sign-in logs, audit logs |
| Microsoft Graph | `IdentityRiskyUser.Read.All` | Risky users |
| Microsoft Threat Protection | `AdvancedHunting.Read.All` | Defender advanced hunting |

> These are **application** permissions — they only work when the backend runs as the
> SP (client secret set), not under a delegated `az login` user.

---

## 5. Code changes

**`backend/src/clients/graph_client.py`**
- `__init__` now prefers `DefaultAzureCredential` and only uses `ClientSecretCredential`
  when tenant + client id + secret are all present. Matches the Defender/Cosmos pattern.
- Fixed `get_signin_logs` and `get_audit_logs`: the installed `msgraph_core` `PageIterator`
  takes **no** `callback=` in its constructor. Correct usage:
  ```python
  page_iterator = PageIterator(result, self._graph.request_adapter)
  await page_iterator.iterate(per_item_callback)  # callback gets ONE item, returns bool
  ```

All 251 backend tests pass after these changes.

---

## 6. Live connectivity verification (result)

Authenticating as the SP, all seven sources returned real data:

| Source | Result |
|---|---|
| Log Analytics | ✅ `SecurityAlert`, `SecurityIncident`, `IdentityInfo`, `SentinelHealth`… |
| Microsoft Sentinel | ✅ incidents |
| Graph sign-in logs | ✅ (330 rows / 24h) |
| Graph risky users | ✅ |
| Defender XDR | ✅ advanced hunting |
| Cosmos DB | ✅ (31 databases) |
| Key Vault | ✅ secret list |
| Azure AI Foundry | ✅ `gpt-5.5` |

---

## 7. Learnings & gotchas

- **Auth vs. data are coupled.** `LOCAL_MODE=true` disables auth *and* returns fixtures.
  There is no "auth off + real data" switch. To validate real data without the JWT layer,
  exercise the client classes directly with SP credentials.
- **`.env` ≠ process env for `DefaultAzureCredential`.** pydantic loads `.env` into
  `Settings`, not `os.environ`, so `EnvironmentCredential` won't see `AZURE_CLIENT_SECRET`
  on a plain local `python` run. `docker-compose` (env_file) injects real env vars, so it
  works there. For local scripts, promote `settings.AZURE_*` into `os.environ`.
- **Windows async Azure CLI credential is flaky** ("Failed to invoke the Azure CLI",
  SharedTokenCache tenant mismatch). Prefer the SP secret path (`EnvironmentCredential`)
  for deterministic local live runs.
- **Cosmos data-plane RBAC is separate** — use `az cosmosdb sql role assignment`, not
  `az role assignment`.
- **Cognitive Services RBAC is eventually consistent** (~5–15 min); a fresh inference 403
  can clear on its own after propagation.
- **Cross-tenant CLI login.** The active subscription may live in a different tenant than
  the app registration; `az login --tenant <tenant>` is required to enumerate the right
  subscriptions.

### Azure CLI repair (local machine)

The `containerapp` CLI extension had a broken ACL (`azext_containerapp` unreadable,
un-fixable without elevation). Repaired without admin by **moving** the folder out of the
scan path (a directory rename needs only DELETE via the parent), then reinstalling:

```powershell
Move-Item "$HOME\.azure\cliextensions\containerapp" "$HOME\.azure\cliextensions-broken-backup\containerapp"
az extension add --name containerapp   # reinstalled clean (1.3.0b4)
```
