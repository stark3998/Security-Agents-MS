// src/types/projects.ts
//
// Project + data-source types for the multi-project feature.
//
// SECRET SAFETY: server *responses* never contain a secret. `CredentialMeta`
// exposes only non-secret metadata (`mode`, `clientId?`, `tenantId?`) plus a
// derived `hasSecret` boolean. The secret only ever travels *up* to the server
// inside the write-only `DataSourceInput.credential.clientSecret` field — it is
// never stored in this shape, never persisted, and never returned.

/** The five connector kinds a project can wire up. */
export type ConnectorType =
  | "log_analytics"
  | "app_insights"
  | "sentinel"
  | "defender"
  | "entra_graph";

/** Credential resolution mode for a data source. */
export type CredentialMode = "managed_identity" | "service_principal";

/**
 * Non-secret credential metadata returned by the server. The secret itself is
 * never present here; `hasSecret` is the only signal that one is configured.
 */
export interface CredentialMeta {
  mode: CredentialMode;
  clientId?: string;
  tenantId?: string;
  /** User-assigned managed identity client id (non-secret), when configured. */
  managedIdentityClientId?: string;
  /** True when a client secret is stored server-side (in Key Vault). */
  hasSecret: boolean;
  /** Short Key Vault name the secret lives in; a reference only (never the
   *  secret value). `null` when no secret is set. */
  keyVaultName: string | null;
  /** Secret identifier/name within that vault; a reference only (never the
   *  secret value). `null` when no secret is set. */
  secretId: string | null;
}

/** Fields common to every data source regardless of connector type. */
interface DataSourceBase {
  id: string;
  displayName: string;
  isPrimary: boolean;
  enabled: boolean;
  credential: CredentialMeta;
}

/** Per-type configuration shapes (resource ids etc. — never secrets). */
export interface LogAnalyticsConfig {
  workspaceId: string;
}
export interface AppInsightsConfig {
  resourceId: string;
}
export interface SentinelConfig {
  subscriptionId: string;
  resourceGroup: string;
  workspaceName: string;
}
export interface DefenderConfig {
  apiBase: string;
}
export interface EntraGraphConfig {
  tenantId: string;
}

/**
 * Discriminated union of data sources keyed by `type`. Each variant carries its
 * own `config` shape so forms and tools can narrow exhaustively under strict TS.
 */
export type DataSource =
  | (DataSourceBase & { type: "log_analytics"; config: LogAnalyticsConfig })
  | (DataSourceBase & { type: "app_insights"; config: AppInsightsConfig })
  | (DataSourceBase & { type: "sentinel"; config: SentinelConfig })
  | (DataSourceBase & { type: "defender"; config: DefenderConfig })
  | (DataSourceBase & { type: "entra_graph"; config: EntraGraphConfig });

/** A configured project: name, description, and its list of data sources. */
export interface Project {
  id: string;
  name: string;
  description?: string;
  dataSources: DataSource[];
  createdBy?: string;
  /** Entra object id of the owner (server-derived; used for RBAC scoping). */
  ownerOid?: string;
  createdAt?: string;
  updatedAt?: string;
}

/**
 * Write-only credential payload sent to the server. `clientSecret` is optional
 * and send-only: include it to set/rotate the secret, omit (or leave empty) to
 * keep the existing one. It is NEVER echoed back by the server.
 */
export interface CredentialInput {
  mode: CredentialMode;
  clientId?: string;
  tenantId?: string;
  /** User-assigned managed identity client id (required when the server
   *  enforces the user-assigned MI policy). */
  managedIdentityClientId?: string;
  /** Send-only. Present only when the user is setting/rotating the secret. */
  clientSecret?: string;
}

/**
 * Write model for creating/updating a data source. Config is a flat record so a
 * declaratively-rendered form can populate it from the connector descriptor;
 * the server validates it against the connector type.
 */
export interface DataSourceInput {
  type: ConnectorType;
  displayName: string;
  isPrimary: boolean;
  enabled: boolean;
  config: Record<string, string>;
  credential: CredentialInput;
}

/** Write model for creating a project. */
export interface ProjectInput {
  name: string;
  description?: string;
}

/** Result of a per-data-source connectivity probe. */
export interface TestConnectionResult {
  ok: boolean;
  message?: string;
}
