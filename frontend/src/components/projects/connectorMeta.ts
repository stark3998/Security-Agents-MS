// src/components/projects/connectorMeta.ts
//
// One declarative descriptor per connector type. Forms render config fields and
// credential options from these descriptors so the UI stays exhaustive under
// strict TypeScript (see `assertNever` — adding a ConnectorType without a
// descriptor is a compile error).

import type { ComponentType, SVGProps } from "react";
import type { ConnectorType } from "../../types/projects";
import {
  DatabaseIcon,
  ActivityIcon,
  ShieldIcon,
  EyeIcon,
  UsersIcon,
} from "../ui/icons";

/** A single config input rendered declaratively by the data-source form. */
export interface ConfigField {
  /** Key into `DataSourceInput.config` (must match the type's config shape). */
  key: string;
  label: string;
  placeholder: string;
  required: boolean;
}

/** Everything a form needs to render a connector declaratively. */
export interface ConnectorDescriptor {
  type: ConnectorType;
  label: string;
  icon: ComponentType<SVGProps<SVGSVGElement>>;
  configFields: ConfigField[];
  /** Whether service-principal credentials are offered for this connector. */
  supportsServicePrincipal: boolean;
}

export const CONNECTORS: Record<ConnectorType, ConnectorDescriptor> = {
  log_analytics: {
    type: "log_analytics",
    label: "Log Analytics",
    icon: DatabaseIcon,
    configFields: [
      {
        key: "workspaceId",
        label: "Workspace ID",
        placeholder: "00000000-0000-0000-0000-000000000000",
        required: true,
      },
    ],
    supportsServicePrincipal: true,
  },
  app_insights: {
    type: "app_insights",
    label: "Application Insights",
    icon: ActivityIcon,
    configFields: [
      {
        key: "resourceId",
        label: "Resource ID",
        placeholder: "/subscriptions/…/components/my-appinsights",
        required: true,
      },
    ],
    supportsServicePrincipal: true,
  },
  sentinel: {
    type: "sentinel",
    label: "Microsoft Sentinel",
    icon: ShieldIcon,
    configFields: [
      {
        key: "subscriptionId",
        label: "Subscription ID",
        placeholder: "00000000-0000-0000-0000-000000000000",
        required: true,
      },
      {
        key: "resourceGroup",
        label: "Resource Group",
        placeholder: "rg-security",
        required: true,
      },
      {
        key: "workspaceName",
        label: "Workspace Name",
        placeholder: "sentinel-workspace",
        required: true,
      },
    ],
    supportsServicePrincipal: true,
  },
  defender: {
    type: "defender",
    label: "Defender XDR",
    icon: EyeIcon,
    configFields: [
      {
        key: "apiBase",
        label: "API Base URL",
        placeholder: "https://api.security.microsoft.com",
        required: true,
      },
    ],
    supportsServicePrincipal: true,
  },
  entra_graph: {
    type: "entra_graph",
    label: "Entra ID / Graph",
    icon: UsersIcon,
    configFields: [
      {
        key: "tenantId",
        label: "Tenant ID",
        placeholder: "00000000-0000-0000-0000-000000000000",
        required: true,
      },
    ],
    supportsServicePrincipal: true,
  },
};

/** Ordered list of connector types for iterating exhaustively in the UI. */
export const CONNECTOR_ORDER: ConnectorType[] = [
  "log_analytics",
  "app_insights",
  "sentinel",
  "defender",
  "entra_graph",
];

/**
 * Exhaustiveness guard: forces a compile error if a new ConnectorType is added
 * without a corresponding branch at the call site.
 */
export function assertNever(x: never): never {
  throw new Error(`Unhandled connector type: ${String(x)}`);
}
