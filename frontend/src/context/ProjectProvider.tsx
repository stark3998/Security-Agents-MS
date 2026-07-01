// src/context/ProjectProvider.tsx
//
// Global project state (mirrors ThemeProvider's shape and persistence style).
//
// SECRET SAFETY: this provider persists ONLY the selected project id to
// localStorage["secops-project"]. It never stores, receives, or persists a
// secret — data-source secrets travel only inside write payloads to the API.
//
// Actions are wrapped in useCallback and the context value in useMemo so that
// streaming chat re-renders (which are frequent) do not re-render consumers of
// this provider unnecessarily.

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { isLocal } from "../auth/isLocal";
import * as projectsApi from "../api/projectsApi";
import type {
  Project,
  ProjectInput,
  DataSourceInput,
  TestConnectionResult,
} from "../types/projects";

const STORAGE_KEY = "secops-project";

interface ProjectContextValue {
  projects: Project[];
  selectedProjectId: string | null;
  /** The selected project object, or null when none is selected. */
  selectedProject: Project | null;
  loading: boolean;
  error: string | null;
  /** Re-fetch the project list from the server. */
  refresh: () => Promise<void>;
  /** Select a project by id (persists the id only). */
  select: (id: string | null) => void;
  create: (input: ProjectInput) => Promise<Project>;
  update: (id: string, input: ProjectInput) => Promise<Project>;
  remove: (id: string) => Promise<void>;
  addDataSource: (projectId: string, input: DataSourceInput) => Promise<Project>;
  updateDataSource: (
    projectId: string,
    dataSourceId: string,
    input: DataSourceInput
  ) => Promise<Project>;
  removeDataSource: (projectId: string, dataSourceId: string) => Promise<void>;
  testConnection: (
    projectId: string,
    dataSourceId: string
  ) => Promise<TestConnectionResult>;
}

const ProjectContext = createContext<ProjectContextValue | null>(null);

function readStoredId(): string | null {
  if (typeof window === "undefined") return null;
  return window.localStorage.getItem(STORAGE_KEY);
}

function writeStoredId(id: string | null): void {
  if (typeof window === "undefined") return;
  if (id) window.localStorage.setItem(STORAGE_KEY, id);
  else window.localStorage.removeItem(STORAGE_KEY);
}

function messageFrom(err: unknown): string {
  return err instanceof Error ? err.message : "Unknown error";
}

interface ProjectProviderProps {
  children: ReactNode;
}

export function ProjectProvider({ children }: ProjectProviderProps) {
  const [projects, setProjects] = useState<Project[]>([]);
  const [selectedProjectId, setSelectedProjectId] = useState<string | null>(
    readStoredId
  );
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Latest selected id, readable inside async callbacks without re-creating them.
  const selectedIdRef = useRef<string | null>(selectedProjectId);
  useEffect(() => {
    selectedIdRef.current = selectedProjectId;
  }, [selectedProjectId]);

  const select = useCallback((id: string | null) => {
    setSelectedProjectId(id);
    writeStoredId(id);
  }, []);

  const refresh = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const list = await projectsApi.listProjects();
      setProjects(list);

      // Reconcile the selected id against the fresh list.
      const stored = selectedIdRef.current;
      const storedStillValid = stored != null && list.some((p) => p.id === stored);
      if (storedStillValid) return;

      // Stored id is stale/absent — pick a sensible default.
      if (isLocal && list.length > 0) {
        // LOCAL_MODE ships seeded demo projects; auto-select the first.
        select(list[0].id);
      } else {
        // Real mode: force an explicit selection (drop the stale id).
        select(null);
      }
    } catch (err) {
      setError(messageFrom(err));
    } finally {
      setLoading(false);
    }
  }, [select]);

  // Load projects on mount.
  useEffect(() => {
    void refresh();
  }, [refresh]);

  const create = useCallback(
    async (input: ProjectInput) => {
      const created = await projectsApi.createProject(input);
      await refresh();
      select(created.id);
      return created;
    },
    [refresh, select]
  );

  const update = useCallback(
    async (id: string, input: ProjectInput) => {
      const updated = await projectsApi.updateProject(id, input);
      await refresh();
      return updated;
    },
    [refresh]
  );

  const remove = useCallback(
    async (id: string) => {
      await projectsApi.deleteProject(id);
      if (selectedIdRef.current === id) select(null);
      await refresh();
    },
    [refresh, select]
  );

  const addDataSource = useCallback(
    async (projectId: string, input: DataSourceInput) => {
      const updated = await projectsApi.addDataSource(projectId, input);
      await refresh();
      return updated;
    },
    [refresh]
  );

  const updateDataSource = useCallback(
    async (projectId: string, dataSourceId: string, input: DataSourceInput) => {
      const updated = await projectsApi.updateDataSource(
        projectId,
        dataSourceId,
        input
      );
      await refresh();
      return updated;
    },
    [refresh]
  );

  const removeDataSource = useCallback(
    async (projectId: string, dataSourceId: string) => {
      await projectsApi.removeDataSource(projectId, dataSourceId);
      await refresh();
    },
    [refresh]
  );

  const testConnection = useCallback(
    (projectId: string, dataSourceId: string) =>
      projectsApi.testConnection(projectId, dataSourceId),
    []
  );

  const selectedProject = useMemo(
    () => projects.find((p) => p.id === selectedProjectId) ?? null,
    [projects, selectedProjectId]
  );

  const value = useMemo<ProjectContextValue>(
    () => ({
      projects,
      selectedProjectId,
      selectedProject,
      loading,
      error,
      refresh,
      select,
      create,
      update,
      remove,
      addDataSource,
      updateDataSource,
      removeDataSource,
      testConnection,
    }),
    [
      projects,
      selectedProjectId,
      selectedProject,
      loading,
      error,
      refresh,
      select,
      create,
      update,
      remove,
      addDataSource,
      updateDataSource,
      removeDataSource,
      testConnection,
    ]
  );

  return (
    <ProjectContext.Provider value={value}>{children}</ProjectContext.Provider>
  );
}

/** Access project state and actions. Must be used within `<ProjectProvider>`. */
export function useProject(): ProjectContextValue {
  const ctx = useContext(ProjectContext);
  if (!ctx) throw new Error("useProject must be used within a ProjectProvider");
  return ctx;
}
