// src/hooks/useTracker.ts

import { useState, useCallback } from "react";
import type { TrackedItem } from "../types/events";

/**
 * Manages the Active Tracker panel state — pinned alerts, cases, and IPs.
 */
export function useTracker() {
  const [pins, setPins] = useState<TrackedItem[]>([]);

  const addPin = useCallback((type: TrackedItem["type"], value: string) => {
    if (!value.trim()) return;
    const item: TrackedItem = {
      id: `${type}-${Date.now()}`,
      type,
      value: value.trim(),
    };
    setPins((prev) => [item, ...prev]);
  }, []);

  const removePin = useCallback((id: string) => {
    setPins((prev) => prev.filter((p) => p.id !== id));
  }, []);

  return { pins, addPin, removePin };
}
