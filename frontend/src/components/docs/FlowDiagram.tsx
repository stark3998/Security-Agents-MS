// src/components/docs/FlowDiagram.tsx
// Animated SVG data-flow diagram: labelled nodes connected by flowing dashed
// edges with traveling dots. Positions are explicit (centre x/y in a fixed
// viewBox) so callers lay out layered or branching flows. Motion honours the
// global reducedMotion="user" config; the dashed CSS animation is disabled under
// prefers-reduced-motion via index.css.

import { m } from "motion/react";
import { Fragment, type ReactNode } from "react";

export type Tone =
  | "browser"
  | "api"
  | "orchestrator"
  | "triage"
  | "ai_runtime"
  | "correlation"
  | "threat_intel"
  | "remediation"
  | "quality"
  | "manager"
  | "data"
  | "default";

export interface FlowNode {
  id: string;
  label: string;
  sub?: string;
  /** Explicit centre coordinates (override auto-layout). */
  cx?: number;
  cy?: number;
  /** Grid coordinates for auto-layout when cx/cy are omitted. */
  col?: number;
  row?: number;
  w?: number;
  h?: number;
  tone?: Tone;
}

export interface FlowEdge {
  from: string;
  to: string;
  label?: string;
  /** Draw a static (non-animated) edge, e.g. a return path. */
  quiet?: boolean;
}

interface Props {
  nodes: FlowNode[];
  edges: FlowEdge[];
  /** viewBox width / height. */
  width?: number;
  height: number;
  /** Auto-layout grid origin + spacing (used when a node omits cx/cy). */
  originX?: number;
  originY?: number;
  colGap?: number;
  rowGap?: number;
  caption?: ReactNode;
}

const TONE_VAR: Record<Tone, string> = {
  browser: "--c-muted",
  api: "--c-accent",
  orchestrator: "--c-primary",
  triage: "--c-sev-info",
  ai_runtime: "--c-sev-high",
  correlation: "--c-sev-medium",
  threat_intel: "--c-accent",
  remediation: "--c-sev-low",
  quality: "--c-primary",
  manager: "--c-muted",
  data: "--c-accent",
  default: "--c-muted",
};

const DEFAULT_W = 156;
const DEFAULT_H = 54;

type ResolvedNode = FlowNode & { cx: number; cy: number; w: number; h: number; tone: Tone };

interface Grid {
  originX: number;
  originY: number;
  colGap: number;
  rowGap: number;
}

function resolved(nodes: FlowNode[], grid: Grid): Map<string, ResolvedNode> {
  const map = new Map<string, ResolvedNode>();
  for (const n of nodes) {
    map.set(n.id, {
      ...n,
      cx: n.cx ?? grid.originX + (n.col ?? 0) * grid.colGap,
      cy: n.cy ?? grid.originY + (n.row ?? 0) * grid.rowGap,
      w: n.w ?? DEFAULT_W,
      h: n.h ?? DEFAULT_H,
      tone: n.tone ?? "default",
    });
  }
  return map;
}

function anchors(
  a: { cx: number; cy: number; w: number; h: number },
  b: { cx: number; cy: number; w: number; h: number },
) {
  const dx = b.cx - a.cx;
  const dy = b.cy - a.cy;
  if (Math.abs(dx) >= Math.abs(dy)) {
    const s = Math.sign(dx) || 1;
    return { x1: a.cx + (s * a.w) / 2, y1: a.cy, x2: b.cx - (s * b.w) / 2, y2: b.cy };
  }
  const s = Math.sign(dy) || 1;
  return { x1: a.cx, y1: a.cy + (s * a.h) / 2, x2: b.cx, y2: b.cy - (s * b.h) / 2 };
}

export function FlowDiagram({
  nodes,
  edges,
  width = 860,
  height,
  originX = 90,
  originY = 80,
  colGap = 210,
  rowGap = 53,
  caption,
}: Props) {
  const map = resolved(nodes, { originX, originY, colGap, rowGap });

  return (
    <figure className="my-4 overflow-hidden rounded-xl border border-border bg-surface-2/40 p-2">
      <svg
        viewBox={`0 0 ${width} ${height}`}
        width="100%"
        role="img"
        className="font-sans"
        preserveAspectRatio="xMidYMid meet"
      >
        <defs>
          <marker
            id="flow-arrow"
            viewBox="0 0 10 10"
            refX="8"
            refY="5"
            markerWidth="7"
            markerHeight="7"
            orient="auto-start-reverse"
          >
            <path d="M0 0 L10 5 L0 10 z" fill="rgb(var(--c-muted))" />
          </marker>
        </defs>

        {/* Edges (drawn first, under the nodes) */}
        {edges.map((e, i) => {
          const a = map.get(e.from);
          const b = map.get(e.to);
          if (!a || !b) return null;
          const { x1, y1, x2, y2 } = anchors(a, b);
          const midX = (x1 + x2) / 2;
          const midY = (y1 + y2) / 2;
          const dotColor = `rgb(var(${TONE_VAR[a.tone]}))`;
          return (
            <Fragment key={`${e.from}-${e.to}-${i}`}>
              <line
                x1={x1}
                y1={y1}
                x2={x2}
                y2={y2}
                stroke="rgb(var(--c-muted) / 0.55)"
                strokeWidth={1.5}
                markerEnd="url(#flow-arrow)"
                className={e.quiet ? undefined : "animate-flow-dash"}
              />
              {!e.quiet && (
                <>
                  <m.circle
                    r={3.1}
                    fill={dotColor}
                    initial={{ cx: x1, cy: y1 }}
                    animate={{ cx: [x1, x2], cy: [y1, y2] }}
                    transition={{ duration: 1.8, repeat: Infinity, ease: "linear" }}
                  />
                  <m.circle
                    r={3.1}
                    fill={dotColor}
                    initial={{ cx: x1, cy: y1 }}
                    animate={{ cx: [x1, x2], cy: [y1, y2] }}
                    transition={{ duration: 1.8, repeat: Infinity, ease: "linear", delay: 0.9 }}
                  />
                </>
              )}
              {e.label && (
                <>
                  <rect
                    x={midX - e.label.length * 3.2 - 5}
                    y={midY - 9}
                    width={e.label.length * 6.4 + 10}
                    height={16}
                    rx={4}
                    fill="rgb(var(--c-surface))"
                    stroke="rgb(var(--c-border))"
                    strokeWidth={1}
                  />
                  <text
                    x={midX}
                    y={midY + 2}
                    textAnchor="middle"
                    fontSize={10}
                    fill="rgb(var(--c-muted))"
                  >
                    {e.label}
                  </text>
                </>
              )}
            </Fragment>
          );
        })}

        {/* Nodes */}
        {[...map.values()].map((n) => {
          const v = TONE_VAR[n.tone];
          return (
            <m.g
              key={n.id}
              initial={{ opacity: 0, scale: 0.9 }}
              animate={{ opacity: 1, scale: 1 }}
              transition={{ type: "spring", stiffness: 320, damping: 26 }}
              style={{ transformOrigin: `${n.cx}px ${n.cy}px` }}
            >
              <rect
                x={n.cx - n.w / 2}
                y={n.cy - n.h / 2}
                width={n.w}
                height={n.h}
                rx={11}
                fill={`rgb(var(${v}) / 0.12)`}
                stroke={`rgb(var(${v}) / 0.55)`}
                strokeWidth={1.5}
              />
              <text
                x={n.cx}
                y={n.sub ? n.cy - 5 : n.cy}
                textAnchor="middle"
                dominantBaseline="middle"
                fontSize={13}
                fontWeight={600}
                fill="rgb(var(--c-fg))"
              >
                {n.label}
              </text>
              {n.sub && (
                <text
                  x={n.cx}
                  y={n.cy + 12}
                  textAnchor="middle"
                  dominantBaseline="middle"
                  fontSize={10.5}
                  fill="rgb(var(--c-muted))"
                >
                  {n.sub}
                </text>
              )}
            </m.g>
          );
        })}
      </svg>
      {caption && (
        <figcaption className="px-2 pb-1 pt-2 text-xs text-muted">{caption}</figcaption>
      )}
    </figure>
  );
}
