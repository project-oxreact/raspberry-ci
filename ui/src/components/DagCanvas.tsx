import { For, Show, createMemo } from "solid-js";
import type { FrontierSnapshot, RunNode } from "../types";

interface DagCanvasProps {
  snapshot: FrontierSnapshot;
  selectedStep: string | null;
  onSelectStep: (stepId: string) => void;
  showCriticalPath: boolean;
  frontierOnly: boolean;
  viewMode: "dag" | "gantt";
}

function stateColor(state: string): string {
  switch (state) {
    case "succeeded":
    case "ready":
      return "var(--pass)";
    case "failed":
    case "skipped":
    case "cancelled":
      return "var(--fail)";
    case "frontier":
    case "dispatched":
    case "running":
    case "stopping":
      return "var(--active)";
    default:
      return "var(--pending)";
  }
}

export function DagCanvas(props: DagCanvasProps) {
  const layout = createMemo(() => {
    const nodes = Object.values(props.snapshot.nodes);
    const edges = props.snapshot.edges;

    // Assign topological layer (longest path from root)
    const depth = new Map<string, number>();
    for (const n of nodes) depth.set(n.id, 0);
    for (let iter = 0; iter < nodes.length; iter++) {
      let changed = false;
      for (const e of edges) {
        const dFrom = depth.get(e.from) ?? 0;
        const dTo = depth.get(e.to) ?? 0;
        if (dFrom + 1 > dTo) {
          depth.set(e.to, dFrom + 1);
          changed = true;
        }
      }
      if (!changed) break;
    }

    const columns = new Map<number, RunNode[]>();
    for (const n of nodes) {
      if (props.frontierOnly && n.state !== "frontier" && n.state !== "running" && n.state !== "dispatched") {
        continue;
      }
      const col = depth.get(n.id) ?? 0;
      const arr = columns.get(col) ?? [];
      arr.push(n);
      columns.set(col, arr);
    }

    const nodeW = 210;
    const nodeH = 64;
    const colGap = 70;
    const rowGap = 22;
    const padX = 24;
    const padY = 24;

    const positions = new Map<string, { x: number; y: number; node: RunNode }>();
    let maxCols = 0;
    let maxRows = 0;

    for (const [col, list] of columns.entries()) {
      list.sort((a, b) => b.critical_path_weight - a.critical_path_weight || a.id.localeCompare(b.id));
      maxCols = Math.max(maxCols, col + 1);
      maxRows = Math.max(maxRows, list.length);
      list.forEach((node, row) => {
        positions.set(node.id, {
          x: padX + col * (nodeW + colGap),
          y: padY + row * (nodeH + rowGap),
          node,
        });
      });
    }

    const width = Math.max(680, padX * 2 + maxCols * (nodeW + colGap));
    const height = Math.max(360, padY * 2 + maxRows * (nodeH + rowGap));
    return { positions, width, height, nodeW, nodeH };
  });

  const critSet = createMemo(() => new Set(props.snapshot.critical_path));

  const visibleEdges = createMemo(() => {
    const l = layout();
    return props.snapshot.edges
      .map((edge) => {
        const p1 = l.positions.get(edge.from);
        const p2 = l.positions.get(edge.to);
        if (!p1 || !p2) return null;
        const x1 = p1.x + l.nodeW;
        const y1 = p1.y + l.nodeH / 2;
        const x2 = p2.x;
        const y2 = p2.y + l.nodeH / 2;
        const midX = (x1 + x2) / 2;
        const dash =
          edge.kind.kind === "want"
            ? "6,4"
            : edge.kind.kind === "order_only"
              ? "2,4"
              : edge.kind.kind === "milestone"
                ? "10,3,2,3"
                : undefined;
        return { edge, x1, y1, x2, y2, midX, dash };
      })
      .filter((e): e is NonNullable<typeof e> => e !== null);
  });

  const ganttBounds = createMemo(() => {
    let nodes = Object.values(props.snapshot.nodes);
    if (props.frontierOnly) {
      nodes = nodes.filter(
        (n) => n.state === "frontier" || n.state === "running" || n.state === "dispatched"
      );
    }
    const times = nodes.flatMap((n) => [n.entered_frontier_ns, n.started_ns, n.finished_ns].filter((t): t is number => !!t));
    const minT = times.length ? Math.min(...times) : 0;
    const maxT = times.length ? Math.max(...times) : minT + 1;
    const span = Math.max(maxT - minT, 1_000_000);
    return {
      minT,
      maxT,
      span,
      nodes: [...nodes].sort((a, b) => (a.started_ns ?? a.entered_frontier_ns ?? 0) - (b.started_ns ?? b.entered_frontier_ns ?? 0)),
    };
  });

  return (
    <Show
      when={props.viewMode === "dag"}
      fallback={
        <div class="scroll-body">
          <div class="section-title">Execution Gantt Waterfall (tabular-nums)</div>
          <For each={ganttBounds().nodes}>
            {(node) => {
              const isSelected = () => props.selectedStep === node.id;
              const timing = () => {
                const b = ganttBounds();
                const start = node.started_ns ?? node.entered_frontier_ns ?? b.minT;
                const end = node.finished_ns ?? b.maxT;
                const leftPct = Math.max(0, Math.min(98, ((start - b.minT) / b.span) * 100));
                const widthPct = Math.max(1.5, Math.min(100 - leftPct, ((end - start) / b.span) * 100));
                return { leftPct, widthPct };
              };
              const durMs = node.started_ns && node.finished_ns ? Math.round((node.finished_ns - node.started_ns) / 1_000_000) : null;
              return (
                <div
                  class={`gantt-row ${isSelected() ? "selected" : ""}`}
                  style={{ cursor: "pointer" }}
                  onClick={() => props.onSelectStep(node.id)}
                >
                  <div class="mono" style={{ overflow: "hidden", "text-overflow": "ellipsis", "white-space": "nowrap" }}>
                    {node.id}
                  </div>
                  <div class="gantt-track">
                    <div
                      class="gantt-bar"
                      style={{
                        left: `${timing().leftPct}%`,
                        width: `${timing().widthPct}%`,
                        background: stateColor(node.state),
                      }}
                    />
                  </div>
                  <div class="mono" style={{ "text-align": "right", color: "var(--text-muted)" }}>
                    {durMs !== null ? `${durMs}ms` : node.state}
                  </div>
                </div>
              );
            }}
          </For>
        </div>
      }
    >
      <div class="scroll-body dag-scroll" style={{ padding: 0, background: "var(--bg)" }}>
        <svg width={layout().width} height={layout().height} style={{ display: "block" }}>
          <defs>
            <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--text-muted)" />
            </marker>
            <marker id="arrow-crit" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--warn)" />
            </marker>
          </defs>

          {/* Edges: solid=requires, dashed=wants, dotted=after/order_only */}
          <For each={visibleEdges()}>
            {(e) => {
              const isCrit = () =>
                props.showCriticalPath && critSet().has(e.edge.from) && critSet().has(e.edge.to);
              return (
                <path
                  d={`M ${e.x1} ${e.y1} C ${e.midX} ${e.y1}, ${e.midX} ${e.y2}, ${e.x2} ${e.y2}`}
                  fill="none"
                  stroke={isCrit() ? "var(--warn)" : e.edge.already_relaxed ? "var(--pass)" : "var(--border)"}
                  stroke-width={isCrit() ? 2 : 1.4}
                  stroke-dasharray={e.dash}
                  marker-end={isCrit() ? "url(#arrow-crit)" : "url(#arrow)"}
                />
              );
            }}
          </For>

          {/* Step Nodes */}
          <For each={Array.from(layout().positions.values())}>
            {(item) => {
              const n = item.node;
              const isSelected = () => props.selectedStep === n.id;
              const isCrit = () => props.showCriticalPath && critSet().has(n.id);
              const borderCol = () =>
                isSelected()
                  ? "var(--text)"
                  : n.state === "frontier"
                    ? "var(--active)"
                    : isCrit()
                      ? "var(--warn)"
                      : "var(--border)";
              return (
                <g
                  transform={`translate(${item.x}, ${item.y})`}
                  style={{ cursor: "pointer" }}
                  onClick={() => props.onSelectStep(n.id)}
                >
                  <rect
                    width={layout().nodeW}
                    height={layout().nodeH}
                    fill={isSelected() ? "var(--elevated)" : "var(--surface)"}
                    stroke={borderCol()}
                    stroke-width={isSelected() ? 2.5 : n.state === "frontier" ? 2 : 1}
                  />
                  {/* Left semantic status bar */}
                  <rect width="4" height={layout().nodeH} fill={stateColor(n.state)} />
                  <text x="12" y="19" fill="var(--text)" font-size="12" font-weight="600" class="mono">
                    {n.id.length > 22 ? `${n.id.slice(0, 21)}…` : n.id}
                  </text>
                  <text x="12" y="36" fill={stateColor(n.state)} font-size="10.5" font-weight="600" class="mono">
                    {n.state.toUpperCase()}
                    {n.degraded_deps.length > 0 ? " [DEGRADED]" : ""}
                    {n.spec.resources.gpu > 0 ? ` · GPU:${n.spec.resources.gpu_api ?? "any"}` : ""}
                  </text>
                  <text x="12" y="52" fill="var(--text-muted)" font-size="10" class="mono">
                    {n.waiting_reason
                      ? `WAIT: ${n.waiting_reason.slice(0, 22)}`
                      : `${n.spec.target ? `${n.spec.target.os}/${n.spec.target.arch}` : "any"} · cp:${n.critical_path_weight}ms`}
                  </text>
                </g>
              );
            }}
          </For>
        </svg>
      </div>
    </Show>
  );
}
