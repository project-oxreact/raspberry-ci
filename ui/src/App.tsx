import { For, Show, createEffect, createMemo, createSignal, onCleanup, onMount } from "solid-js";
import { api } from "./api";
import { AuditView } from "./components/AuditView";
import { DagCanvas } from "./components/DagCanvas";
import { FleetView } from "./components/FleetView";
import { StepXRay } from "./components/StepXRay";
import { VaultDiffView } from "./components/VaultDiffView";
import type { FrontierSnapshot, RunSummary, ServerInfo } from "./types";

const SAMPLE_PIPELINE = `[pipeline]
name = "raspberry-ci-demo"
schema_version = 1

[step.sys-info]
kind = "task"
exec = ["uname", "-a"]

[step.soft-cache-warm]
kind = "task"
exec = ["sh", "-c", "echo warming cache... && exit 0"]

[step.build]
kind = "task"
exec = ["sh", "-c", "echo compiling project... && sleep 1 && echo build done"]
[step.build.dependencies]
wants = ["soft-cache-warm"]
requires = ["sys-info"]

[step.verify-artifacts]
kind = "task"
exec = ["sh", "-c", "echo verifying outputs... && echo ALL OK"]
[step.verify-artifacts.dependencies]
requires = ["build"]
`;

export function App() {
  const [theme, setTheme] = createSignal<"dark" | "light">("dark");
  const [view, setView] = createSignal<"frontier" | "audit" | "fleet" | "vault">("frontier");
  const [info, setInfo] = createSignal<ServerInfo | null>(null);
  const [runs, setRuns] = createSignal<RunSummary[]>([]);
  const [selectedRunId, setSelectedRunId] = createSignal<string | null>(null);
  const [snapshot, setSnapshot] = createSignal<FrontierSnapshot | null>(null);
  const [selectedStep, setSelectedStep] = createSignal<string | null>(null);
  const [xrayTab, setXrayTab] = createSignal<"manifest" | "trace" | "logs" | "cli">("manifest");
  const [viewMode, setViewMode] = createSignal<"dag" | "gantt">("dag");
  const [showCrit, setShowCrit] = createSignal(true);
  const [frontierOnly, setFrontierOnly] = createSignal(false);
  const [search, setSearch] = createSignal("");
  const [sidebarOpen, setSidebarOpen] = createSignal(false);
  const [showSubmitModal, setShowSubmitModal] = createSignal(false);
  const [pipelineDraft, setPipelineDraft] = createSignal(SAMPLE_PIPELINE);
  const [toast, setToast] = createSignal<string | null>(null);

  const selectedStepRefreshKey = createMemo(() => {
    const snap = snapshot();
    const sid = selectedStep();
    if (!snap || !sid) return "";
    const n = snap.nodes[sid];
    if (!n) return "";
    return `${n.state}:${n.attempt}:${n.finished_ns ?? ""}:${n.waiting_reason ?? ""}`;
  });

  let searchInputRef: HTMLInputElement | undefined;

  const notify = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 2400);
  };

  const refreshRuns = async () => {
    const [inf, list] = await Promise.all([api.getInfo(), api.listRuns()]);
    setInfo(inf);
    setRuns(list);
    if (!selectedRunId() && list.length > 0) {
      setSelectedRunId(list[0].run_id);
    }
  };

  onMount(() => {
    void refreshRuns();
    const timer = setInterval(() => void refreshRuns(), 5000);
    onCleanup(() => clearInterval(timer));
  });

  // Live SSE Frontier subscription for selected run
  createEffect(() => {
    const rid = selectedRunId();
    if (!rid) {
      setSnapshot(null);
      return;
    }
    let closed = false;
    void api.getFrontier(rid).then((s) => {
      if (closed) return;
      setSnapshot(s);
      const ids = Object.keys(s.nodes);
      if (ids.length > 0 && (!selectedStep() || !s.nodes[selectedStep()!])) {
        setSelectedStep(ids[0]);
      }
    });
    const unsub = api.subscribeFrontier(rid, (s) => {
      if (!closed) setSnapshot(s);
    });
    onCleanup(() => {
      closed = true;
      unsub();
    });
  });

  // Keyboard-first operator shortcuts: j/k, /, f, l, a, c
  onMount(() => {
    const onKey = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") {
        if (e.key === "Escape") (e.target as HTMLElement).blur();
        return;
      }
      if (e.key === "/") {
        e.preventDefault();
        searchInputRef?.focus();
      } else if (e.key === "f") {
        setFrontierOnly((v) => !v);
      } else if (e.key === "l") {
        setView("frontier");
        setXrayTab("logs");
      } else if (e.key === "a") {
        setView("audit");
      } else if (e.key === "c") {
        const rid = selectedRunId();
        const sid = selectedStep();
        if (rid && sid) {
          const cmd = `rci --server ${window.location.origin} inspect ${rid}:${sid}`;
          void navigator.clipboard?.writeText(cmd);
          notify(`Copied: ${cmd}`);
        }
      } else if (e.key === "j" || e.key === "k") {
        const snap = snapshot();
        if (!snap) return;
        const ids = Object.keys(snap.nodes);
        if (ids.length === 0) return;
        const curIdx = selectedStep() ? ids.indexOf(selectedStep()!) : -1;
        const nextIdx =
          e.key === "j"
            ? (curIdx + 1) % ids.length
            : (curIdx - 1 + ids.length) % ids.length;
        setSelectedStep(ids[nextIdx]);
      }
    };
    window.addEventListener("keydown", onKey);
    onCleanup(() => window.removeEventListener("keydown", onKey));
  });

  const toggleTheme = () => {
    const next = theme() === "dark" ? "light" : "dark";
    setTheme(next);
    document.documentElement.setAttribute("data-theme", next);
  };

  const filteredRuns = createMemo(() => {
    const q = search().trim().toLowerCase();
    if (!q) return runs();
    return runs().filter(
      (r) =>
        r.run_id.toLowerCase().includes(q) ||
        r.pipeline_name.toLowerCase().includes(q) ||
        r.status.toLowerCase().includes(q)
    );
  });

  const submitPipeline = async () => {
    try {
      const created = await api.createRun(pipelineDraft());
      setShowSubmitModal(false);
      await refreshRuns();
      setSelectedRunId(created.run_id);
      setView("frontier");
      notify(`Started ${created.run_id}`);
    } catch (err) {
      notify(`Error: ${String(err)}`);
    }
  };

  return (
    <div class="app-shell">
      <header class="topbar">
        <div class="topbar-left">
          <div class="brand">
            <span class="brand-mark" />
            <span>RASPBERRY CI</span>
            <span class="mono" style={{ color: "var(--text-muted)", "font-weight": "400" }}>
              v{info()?.version ?? "0.1"}
            </span>
          </div>

          <nav class="nav-tabs">
            <button class={`nav-tab ${view() === "frontier" ? "active" : ""}`} onClick={() => setView("frontier")}>
              1. Frontier Deck
            </button>
            <button class={`nav-tab ${view() === "audit" ? "active" : ""}`} onClick={() => setView("audit")}>
              2. Audit Ledger
            </button>
            <button class={`nav-tab ${view() === "fleet" ? "active" : ""}`} onClick={() => setView("fleet")}>
              3. GPU Fleet ({info()?.runners_online ?? 0})
            </button>
            <button class={`nav-tab ${view() === "vault" ? "active" : ""}`} onClick={() => setView("vault")}>
              4. Vault &amp; Diff
            </button>
          </nav>
        </div>

        <div class="topbar-right">
          <input
            ref={searchInputRef}
            class="topbar-search"
            placeholder="Search runs… (/)"
            value={search()}
            onInput={(e) => setSearch(e.currentTarget.value)}
          />
          <button class="btn btn-primary" onClick={() => setShowSubmitModal(true)}>
            + Run TOML
          </button>
          <button class="btn" onClick={toggleTheme}>
            {theme() === "dark" ? "Paper Light" : "Dark Mode"}
          </button>
        </div>
      </header>

      <div class="main-body">
        {/* LEFT RUN SELECTOR SIDEBAR (visible on Frontier & Audit views; drawer on <= 900px) */}
        <Show when={view() === "frontier" || view() === "audit"}>
          <Show when={sidebarOpen()}>
            <div class="sidebar-backdrop" onClick={() => setSidebarOpen(false)} />
          </Show>
          <aside class={`sidebar ${sidebarOpen() ? "open" : ""}`}>
            <div class="panel-header">
              <span>Runs ({filteredRuns().length})</span>
              <div style={{ display: "flex", gap: "4px" }}>
                <button class="btn" style={{ padding: "2px 6px" }} onClick={refreshRuns}>↻</button>
                <button class="btn mobile-only" style={{ padding: "2px 6px" }} onClick={() => setSidebarOpen(false)}>×</button>
              </div>
            </div>
            <div class="run-list">
              <For each={filteredRuns()}>
                {(run) => (
                  <div
                    class={`run-item ${selectedRunId() === run.run_id ? "selected" : ""}`}
                    onClick={() => {
                      setSelectedRunId(run.run_id);
                      setSidebarOpen(false);
                    }}
                  >
                    <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", gap: "6px" }}>
                      <span class="mono" style={{ "font-weight": "600", "font-size": "12px", overflow: "hidden", "text-overflow": "ellipsis" }}>{run.run_id}</span>
                      <span class={`badge status-${run.status}`}>{run.status}</span>
                    </div>
                    <div style={{ "font-size": "12px" }}>{run.pipeline_name}</div>
                    <div class="mono" style={{ "font-size": "10.5px", color: "var(--text-muted)" }}>
                      {run.step_count} steps · {run.trigger_source}
                    </div>
                  </div>
                )}
              </For>
              <Show when={filteredRuns().length === 0}>
                <div style={{ padding: "14px", color: "var(--text-muted)", "font-size": "12px" }}>
                  No runs recorded. Click <strong>+ Run TOML</strong> or run <code>rci run pipeline.toml</code>.
                </div>
              </Show>
            </div>
          </aside>
        </Show>

        {/* VIEW 1: RUN FRONTIER DECK */}
        <Show when={view() === "frontier"}>
          <div class="workspace">
            <Show
              when={snapshot()}
              fallback={
                <div style={{ padding: "16px", color: "var(--text-muted)" }} class="mono">
                  <button class="btn mobile-only" style={{ "margin-bottom": "12px" }} onClick={() => setSidebarOpen(true)}>
                    Runs ({filteredRuns().length})
                  </button>
                  <div>
                    Select a run or submit a <code>pipeline.toml</code> to inspect the live Dynamic Frontier DAG.
                  </div>
                </div>
              }
            >
              {(snap) => (
                <div class="split-deck">
                  <div class="canvas-pane">
                    <div class="panel-header">
                      <div class="header-group">
                        <button class="btn mobile-only" onClick={() => setSidebarOpen(true)}>
                          Runs
                        </button>
                        <span class="mono" style={{ color: "var(--text)" }}>{snap().pipeline_name}</span>
                        <span class={`badge status-${snap().status}`}>{snap().status}</span>
                        <span class="mono">frontier={snap().active_frontier.length}</span>
                        <span class="mono">gpu_leases={snap().active_gpu_leases.length}</span>
                      </div>
                      <div class="header-group">
                        <button
                          class={`btn ${viewMode() === "dag" ? "btn-primary" : ""}`}
                          onClick={() => setViewMode("dag")}
                        >
                          DAG
                        </button>
                        <button
                          class={`btn ${viewMode() === "gantt" ? "btn-primary" : ""}`}
                          onClick={() => setViewMode("gantt")}
                        >
                          Gantt
                        </button>
                        <button
                          class={`btn ${showCrit() ? "btn-primary" : ""}`}
                          onClick={() => setShowCrit((v) => !v)}
                        >
                          Critical Path
                        </button>
                        <button
                          class={`btn ${frontierOnly() ? "btn-primary" : ""}`}
                          onClick={() => setFrontierOnly((v) => !v)}
                        >
                          Frontier Only (f)
                        </button>
                      </div>
                    </div>

                    <DagCanvas
                      snapshot={snap()}
                      selectedStep={selectedStep()}
                      onSelectStep={setSelectedStep}
                      showCriticalPath={showCrit()}
                      frontierOnly={frontierOnly()}
                      viewMode={viewMode()}
                    />
                  </div>

                  <StepXRay
                    runId={snap().run_id}
                    stepId={selectedStep()}
                    stepRefreshKey={selectedStepRefreshKey()}
                    activeTab={xrayTab()}
                    onTabChange={setXrayTab}
                    onCopyCli={(cmd) => {
                      void navigator.clipboard?.writeText(cmd);
                      notify(`Copied: ${cmd}`);
                    }}
                  />
                </div>
              )}
            </Show>
          </div>
        </Show>

        {/* VIEW 2: IMMUTABLE AUDIT LEDGER */}
        <Show when={view() === "audit"}>
          <AuditView runId={selectedRunId()} onToggleRuns={() => setSidebarOpen(true)} />
        </Show>

        {/* VIEW 3: 6-TARGET & GPU FLEET MATRIX */}
        <Show when={view() === "fleet"}>
          <FleetView />
        </Show>

        {/* VIEW 4: BUILT-IN VAULT & DIFF CONSOLE */}
        <Show when={view() === "vault"}>
          <VaultDiffView runs={runs()} />
        </Show>
      </div>

      <footer class="statusbar mono">
        <div class="statusbar-hints">
          <span class="kbd">j</span>/<span class="kbd">k</span> step · <span class="kbd">/</span> search ·{" "}
          <span class="kbd">f</span> frontier · <span class="kbd">l</span> logs · <span class="kbd">a</span> audit ·{" "}
          <span class="kbd">c</span> copy CLI
        </div>
        <div class="statusbar-right">
          <Show when={toast()} fallback={<span>LEDGER ED25519: {info()?.ledger_pubkey_hex.slice(0, 16) ?? "…"}…</span>}>
            <span style={{ color: "var(--pass)" }}>{toast()}</span>
          </Show>
        </div>
      </footer>

      <Show when={showSubmitModal()}>
        <div class="modal-backdrop" onClick={() => setShowSubmitModal(false)}>
          <div class="modal" onClick={(e) => e.stopPropagation()}>
            <div class="panel-header" style={{ padding: 0, border: "none" }}>
              <span>Submit Pure TOML Pipeline (POST /v1/runs)</span>
              <button class="btn" onClick={() => setShowSubmitModal(false)}>Close</button>
            </div>
            <textarea
              class="mono"
              rows={18}
              value={pipelineDraft()}
              onInput={(e) => setPipelineDraft(e.currentTarget.value)}
            />
            <div style={{ display: "flex", "justify-content": "flex-end", gap: "8px" }}>
              <button class="btn" onClick={() => setShowSubmitModal(false)}>Cancel</button>
              <button class="btn btn-primary" onClick={submitPipeline}>Dispatch to Frontier</button>
            </div>
          </div>
        </div>
      </Show>
    </div>
  );
}
