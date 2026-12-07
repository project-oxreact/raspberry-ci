import { For, Show, createEffect, createSignal, onCleanup } from "solid-js";
import { api, formatBytes, formatNsTime } from "../api";
import type { LogFrame, StepManifest, StepTrace } from "../types";

interface StepXRayProps {
  runId: string;
  stepId: string | null;
  stepRefreshKey?: string;
  activeTab: "manifest" | "trace" | "logs" | "cli";
  onTabChange: (tab: "manifest" | "trace" | "logs" | "cli") => void;
  onCopyCli: (cmd: string) => void;
}

export function StepXRay(props: StepXRayProps) {
  const [manifest, setManifest] = createSignal<StepManifest | null>(null);
  const [trace, setTrace] = createSignal<StepTrace | null>(null);
  const [logs, setLogs] = createSignal<LogFrame[]>([]);
  const [loading, setLoading] = createSignal(false);
  let lastTargetKey = "";

  createEffect(() => {
    const rid = props.runId;
    const sid = props.stepId;
    void props.stepRefreshKey;
    if (!rid || !sid) {
      setManifest(null);
      setTrace(null);
      setLogs([]);
      setLoading(false);
      lastTargetKey = "";
      return;
    }
    const targetKey = `${rid}:${sid}`;
    const isStepSwitch = targetKey !== lastTargetKey;
    lastTargetKey = targetKey;
    if (isStepSwitch) {
      setLoading(true);
    }
    let cancelled = false;
    onCleanup(() => {
      cancelled = true;
    });
    Promise.all([
      api.getStepManifest(rid, sid).catch(() => null),
      api.getStepTrace(rid, sid).catch(() => null),
      api.getStepLogs(rid, sid).catch(() => []),
    ]).then(([m, t, l]) => {
      if (cancelled) return;
      setManifest(m);
      setTrace(t);
      setLogs(l);
      setLoading(false);
    });
  });

  const cliCommands = () => {
    const rid = props.runId;
    const sid = props.stepId ?? "<step>";
    const origin = window.location.origin;
    return [
      { label: "Inspect Step Manifest", cmd: `rci --server ${origin} inspect ${rid}:${sid}` },
      { label: "Trace Frontier & GPU Waits", cmd: `rci --server ${origin} trace ${rid}:${sid}` },
      { label: "Stream Structured Merkle Logs", cmd: `rci --server ${origin} logs ${rid}:${sid} --structured` },
      { label: "Watch Live Frontier", cmd: `rci --server ${origin} frontier ${rid} --watch` },
      { label: "Verify Hash Chain & Ed25519 Offline", cmd: `rci --server ${origin} verify ${rid}` },
      { label: "REST Manifest Endpoint", cmd: `curl -s ${origin}/v1/runs/${rid}/steps/${sid}/manifest | jq` },
    ];
  };

  return (
    <div class="xray-drawer">
      <div class="panel-header">
        <span>Step X-Ray</span>
        <span class="mono" style={{ color: "var(--text)" }}>
          {props.stepId ?? "Select a step (j/k)"}
        </span>
      </div>

      <div class="sub-tabs">
        <button
          class={`sub-tab ${props.activeTab === "manifest" ? "active" : ""}`}
          onClick={() => props.onTabChange("manifest")}
        >
          Audit Manifest
        </button>
        <button
          class={`sub-tab ${props.activeTab === "trace" ? "active" : ""}`}
          onClick={() => props.onTabChange("trace")}
        >
          Frontier Trace
        </button>
        <button
          class={`sub-tab ${props.activeTab === "logs" ? "active" : ""}`}
          onClick={() => props.onTabChange("logs")}
        >
          Structured Logs ({logs().length})
        </button>
        <button
          class={`sub-tab ${props.activeTab === "cli" ? "active" : ""}`}
          onClick={() => props.onTabChange("cli")}
        >
          API / CLI
        </button>
      </div>

      <div class="scroll-body">
        <Show when={props.stepId} fallback={<div style={{ color: "var(--text-muted)" }}>Click any step in the DAG or press <span class="kbd">j</span>/<span class="kbd">k</span> to inspect.</div>}>
          <Show when={!loading()} fallback={<div class="mono" style={{ color: "var(--text-muted)" }}>Loading step telemetry…</div>}>
            {/* TAB 1: AUDIT MANIFEST */}
            <Show when={props.activeTab === "manifest" && manifest()}>
              {(m) => (
                <div>
                  <div class="kv-grid mono">
                    <div class="kv-key">Step / Attempt</div>
                    <div>{m().step_id} (attempt #{m().attempt}) · {m().kind}</div>
                    <div class="kv-key">Exit / Duration</div>
                    <div>exit={m().exit_code ?? "-"} · {m().duration_ms !== undefined ? `${m().duration_ms}ms` : "-"}</div>
                    <div class="kv-key">Runner</div>
                    <div>{m().runner_id ?? "-"}</div>
                    <div class="kv-key">Workdir / FS</div>
                    <div>{m().workdir} ({m().workspace_method ?? "-"})</div>
                    <div class="kv-key">Env Digest</div>
                    <div style={{ "word-break": "break-all" }}>{m().env_manifest_digest}</div>
                    <div class="kv-key">Log Merkle Root</div>
                    <div style={{ "word-break": "break-all" }}>{m().log_merkle_root ?? "-"}</div>
                    <div class="kv-key">Resource Usage</div>
                    <div>
                      RSS {formatBytes(m().resource_usage?.peak_rss_bytes)} · CPU {m().resource_usage?.cpu_ms ?? 0}ms
                    </div>
                  </div>

                  <div class="section-title">Exact Invocation (No Hidden Shell Wrappers)</div>
                  <div class="code-block mono">
                    {JSON.stringify({ argv: m().argv, shell: m().shell ?? null, script_sha256: m().script_sha256 ?? null }, null, 2)}
                  </div>

                  <Show when={m().gpu_binding}>
                    {(g) => (
                      <>
                        <div class="section-title">sys.gpu.bind Telemetry</div>
                        <div class="kv-grid mono">
                          <div class="kv-key">Device / Model</div>
                          <div>{g().model} ({g().device_id})</div>
                          <div class="kv-key">Driver / Mode</div>
                          <div>{g().driver} · {g().exclusive ? "EXCLUSIVE" : "SHARED"}</div>
                          <div class="kv-key">VRAM (Before/Peak)</div>
                          <div>{formatBytes(g().vram_before_bytes)} / {formatBytes(g().peak_vram_bytes)}</div>
                        </div>
                      </>
                    )}
                  </Show>

                  <div class="section-title">Environment Provenance ({m().env_provenance?.length ?? 0})</div>
                  <div class="table-wrap">
                  <table class="dense mono">
                    <thead>
                      <tr>
                        <th>KEY</th>
                        <th>ORIGIN</th>
                        <th>VALUE / HMAC</th>
                      </tr>
                    </thead>
                    <tbody>
                      <For each={m().env_provenance ?? []}>
                        {(e) => (
                          <tr>
                            <td>{e.key}</td>
                            <td style={{ color: e.is_secret ? "var(--warn)" : "var(--text-muted)" }}>{e.origin}</td>
                            <td style={{ "word-break": "break-all" }}>
                              {e.is_secret ? (e.hmac_commitment ?? "[REDACTED]") : (e.value ?? "")}
                            </td>
                          </tr>
                        )}
                      </For>
                    </tbody>
                  </table>
                  </div>

                  <Show when={m().attestation_signature}>
                    <div class="section-title">Runner Ed25519 Attestation</div>
                    <div class="code-block mono">{m().attestation_signature}</div>
                  </Show>
                </div>
              )}
            </Show>

            {/* TAB 2: FRONTIER TRACE */}
            <Show when={props.activeTab === "trace" && trace()}>
              {(t) => (
                <div>
                  <div class="kv-grid mono">
                    <div class="kv-key">Frontier Status</div>
                    <div class={`status-${t().state}`}>{t().display_status}</div>
                    <div class="kv-key">Unresolved Deps</div>
                    <div>{t().unresolved_count}</div>
                    <div class="kv-key">Critical Path Wt</div>
                    <div>{t().critical_path_weight}ms</div>
                    <div class="kv-key">Assigned Runner</div>
                    <div>{t().assigned_runner ?? "-"}</div>
                    <div class="kv-key">Assigned GPUs</div>
                    <div>{t().assigned_gpus.length ? t().assigned_gpus.join(", ") : "-"}</div>
                  </div>

                  <Show when={t().waiting_reason}>
                    <div class="section-title">Active Wait Reason</div>
                    <div class="code-block mono status-degraded">FRONTIER (WAITING: {t().waiting_reason})</div>
                  </Show>

                  <Show when={t().degraded_deps.length > 0}>
                    <div class="section-title">Degraded Soft Dependencies (wants)</div>
                    <For each={t().degraded_deps}>
                      {(d) => (
                        <div class="code-block mono status-degraded" style={{ "margin-bottom": "4px" }}>
                          {d.upstream}: {d.detail}
                        </div>
                      )}
                    </For>
                  </Show>

                  <Show when={t().blocking_edges.length > 0}>
                    <div class="section-title">Unresolved Blocking Edges</div>
                    <table class="dense mono">
                      <thead>
                        <tr><th>FROM</th><th>EDGE KIND</th></tr>
                      </thead>
                      <tbody>
                        <For each={t().blocking_edges}>
                          {(e) => (
                            <tr>
                              <td>{e.from}</td>
                              <td>{e.kind.kind}{e.kind.value ? `:${e.kind.value}` : ""}</td>
                            </tr>
                          )}
                        </For>
                      </tbody>
                    </table>
                  </Show>

                  <div class="section-title">State Transition Timeline</div>
                  <div class="table-wrap">
                  <table class="dense mono">
                    <thead>
                      <tr><th>TIME</th><th>STATE</th><th>EVENT</th></tr>
                    </thead>
                    <tbody>
                      <For each={t().trace}>
                        {(entry) => (
                          <tr>
                            <td style={{ color: "var(--text-muted)", "white-space": "nowrap" }}>
                              {formatNsTime(entry.timestamp_ns).slice(11, 23)}
                            </td>
                            <td class={`status-${entry.state}`}>{entry.state.toUpperCase()}</td>
                            <td>
                              {entry.summary}
                              {entry.detail ? <div style={{ color: "var(--text-muted)" }}>{entry.detail}</div> : null}
                            </td>
                          </tr>
                        )}
                      </For>
                    </tbody>
                  </table>
                  </div>
                </div>
              )}
            </Show>

            {/* TAB 3: STRUCTURED MERKLE LOGS */}
            <Show when={props.activeTab === "logs"}>
              <div>
                <div style={{ display: "flex", "justify-content": "space-between", "margin-bottom": "8px" }}>
                  <span class="mono" style={{ color: "var(--text-muted)" }}>
                    NDJSON Merkle-Framed Stream
                  </span>
                  <Show when={logs().length > 0}>
                    <span class="badge status-valid mono">
                      ROOT {logs()[logs().length - 1].running_merkle_root.slice(0, 18)}…
                    </span>
                  </Show>
                </div>
                <Show when={logs().length > 0} fallback={<div class="mono" style={{ color: "var(--text-muted)" }}>No log chunks recorded yet.</div>}>
                  <div class="code-block mono" style={{ padding: "6px" }}>
                    <For each={logs()}>
                      {(f) => (
                        <div style={{ display: "grid", "grid-template-columns": "42px 52px 1fr", gap: "8px", padding: "1px 0" }}>
                          <span style={{ color: "var(--text-muted)" }}>#{f.seq}</span>
                          <span style={{ color: f.stream === "stderr" ? "var(--fail)" : f.stream === "system" ? "var(--active)" : "var(--text-muted)" }}>
                            {f.stream}
                          </span>
                          <span style={{ "white-space": "pre-wrap" }}>{f.text}</span>
                        </div>
                      )}
                    </For>
                  </div>
                </Show>
              </div>
            </Show>

            {/* TAB 4: API / CLI PARITY */}
            <Show when={props.activeTab === "cli"}>
              <div>
                <div style={{ color: "var(--text-muted)", "margin-bottom": "10px" }}>
                  Zero private endpoints — every view projects the public REST/SSE/NDJSON APIs used by the <code>rci</code> CLI.
                </div>
                <For each={cliCommands()}>
                  {(item) => (
                    <div style={{ "margin-bottom": "10px" }}>
                      <div style={{ display: "flex", "justify-content": "space-between", "margin-bottom": "3px" }}>
                        <span style={{ "font-weight": "600", "font-size": "12px" }}>{item.label}</span>
                        <button class="btn" onClick={() => props.onCopyCli(item.cmd)}>Copy</button>
                      </div>
                      <div class="code-block mono">{item.cmd}</div>
                    </div>
                  )}
                </For>
              </div>
            </Show>
          </Show>
        </Show>
      </div>
    </div>
  );
}
