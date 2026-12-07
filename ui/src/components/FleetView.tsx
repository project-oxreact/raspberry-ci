import { For, Show, createMemo, createSignal, onCleanup, onMount } from "solid-js";
import { api, formatBytes } from "../api";
import type { GpuSlotLease, RunnerRecord } from "../types";

export function FleetView() {
  const [runners, setRunners] = createSignal<RunnerRecord[]>([]);
  const [leases, setLeases] = createSignal<GpuSlotLease[]>([]);
  const [newToken, setNewToken] = createSignal<string | null>(null);

  const load = async () => {
    const res = await api.listFleet();
    setRunners(res.runners);
    setLeases(res.active_gpu_leases);
  };

  onMount(() => {
    void load();
    const timer = setInterval(() => void load(), 5000);
    onCleanup(() => clearInterval(timer));
  });

  const grouped = createMemo(() => {
    const map = new Map<string, RunnerRecord[]>();
    for (const r of runners()) {
      const key = `${r.target.os}/${r.target.arch}`;
      const list = map.get(key) ?? [];
      list.push(r);
      map.set(key, list);
    }
    return Array.from(map.entries()).sort(([a], [b]) => a.localeCompare(b));
  });

  const doAction = async (runnerId: string, action: "cordon" | "drain" | "uncordon") => {
    await api.fleetAction(runnerId, action, `Operator ${action} via console`);
    await load();
  };

  const generateToken = async () => {
    const res = await api.createEnrollToken();
    setNewToken(res.token);
  };

  return (
    <div class="workspace">
      <div class="panel-header">
        <span>6-Target &amp; GPU Trusted Runner Fleet Matrix</span>
        <div style={{ display: "flex", gap: "8px" }}>
          <button class="btn" onClick={load}>Refresh</button>
          <button class="btn btn-primary" onClick={generateToken}>Mint Enrollment Token</button>
        </div>
      </div>

      <Show when={newToken()}>
        {(tok) => (
          <div style={{ padding: "10px 12px", background: "var(--elevated)", "border-bottom": "1px solid var(--border)" }}>
            <div style={{ "font-size": "11px", color: "var(--text-muted)", "margin-bottom": "4px" }}>
              ONE-TIME RUNNER ENROLLMENT COMMAND (24h TTL):
            </div>
            <div class="code-block mono">
              rci-runner join {window.location.origin} --token {tok()}
            </div>
          </div>
        )}
      </Show>

      <div class="scroll-body">
        <Show
          when={grouped().length > 0}
          fallback={
            <div class="mono" style={{ color: "var(--text-muted)" }}>
              No runners registered yet. Start <code>rci-server serve --embedded-runner</code> or join a node with <code>rci-runner join</code>.
            </div>
          }
        >
          <For each={grouped()}>
            {([targetKey, list]) => (
              <div style={{ "margin-bottom": "18px" }}>
                <div class="section-title mono">TARGET: {targetKey} ({list.length} node{list.length === 1 ? "" : "s"})</div>
                <div class="table-wrap">
                <table class="dense mono">
                  <thead>
                    <tr>
                      <th>RUNNER ID</th>
                      <th>STATUS</th>
                      <th>SUPERVISION / FS</th>
                      <th>CPU / RAM / LOAD</th>
                      <th>SLOTS</th>
                      <th>DISCOVERED GPUS &amp; LEASES</th>
                      <th>CONTROLS</th>
                    </tr>
                  </thead>
                  <tbody>
                    <For each={list}>
                      {(r) => {
                        const rLeases = () => leases().filter((l) => l.runner_id === r.runner_id);
                        return (
                          <tr>
                            <td>
                              <div style={{ display: "flex", "align-items": "center", gap: "6px" }}>
                                <span>{r.runner_id}</span>
                                <Show when={r.labels?.elastic === "true"}>
                                  <span class="badge status-frontier">ELASTIC</span>
                                </Show>
                              </div>
                              <div style={{ color: "var(--text-muted)", "font-size": "10px" }}>
                                {r.hostname}
                                <Show when={r.labels && Object.keys(r.labels).length > 0}>
                                  {" · "}
                                  {Object.entries(r.labels ?? {})
                                    .map(([k, v]) => `${k}=${v}`)
                                    .join(" ")}
                                </Show>
                              </div>
                            </td>
                            <td>
                              <span class={`badge status-${r.status}`}>{r.status}</span>
                            </td>
                            <td>
                              <div>{r.supervision_driver}</div>
                              <div style={{ color: "var(--text-muted)", "font-size": "10px" }}>{r.workspace_fs}</div>
                            </td>
                            <td>
                              {r.cpu_cores}c · {formatBytes(r.memory_used_bytes)}/{formatBytes(r.memory_total_bytes)} · load {r.load_avg_1m.toFixed(2)}
                            </td>
                            <td>{r.active_steps}/{r.max_concurrent_steps}</td>
                            <td>
                              <Show when={r.gpus.length > 0} fallback={<span style={{ color: "var(--text-muted)" }}>CPU-only</span>}>
                                <For each={r.gpus}>
                                  {(g) => {
                                    const activeLease = () => rLeases().find((l) => l.device_id === g.device_id);
                                    return (
                                      <div style={{ "margin-bottom": "4px" }}>
                                        <span>{g.model}</span>{" "}
                                        <span style={{ color: "var(--text-muted)" }}>
                                          ({g.driver} · {formatBytes(g.vram_total_bytes)} · {g.supported_apis.join("/")})
                                        </span>{" "}
                                        <Show when={activeLease()}>
                                          {(al) => (
                                            <span class="badge status-frontier">
                                              {al().exclusive ? "EXCL" : "SHARED"} {al().step_id}
                                            </span>
                                          )}
                                        </Show>
                                      </div>
                                    );
                                  }}
                                </For>
                              </Show>
                            </td>
                            <td>
                              <div style={{ display: "flex", gap: "4px" }}>
                                <Show when={r.status === "online"} fallback={<button class="btn" onClick={() => doAction(r.runner_id, "uncordon")}>Uncordon</button>}>
                                  <button class="btn" onClick={() => doAction(r.runner_id, "cordon")}>Cordon</button>
                                  <button class="btn btn-danger" onClick={() => doAction(r.runner_id, "drain")}>Drain</button>
                                </Show>
                              </div>
                            </td>
                          </tr>
                        );
                      }}
                    </For>
                  </tbody>
                </table>
                </div>
              </div>
            )}
          </For>
        </Show>
      </div>
    </div>
  );
}
