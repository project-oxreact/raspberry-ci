import { For, Show, createEffect, createSignal, onMount } from "solid-js";
import { api, formatNsTime } from "../api";
import type { AuditEvent, RunDiff, RunSummary, SecretMetadata } from "../types";

interface VaultDiffViewProps {
  runs: RunSummary[];
}

export function VaultDiffView(props: VaultDiffViewProps) {
  const [secrets, setSecrets] = createSignal<SecretMetadata[]>([]);
  const [vaultAudit, setVaultAudit] = createSignal<AuditEvent[]>([]);
  const [name, setName] = createSignal("");
  const [value, setValue] = createSignal("");
  const [allowedSteps, setAllowedSteps] = createSignal("");
  const [notice, setNotice] = createSignal<string | null>(null);

  const [runA, setRunA] = createSignal("");
  const [runB, setRunB] = createSignal("");
  const [diff, setDiff] = createSignal<RunDiff | null>(null);

  const loadVault = async () => {
    const [s, a] = await Promise.all([api.listSecrets(), api.getVaultAudit()]);
    setSecrets(s);
    setVaultAudit(a);
  };

  onMount(() => {
    void loadVault();
  });

  createEffect(() => {
    if (!runA() && !runB() && props.runs.length >= 2) {
      setRunA(props.runs[1].run_id);
      setRunB(props.runs[0].run_id);
    }
  });

  const saveSecret = async (e: Event) => {
    e.preventDefault();
    if (!name().trim() || !value()) return;
    const steps = allowedSteps()
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const meta = await api.setSecret(name().trim(), value(), "default", steps);
    setNotice(`Encrypted ${meta.name}@v${meta.version} (XChaCha20-Poly1305) — commitment ${meta.hmac_commitment.slice(0, 26)}…`);
    setName("");
    setValue("");
    setAllowedSteps("");
    await loadVault();
  };

  const rotateKek = async () => {
    const res = await api.rotateMasterKey();
    setNotice(`Master KEK rotated; re-wrapped ${res.deks_rewrapped} DEKs without touching secret payloads.`);
    await loadVault();
  };

  const removeSecret = async (secretName: string) => {
    await api.deleteSecret(secretName);
    setNotice(`Deleted secret ${secretName}`);
    await loadVault();
  };

  const computeDiff = async () => {
    if (!runA() || !runB()) return;
    const d = await api.getDiff(runA(), runB());
    setDiff(d);
  };

  return (
    <div class="workspace">
      <div class="scroll-body vault-grid">
        {/* LEFT COLUMN: BUILT-IN ENCRYPTED VAULT */}
        <div class="vault-col">
          <div class="panel-header" style={{ padding: "6px 0", background: "transparent" }}>
            <span>Built-In Encrypted Vault (XChaCha20-Poly1305)</span>
            <button class="btn" onClick={rotateKek}>Rotate Master KEK</button>
          </div>

          <Show when={notice()}>
            <div class="code-block mono status-valid" style={{ "margin-top": "8px" }}>{notice()}</div>
          </Show>

          <form onSubmit={saveSecret} class="secret-form">
            <input placeholder="Secret name (e.g. test_dataset_token)" value={name()} onInput={(e) => setName(e.currentTarget.value)} required />
            <input type="password" placeholder="Plaintext value (never shown again)" value={value()} onInput={(e) => setValue(e.currentTarget.value)} required />
            <input placeholder="Allowed steps (comma-sep or empty for *)" value={allowedSteps()} onInput={(e) => setAllowedSteps(e.currentTarget.value)} />
            <button type="submit" class="btn btn-primary">Encrypt &amp; Store Secret</button>
          </form>

          <div class="section-title">Stored Secrets Metadata ({secrets().length})</div>
          <div class="table-wrap">
          <table class="dense mono">
            <thead>
              <tr>
                <th>NAME</th>
                <th>VER</th>
                <th>POLICY</th>
                <th>HMAC COMMITMENT</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              <For each={secrets()}>
                {(s) => (
                  <tr>
                    <td>{s.name}</td>
                    <td>v{s.version}</td>
                    <td>{s.allowed_steps.length ? s.allowed_steps.join(",") : "*"}</td>
                    <td title={s.hmac_commitment}>{s.hmac_commitment.slice(0, 22)}…</td>
                    <td>
                      <button class="btn btn-danger" onClick={() => removeSecret(s.name)}>Del</button>
                    </td>
                  </tr>
                )}
              </For>
            </tbody>
          </table>
          </div>

          <div class="section-title">Vault &amp; Lease Audit Log ({vaultAudit().length})</div>
          <div class="table-wrap">
          <table class="dense mono">
            <thead>
              <tr><th>TIME</th><th>EVENT</th><th>STEP</th><th>DETAIL</th></tr>
            </thead>
            <tbody>
              <For each={vaultAudit().slice(0, 20)}>
                {(ev) => (
                  <tr>
                    <td style={{ color: "var(--text-muted)", "white-space": "nowrap" }}>{formatNsTime(ev.timestamp_ns).slice(11, 19)}</td>
                    <td>{ev.event_type}</td>
                    <td>{ev.step_id ?? "-"}</td>
                    <td style={{ "word-break": "break-all", color: "var(--text-muted)" }}>{JSON.stringify(ev.payload)}</td>
                  </tr>
                )}
              </For>
            </tbody>
          </table>
          </div>
        </div>

        {/* RIGHT COLUMN: RUN & PLAN DIFF CONSOLE */}
        <div class="vault-col">
          <div class="panel-header" style={{ padding: "6px 0", background: "transparent" }}>
            <span>Run-to-Run Diff (Argv, Env/Secret HMAC, GPU Driver Drift)</span>
          </div>

          <div class="diff-controls">
            <select value={runA()} onChange={(e) => setRunA(e.currentTarget.value)}>
              <option value="">Select Base Run (A)…</option>
              <For each={props.runs}>
                {(r) => <option value={r.run_id}>{r.run_id} · {r.pipeline_name} ({r.status})</option>}
              </For>
            </select>
            <select value={runB()} onChange={(e) => setRunB(e.currentTarget.value)}>
              <option value="">Select Target Run (B)…</option>
              <For each={props.runs}>
                {(r) => <option value={r.run_id}>{r.run_id} · {r.pipeline_name} ({r.status})</option>}
              </For>
            </select>
            <button class="btn btn-primary" onClick={computeDiff}>Diff Runs</button>
          </div>

          <Show when={diff()}>
            {(d) => (
              <div class="mono">
                <div class="kv-grid">
                  <div class="kv-key">Comparison</div>
                  <div>{d().run_a} ({d().status_a}) → {d().run_b} ({d().status_b})</div>
                  <div class="kv-key">Added Steps</div>
                  <div class="status-valid">{d().added_steps.length ? d().added_steps.join(", ") : "none"}</div>
                  <div class="kv-key">Removed Steps</div>
                  <div class="status-failed">{d().removed_steps.length ? d().removed_steps.join(", ") : "none"}</div>
                </div>

                <div class="table-wrap">
                <table class="dense">
                  <thead>
                    <tr>
                      <th>STEP</th>
                      <th>STATUS</th>
                      <th>DUR DELTA</th>
                      <th>ENV / SECRET</th>
                      <th>GPU DRIVER DRIFT</th>
                    </tr>
                  </thead>
                  <tbody>
                    <For each={d().step_diffs}>
                      {(sd) => (
                        <tr>
                          <td>{sd.step_id}</td>
                          <td>{sd.status_a ?? "-"} → {sd.status_b ?? "-"}</td>
                          <td>{sd.duration_delta_ms !== undefined ? `${sd.duration_delta_ms > 0 ? "+" : ""}${sd.duration_delta_ms}ms` : "-"}</td>
                          <td>
                            {sd.env_drifts.length > 0
                              ? sd.env_drifts.map((e) => `${e.key}${e.secret_changed ? " [SECRET]" : ""}`).join(", ")
                              : "unchanged"}
                          </td>
                          <td>
                            {sd.gpu_drift ? (
                              <span class="status-degraded">
                                {sd.gpu_drift.driver_before ?? "-"} → {sd.gpu_drift.driver_after ?? "-"}
                              </span>
                            ) : (
                              "none"
                            )}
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
        </div>
      </div>
    </div>
  );
}
