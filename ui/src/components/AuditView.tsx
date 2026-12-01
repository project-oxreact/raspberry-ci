import { For, Show, createEffect, createSignal } from "solid-js";
import { api, formatNsTime, verifyAuditChainInBrowser, type BrowserVerifyResult } from "../api";
import type { AuditEvent } from "../types";

interface AuditViewProps {
  runId: string | null;
}

export function AuditView(props: AuditViewProps) {
  const [events, setEvents] = createSignal<AuditEvent[]>([]);
  const [actorFilter, setActorFilter] = createSignal("");
  const [typeFilter, setTypeFilter] = createSignal("");
  const [verifyRes, setVerifyRes] = createSignal<BrowserVerifyResult | null>(null);
  const [verifying, setVerifying] = createSignal(false);

  const load = async () => {
    const rid = props.runId ?? "all";
    const list = await api.getAudit(rid, {
      actor: actorFilter() || undefined,
      type: typeFilter() || undefined,
    });
    setEvents(list);
    setVerifyRes(null);
  };

  createEffect(() => {
    void props.runId;
    void load();
  });

  const runBrowserVerify = async () => {
    if (!props.runId) return;
    setVerifying(true);
    // Always verify the complete unfiltered chain for the run
    const fullChain = await api.getAudit(props.runId);
    const res = await verifyAuditChainInBrowser(fullChain);
    setVerifyRes(res);
    setVerifying(false);
  };

  return (
    <div class="workspace">
      <div class="panel-header">
        <div style={{ display: "flex", "align-items": "center", gap: "10px" }}>
          <span>Immutable Audit Ledger (SHA-256 Hash Chain + Ed25519)</span>
          <span class="mono" style={{ color: "var(--text)" }}>{props.runId ?? "all"}</span>
        </div>
        <div style={{ display: "flex", gap: "8px", "align-items": "center" }}>
          <input
            placeholder="Filter actor..."
            value={actorFilter()}
            onInput={(e) => setActorFilter(e.currentTarget.value)}
            onKeyDown={(e) => e.key === "Enter" && load()}
          />
          <input
            placeholder="Filter event_type..."
            value={typeFilter()}
            onInput={(e) => setTypeFilter(e.currentTarget.value)}
            onKeyDown={(e) => e.key === "Enter" && load()}
          />
          <button class="btn" onClick={load}>Filter</button>
          <Show when={props.runId}>
            <button class="btn btn-primary" onClick={runBrowserVerify} disabled={verifying()}>
              {verifying() ? "Verifying…" : "Verify Chain (WebCrypto)"}
            </button>
            <a
              href={`/v1/runs/${props.runId}/bundle.intoto.jsonl`}
              download={`${props.runId}.intoto.jsonl`}
              style={{ "text-decoration": "none" }}
            >
              <button class="btn">Export .intoto.jsonl</button>
            </a>
          </Show>
        </div>
      </div>

      <Show when={verifyRes()}>
        {(res) => (
          <div
            class="mono"
            style={{
              padding: "8px 12px",
              "border-bottom": "1px solid var(--border)",
              background: "var(--elevated)",
              display: "flex",
              "justify-content": "space-between",
              "align-items": "center",
            }}
          >
            <div>
              <span class={`badge ${res().valid ? "status-valid" : "status-tampered"}`}>
                {res().valid ? "CHAIN VERIFIED" : "INTEGRITY FAILURE"}
              </span>{" "}
              Checked {res().checked} events · SHA-256 chain {res().valid ? "INTACT" : "BROKEN"} · WebCrypto Ed25519:{" "}
              {res().ed25519Verified ? "VERIFIED" : "UNSUPPORTED BY BROWSER (use `rci verify`)"}
            </div>
            <div style={{ color: "var(--text-muted)" }}>HEAD {res().headHash.slice(0, 28)}…</div>
          </div>
        )}
      </Show>

      <div class="scroll-body" style={{ padding: 0 }}>
        <table class="dense mono">
          <thead>
            <tr>
              <th style={{ width: "56px" }}>SEQ</th>
              <th style={{ width: "180px" }}>TIMESTAMP</th>
              <th style={{ width: "160px" }}>ACTOR</th>
              <th style={{ width: "210px" }}>EVENT_TYPE</th>
              <th style={{ width: "160px" }}>NODE</th>
              <th>DETAIL</th>
              <th style={{ width: "170px" }}>EVENT_HASH</th>
            </tr>
          </thead>
          <tbody>
            <For each={events()}>
              {(ev) => (
                <tr>
                  <td>#{ev.seq}</td>
                  <td style={{ color: "var(--text-muted)" }}>{formatNsTime(ev.timestamp_ns)}</td>
                  <td>
                    <span>{ev.actor.id}</span>
                    <div style={{ color: "var(--text-muted)", "font-size": "10px" }}>{ev.actor.kind}</div>
                  </td>
                  <td style={{ color: ev.event_type.includes("Failed") ? "var(--fail)" : ev.event_type.startsWith("sys.") ? "var(--active)" : "var(--text)" }}>
                    {ev.event_type}
                  </td>
                  <td>{ev.step_id ?? "-"}</td>
                  <td style={{ "max-width": "420px", "word-break": "break-all", color: "var(--text-muted)" }}>
                    {JSON.stringify(ev.payload)}
                  </td>
                  <td title={ev.event_hash}>{ev.event_hash.slice(0, 22)}…</td>
                </tr>
              )}
            </For>
          </tbody>
        </table>
      </div>
    </div>
  );
}
