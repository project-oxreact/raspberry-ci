import type {
  AuditEvent,
  FrontierSnapshot,
  GpuSlotLease,
  LogFrame,
  RunDiff,
  RunnerRecord,
  RunSummary,
  SecretMetadata,
  ServerInfo,
  StepManifest,
  StepTrace,
} from "./types";

const GENESIS_PREV_HASH =
  "sha256:0000000000000000000000000000000000000000000000000000000000000000";

async function jsonReq<T>(url: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(url, init);
  if (!resp.ok) {
    const txt = await resp.text();
    throw new Error(`${resp.status}: ${txt}`);
  }
  return (await resp.json()) as T;
}

export const api = {
  getInfo: () => jsonReq<ServerInfo>("/v1/info"),
  listRuns: () => jsonReq<RunSummary[]>("/v1/runs?limit=100"),
  createRun: (pipeline_toml: string) =>
    jsonReq<{ run_id: string; pipeline_name: string; status: string }>("/v1/runs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ pipeline_toml, trigger_source: "ui" }),
    }),
  getFrontier: (runId: string) => jsonReq<FrontierSnapshot>(`/v1/runs/${runId}/frontier`),
  subscribeFrontier: (runId: string, onSnap: (s: FrontierSnapshot) => void): (() => void) => {
    const es = new EventSource(`/v1/runs/${runId}/frontier?watch=true`);
    es.addEventListener("frontier", (ev) => {
      try {
        onSnap(JSON.parse((ev as MessageEvent).data) as FrontierSnapshot);
      } catch {
        // ignore malformed chunk
      }
    });
    return () => es.close();
  },
  getStepManifest: (runId: string, stepId: string) =>
    jsonReq<StepManifest>(`/v1/runs/${runId}/steps/${encodeURIComponent(stepId)}/manifest`),
  getStepTrace: (runId: string, stepId: string) =>
    jsonReq<StepTrace>(`/v1/runs/${runId}/steps/${encodeURIComponent(stepId)}/trace`),
  getStepLogs: async (runId: string, stepId: string): Promise<LogFrame[]> => {
    const resp = await fetch(`/v1/runs/${runId}/steps/${encodeURIComponent(stepId)}/logs`);
    if (!resp.ok) return [];
    const text = await resp.text();
    return text
      .split("\n")
      .filter((l) => l.trim().length > 0)
      .map((l) => JSON.parse(l) as LogFrame);
  },
  getAudit: (runId: string, params?: { actor?: string; type?: string; step?: string }) => {
    const q = new URLSearchParams();
    if (params?.actor) q.set("actor", params.actor);
    if (params?.type) q.set("type", params.type);
    if (params?.step) q.set("step", params.step);
    const qs = q.toString();
    return jsonReq<AuditEvent[]>(`/v1/runs/${runId}/audit${qs ? `?${qs}` : ""}`);
  },
  getDiff: (runA: string, runB: string) =>
    jsonReq<RunDiff>(`/v1/diff?a=${encodeURIComponent(runA)}&b=${encodeURIComponent(runB)}`),
  listSecrets: () => jsonReq<SecretMetadata[]>("/v1/vault/secrets"),
  setSecret: (name: string, value: string, scope: string, allowed_steps: string[]) =>
    jsonReq<SecretMetadata>(`/v1/vault/secrets/${encodeURIComponent(name)}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ value, scope, allowed_steps, actor: "ui" }),
    }),
  deleteSecret: (name: string, scope = "default") =>
    jsonReq<{ deleted: boolean }>(`/v1/vault/secrets/${encodeURIComponent(name)}?scope=${encodeURIComponent(scope)}`, {
      method: "DELETE",
    }),
  rotateMasterKey: () =>
    jsonReq<{ rotated: boolean; deks_rewrapped: number }>("/v1/vault/rotate-master-key", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    }),
  getVaultAudit: () => jsonReq<AuditEvent[]>("/v1/vault/audit"),
  listFleet: () =>
    jsonReq<{ runners: RunnerRecord[]; active_gpu_leases: GpuSlotLease[] }>("/v1/fleet/runners"),
  createEnrollToken: () =>
    jsonReq<{ token: string; ttl_secs: number }>("/v1/fleet/tokens", { method: "POST" }),
  fleetAction: (runnerId: string, action: "cordon" | "drain" | "uncordon", reason: string) =>
    jsonReq<RunnerRecord>(`/v1/fleet/runners/${encodeURIComponent(runnerId)}/${action}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ reason, actor: "ui" }),
    }),
};

function canonicalize(val: unknown): unknown {
  if (val === null || typeof val !== "object") return val;
  if (Array.isArray(val)) return val.map(canonicalize);
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(val as Record<string, unknown>).sort()) {
    sorted[key] = canonicalize((val as Record<string, unknown>)[key]);
  }
  return sorted;
}

function hexToBytes(hex: string): Uint8Array<ArrayBuffer> {
  const clean = hex.replace(/^ed25519:/, "");
  const out = new Uint8Array(new ArrayBuffer(clean.length / 2));
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHex(bytes: ArrayBuffer): string {
  return Array.from(new Uint8Array(bytes))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export interface BrowserVerifyResult {
  valid: boolean;
  checked: number;
  ed25519Verified: boolean;
  headHash: string;
  errors: string[];
}

/**
 * In-browser WebCrypto SHA-256 hash chain + Ed25519 signature verifier.
 * Independently checks canonical JSON preimages, prev_hash links, and Ed25519 signatures.
 */
export async function verifyAuditChainInBrowser(events: AuditEvent[]): Promise<BrowserVerifyResult> {
  const errors: string[] = [];
  let expectedPrev = GENESIS_PREV_HASH;
  let expectedSeq = 1;
  let ed25519Verified = true;
  const enc = new TextEncoder();

  for (const ev of events) {
    if (ev.seq !== expectedSeq) {
      errors.push(`seq ${ev.seq}: expected seq ${expectedSeq}`);
    }
    if (ev.prev_hash !== expectedPrev) {
      errors.push(`seq ${ev.seq}: prev_hash broken`);
    }

    const preimageObj = {
      actor: canonicalize(ev.actor),
      event_type: ev.event_type,
      payload: canonicalize(ev.payload),
      prev_hash: ev.prev_hash,
      run_id: ev.run_id,
      seq: ev.seq,
      step_id: ev.step_id ?? null,
      timestamp_ns: ev.timestamp_ns,
    };
    const canonicalStr = JSON.stringify(preimageObj);
    const digest = await crypto.subtle.digest("SHA-256", enc.encode(canonicalStr));
    const recomputed = `sha256:${bytesToHex(digest)}`;
    if (recomputed !== ev.event_hash) {
      errors.push(`seq ${ev.seq}: SHA-256 mismatch (expected ${recomputed}, got ${ev.event_hash})`);
    }

    // Attempt native WebCrypto Ed25519 verification
    try {
      const pkRaw = hexToBytes(ev.signer_pubkey);
      const sigRaw = hexToBytes(ev.signature);
      const key = await crypto.subtle.importKey("raw", pkRaw, { name: "Ed25519" }, false, ["verify"]);
      const ok = await crypto.subtle.verify("Ed25519", key, sigRaw, enc.encode(ev.event_hash));
      if (!ok) {
        errors.push(`seq ${ev.seq}: Ed25519 signature INVALID`);
      }
    } catch {
      ed25519Verified = false;
    }

    expectedPrev = ev.event_hash;
    expectedSeq = ev.seq + 1;
  }

  return {
    valid: errors.length === 0,
    checked: events.length,
    ed25519Verified,
    headHash: expectedPrev,
    errors,
  };
}

export function formatBytes(bytes?: number): string {
  if (bytes === undefined || bytes === null) return "-";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} KiB`;
  if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(1)} MiB`;
  return `${(bytes / 1024 ** 3).toFixed(2)} GiB`;
}

export function formatNsTime(ns?: number): string {
  if (!ns) return "-";
  const d = new Date(Math.floor(ns / 1_000_000));
  return d.toISOString().replace("T", " ").replace("Z", "");
}
