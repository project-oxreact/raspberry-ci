use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::frontier::FrontierSnapshot;
use crate::ledger::{EnvVarProvenance, StepManifest};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvDrift {
    pub key: String,
    pub before: Option<EnvVarProvenance>,
    pub after: Option<EnvVarProvenance>,
    pub secret_changed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuDrift {
    pub model_before: Option<String>,
    pub model_after: Option<String>,
    pub driver_before: Option<String>,
    pub driver_after: Option<String>,
    pub peak_vram_before: Option<u64>,
    pub peak_vram_after: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepDiff {
    pub step_id: String,
    pub status_a: Option<String>,
    pub status_b: Option<String>,
    pub argv_changed: bool,
    pub argv_a: Option<Vec<String>>,
    pub argv_b: Option<Vec<String>>,
    pub exit_code_a: Option<i32>,
    pub exit_code_b: Option<i32>,
    pub duration_ms_a: Option<u64>,
    pub duration_ms_b: Option<u64>,
    pub duration_delta_ms: Option<i64>,
    pub env_drifts: Vec<EnvDrift>,
    pub gpu_drift: Option<GpuDrift>,
    pub log_merkle_root_changed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunDiff {
    pub run_a: String,
    pub run_b: String,
    pub pipeline_a: String,
    pub pipeline_b: String,
    pub status_a: String,
    pub status_b: String,
    pub added_steps: Vec<String>,
    pub removed_steps: Vec<String>,
    pub step_diffs: Vec<StepDiff>,
}

pub fn diff_runs(
    snap_a: &FrontierSnapshot,
    manifests_a: &BTreeMap<String, StepManifest>,
    snap_b: &FrontierSnapshot,
    manifests_b: &BTreeMap<String, StepManifest>,
) -> RunDiff {
    let keys_a: BTreeSet<&String> = snap_a.nodes.keys().collect();
    let keys_b: BTreeSet<&String> = snap_b.nodes.keys().collect();

    let added_steps: Vec<String> = keys_b.difference(&keys_a).map(|s| (*s).clone()).collect();
    let removed_steps: Vec<String> = keys_a.difference(&keys_b).map(|s| (*s).clone()).collect();

    let all_steps: BTreeSet<String> = keys_a
        .union(&keys_b)
        .map(|s| (*s).clone())
        .collect();

    let mut step_diffs = Vec::new();
    for step_id in all_steps {
        let node_a = snap_a.nodes.get(&step_id);
        let node_b = snap_b.nodes.get(&step_id);
        let man_a = manifests_a.get(&step_id);
        let man_b = manifests_b.get(&step_id);

        let argv_a = man_a
            .map(|m| m.argv.clone())
            .or_else(|| node_a.map(|n| n.spec.exec.clone()));
        let argv_b = man_b
            .map(|m| m.argv.clone())
            .or_else(|| node_b.map(|n| n.spec.exec.clone()));
        let argv_changed = argv_a != argv_b;

        let dur_a = man_a.and_then(|m| m.duration_ms);
        let dur_b = man_b.and_then(|m| m.duration_ms);
        let duration_delta_ms = match (dur_a, dur_b) {
            (Some(a), Some(b)) => Some(b as i64 - a as i64),
            _ => None,
        };

        let env_drifts = diff_env(
            man_a.map(|m| m.env_provenance.as_slice()).unwrap_or(&[]),
            man_b.map(|m| m.env_provenance.as_slice()).unwrap_or(&[]),
        );

        let gpu_a = man_a.and_then(|m| m.gpu_binding.as_ref());
        let gpu_b = man_b.and_then(|m| m.gpu_binding.as_ref());
        let gpu_drift = if gpu_a.is_some() || gpu_b.is_some() {
            let model_a = gpu_a.map(|g| g.model.clone());
            let model_b = gpu_b.map(|g| g.model.clone());
            let driver_a = gpu_a.map(|g| g.driver.clone());
            let driver_b = gpu_b.map(|g| g.driver.clone());
            let vram_a = gpu_a.and_then(|g| g.peak_vram_bytes);
            let vram_b = gpu_b.and_then(|g| g.peak_vram_bytes);
            if model_a != model_b || driver_a != driver_b || vram_a != vram_b {
                Some(GpuDrift {
                    model_before: model_a,
                    model_after: model_b,
                    driver_before: driver_a,
                    driver_after: driver_b,
                    peak_vram_before: vram_a,
                    peak_vram_after: vram_b,
                })
            } else {
                None
            }
        } else {
            None
        };

        let log_merkle_root_changed =
            man_a.and_then(|m| m.log_merkle_root.as_ref()) != man_b.and_then(|m| m.log_merkle_root.as_ref());

        step_diffs.push(StepDiff {
            step_id,
            status_a: node_a.map(|n| n.state.as_str().to_string()),
            status_b: node_b.map(|n| n.state.as_str().to_string()),
            argv_changed,
            argv_a,
            argv_b,
            exit_code_a: man_a.and_then(|m| m.exit_code).or_else(|| node_a.and_then(|n| n.exit_code)),
            exit_code_b: man_b.and_then(|m| m.exit_code).or_else(|| node_b.and_then(|n| n.exit_code)),
            duration_ms_a: dur_a,
            duration_ms_b: dur_b,
            duration_delta_ms,
            env_drifts,
            gpu_drift,
            log_merkle_root_changed,
        });
    }

    RunDiff {
        run_a: snap_a.run_id.clone(),
        run_b: snap_b.run_id.clone(),
        pipeline_a: snap_a.pipeline_name.clone(),
        pipeline_b: snap_b.pipeline_name.clone(),
        status_a: snap_a.status.clone(),
        status_b: snap_b.status.clone(),
        added_steps,
        removed_steps,
        step_diffs,
    }
}

fn diff_env(a: &[EnvVarProvenance], b: &[EnvVarProvenance]) -> Vec<EnvDrift> {
    let map_a: BTreeMap<&str, &EnvVarProvenance> = a.iter().map(|e| (e.key.as_str(), e)).collect();
    let map_b: BTreeMap<&str, &EnvVarProvenance> = b.iter().map(|e| (e.key.as_str(), e)).collect();

    let mut keys = BTreeSet::new();
    keys.extend(map_a.keys().copied());
    keys.extend(map_b.keys().copied());

    let mut drifts = Vec::new();
    for k in keys {
        let va = map_a.get(k).copied();
        let vb = map_b.get(k).copied();
        if va != vb {
            let secret_changed = va.is_some_and(|e| e.is_secret)
                || vb.is_some_and(|e| e.is_secret);
            drifts.push(EnvDrift {
                key: k.to_string(),
                before: va.cloned(),
                after: vb.cloned(),
                secret_changed,
            });
        }
    }
    drifts
}
