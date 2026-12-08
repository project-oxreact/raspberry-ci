use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use anyhow::Result;
use rci_core::frontier::NodeState;
use rci_core::gpu::{RunnerRecord, RunnerStatus};
use rci_core::ledger::{Actor, ActorKind};
use rci_core::pipeline::TargetTuple;
use rci_core::{generate_ulid_short, new_runner_id};

use crate::elastic::config::{ElasticConfig, is_supported_elastic_target};
use crate::elastic::provider::{CapacityProvider, Clock, LaunchError, LaunchRequest};
use crate::state::{ServerState, mint_enrollment_token};

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct TrackedInstance {
    pub instance_id: String,
    pub runner_id: String,
    pub target: TargetTuple,
    pub instance_type: String,
    pub vcpus: u32,
    pub launched_at_ns: u64,
    pub first_seen_online_ns: Option<u64>,
    pub idle_since_ns: Option<u64>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReconcileReport {
    pub adopted: Vec<String>,
    pub terminated: Vec<String>,
    pub pruned_runners: Vec<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TickReport {
    pub launched: Vec<String>,
    pub terminated: Vec<String>,
    pub no_capacity: Vec<String>,
    pub launch_errors: Vec<String>,
}

pub struct ElasticScaler<P: CapacityProvider, C: Clock> {
    config: ElasticConfig,
    provider: P,
    clock: Arc<C>,
    instances: HashMap<String, TrackedInstance>,
    demand_since: HashMap<TargetTuple, u64>,
}

impl<P: CapacityProvider, C: Clock> ElasticScaler<P, C> {
    pub fn new(config: ElasticConfig, provider: P, clock: Arc<C>) -> Self {
        Self {
            config,
            provider,
            clock,
            instances: HashMap::new(),
            demand_since: HashMap::new(),
        }
    }

    #[allow(dead_code)]
    pub fn tracked_instances(&self) -> &HashMap<String, TrackedInstance> {
        &self.instances
    }

    /// Reconciles live cloud instances tagged for this server on control-plane startup.
    /// Adopts valid running/pending instances, terminates expired/stuck/excess ones,
    /// and cleans up orphaned elastic runner records in SQLite.
    pub async fn reconcile_on_start(&mut self, state: &ServerState) -> Result<ReconcileReport> {
        let mut report = ReconcileReport::default();
        if !self.config.enabled {
            return Ok(report);
        }

        let now = self.clock.now_ns();
        let max_lifetime_ns = self.config.max_lifetime_secs.saturating_mul(1_000_000_000);
        let launch_timeout_ns = self.config.launch_timeout_secs.saturating_mul(1_000_000_000);

        let runners = state.store.list_runners()?;
        let runner_by_id: HashMap<String, RunnerRecord> = runners
            .iter()
            .map(|r| (r.runner_id.clone(), r.clone()))
            .collect();

        let mut managed = self.provider.list_managed(&self.config.server_id).await?;
        managed.sort_by_key(|m| m.launched_at_ns);

        let mut live_runner_ids = HashSet::new();
        let mut adopted_vcpus: u32 = 0;

        for inst in managed {
            if !inst.state.is_live() {
                continue;
            }
            let age_ns = now.saturating_sub(inst.launched_at_ns);
            let runner_rec = runner_by_id.get(&inst.runner_id);
            let is_registered_online = runner_rec
                .is_some_and(|r| r.status != RunnerStatus::Offline);

            let terminate_reason = if age_ns >= max_lifetime_ns {
                Some("startup reconcile: exceeded max lifetime")
            } else if !is_registered_online && age_ns >= launch_timeout_ns {
                Some("startup reconcile: never enrolled within launch timeout")
            } else if self.instances.len() >= self.config.max_instances {
                Some("startup reconcile: exceeds configured max_instances cap")
            } else if adopted_vcpus.saturating_add(inst.vcpus) > self.config.max_vcpus {
                Some("startup reconcile: exceeds configured max_vcpus budget")
            } else {
                None
            };

            if let Some(reason) = terminate_reason {
                if let Err(e) = self.provider.terminate(&inst.instance_id).await {
                    tracing::error!(
                        instance_id = %inst.instance_id,
                        error = %e,
                        "failed to terminate instance during startup reconcile"
                    );
                    continue;
                }
                let _ = state.remove_runner_audited(
                    &inst.runner_id,
                    ActorKind::Server,
                    "elastic-scaler",
                    Some(reason.to_string()),
                );
                self.audit_elastic(
                    state,
                    "ElasticInstanceTerminated",
                    now,
                    serde_json::json!({
                        "instance_id": inst.instance_id,
                        "runner_id": inst.runner_id,
                        "target": inst.target.display_key(),
                        "reason": reason,
                    }),
                );
                report.terminated.push(inst.instance_id);
                continue;
            }

            let first_seen_online_ns = if is_registered_online { Some(now) } else { None };
            let idle_since_ns = if runner_rec.is_some_and(|r| {
                r.status != RunnerStatus::Offline && r.active_steps == 0
            }) {
                Some(now)
            } else {
                None
            };

            live_runner_ids.insert(inst.runner_id.clone());
            adopted_vcpus = adopted_vcpus.saturating_add(inst.vcpus);
            self.instances.insert(
                inst.instance_id.clone(),
                TrackedInstance {
                    instance_id: inst.instance_id.clone(),
                    runner_id: inst.runner_id.clone(),
                    target: inst.target.clone(),
                    instance_type: inst.instance_type.clone(),
                    vcpus: inst.vcpus,
                    launched_at_ns: inst.launched_at_ns,
                    first_seen_online_ns,
                    idle_since_ns,
                },
            );
            self.audit_elastic(
                state,
                "ElasticInstanceAdopted",
                now,
                serde_json::json!({
                    "instance_id": inst.instance_id,
                    "runner_id": inst.runner_id,
                    "target": inst.target.display_key(),
                    "instance_type": inst.instance_type,
                }),
            );
            report.adopted.push(inst.instance_id);
        }

        // Prune SQLite fleet entries for elastic runners whose EC2 instances no longer exist
        for r in runners {
            if r.is_elastic() && !live_runner_ids.contains(&r.runner_id) {
                let removed = state.remove_runner_audited(
                    &r.runner_id,
                    ActorKind::Server,
                    "elastic-scaler",
                    Some("startup reconcile: cloud instance no longer exists".to_string()),
                )?;
                if removed {
                    report.pruned_runners.push(r.runner_id);
                }
            }
        }

        Ok(report)
    }

    /// Evaluates scale-down/backstop timers and scale-up demand for a single control-plane tick.
    pub async fn tick(&mut self, state: &ServerState) -> Result<TickReport> {
        let mut report = TickReport::default();
        if !self.config.enabled {
            return Ok(report);
        }

        let now = self.clock.now_ns();
        let idle_timeout_ns = self.config.idle_timeout_secs.saturating_mul(1_000_000_000);
        let max_lifetime_ns = self.config.max_lifetime_secs.saturating_mul(1_000_000_000);
        let launch_timeout_ns = self.config.launch_timeout_secs.saturating_mul(1_000_000_000);
        let grace_ns = self.config.scale_up_grace_secs.saturating_mul(1_000_000_000);

        // 1. Sync tracked instances with fleet state and evaluate scale-down / backstops
        let runners = state.store.list_runners()?;
        let runner_map: HashMap<String, RunnerRecord> = runners
            .into_iter()
            .map(|r| (r.runner_id.clone(), r))
            .collect();

        let pending_by_runner: HashSet<String> = {
            let broker = state.broker.lock().unwrap();
            broker
                .pending_dispatches
                .iter()
                .filter(|(_, q)| !q.is_empty())
                .map(|(rid, _)| rid.clone())
                .collect()
        };

        let mut to_terminate: Vec<(String, String, &'static str, bool)> = Vec::new();
        // tuple: (instance_id, runner_id, reason, require_idle_recheck_after_cordon)

        for tracked in self.instances.values_mut() {
            let age_ns = now.saturating_sub(tracked.launched_at_ns);
            let rec = runner_map.get(&tracked.runner_id);
            let has_pending = pending_by_runner.contains(&tracked.runner_id);

            if let Some(r) = rec {
                if r.status != RunnerStatus::Offline && tracked.first_seen_online_ns.is_none() {
                    tracked.first_seen_online_ns = Some(now);
                }

                let is_busy = r.active_steps > 0 || has_pending;
                if r.status == RunnerStatus::Offline {
                    // Instance died or was Spot-reclaimed and reaped by heartbeat monitor
                    to_terminate.push((
                        tracked.instance_id.clone(),
                        tracked.runner_id.clone(),
                        "runner offline",
                        false,
                    ));
                    continue;
                }

                if is_busy {
                    tracked.idle_since_ns = None;
                } else {
                    tracked.idle_since_ns.get_or_insert(now);
                }

                // Hard backstop: max lifetime exceeded (default 6h)
                if age_ns >= max_lifetime_ns {
                    to_terminate.push((
                        tracked.instance_id.clone(),
                        tracked.runner_id.clone(),
                        "max lifetime reached",
                        false,
                    ));
                    continue;
                }

                // Cordoned (e.g. Spot rebalance/interruption) and drained to 0 active steps
                if matches!(r.status, RunnerStatus::Cordoned | RunnerStatus::Draining) && !is_busy {
                    to_terminate.push((
                        tracked.instance_id.clone(),
                        tracked.runner_id.clone(),
                        "cordoned elastic runner drained",
                        false,
                    ));
                    continue;
                }

                // Idle scale-down (default 10m)
                if let Some(idle_since) = tracked.idle_since_ns
                    && now.saturating_sub(idle_since) >= idle_timeout_ns
                {
                    to_terminate.push((
                        tracked.instance_id.clone(),
                        tracked.runner_id.clone(),
                        "idle timeout",
                        true,
                    ));
                }
            } else {
                // Not yet enrolled in rci-server
                if age_ns >= max_lifetime_ns {
                    to_terminate.push((
                        tracked.instance_id.clone(),
                        tracked.runner_id.clone(),
                        "max lifetime reached before enrollment",
                        false,
                    ));
                } else if tracked.first_seen_online_ns.is_none() && age_ns >= launch_timeout_ns {
                    to_terminate.push((
                        tracked.instance_id.clone(),
                        tracked.runner_id.clone(),
                        "launch timeout (runner never enrolled)",
                        false,
                    ));
                }
            }
        }

        for (instance_id, runner_id, reason, recheck_idle) in to_terminate {
            // Cordon registered runner first so no new dispatches land while terminating
            let was_registered = runner_map.contains_key(&runner_id);
            if was_registered {
                let _ = state.update_runner_status_audited(
                    &runner_id,
                    RunnerStatus::Cordoned,
                    "elastic-scaler",
                    Some(reason.to_string()),
                );
            }

            if recheck_idle && was_registered {
                // Verify no step snuck onto this runner right before cordon took effect
                let still_idle = state
                    .store
                    .list_runners()
                    .ok()
                    .and_then(|list| list.into_iter().find(|r| r.runner_id == runner_id))
                    .is_none_or(|r| r.active_steps == 0)
                    && !state
                        .broker
                        .lock()
                        .unwrap()
                        .pending_dispatches
                        .get(&runner_id)
                        .is_some_and(|q| !q.is_empty());

                if !still_idle {
                    // Let the snuck-in step finish while runner stays cordoned (draining).
                    if let Some(t) = self.instances.get_mut(&instance_id) {
                        t.idle_since_ns = None;
                    }
                    continue;
                }
            }

            match self.provider.terminate(&instance_id).await {
                Ok(()) => {
                    let target_key = self
                        .instances
                        .remove(&instance_id)
                        .map(|t| t.target.display_key())
                        .unwrap_or_else(|| "unknown".to_string());
                    let _ = state.remove_runner_audited(
                        &runner_id,
                        ActorKind::Server,
                        "elastic-scaler",
                        Some(reason.to_string()),
                    );
                    self.audit_elastic(
                        state,
                        "ElasticInstanceTerminated",
                        now,
                        serde_json::json!({
                            "instance_id": instance_id,
                            "runner_id": runner_id,
                            "target": target_key,
                            "reason": reason,
                        }),
                    );
                    report.terminated.push(instance_id);
                }
                Err(e) => {
                    tracing::error!(
                        instance_id = %instance_id,
                        runner_id = %runner_id,
                        error = %e,
                        "failed to terminate elastic instance"
                    );
                }
            }
        }

        // 2. Compute unmet CPU-only frontier demand per configured elastic target
        let demand = self.compute_unmet_demand(state);

        // Clear grace timers for targets whose demand has drained
        let configured_targets = self.config.configured_target_keys();
        for target in &configured_targets {
            if demand.get(target).copied().unwrap_or(0) == 0 {
                self.demand_since.remove(target);
            }
        }

        // Collect targets eligible for scale-up (ordered by oldest waiting demand first)
        let mut eligible_targets: Vec<(TargetTuple, usize, u64)> = Vec::new();
        for (target, count) in demand {
            if count == 0 {
                continue;
            }
            let first_seen = *self.demand_since.entry(target.clone()).or_insert(now);
            if now.saturating_sub(first_seen) >= grace_ns {
                eligible_targets.push((target, count, first_seen));
            }
        }
        eligible_targets.sort_by_key(|(t, _, first_seen)| (*first_seen, t.display_key()));

        // 3. Scale up while strictly honoring global max_instances cap, max_vcpus budget, and in-flight launches
        let mut used_vcpus: u32 = self.instances.values().map(|i| i.vcpus).sum();

        for (target, demand_count, _) in eligible_targets {
            let launching_for_target = self
                .instances
                .values()
                .filter(|i| i.target == target && i.first_seen_online_ns.is_none())
                .count();

            let needed = demand_count.saturating_sub(launching_for_target);
            if needed == 0 {
                continue;
            }

            let remaining_cap = self.config.max_instances.saturating_sub(self.instances.len());
            if remaining_cap == 0 {
                break;
            }
            let est_vcpus = self.config.max_vcpus_for_target(&target);
            let remaining_vcpu_slots = self
                .config
                .max_vcpus
                .saturating_sub(used_vcpus)
                .checked_div(est_vcpus)
                .map(|v| v as usize)
                .unwrap_or(remaining_cap);
            let to_launch = needed.min(remaining_cap).min(remaining_vcpu_slots);
            if to_launch == 0 {
                continue;
            }

            let mut hit_no_capacity = false;
            for _ in 0..to_launch {
                let short = generate_ulid_short().to_ascii_lowercase();
                let suffix = format!("ec2_{}", &short[..8.min(short.len())]);
                let runner_id = new_runner_id(&target.os, &target.arch, &suffix);
                let token = mint_enrollment_token(&state.store, self.config.token_ttl_secs)?;

                let mut tags = BTreeMap::new();
                tags.insert("rci:managed".to_string(), "true".to_string());
                tags.insert("rci:server".to_string(), self.config.server_id.clone());
                tags.insert("rci:runner-id".to_string(), runner_id.clone());
                tags.insert("rci:target".to_string(), target.display_key());
                tags.insert(
                    "Name".to_string(),
                    format!("rci-elastic-{}-{}", target.arch, &short[..6.min(short.len())]),
                );

                let req = LaunchRequest {
                    server_id: self.config.server_id.clone(),
                    runner_id: runner_id.clone(),
                    target: target.clone(),
                    enrollment_token: token,
                    tags,
                };

                match self.provider.launch(req).await {
                    Ok(inst) => {
                        used_vcpus = used_vcpus.saturating_add(inst.vcpus);
                        self.instances.insert(
                            inst.instance_id.clone(),
                            TrackedInstance {
                                instance_id: inst.instance_id.clone(),
                                runner_id: inst.runner_id.clone(),
                                target: inst.target.clone(),
                                instance_type: inst.instance_type.clone(),
                                vcpus: inst.vcpus,
                                launched_at_ns: inst.launched_at_ns,
                                first_seen_online_ns: None,
                                idle_since_ns: None,
                            },
                        );
                        self.audit_elastic(
                            state,
                            "ElasticInstanceLaunched",
                            now,
                            serde_json::json!({
                                "instance_id": inst.instance_id,
                                "runner_id": inst.runner_id,
                                "target": inst.target.display_key(),
                                "instance_type": inst.instance_type,
                                "vcpus": inst.vcpus,
                            }),
                        );
                        report.launched.push(inst.instance_id);
                    }
                    Err(LaunchError::NoCapacity(msg)) => {
                        tracing::warn!(
                            target = %target.display_key(),
                            reason = %msg,
                            "elastic launch skipped: no Spot capacity or vCPU quota available"
                        );
                        self.audit_elastic(
                            state,
                            "ElasticNoCapacity",
                            now,
                            serde_json::json!({
                                "runner_id": runner_id,
                                "target": target.display_key(),
                                "reason": msg,
                            }),
                        );
                        report.no_capacity.push(msg);
                        hit_no_capacity = true;
                        break;
                    }
                    Err(LaunchError::Other(e)) => {
                        let msg = e.to_string();
                        self.audit_elastic(
                            state,
                            "ElasticLaunchFailed",
                            now,
                            serde_json::json!({
                                "runner_id": runner_id,
                                "target": target.display_key(),
                                "error": msg,
                            }),
                        );
                        report.launch_errors.push(msg);
                        break;
                    }
                }
            }
            if hit_no_capacity {
                break;
            }
        }

        Ok(report)
    }

    fn compute_unmet_demand(&self, state: &ServerState) -> HashMap<TargetTuple, usize> {
        let mut demand: HashMap<TargetTuple, usize> = HashMap::new();
        let online_runner_ids: HashSet<String> = state
            .store
            .list_runners()
            .unwrap_or_default()
            .into_iter()
            .filter(|r| r.status == RunnerStatus::Online)
            .map(|r| r.runner_id)
            .collect();

        let active_runs = state.active_runs.lock().unwrap();
        let mut counted_affinity_groups: HashSet<(String, String)> = HashSet::new();

        for (run_id, active) in active_runs.iter() {
            if active.graph.is_finished() {
                continue;
            }
            for node in active.graph.nodes.values() {
                if node.state != NodeState::Frontier {
                    continue;
                }
                // Elastic EC2 Spot instances are CPU-only; never launch them for GPU steps
                if node.spec.resources.gpu > 0 {
                    continue;
                }
                let Some(target) = node.spec.target.as_ref() else {
                    continue;
                };
                if !is_supported_elastic_target(target) {
                    continue;
                }
                if !self.config.aws.targets.contains_key(&target.display_key()) {
                    continue;
                }
                if let Some(key) = node.spec.effective_affinity_key() {
                    // Never count steps waiting for a pinned, online runner as unmet demand
                    if let Some(pinned_id) = active.graph.affinity_pins.get(&key) {
                        if online_runner_ids.contains(pinned_id) {
                            continue;
                        }
                        // Also skip if the pinned runner is cordoned/draining and still finishing
                        // a running step in this group (once it finishes, the group will unpin).
                        let pinned_still_running_group = active.graph.nodes.values().any(|other| {
                            other.spec.effective_affinity_key().as_deref() == Some(key.as_str())
                                && other.assigned_runner.as_deref() == Some(pinned_id.as_str())
                                && matches!(
                                    other.state,
                                    NodeState::Running | NodeState::Ready | NodeState::Stopping
                                )
                        });
                        if pinned_still_running_group {
                            continue;
                        }
                    }
                    // Never launch CPU-only EC2 Spot instances for an affinity group that contains GPU steps
                    let group_needs_gpu = active.graph.nodes.values().any(|other| {
                        !other.state.is_terminal()
                            && other.spec.resources.gpu > 0
                            && other.spec.effective_affinity_key().as_deref() == Some(key.as_str())
                    });
                    if group_needs_gpu {
                        continue;
                    }
                    // At most 1 instance can take an unpinned affinity group within a single run
                    if !counted_affinity_groups.insert((run_id.clone(), key)) {
                        continue;
                    }
                }
                *demand.entry(target.clone()).or_insert(0) += 1;
            }
        }
        demand
    }

    fn audit_elastic(
        &self,
        state: &ServerState,
        event_type: &str,
        timestamp_ns: u64,
        payload: serde_json::Value,
    ) {
        let _ = state.store.append_audit_event(
            &state.signer,
            "_system",
            None,
            event_type,
            timestamp_ns,
            Actor {
                kind: ActorKind::Server,
                id: "elastic-scaler".to_string(),
                cert_fingerprint: None,
            },
            payload,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elastic::config::{AwsElasticConfig, AwsTargetConfig};
    use crate::elastic::provider::{FakeCapacityProvider, FakeClock, InstanceState, ManagedInstance};

    const SEC: u64 = 1_000_000_000;

    fn test_config() -> ElasticConfig {
        let mut targets = BTreeMap::new();
        targets.insert(
            "linux/x86_64".to_string(),
            AwsTargetConfig {
                launch_template_id: "lt-x8664".to_string(),
                launch_template_version: "$Default".to_string(),
                instance_types: vec!["c7i.2xlarge".to_string(), "c7a.2xlarge".to_string()],
            },
        );
        targets.insert(
            "linux/aarch64".to_string(),
            AwsTargetConfig {
                launch_template_id: "lt-aarch64".to_string(),
                launch_template_version: "$Default".to_string(),
                instance_types: vec!["c8g.2xlarge".to_string(), "c7g.2xlarge".to_string()],
            },
        );
        ElasticConfig {
            enabled: true,
            server_id: "rci-test".to_string(),
            server_url: "http://rci-server.example.ts.net:8443".to_string(),
            max_instances: 2,
            max_vcpus: 32,
            scale_up_grace_secs: 120,
            idle_timeout_secs: 600,
            max_lifetime_secs: 6 * 3600,
            launch_timeout_secs: 900,
            reconcile_interval_secs: 15,
            token_ttl_secs: 900,
            aws: AwsElasticConfig {
                region: "eu-north-1".to_string(),
                market: crate::elastic::config::AwsMarket::OnDemand,
                ssm_token_prefix: "/rci/enroll".to_string(),
                targets,
            },
        }
    }

    fn make_runner(id: &str, os: &str, arch: &str, elastic: bool, active_steps: u32, now: u64) -> RunnerRecord {
        let mut labels = BTreeMap::new();
        if elastic {
            labels.insert("elastic".to_string(), "true".to_string());
        }
        RunnerRecord {
            runner_id: id.to_string(),
            hostname: id.to_string(),
            target: TargetTuple {
                os: os.to_string(),
                arch: arch.to_string(),
            },
            cert_fingerprint: "sha256:test".to_string(),
            pubkey_hex: "00".repeat(32),
            supervision_driver: "cgroups-v2".to_string(),
            workspace_fs: "ext4".to_string(),
            cpu_cores: 8,
            memory_total_bytes: 16 * 1024 * 1024 * 1024,
            memory_used_bytes: 1024 * 1024 * 1024,
            load_avg_1m: 0.1,
            max_concurrent_steps: 1,
            active_steps,
            gpus: vec![],
            status: RunnerStatus::Online,
            admin_status: None,
            last_heartbeat_ns: now,
            labels,
        }
    }

    #[test]
    fn config_validation_rejects_unsupported_targets_and_burstable_types() {
        let mut cfg = test_config();
        assert!(cfg.validate().is_ok());

        // Default config is disabled
        assert!(!ElasticConfig::default().enabled);

        // macOS / Windows must be rejected
        cfg.aws.targets.insert(
            "darwin/aarch64".to_string(),
            AwsTargetConfig {
                launch_template_id: "lt-mac".to_string(),
                launch_template_version: "$Default".to_string(),
                instance_types: vec!["mac2.metal".to_string()],
            },
        );
        assert!(cfg.validate().is_err());

        // Burstable T-family must be rejected
        let mut cfg2 = test_config();
        cfg2.aws
            .targets
            .get_mut("linux/x86_64")
            .unwrap()
            .instance_types
            .push("t3.2xlarge".to_string());
        assert!(cfg2.validate().is_err());
    }

    #[tokio::test]
    async fn scale_up_respects_grace_period_inflight_launches_and_global_cap() {
        let dir = tempfile::tempdir().unwrap();
        let state = ServerState::load(dir.path(), None).unwrap();
        let clock = Arc::new(FakeClock::new(1_000 * SEC));
        let provider = FakeCapacityProvider::new(clock.clone());
        let mut scaler = ElasticScaler::new(test_config(), provider.clone(), clock.clone());

        // Queue 3 ready steps across linux/x86_64 and linux/aarch64 plus 1 GPU step (should be ignored)
        let toml = r#"
            [pipeline]
            name = "overflow-test"
            schema_version = 1

            [step.x64-a]
            target = { os = "linux", arch = "x86_64" }
            affinity = "none"
            exec = ["cargo", "build"]

            [step.x64-b]
            target = { os = "linux", arch = "x86_64" }
            affinity = "none"
            exec = ["cargo", "test"]

            [step.arm-a]
            target = { os = "linux", arch = "aarch64" }
            exec = ["cargo", "build"]

            [step.gpu-only]
            target = { os = "linux", arch = "x86_64" }
            affinity = "gpu-track"
            exec = ["cargo", "test", "gpu"]
            [step.gpu-only.resources]
            gpu = 1
            gpu_api = "vulkan"

            [step.gpu-track-checkout]
            target = { os = "linux", arch = "x86_64" }
            affinity = "gpu-track"
            exec = ["git", "fetch"]
        "#;
        state
            .create_run(toml, "test", None, None, BTreeMap::new())
            .unwrap();

        // T+0s: demand noticed, grace period not elapsed -> no launch
        let r0 = scaler.tick(&state).await.unwrap();
        assert!(r0.launched.is_empty());

        // T+119s: still inside 120s grace period -> no launch
        clock.advance_secs(119);
        let r1 = scaler.tick(&state).await.unwrap();
        assert!(r1.launched.is_empty());

        // T+120s: grace period elapsed -> launches up to hard cap of 2 (not 3!)
        clock.advance_secs(1);
        let r2 = scaler.tick(&state).await.unwrap();
        assert_eq!(r2.launched.len(), 2);
        assert_eq!(provider.live_instances().len(), 2);

        // T+150s: subsequent tick counts already-launching instances and stays at cap of 2
        clock.advance_secs(30);
        let r3 = scaler.tick(&state).await.unwrap();
        assert!(r3.launched.is_empty());
        assert_eq!(provider.live_instances().len(), 2);
    }

    #[tokio::test]
    async fn scale_down_cordons_terminates_and_removes_runner_after_idle_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let state = ServerState::load(dir.path(), None).unwrap();
        let clock = Arc::new(FakeClock::new(10_000 * SEC));
        let provider = FakeCapacityProvider::new(clock.clone());
        let mut scaler = ElasticScaler::new(test_config(), provider.clone(), clock.clone());

        let toml = r#"
            [pipeline]
            name = "idle-drain-test"
            schema_version = 1

            [step.build]
            target = { os = "linux", arch = "x86_64" }
            exec = ["cargo", "build"]
        "#;
        let (run_id, _, _, _) = state
            .create_run(toml, "test", None, None, BTreeMap::new())
            .unwrap();

        // Launch 1 instance after 120s grace
        scaler.tick(&state).await.unwrap();
        clock.advance_secs(120);
        let launched = scaler.tick(&state).await.unwrap();
        assert_eq!(launched.launched.len(), 1);
        let inst_id = launched.launched[0].clone();
        let runner_id = provider.launched_requests()[0].runner_id.clone();

        // Runner enrolls, comes online, and receives the queued step via tick_frontiers
        let rec = make_runner(&runner_id, "linux", "x86_64", true, 0, clock.now_ns());
        state.store.upsert_runner(&rec).unwrap();
        state.tick_frontiers().unwrap();
        scaler.tick(&state).await.unwrap();
        assert_eq!(scaler.tracked_instances().len(), 1);

        // Busy for 20 minutes -> must NOT scale down while active_steps == 1
        clock.advance_secs(20 * 60);
        let mut rec = state
            .store
            .list_runners()
            .unwrap()
            .into_iter()
            .find(|r| r.runner_id == runner_id)
            .unwrap();
        assert_eq!(rec.active_steps, 1);
        rec.last_heartbeat_ns = clock.now_ns();
        state.store.upsert_runner(&rec).unwrap();
        let busy_tick = scaler.tick(&state).await.unwrap();
        assert!(busy_tick.terminated.is_empty());

        // Step finishes -> runner becomes idle (active_steps = 0) and pending dispatches cleared
        rec.active_steps = 0;
        state.store.upsert_runner(&rec).unwrap();
        state.broker.lock().unwrap().pending_dispatches.remove(&runner_id);
        state.active_runs.lock().unwrap().remove(&run_id);

        // Start idle timer
        scaler.tick(&state).await.unwrap();

        // 9m59s idle -> still alive
        clock.advance_secs(599);
        let still_alive = scaler.tick(&state).await.unwrap();
        assert!(still_alive.terminated.is_empty());

        // 10m00s idle -> cordoned, terminated via provider, and removed from fleet table
        clock.advance_secs(1);
        let drained = scaler.tick(&state).await.unwrap();
        assert_eq!(drained.terminated, vec![inst_id.clone()]);
        assert_eq!(provider.terminated_ids(), vec![inst_id]);
        assert!(state.store.list_runners().unwrap().is_empty());
        assert!(scaler.tracked_instances().is_empty());
    }

    #[tokio::test]
    async fn max_lifetime_and_launch_timeout_backstops_prevent_leaks() {
        let dir = tempfile::tempdir().unwrap();
        let state = ServerState::load(dir.path(), None).unwrap();
        let clock = Arc::new(FakeClock::new(20_000 * SEC));
        let provider = FakeCapacityProvider::new(clock.clone());
        let mut scaler = ElasticScaler::new(test_config(), provider.clone(), clock.clone());

        // Seed two instances: one stuck booting (never enrolls), one enrolled & permanently busy
        let stuck = ManagedInstance {
            instance_id: "i-stuck01".to_string(),
            runner_id: "rn_linux_x86_64_ec2_stuck".to_string(),
            target: TargetTuple {
                os: "linux".to_string(),
                arch: "x86_64".to_string(),
            },
            instance_type: "c7i.2xlarge".to_string(),
            vcpus: 8,
            state: InstanceState::Pending,
            launched_at_ns: clock.now_ns(),
            server_id: "rci-test".to_string(),
        };
        let busy = ManagedInstance {
            instance_id: "i-busy01".to_string(),
            runner_id: "rn_linux_aarch64_ec2_busy".to_string(),
            target: TargetTuple {
                os: "linux".to_string(),
                arch: "aarch64".to_string(),
            },
            instance_type: "c7g.2xlarge".to_string(),
            vcpus: 8,
            state: InstanceState::Running,
            launched_at_ns: clock.now_ns(),
            server_id: "rci-test".to_string(),
        };
        provider.seed_instance(stuck);
        provider.seed_instance(busy);

        let busy_runner = make_runner(
            "rn_linux_aarch64_ec2_busy",
            "linux",
            "aarch64",
            true,
            1,
            clock.now_ns(),
        );
        state.store.upsert_runner(&busy_runner).unwrap();

        let rec = scaler.reconcile_on_start(&state).await.unwrap();
        assert_eq!(rec.adopted.len(), 2);

        // Advance 15m -> stuck instance is terminated by launch_timeout; busy instance stays alive
        clock.advance_secs(900);
        let t1 = scaler.tick(&state).await.unwrap();
        assert_eq!(t1.terminated, vec!["i-stuck01".to_string()]);
        assert_eq!(scaler.tracked_instances().len(), 1);

        // Advance past 6h total -> busy instance hits max_lifetime backstop and is terminated
        clock.advance_secs(6 * 3600);
        let t2 = scaler.tick(&state).await.unwrap();
        assert_eq!(t2.terminated, vec!["i-busy01".to_string()]);
        assert!(scaler.tracked_instances().is_empty());
    }

    #[tokio::test]
    async fn reconcile_on_start_adopts_live_terminates_expired_and_ignores_other_servers() {
        let dir = tempfile::tempdir().unwrap();
        let state = ServerState::load(dir.path(), None).unwrap();
        let clock = Arc::new(FakeClock::new(100_000 * SEC));
        let provider = FakeCapacityProvider::new(clock.clone());
        let mut scaler = ElasticScaler::new(test_config(), provider.clone(), clock.clone());

        // Healthy instance for this server
        provider.seed_instance(ManagedInstance {
            instance_id: "i-adopt".to_string(),
            runner_id: "rn_linux_x86_64_ec2_live".to_string(),
            target: TargetTuple {
                os: "linux".to_string(),
                arch: "x86_64".to_string(),
            },
            instance_type: "c7i.2xlarge".to_string(),
            vcpus: 8,
            state: InstanceState::Running,
            launched_at_ns: clock.now_ns() - 60 * SEC,
            server_id: "rci-test".to_string(),
        });
        // Expired instance (7h old) for this server -> must be terminated
        provider.seed_instance(ManagedInstance {
            instance_id: "i-expired".to_string(),
            runner_id: "rn_linux_x86_64_ec2_old".to_string(),
            target: TargetTuple {
                os: "linux".to_string(),
                arch: "x86_64".to_string(),
            },
            instance_type: "c7i.2xlarge".to_string(),
            vcpus: 8,
            state: InstanceState::Running,
            launched_at_ns: clock.now_ns() - (7 * 3600 * SEC),
            server_id: "rci-test".to_string(),
        });
        // Instance owned by a DIFFERENT server -> must never be touched
        provider.seed_instance(ManagedInstance {
            instance_id: "i-other-server".to_string(),
            runner_id: "rn_linux_x86_64_ec2_other".to_string(),
            target: TargetTuple {
                os: "linux".to_string(),
                arch: "x86_64".to_string(),
            },
            instance_type: "c7i.2xlarge".to_string(),
            vcpus: 8,
            state: InstanceState::Running,
            launched_at_ns: clock.now_ns() - (10 * 3600 * SEC),
            server_id: "rci-other".to_string(),
        });

        // Orphaned elastic runner in SQLite (no corresponding cloud instance)
        let orphan = make_runner(
            "rn_linux_x86_64_ec2_gone",
            "linux",
            "x86_64",
            true,
            0,
            clock.now_ns() - 500 * SEC,
        );
        state.store.upsert_runner(&orphan).unwrap();

        let report = scaler.reconcile_on_start(&state).await.unwrap();
        assert_eq!(report.adopted, vec!["i-adopt".to_string()]);
        assert_eq!(report.terminated, vec!["i-expired".to_string()]);
        assert_eq!(
            report.pruned_runners,
            vec!["rn_linux_x86_64_ec2_gone".to_string()]
        );
        assert!(provider.terminated_ids().contains(&"i-expired".to_string()));
        assert!(!provider.terminated_ids().contains(&"i-other-server".to_string()));
    }

    #[tokio::test]
    async fn vcpu_budget_caps_launches_and_quota_error_is_no_capacity() {
        let dir = tempfile::tempdir().unwrap();
        let state = ServerState::load(dir.path(), None).unwrap();
        let clock = Arc::new(FakeClock::new(50_000 * SEC));
        let provider = FakeCapacityProvider::new(clock.clone());
        provider.set_instance_type("x86_64", "c7i.4xlarge");
        provider.set_instance_type("aarch64", "c7g.4xlarge");

        let mut cfg = test_config();
        cfg.max_instances = 3;
        cfg.max_vcpus = 32; // Spot vCPU quota: allows at most two 16-vCPU 4xlarge instances
        cfg.aws
            .targets
            .get_mut("linux/x86_64")
            .unwrap()
            .instance_types = vec!["c7i.4xlarge".to_string(), "c7a.4xlarge".to_string()];
        cfg.aws
            .targets
            .get_mut("linux/aarch64")
            .unwrap()
            .instance_types = vec!["c7g.4xlarge".to_string(), "c8g.4xlarge".to_string()];

        let mut scaler = ElasticScaler::new(cfg, provider.clone(), clock.clone());

        let toml = r#"
            [pipeline]
            name = "vcpu-budget"
            schema_version = 1

            [step.x64-1]
            target = { os = "linux", arch = "x86_64" }
            affinity = "none"
            exec = ["cargo", "build"]

            [step.x64-2]
            target = { os = "linux", arch = "x86_64" }
            affinity = "none"
            exec = ["cargo", "test"]

            [step.arm-1]
            target = { os = "linux", arch = "aarch64" }
            exec = ["cargo", "build"]
        "#;
        state
            .create_run(toml, "test", None, None, BTreeMap::new())
            .unwrap();

        // First tick records demand; advance past grace period
        scaler.tick(&state).await.unwrap();
        clock.advance_secs(120);

        // Simulate Spot quota error on first attempt -> treated as no_capacity, no crash
        provider.fail_next_launch_no_capacity("MaxSpotInstanceCountExceeded: vCPU limit 32");
        let quota_tick = scaler.tick(&state).await.unwrap();
        assert!(quota_tick.launched.is_empty());
        assert!(quota_tick.launch_errors.is_empty());
        assert_eq!(quota_tick.no_capacity.len(), 1);

        // Next tick succeeds, but 32-vCPU budget allows only 2x 16-vCPU instances even though max_instances=3
        clock.advance_secs(15);
        let ok_tick = scaler.tick(&state).await.unwrap();
        assert_eq!(ok_tick.launched.len(), 2);
        assert!(ok_tick.launch_errors.is_empty());
        let total_vcpus: u32 = scaler.tracked_instances().values().map(|i| i.vcpus).sum();
        assert_eq!(total_vcpus, 32);
    }

    #[tokio::test]
    async fn scale_up_ignores_steps_waiting_for_pinned_online_runner() {
        let dir = tempfile::tempdir().unwrap();
        let state = ServerState::load(dir.path(), None).unwrap();
        let clock = Arc::new(FakeClock::new(60_000 * SEC));
        let provider = FakeCapacityProvider::new(clock.clone());
        let mut scaler = ElasticScaler::new(test_config(), provider.clone(), clock.clone());

        // Single online on-prem runner with max_concurrent_steps = 1
        let on_prem = make_runner(
            "rn_linux_x86_64_onprem1",
            "linux",
            "x86_64",
            false,
            0,
            clock.now_ns(),
        );
        state.store.upsert_runner(&on_prem).unwrap();

        // Two parallel steps sharing default linux/x86_64 affinity:
        // step-a dispatches onto onprem1 (pinning the group), step-b waits on pinned_runner_busy.
        let toml = r#"
            [pipeline]
            name = "pinned-wait"
            schema_version = 1

            [step.step-a]
            target = { os = "linux", arch = "x86_64" }
            exec = ["cargo", "build"]

            [step.step-b]
            target = { os = "linux", arch = "x86_64" }
            exec = ["cargo", "test"]
        "#;
        let (run_id, _, _, snap) = state
            .create_run(toml, "test", None, None, BTreeMap::new())
            .unwrap();
        assert_eq!(
            snap.affinity_pins.get("linux/x86_64").map(String::as_str),
            Some("rn_linux_x86_64_onprem1")
        );
        // One step is dispatched, the other is waiting on pinned_runner_busy
        let waiting_step = snap
            .nodes
            .values()
            .find(|n| n.state == NodeState::Frontier)
            .unwrap();
        assert!(
            waiting_step
                .waiting_reason
                .as_deref()
                .is_some_and(|r| r.contains("pinned_runner_busy")),
            "expected pinned_runner_busy, got {:?}",
            waiting_step.waiting_reason
        );

        // Even well past the 2-minute grace period, scaler MUST NOT launch an AWS instance
        // for a step waiting on an online pinned runner.
        scaler.tick(&state).await.unwrap();
        clock.advance_secs(300);
        let rep = scaler.tick(&state).await.unwrap();
        assert!(rep.launched.is_empty());
        assert!(provider.live_instances().is_empty());
        let _ = run_id;
    }

    #[tokio::test]
    async fn scaler_terminating_pinned_elastic_runner_restarts_group_on_onprem() {
        let dir = tempfile::tempdir().unwrap();
        let state = ServerState::load(dir.path(), None).unwrap();
        let clock = Arc::new(FakeClock::new(70_000 * SEC));
        let provider = FakeCapacityProvider::new(clock.clone());
        let mut scaler = ElasticScaler::new(test_config(), provider.clone(), clock.clone());

        // Seed an elastic runner pinned to a multi-step run
        let elastic_id = "rn_linux_x86_64_ec2_pin1";
        provider.seed_instance(ManagedInstance {
            instance_id: "i-pin1".to_string(),
            runner_id: elastic_id.to_string(),
            target: TargetTuple {
                os: "linux".to_string(),
                arch: "x86_64".to_string(),
            },
            instance_type: "c7i.2xlarge".to_string(),
            vcpus: 8,
            state: InstanceState::Running,
            launched_at_ns: clock.now_ns(),
            server_id: "rci-test".to_string(),
        });
        let elastic_rec = make_runner(elastic_id, "linux", "x86_64", true, 0, clock.now_ns());
        state.store.upsert_runner(&elastic_rec).unwrap();
        scaler.reconcile_on_start(&state).await.unwrap();

        let toml = r#"
            [pipeline]
            name = "scaler-repin"
            schema_version = 1
            [step.a]
            target = { os = "linux", arch = "x86_64" }
            exec = ["true"]
            [step.b]
            target = { os = "linux", arch = "x86_64" }
            exec = ["true"]
            [step.b.dependencies]
            requires = ["a"]
        "#;
        let (run_id, _, _, snap) = state
            .create_run(toml, "test", None, None, BTreeMap::new())
            .unwrap();
        assert_eq!(
            snap.affinity_pins.get("linux/x86_64").map(String::as_str),
            Some(elastic_id)
        );

        // On-prem runner becomes available, then elastic runner is cordoned (e.g. rebalance)
        // with active_steps == 0 (never started step `a` or drained) -> scaler terminates it.
        let on_prem = make_runner(
            "rn_linux_x86_64_onprem",
            "linux",
            "x86_64",
            false,
            0,
            clock.now_ns(),
        );
        state.store.upsert_runner(&on_prem).unwrap();
        state
            .store
            .update_runner_status(elastic_id, RunnerStatus::Cordoned)
            .unwrap();
        let mut drained_rec = state
            .store
            .list_runners()
            .unwrap()
            .into_iter()
            .find(|r| r.runner_id == elastic_id)
            .unwrap();
        drained_rec.active_steps = 0;
        state.store.upsert_runner(&drained_rec).unwrap();
        state.broker.lock().unwrap().pending_dispatches.remove(elastic_id);

        let rep = scaler.tick(&state).await.unwrap();
        assert_eq!(rep.terminated, vec!["i-pin1".to_string()]);
        assert!(rep.launched.is_empty());

        // Group must now be unpinned from the terminated elastic runner and running on on-prem!
        let updated = state.store.get_run_snapshot(&run_id).unwrap();
        assert_eq!(
            updated.affinity_pins.get("linux/x86_64").map(String::as_str),
            Some("rn_linux_x86_64_onprem")
        );
        assert_eq!(updated.nodes["a"].state, NodeState::Dispatched);
        assert_eq!(
            updated.nodes["a"].assigned_runner.as_deref(),
            Some("rn_linux_x86_64_onprem")
        );
    }

    #[tokio::test]
    async fn on_demand_market_defaults_quota_codes_and_fallback_selection() {
        use crate::elastic::config::{
            AwsMarket, DEFAULT_ONDEMAND_VCPU_QUOTA_CODE, DEFAULT_SPOT_VCPU_QUOTA_CODE,
        };
        use crate::elastic::provider::{
            classify_on_demand_error, launch_on_demand_with_fallback,
        };

        // 1. Config parsing: aws.market defaults to "on-demand", parses "spot", rejects invalid
        let default_toml = r#"
            enabled = true
            server_id = "rci-main"
            [aws]
            region = "eu-north-1"
            [aws.targets."linux/aarch64"]
            launch_template_id = "lt-arm"
            instance_types = ["c7g.4xlarge", "c8g.4xlarge"]
        "#;
        let cfg_default: ElasticConfig = toml::from_str(default_toml).unwrap();
        cfg_default.validate().unwrap();
        assert_eq!(cfg_default.aws.market, AwsMarket::OnDemand);
        assert_eq!(
            cfg_default.aws.market.vcpu_quota_code(),
            DEFAULT_ONDEMAND_VCPU_QUOTA_CODE
        );
        assert_eq!(AwsMarket::OnDemand.vcpu_quota_code(), "L-1216C47A");
        assert_eq!(
            AwsMarket::Spot.vcpu_quota_code(),
            DEFAULT_SPOT_VCPU_QUOTA_CODE
        );
        assert_eq!(AwsMarket::Spot.vcpu_quota_code(), "L-34B43A08");

        let spot_toml = r#"
            enabled = true
            server_id = "rci-main"
            [aws]
            region = "eu-north-1"
            market = "spot"
            [aws.targets."linux/x86_64"]
            launch_template_id = "lt-x64"
            instance_types = ["c7i.4xlarge", "c7a.4xlarge"]
        "#;
        let cfg_spot: ElasticConfig = toml::from_str(spot_toml).unwrap();
        cfg_spot.validate().unwrap();
        assert_eq!(cfg_spot.aws.market, AwsMarket::Spot);

        let bad_market_toml = r#"
            enabled = true
            [aws]
            market = "reserved"
        "#;
        assert!(toml::from_str::<ElasticConfig>(bad_market_toml).is_err());

        // 2. Fallback on InsufficientInstanceCapacity tries instance_types in order
        let types = vec!["c7g.4xlarge".to_string(), "c8g.4xlarge".to_string()];
        let mut tried = Vec::new();
        let res = launch_on_demand_with_fallback(&types, |it| {
            tried.push(it.to_string());
            let it_owned = it.to_string();
            async move {
                if it_owned == "c7g.4xlarge" {
                    Err(classify_on_demand_error(
                        Some("InsufficientInstanceCapacity"),
                        "no c7g.4xlarge right now",
                        anyhow::anyhow!("no cap"),
                    ))
                } else {
                    Ok("i-ondemand-c8g".to_string())
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(tried, vec!["c7g.4xlarge", "c8g.4xlarge"]);
        assert_eq!(res, ("i-ondemand-c8g".to_string(), "c8g.4xlarge".to_string()));

        // 3. Fallback on Unsupported moves to the next configured type
        let types_x64 = vec!["c7i.4xlarge".to_string(), "c7a.4xlarge".to_string()];
        let mut tried_x64 = Vec::new();
        let res_x64 = launch_on_demand_with_fallback(&types_x64, |it| {
            tried_x64.push(it.to_string());
            let it_owned = it.to_string();
            async move {
                if it_owned == "c7i.4xlarge" {
                    Err(classify_on_demand_error(
                        Some("Unsupported"),
                        "The requested configuration is currently not supported",
                        anyhow::anyhow!("unsupported"),
                    ))
                } else {
                    Ok("i-ondemand-c7a".to_string())
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(tried_x64, vec!["c7i.4xlarge", "c7a.4xlarge"]);
        assert_eq!(
            res_x64,
            ("i-ondemand-c7a".to_string(), "c7a.4xlarge".to_string())
        );

        // 4. All types unavailable -> LaunchError::NoCapacity
        let err_all = launch_on_demand_with_fallback(&types, |_| async {
            Err(classify_on_demand_error(
                Some("InsufficientInstanceCapacity"),
                "none available",
                anyhow::anyhow!("none"),
            ))
        })
        .await
        .unwrap_err();
        assert!(matches!(err_all, LaunchError::NoCapacity(msg) if msg.contains("c7g.4xlarge") && msg.contains("c8g.4xlarge")));

        // 5. VcpuLimitExceeded and InstanceLimitExceeded stop immediately on the quota path
        for quota_code in ["VcpuLimitExceeded", "InstanceLimitExceeded"] {
            let mut quota_tried = Vec::new();
            let err_quota = launch_on_demand_with_fallback(&types, |it| {
                quota_tried.push(it.to_string());
                async move {
                    Err(classify_on_demand_error(
                        Some(quota_code),
                        "vCPU or instance limit exceeded",
                        anyhow::anyhow!("quota"),
                    ))
                }
            })
            .await
            .unwrap_err();
            assert_eq!(quota_tried, vec!["c7g.4xlarge"]);
            assert!(
                matches!(err_quota, LaunchError::NoCapacity(ref m) if m.contains(quota_code)),
                "expected NoCapacity for {quota_code}, got {err_quota:?}"
            );
        }

        // 6. Unexpected error (e.g. UnauthorizedOperation) returns LaunchError::Other immediately
        let mut auth_tried = Vec::new();
        let err_other = launch_on_demand_with_fallback(&types, |it| {
            auth_tried.push(it.to_string());
            async {
                Err(classify_on_demand_error(
                    Some("UnauthorizedOperation"),
                    "Access denied",
                    anyhow::anyhow!("access denied"),
                ))
            }
        })
        .await
        .unwrap_err();
        assert_eq!(auth_tried, vec!["c7g.4xlarge"]);
        assert!(matches!(err_other, LaunchError::Other(_)));

        // 7. End-to-end with ElasticScaler + FakeCapacityProvider simulating fallback + quota backoff
        let dir = tempfile::tempdir().unwrap();
        let state = ServerState::load(dir.path(), None).unwrap();
        let clock = Arc::new(FakeClock::new(1_000_000_000_000));
        let provider = FakeCapacityProvider::new(clock.clone());
        provider.set_instance_type("aarch64", "c8g.4xlarge");
        let mut cfg = test_config();
        cfg.aws.market = AwsMarket::OnDemand;
        cfg.aws
            .targets
            .get_mut("linux/aarch64")
            .unwrap()
            .instance_types = vec!["c7g.4xlarge".to_string(), "c8g.4xlarge".to_string()];

        let mut scaler = ElasticScaler::new(cfg, provider.clone(), clock.clone());
        let pipeline = r#"
            [pipeline]
            name = "arm-ondemand"
            schema_version = 1
            [step.build]
            target = { os = "linux", arch = "aarch64" }
            exec = ["cargo", "build"]
        "#;
        state
            .create_run(pipeline, "test", None, None, BTreeMap::new())
            .unwrap();

        scaler.tick(&state).await.unwrap();
        clock.advance_secs(125);
        // Simulate VcpuLimitExceeded on first attempt -> graceful NoCapacity backoff
        provider.fail_next_launch_no_capacity("VcpuLimitExceeded: quota reached");
        let rep1 = scaler.tick(&state).await.unwrap();
        assert!(rep1.launched.is_empty());
        assert_eq!(rep1.no_capacity.len(), 1);
        assert!(rep1.launch_errors.is_empty());

        // Next tick succeeds with fallback type c8g.4xlarge
        let rep2 = scaler.tick(&state).await.unwrap();
        assert_eq!(rep2.launched.len(), 1);
        let tracked = scaler.tracked_instances().values().next().unwrap();
        assert_eq!(tracked.instance_type, "c8g.4xlarge");
        assert_eq!(tracked.vcpus, 16);
    }
}
