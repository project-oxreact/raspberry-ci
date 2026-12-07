use std::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};
use std::cmp::Ordering;

use serde::{Deserialize, Serialize};

use crate::error::{RciError, Result};
use crate::gpu::{GpuSlotLease, GpuSlotMatcher, RunnerRecord, SlotMatchResult};
use crate::pipeline::{
    PipelineSpec, StepKind, StepSpec, SubgraphSpec, SupervisionGroupSpec, SupervisionStrategy,
};

pub type NodeId = String;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum EdgeKind {
    Require,
    Want,
    OrderOnly,
    Milestone(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Edge {
    pub id: usize,
    pub from: NodeId,
    pub to: NodeId,
    pub kind: EdgeKind,
    pub already_relaxed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeState {
    Pending,
    Frontier,
    Dispatched,
    Running,
    Ready,
    Stopping,
    Succeeded,
    Failed,
    Skipped,
    Cancelled,
}

impl NodeState {
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Failed | Self::Skipped | Self::Cancelled
        )
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Frontier => "frontier",
            Self::Dispatched => "dispatched",
            Self::Running => "running",
            Self::Ready => "ready",
            Self::Stopping => "stopping",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
            Self::Cancelled => "cancelled",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NodeEvent {
    Dispatched {
        runner_id: String,
        gpu_device_ids: Vec<String>,
    },
    Started,
    RunnerLost {
        reason: String,
    },
    Preempted {
        reason: String,
    },
    Ready,
    MilestoneReached {
        name: String,
    },
    Succeeded {
        exit_code: i32,
        duration_ms: u64,
    },
    Failed {
        exit_code: Option<i32>,
        reason: String,
        duration_ms: u64,
    },
    Cancelled {
        reason: String,
    },
}

impl NodeEvent {
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Succeeded { .. } | Self::Failed { .. } | Self::Cancelled { .. }
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DegradedReason {
    pub upstream: NodeId,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceEntry {
    pub timestamp_ns: u64,
    pub state: NodeState,
    pub summary: String,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunNode {
    pub id: NodeId,
    pub spec: StepSpec,
    pub state: NodeState,
    pub unresolved_count: usize,
    pub critical_path_weight: u64,
    pub est_duration_ms: u64,
    pub fifo_seq: u64,
    pub attempt: u32,
    #[serde(default)]
    pub infra_requeues: u32,
    #[serde(default)]
    pub generation: u32,
    pub waiting_reason: Option<String>,
    pub assigned_runner: Option<String>,
    pub assigned_gpus: Vec<String>,
    pub degraded_deps: Vec<DegradedReason>,
    pub milestones_reached: Vec<String>,
    pub entered_frontier_ns: Option<u64>,
    pub started_ns: Option<u64>,
    pub ready_ns: Option<u64>,
    pub finished_ns: Option<u64>,
    pub exit_code: Option<i32>,
    pub failure_reason: Option<String>,
    pub trace: Vec<TraceEntry>,
}

impl RunNode {
    pub fn is_service(&self) -> bool {
        self.spec.kind == StepKind::Service
    }

    pub fn display_status(&self) -> String {
        match (&self.state, &self.waiting_reason) {
            (NodeState::Frontier, Some(reason)) => format!("FRONTIER (WAITING: {reason})"),
            (NodeState::Frontier, None) => "FRONTIER".to_string(),
            _ => self.state.as_str().to_uppercase(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum SchedulerAction {
    DispatchStep {
        step_id: NodeId,
        runner_id: String,
        gpu_device_ids: Vec<String>,
        attempt: u32,
    },
    StopService {
        step_id: NodeId,
        runner_id: Option<String>,
        reason: String,
    },
    CancelStep {
        step_id: NodeId,
        runner_id: Option<String>,
        #[serde(default)]
        attempt: Option<u32>,
        reason: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchedulerDecision {
    pub step_id: Option<NodeId>,
    pub decision_type: String,
    pub reason: String,
    pub timestamp_ns: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrontierOutcome {
    pub actions: Vec<SchedulerAction>,
    pub decisions: Vec<SchedulerDecision>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrontierSnapshot {
    pub run_id: String,
    pub pipeline_name: String,
    pub is_finished: bool,
    pub status: String,
    pub critical_path: Vec<NodeId>,
    pub active_frontier: Vec<NodeId>,
    pub nodes: BTreeMap<NodeId, RunNode>,
    pub edges: Vec<Edge>,
    pub active_gpu_leases: Vec<GpuSlotLease>,
    #[serde(default)]
    pub affinity_pins: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepTrace {
    pub run_id: String,
    pub step_id: NodeId,
    pub state: NodeState,
    pub display_status: String,
    pub unresolved_count: usize,
    pub blocking_edges: Vec<Edge>,
    pub waiting_reason: Option<String>,
    pub degraded_deps: Vec<DegradedReason>,
    pub critical_path_weight: u64,
    pub assigned_runner: Option<String>,
    pub assigned_gpus: Vec<String>,
    pub trace: Vec<TraceEntry>,
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct FrontierEntry {
    gpu_scarce_boost: u8,
    critical_path_weight: u64,
    fifo_seq: u64,
    node_id: NodeId,
}

impl Ord for FrontierEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        self.gpu_scarce_boost
            .cmp(&other.gpu_scarce_boost)
            .then_with(|| self.critical_path_weight.cmp(&other.critical_path_weight))
            .then_with(|| other.fifo_seq.cmp(&self.fifo_seq)) // lower fifo_seq first
            .then_with(|| other.node_id.cmp(&self.node_id))
    }
}

impl PartialOrd for FrontierEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SupervisionTracker {
    restart_timestamps_ns: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunGraph {
    pub run_id: String,
    pub pipeline_name: String,
    pub nodes: BTreeMap<NodeId, RunNode>,
    pub edges: Vec<Edge>,
    pub supervision_groups: BTreeMap<String, SupervisionGroupSpec>,
    group_members: BTreeMap<String, Vec<NodeId>>,
    supervision_state: BTreeMap<String, SupervisionTracker>,
    pub active_leases: Vec<GpuSlotLease>,
    #[serde(default)]
    pub affinity_pins: BTreeMap<String, String>,
    next_fifo_seq: u64,
}

impl RunGraph {
    pub fn compile(
        run_id: impl Into<String>,
        spec: &PipelineSpec,
        duration_estimates_ms: &BTreeMap<String, u64>,
        now_ns: u64,
    ) -> Result<(Self, Vec<SchedulerDecision>)> {
        let run_id = run_id.into();
        let mut nodes = BTreeMap::new();
        let mut group_members: BTreeMap<String, Vec<NodeId>> = BTreeMap::new();

        for (id, step_spec) in &spec.steps {
            let est = duration_estimates_ms
                .get(id)
                .copied()
                .or(step_spec.estimated_duration_ms)
                .unwrap_or(10_000);
            if let Some(group) = &step_spec.group {
                group_members
                    .entry(group.clone())
                    .or_default()
                    .push(id.clone());
            }
            nodes.insert(
                id.clone(),
                RunNode {
                    id: id.clone(),
                    spec: step_spec.clone(),
                    state: NodeState::Pending,
                    unresolved_count: 0,
                    critical_path_weight: est,
                    est_duration_ms: est,
                    fifo_seq: 0,
                    attempt: 0,
                    infra_requeues: 0,
                    generation: 0,
                    waiting_reason: None,
                    assigned_runner: None,
                    assigned_gpus: vec![],
                    degraded_deps: vec![],
                    milestones_reached: vec![],
                    entered_frontier_ns: None,
                    started_ns: None,
                    ready_ns: None,
                    finished_ns: None,
                    exit_code: None,
                    failure_reason: None,
                    trace: vec![TraceEntry {
                        timestamp_ns: now_ns,
                        state: NodeState::Pending,
                        summary: "Compiled into run DAG".to_string(),
                        detail: None,
                    }],
                },
            );
        }

        let mut edges = Vec::new();
        for (step_id, step_spec) in &spec.steps {
            add_step_edges(step_id, step_spec, &nodes, &mut edges)?;
        }

        // Validate acyclicity via Kahn's algorithm
        let topo = kahn_topo_sort(&nodes, &edges)?;

        let mut graph = Self {
            run_id,
            pipeline_name: spec.pipeline.name.clone(),
            nodes,
            edges,
            supervision_groups: spec.supervision.clone(),
            group_members,
            supervision_state: BTreeMap::new(),
            active_leases: vec![],
            affinity_pins: BTreeMap::new(),
            next_fifo_seq: 1,
        };

        graph.recompute_counts_and_critical_path(&topo);

        let mut decisions = Vec::new();
        let zero_in: Vec<NodeId> = graph
            .nodes
            .values()
            .filter(|n| n.unresolved_count == 0)
            .map(|n| n.id.clone())
            .collect();

        for node_id in zero_in {
            graph.admit_to_frontier(&node_id, now_ns, "zero incoming dependencies", &mut decisions);
        }

        Ok((graph, decisions))
    }

    fn recompute_counts_and_critical_path(&mut self, topo: &[NodeId]) {
        for node in self.nodes.values_mut() {
            node.unresolved_count = 0;
        }
        let mut outgoing: BTreeMap<NodeId, Vec<NodeId>> = BTreeMap::new();
        for edge in &self.edges {
            if !edge.already_relaxed {
                if let Some(target) = self.nodes.get_mut(&edge.to) {
                    target.unresolved_count += 1;
                }
            }
            outgoing
                .entry(edge.from.clone())
                .or_default()
                .push(edge.to.clone());
        }

        // Reverse topological order for critical path weight:
        // cp_weight[u] = est_duration[u] + max(cp_weight[v] for v in dependents[u])
        for id in topo.iter().rev() {
            let max_child = outgoing
                .get(id)
                .map(|children| {
                    children
                        .iter()
                        .filter_map(|c| self.nodes.get(c).map(|n| n.critical_path_weight))
                        .max()
                        .unwrap_or(0)
                })
                .unwrap_or(0);
            if let Some(node) = self.nodes.get_mut(id) {
                node.critical_path_weight = node.est_duration_ms.saturating_add(max_child);
            }
        }
    }

    fn admit_to_frontier(
        &mut self,
        node_id: &str,
        now_ns: u64,
        reason: &str,
        decisions: &mut Vec<SchedulerDecision>,
    ) {
        let seq = self.next_fifo_seq;
        self.next_fifo_seq += 1;
        if let Some(node) = self.nodes.get_mut(node_id)
            && node.unresolved_count == 0
            && matches!(
                node.state,
                NodeState::Pending
                    | NodeState::Dispatched
                    | NodeState::Running
                    | NodeState::Ready
                    | NodeState::Stopping
                    | NodeState::Failed
            )
        {
            if node.state != NodeState::Pending {
                node.generation = node.generation.saturating_add(1);
            }
            node.state = NodeState::Frontier;
            node.fifo_seq = seq;
            node.entered_frontier_ns = Some(now_ns);
            node.waiting_reason = None;
            node.assigned_runner = None;
            node.assigned_gpus.clear();
            node.trace.push(TraceEntry {
                timestamp_ns: now_ns,
                state: NodeState::Frontier,
                summary: "Entered Active Frontier".to_string(),
                detail: Some(reason.to_string()),
            });
            decisions.push(SchedulerDecision {
                step_id: Some(node_id.to_string()),
                decision_type: "sys.scheduler.frontier_admit".to_string(),
                reason: reason.to_string(),
                timestamp_ns: now_ns,
            });
        }
    }

    /// Returns ordered frontier queue respecting `(gpu_scarce_boost DESC, critical_path_weight DESC, fifo_seq ASC)`.
    pub fn ordered_frontier(&self) -> Vec<NodeId> {
        let mut heap = BinaryHeap::new();
        for node in self.nodes.values() {
            if node.state == NodeState::Frontier {
                let gpu_scarce_boost = if node.spec.resources.gpu > 0 { 1 } else { 0 };
                heap.push(FrontierEntry {
                    gpu_scarce_boost,
                    critical_path_weight: node.critical_path_weight,
                    fifo_seq: node.fifo_seq,
                    node_id: node.id.clone(),
                });
            }
        }
        let mut out = Vec::with_capacity(heap.len());
        while let Some(entry) = heap.pop() {
            out.push(entry.node_id);
        }
        out
    }

    /// Evaluates the active frontier against currently online runners and active GPU slot leases.
    pub fn try_dispatch_frontier(
        &mut self,
        runners: &mut [RunnerRecord],
        now_ns: u64,
    ) -> FrontierOutcome {
        let mut actions = Vec::new();
        let mut decisions = Vec::new();

        // Detect pinned runners that disappeared or were cordoned/draining with no running steps
        // in their pinned group, and restart those groups before attempting dispatch.
        self.reconcile_unavailable_pins(runners, now_ns, &mut actions, &mut decisions);

        let frontier_order = self.ordered_frontier();

        for step_id in frontier_order {
            let (target, resources, affinity_key) = match self.nodes.get(&step_id) {
                Some(n) if n.state == NodeState::Frontier => (
                    n.spec.target.clone(),
                    n.spec.resources.clone(),
                    n.spec.effective_affinity_key(),
                ),
                _ => continue,
            };

            let pinned_runner = affinity_key
                .as_deref()
                .and_then(|k| self.affinity_pins.get(k).map(String::as_str));

            let (effective_target, group_gpu_reqs) = if pinned_runner.is_none()
                && let Some(key) = affinity_key.as_deref()
            {
                let mut g_target = target.clone();
                let mut g_reqs = Vec::new();
                for n in self.nodes.values() {
                    if n.state.is_terminal() {
                        continue;
                    }
                    if n.spec.effective_affinity_key().as_deref() == Some(key) {
                        if g_target.is_none() && n.spec.target.is_some() {
                            g_target = n.spec.target.clone();
                        }
                        if n.spec.resources.gpu > 0 {
                            g_reqs.push(n.spec.resources.clone());
                        }
                    }
                }
                (g_target, g_reqs)
            } else {
                (target.clone(), Vec::new())
            };

            match GpuSlotMatcher::match_step_with_affinity(
                effective_target.as_ref(),
                &resources,
                runners,
                &self.active_leases,
                pinned_runner,
                &group_gpu_reqs,
            ) {
                SlotMatchResult::Matched {
                    runner_id,
                    gpu_device_ids,
                } => {
                    if let Some(key) = affinity_key
                        && !self.affinity_pins.contains_key(&key)
                    {
                        self.affinity_pins.insert(key.clone(), runner_id.clone());
                        decisions.push(SchedulerDecision {
                            step_id: Some(step_id.clone()),
                            decision_type: "sys.scheduler.affinity_pin".to_string(),
                            reason: format!(
                                "Pinned affinity group `{key}` to runner {runner_id}"
                            ),
                            timestamp_ns: now_ns,
                        });
                    }
                    // Reserve runner slot and GPU slot leases
                    if let Some(runner) = runners.iter_mut().find(|r| r.runner_id == runner_id) {
                        runner.active_steps = runner.active_steps.saturating_add(1);
                    }
                    for dev_id in &gpu_device_ids {
                        self.active_leases.push(GpuSlotLease {
                            runner_id: runner_id.clone(),
                            device_id: dev_id.clone(),
                            run_id: self.run_id.clone(),
                            step_id: step_id.clone(),
                            exclusive: resources.gpu_exclusive,
                            leased_at_ns: now_ns,
                        });
                    }
                    let attempt = if let Some(node) = self.nodes.get_mut(&step_id) {
                        node.state = NodeState::Dispatched;
                        node.attempt += 1;
                        node.generation = node.generation.saturating_add(1);
                        node.waiting_reason = None;
                        node.assigned_runner = Some(runner_id.clone());
                        node.assigned_gpus = gpu_device_ids.clone();
                        let gpu_summary = if gpu_device_ids.is_empty() {
                            "cpu-only".to_string()
                        } else {
                            format!("gpus={:?}", gpu_device_ids)
                        };
                        node.trace.push(TraceEntry {
                            timestamp_ns: now_ns,
                            state: NodeState::Dispatched,
                            summary: format!("Dispatched to runner {runner_id} ({gpu_summary})"),
                            detail: None,
                        });
                        node.attempt
                    } else {
                        1
                    };

                    decisions.push(SchedulerDecision {
                        step_id: Some(step_id.clone()),
                        decision_type: "sys.scheduler.dispatch".to_string(),
                        reason: format!(
                            "Matched runner {runner_id} (attempt {attempt}, gpus={gpu_device_ids:?})"
                        ),
                        timestamp_ns: now_ns,
                    });

                    actions.push(SchedulerAction::DispatchStep {
                        step_id,
                        runner_id,
                        gpu_device_ids,
                        attempt,
                    });
                }
                SlotMatchResult::Waiting { reason } => {
                    if let Some(node) = self.nodes.get_mut(&step_id) {
                        let changed = node.waiting_reason.as_deref() != Some(reason.as_str());
                        if changed {
                            node.waiting_reason = Some(reason.clone());
                            node.trace.push(TraceEntry {
                                timestamp_ns: now_ns,
                                state: NodeState::Frontier,
                                summary: format!("Waiting in frontier: {reason}"),
                                detail: None,
                            });
                            decisions.push(SchedulerDecision {
                                step_id: Some(step_id.clone()),
                                decision_type: "sys.scheduler.frontier_wait".to_string(),
                                reason: format!("FRONTIER (WAITING: {reason})"),
                                timestamp_ns: now_ns,
                            });
                        }
                    }
                }
                SlotMatchResult::Incompatible { reason } => {
                    if let Some(node) = self.nodes.get_mut(&step_id) {
                        node.state = NodeState::Failed;
                        node.finished_ns = Some(now_ns);
                        node.waiting_reason = None;
                        node.failure_reason = Some(reason.clone());
                        node.trace.push(TraceEntry {
                            timestamp_ns: now_ns,
                            state: NodeState::Failed,
                            summary: format!("Failed: incompatible pinned runner ({reason})"),
                            detail: None,
                        });
                    }
                    decisions.push(SchedulerDecision {
                        step_id: Some(step_id.clone()),
                        decision_type: "sys.scheduler.incompatible_pin".to_string(),
                        reason: reason.clone(),
                        timestamp_ns: now_ns,
                    });
                    self.relax_terminal_failure_edges(&step_id, &reason, now_ns, &mut decisions);
                    self.evaluate_service_teardowns(now_ns, &mut actions, &mut decisions);
                }
            }
        }

        self.cleanup_finished_pins();

        FrontierOutcome { actions, decisions }
    }

    /// Core zero-polling Dynamic Frontier transition handler.
    pub fn on_node_event(
        &mut self,
        node_id: &str,
        event: NodeEvent,
        runners: &mut [RunnerRecord],
        now_ns: u64,
    ) -> Result<FrontierOutcome> {
        let mut actions = Vec::new();
        let mut decisions = Vec::new();

        if !self.nodes.contains_key(node_id) {
            return Err(RciError::UnknownStep(node_id.to_string()));
        }

        // 1. Update node state and release held leases on terminal, runner loss, or Spot preemption
        let should_release_leases = event.is_terminal()
            || matches!(
                event,
                NodeEvent::RunnerLost { .. } | NodeEvent::Preempted { .. }
            );
        if should_release_leases {
            self.release_resource_leases(node_id, runners, now_ns, &mut decisions);
        }

        let mut became_terminal = false;
        let mut requeued_for_retry = false;

        match &event {
            NodeEvent::Dispatched {
                runner_id,
                gpu_device_ids,
            } => {
                let node = self.nodes.get_mut(node_id).unwrap();
                node.state = NodeState::Dispatched;
                node.assigned_runner = Some(runner_id.clone());
                node.assigned_gpus = gpu_device_ids.clone();
            }
            NodeEvent::Started => {
                let node = self.nodes.get_mut(node_id).unwrap();
                node.state = NodeState::Running;
                node.started_ns = Some(now_ns);
                node.trace.push(TraceEntry {
                    timestamp_ns: now_ns,
                    state: NodeState::Running,
                    summary: "Runner ACK & process group started".to_string(),
                    detail: None,
                });
            }
            NodeEvent::RunnerLost { reason } => {
                let (prev_state, is_service, effective_attempts, max_retries) = {
                    let node = self.nodes.get(node_id).unwrap();
                    (
                        node.state,
                        node.is_service(),
                        node.attempt.saturating_sub(node.infra_requeues),
                        node.spec.retries,
                    )
                };
                if is_service && prev_state == NodeState::Stopping {
                    let node = self.nodes.get_mut(node_id).unwrap();
                    node.state = NodeState::Succeeded;
                    node.exit_code = Some(0);
                    node.finished_ns = Some(now_ns);
                    node.trace.push(TraceEntry {
                        timestamp_ns: now_ns,
                        state: NodeState::Succeeded,
                        summary: format!(
                            "Service teardown completed (runner lost while stopping: {reason})"
                        ),
                        detail: None,
                    });
                    became_terminal = true;
                } else if prev_state == NodeState::Dispatched {
                    // Step never started on the dead runner: re-queue without burning user retries.
                    self.nodes.get_mut(node_id).unwrap().infra_requeues += 1;
                    self.admit_to_frontier(
                        node_id,
                        now_ns,
                        &format!("runner lost before step started ({reason}); re-queued"),
                        &mut decisions,
                    );
                    requeued_for_retry = true;
                } else if effective_attempts <= max_retries {
                    self.admit_to_frontier(
                        node_id,
                        now_ns,
                        &format!("runner lost ({reason}); retrying within budget"),
                        &mut decisions,
                    );
                    requeued_for_retry = true;
                } else {
                    let node = self.nodes.get_mut(node_id).unwrap();
                    node.state = NodeState::Failed;
                    node.finished_ns = Some(now_ns);
                    node.failure_reason = Some(format!("runner lost: {reason}"));
                    node.trace.push(TraceEntry {
                        timestamp_ns: now_ns,
                        state: NodeState::Failed,
                        summary: format!("Failed after runner lost: {reason}"),
                        detail: None,
                    });
                    became_terminal = true;
                }
            }
            NodeEvent::Preempted { reason } => {
                const MAX_PREEMPTIONS: u32 = 3;
                let (prev_state, is_service, can_requeue) = {
                    let node = self.nodes.get(node_id).unwrap();
                    (
                        node.state,
                        node.is_service(),
                        node.infra_requeues < MAX_PREEMPTIONS,
                    )
                };
                if is_service && prev_state == NodeState::Stopping {
                    let node = self.nodes.get_mut(node_id).unwrap();
                    node.state = NodeState::Succeeded;
                    node.exit_code = Some(0);
                    node.finished_ns = Some(now_ns);
                    node.trace.push(TraceEntry {
                        timestamp_ns: now_ns,
                        state: NodeState::Succeeded,
                        summary: format!(
                            "Service teardown completed (runner preempted while stopping: {reason})"
                        ),
                        detail: None,
                    });
                    became_terminal = true;
                } else if can_requeue {
                    self.nodes.get_mut(node_id).unwrap().infra_requeues += 1;
                    self.admit_to_frontier(
                        node_id,
                        now_ns,
                        &format!("preempted ({reason}); re-queued elsewhere"),
                        &mut decisions,
                    );
                    requeued_for_retry = true;
                } else {
                    let node = self.nodes.get_mut(node_id).unwrap();
                    node.state = NodeState::Failed;
                    node.finished_ns = Some(now_ns);
                    node.failure_reason =
                        Some(format!("exceeded preemption limit ({MAX_PREEMPTIONS}): {reason}"));
                    node.trace.push(TraceEntry {
                        timestamp_ns: now_ns,
                        state: NodeState::Failed,
                        summary: format!("Failed after repeated preemptions: {reason}"),
                        detail: None,
                    });
                    became_terminal = true;
                }
            }
            NodeEvent::Ready => {
                let node = self.nodes.get_mut(node_id).unwrap();
                node.state = NodeState::Ready;
                node.ready_ns = Some(now_ns);
                node.trace.push(TraceEntry {
                    timestamp_ns: now_ns,
                    state: NodeState::Ready,
                    summary: "Readiness probe passed".to_string(),
                    detail: None,
                });
            }
            NodeEvent::MilestoneReached { name } => {
                let node = self.nodes.get_mut(node_id).unwrap();
                if !node.milestones_reached.contains(name) {
                    node.milestones_reached.push(name.clone());
                }
                node.trace.push(TraceEntry {
                    timestamp_ns: now_ns,
                    state: node.state,
                    summary: format!("Milestone reached: {name}"),
                    detail: None,
                });
            }
            NodeEvent::Succeeded {
                exit_code,
                duration_ms,
            } => {
                let node = self.nodes.get_mut(node_id).unwrap();
                node.state = NodeState::Succeeded;
                node.exit_code = Some(*exit_code);
                node.finished_ns = Some(now_ns);
                node.trace.push(TraceEntry {
                    timestamp_ns: now_ns,
                    state: NodeState::Succeeded,
                    summary: format!("Succeeded (exit={exit_code}, {duration_ms}ms)"),
                    detail: None,
                });
                became_terminal = true;
            }
            NodeEvent::Failed {
                exit_code,
                reason,
                duration_ms,
            } => {
                let (can_retry, group_name) = {
                    let node = self.nodes.get(node_id).unwrap();
                    let effective_attempts = node.attempt.saturating_sub(node.infra_requeues);
                    (effective_attempts <= node.spec.retries, node.spec.group.clone())
                };
                if can_retry && group_name.is_none() {
                    self.admit_to_frontier(
                        node_id,
                        now_ns,
                        &format!("failed ({reason}); automatic retry"),
                        &mut decisions,
                    );
                    requeued_for_retry = true;
                } else {
                    let node = self.nodes.get_mut(node_id).unwrap();
                    node.state = NodeState::Failed;
                    node.exit_code = *exit_code;
                    node.finished_ns = Some(now_ns);
                    node.failure_reason = Some(reason.clone());
                    node.trace.push(TraceEntry {
                        timestamp_ns: now_ns,
                        state: NodeState::Failed,
                        summary: format!("Failed ({reason}, {duration_ms}ms)"),
                        detail: None,
                    });
                    became_terminal = true;

                    // Handle OTP-style supervision group scoping
                    if let Some(group) = group_name {
                        let restarted = self.apply_supervision_policy(
                            &group,
                            node_id,
                            reason,
                            runners,
                            now_ns,
                            &mut actions,
                            &mut decisions,
                        );
                        if restarted {
                            requeued_for_retry = true;
                            became_terminal = false;
                        }
                    }
                }
            }
            NodeEvent::Cancelled { reason } => {
                let node = self.nodes.get_mut(node_id).unwrap();
                node.state = NodeState::Cancelled;
                node.finished_ns = Some(now_ns);
                node.failure_reason = Some(reason.clone());
                node.trace.push(TraceEntry {
                    timestamp_ns: now_ns,
                    state: NodeState::Cancelled,
                    summary: format!("Cancelled: {reason}"),
                    detail: None,
                });
                became_terminal = true;
            }
        }

        // 2. O(out-degree) edge relaxation (skip if step was retried in-place)
        if !requeued_for_retry {
            let is_service = self.nodes.get(node_id).is_some_and(|n| n.is_service());
            let outgoing_indices: Vec<usize> = self
                .edges
                .iter()
                .enumerate()
                .filter(|(_, e)| e.from == node_id && !e.already_relaxed)
                .map(|(idx, _)| idx)
                .collect();

            for edge_idx in outgoing_indices {
                let edge_kind = self.edges[edge_idx].kind.clone();
                let target = self.edges[edge_idx].to.clone();

                match (&edge_kind, &event) {
                    (EdgeKind::Require, NodeEvent::Ready) if is_service => {
                        self.relax_edge(edge_idx, None, now_ns, &mut decisions);
                    }
                    (EdgeKind::Require, NodeEvent::Succeeded { .. }) => {
                        self.relax_edge(edge_idx, None, now_ns, &mut decisions);
                    }
                    (EdgeKind::Milestone(m), NodeEvent::MilestoneReached { name }) if m == name => {
                        self.relax_edge(edge_idx, None, now_ns, &mut decisions);
                    }
                    (
                        EdgeKind::Require | EdgeKind::Milestone(_),
                        NodeEvent::Failed { .. }
                        | NodeEvent::Cancelled { .. }
                        | NodeEvent::RunnerLost { .. }
                        | NodeEvent::Preempted { .. },
                    ) => {
                        self.edges[edge_idx].already_relaxed = true;
                        self.prune_subgraph(&target, node_id, now_ns, &mut decisions);
                    }
                    (EdgeKind::Want, NodeEvent::Ready) if is_service => {
                        self.relax_edge(edge_idx, None, now_ns, &mut decisions);
                    }
                    (EdgeKind::Want, NodeEvent::Succeeded { .. }) => {
                        self.relax_edge(edge_idx, None, now_ns, &mut decisions);
                    }
                    (EdgeKind::Want, NodeEvent::Failed { reason, .. }) => {
                        self.relax_edge(
                            edge_idx,
                            Some(DegradedReason {
                                upstream: node_id.to_string(),
                                detail: format!("soft dependency failed: {reason}"),
                            }),
                            now_ns,
                            &mut decisions,
                        );
                    }
                    (
                        EdgeKind::Want,
                        NodeEvent::RunnerLost { reason } | NodeEvent::Preempted { reason },
                    ) => {
                        self.relax_edge(
                            edge_idx,
                            Some(DegradedReason {
                                upstream: node_id.to_string(),
                                detail: format!("soft dependency runner lost: {reason}"),
                            }),
                            now_ns,
                            &mut decisions,
                        );
                    }
                    (EdgeKind::Want, NodeEvent::Cancelled { reason }) => {
                        self.relax_edge(
                            edge_idx,
                            Some(DegradedReason {
                                upstream: node_id.to_string(),
                                detail: format!("soft dependency cancelled: {reason}"),
                            }),
                            now_ns,
                            &mut decisions,
                        );
                    }
                    (
                        EdgeKind::OrderOnly,
                        NodeEvent::Succeeded { .. }
                        | NodeEvent::Failed { .. }
                        | NodeEvent::Cancelled { .. }
                        | NodeEvent::RunnerLost { .. }
                        | NodeEvent::Preempted { .. },
                    ) => {
                        self.relax_edge(edge_idx, None, now_ns, &mut decisions);
                    }
                    _ => {}
                }
            }
        }

        // 3. Reverse-dependency graceful teardown for service nodes
        if became_terminal || matches!(event, NodeEvent::Ready) {
            self.evaluate_service_teardowns(now_ns, &mut actions, &mut decisions);
        }

        // 4. Clear pins for any affinity group whose steps are all terminal
        self.cleanup_finished_pins();

        // 5. Re-evaluate Active Frontier against newly freed runner/GPU slots
        let dispatch_outcome = self.try_dispatch_frontier(runners, now_ns);
        actions.extend(dispatch_outcome.actions);
        decisions.extend(dispatch_outcome.decisions);

        Ok(FrontierOutcome { actions, decisions })
    }

    fn cleanup_finished_pins(&mut self) {
        let finished_keys: Vec<String> = self
            .affinity_pins
            .keys()
            .filter(|key| {
                !self.nodes.values().any(|n| {
                    !n.state.is_terminal()
                        && n.spec.effective_affinity_key().as_deref() == Some(key.as_str())
                })
            })
            .cloned()
            .collect();
        for k in finished_keys {
            self.affinity_pins.remove(&k);
        }
    }

    fn reconcile_unavailable_pins(
        &mut self,
        runners: &mut [RunnerRecord],
        now_ns: u64,
        actions: &mut Vec<SchedulerAction>,
        decisions: &mut Vec<SchedulerDecision>,
    ) {
        let pins: Vec<(String, String)> = self
            .affinity_pins
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();

        for (key, pinned_id) in pins {
            let group_has_unfinished = self.nodes.values().any(|n| {
                !n.state.is_terminal()
                    && n.spec.effective_affinity_key().as_deref() == Some(key.as_str())
            });
            if !group_has_unfinished {
                continue;
            }
            let runner_opt = runners.iter().find(|r| r.runner_id == pinned_id);
            match runner_opt.map(|r| r.status) {
                None => {
                    // Pinned runner was removed from the fleet -> treat as lost and restart group
                    let out = self.handle_runner_loss_without_dispatch(
                        &pinned_id,
                        true,
                        "pinned runner missing from fleet",
                        runners,
                        now_ns,
                    );
                    actions.extend(out.actions);
                    decisions.extend(out.decisions);
                }
                Some(crate::gpu::RunnerStatus::Cordoned | crate::gpu::RunnerStatus::Draining) => {
                    // If no step in this group is still actively running on the cordoned runner,
                    // restart the group elsewhere so subsequent steps do not deadlock.
                    let has_active_running = self.nodes.values().any(|n| {
                        n.spec.effective_affinity_key().as_deref() == Some(key.as_str())
                            && n.assigned_runner.as_deref() == Some(pinned_id.as_str())
                            && matches!(
                                n.state,
                                NodeState::Running | NodeState::Ready | NodeState::Stopping
                            )
                    });
                    if !has_active_running {
                        self.restart_single_pinned_group(
                            &key,
                            &pinned_id,
                            true,
                            true,
                            "pinned runner cordoned/draining",
                            runners,
                            now_ns,
                            actions,
                            decisions,
                        );
                    }
                }
                Some(crate::gpu::RunnerStatus::Online | crate::gpu::RunnerStatus::Offline) => {}
            }
        }
    }

    /// Restarts unfinished affinity groups pinned to `runner_id` that have no step actively running
    /// on `runner_id` (e.g. after an operator cordons/drains the runner between steps).
    pub fn restart_idle_pinned_groups_for_runner(
        &mut self,
        runner_id: &str,
        reason: &str,
        runners: &mut [RunnerRecord],
        now_ns: u64,
    ) -> FrontierOutcome {
        let mut out =
            self.restart_idle_pinned_groups_without_dispatch(runner_id, reason, runners, now_ns);
        let dispatch = self.try_dispatch_frontier(runners, now_ns);
        out.actions.extend(dispatch.actions);
        out.decisions.extend(dispatch.decisions);
        out
    }

    fn restart_idle_pinned_groups_without_dispatch(
        &mut self,
        runner_id: &str,
        reason: &str,
        runners: &mut [RunnerRecord],
        now_ns: u64,
    ) -> FrontierOutcome {
        let mut actions = Vec::new();
        let mut decisions = Vec::new();

        let eligible_keys: Vec<String> = self
            .affinity_pins
            .iter()
            .filter(|(_, rid)| rid.as_str() == runner_id)
            .map(|(k, _)| k.clone())
            .filter(|key| {
                let has_unfinished = self.nodes.values().any(|n| {
                    !n.state.is_terminal()
                        && n.spec.effective_affinity_key().as_deref() == Some(key.as_str())
                });
                let has_running_on_runner = self.nodes.values().any(|n| {
                    n.spec.effective_affinity_key().as_deref() == Some(key.as_str())
                        && n.assigned_runner.as_deref() == Some(runner_id)
                        && matches!(
                            n.state,
                            NodeState::Running | NodeState::Ready | NodeState::Stopping
                        )
                });
                has_unfinished && !has_running_on_runner
            })
            .collect();

        for key in eligible_keys {
            self.restart_single_pinned_group(
                &key,
                runner_id,
                true,
                true,
                reason,
                runners,
                now_ns,
                &mut actions,
                &mut decisions,
            );
        }

        FrontierOutcome { actions, decisions }
    }

    /// Handles the loss (heartbeat timeout or Spot preemption) of `lost_runner_id` across the run.
    ///
    /// - For any unfinished affinity group pinned to `lost_runner_id`: releases leases, checks
    ///   step retry / preemption budgets, unpins the group, resets remaining and already-finished
    ///   steps in that group (since their shared workspace on the lost runner is gone), and
    ///   restarts the group from its root steps on another runner.
    /// - For non-affinity (`affinity = "none"`) or unpinned steps assigned to `lost_runner_id`:
    ///   handles each step independently via `NodeEvent::Preempted` / `NodeEvent::RunnerLost`.
    pub fn handle_runner_loss(
        &mut self,
        lost_runner_id: &str,
        preempted: bool,
        reason: &str,
        runners: &mut [RunnerRecord],
        now_ns: u64,
    ) -> FrontierOutcome {
        let mut out = self.handle_runner_loss_without_dispatch(
            lost_runner_id,
            preempted,
            reason,
            runners,
            now_ns,
        );
        // Re-evaluate active frontier so restarted roots dispatch onto another online runner
        let dispatch_out = self.try_dispatch_frontier(runners, now_ns);
        out.actions.extend(dispatch_out.actions);
        out.decisions.extend(dispatch_out.decisions);
        out
    }

    fn handle_runner_loss_without_dispatch(
        &mut self,
        lost_runner_id: &str,
        preempted: bool,
        reason: &str,
        runners: &mut [RunnerRecord],
        now_ns: u64,
    ) -> FrontierOutcome {
        let mut actions = Vec::new();
        let mut decisions = Vec::new();
        let mut handled_nodes: BTreeSet<NodeId> = BTreeSet::new();

        let pinned_keys: Vec<String> = self
            .affinity_pins
            .iter()
            .filter(|(_, rid)| rid.as_str() == lost_runner_id)
            .map(|(k, _)| k.clone())
            .collect();

        for key in pinned_keys {
            let group_nodes = self.restart_single_pinned_group(
                &key,
                lost_runner_id,
                preempted,
                false,
                reason,
                runners,
                now_ns,
                &mut actions,
                &mut decisions,
            );
            for id in group_nodes {
                handled_nodes.insert(id);
            }
        }

        // 3. Handle any remaining non-affinity (opt-out) steps assigned to `lost_runner_id`
        let remaining: Vec<NodeId> = self
            .nodes
            .values()
            .filter(|n| {
                !handled_nodes.contains(&n.id)
                    && n.assigned_runner.as_deref() == Some(lost_runner_id)
                    && matches!(
                        n.state,
                        NodeState::Dispatched
                            | NodeState::Running
                            | NodeState::Ready
                            | NodeState::Stopping
                    )
            })
            .map(|n| n.id.clone())
            .collect();

        for step_id in remaining {
            let ev = if preempted {
                NodeEvent::Preempted {
                    reason: reason.to_string(),
                }
            } else {
                NodeEvent::RunnerLost {
                    reason: reason.to_string(),
                }
            };
            if let Ok(out) = self.on_node_event(&step_id, ev, runners, now_ns) {
                actions.extend(out.actions);
                decisions.extend(out.decisions);
            }
        }

        FrontierOutcome { actions, decisions }
    }

    #[allow(clippy::too_many_arguments)]
    fn restart_single_pinned_group(
        &mut self,
        key: &str,
        lost_runner_id: &str,
        preempted: bool,
        emit_cancel_for_reset: bool,
        reason: &str,
        runners: &mut [RunnerRecord],
        now_ns: u64,
        actions: &mut Vec<SchedulerAction>,
        decisions: &mut Vec<SchedulerDecision>,
    ) -> Vec<NodeId> {
        const MAX_INFRA_REQUEUES: u32 = 3;

        let group_nodes: Vec<NodeId> = self
            .nodes
            .values()
            .filter(|n| n.spec.effective_affinity_key().as_deref() == Some(key))
            .map(|n| n.id.clone())
            .collect();

        let has_unfinished = group_nodes
            .iter()
            .any(|id| !self.nodes[id].state.is_terminal());
        if !has_unfinished {
            return Vec::new();
        }

        self.affinity_pins.remove(key);

        // 1. Release leases; complete any Stopping service cleanly; fail running steps over budget
        let mut failed_any = false;
        for id in &group_nodes {
            let (state, is_service, assigned_matches, attempt, infra_requeues, retries) = {
                let n = &self.nodes[id];
                (
                    n.state,
                    n.is_service(),
                    n.assigned_runner.as_deref() == Some(lost_runner_id),
                    n.attempt,
                    n.infra_requeues,
                    n.spec.retries,
                )
            };
            if !assigned_matches {
                continue;
            }
            if matches!(
                state,
                NodeState::Dispatched
                    | NodeState::Running
                    | NodeState::Ready
                    | NodeState::Stopping
            ) {
                if emit_cancel_for_reset {
                    actions.push(SchedulerAction::CancelStep {
                        step_id: id.clone(),
                        runner_id: Some(lost_runner_id.to_string()),
                        attempt: Some(attempt),
                        reason: format!("affinity group `{key}` restarted: {reason}"),
                    });
                }
                self.release_resource_leases(id, runners, now_ns, decisions);
            }

            if is_service && state == NodeState::Stopping {
                if let Some(node) = self.nodes.get_mut(id) {
                    node.state = NodeState::Succeeded;
                    node.exit_code = Some(0);
                    node.finished_ns = Some(now_ns);
                    node.trace.push(TraceEntry {
                        timestamp_ns: now_ns,
                        state: NodeState::Succeeded,
                        summary: format!(
                            "Service teardown completed (runner lost while stopping: {reason})"
                        ),
                        detail: None,
                    });
                }
                continue;
            }

            if matches!(
                state,
                NodeState::Running | NodeState::Ready | NodeState::Stopping
            ) {
                let budget_exhausted = if preempted {
                    infra_requeues >= MAX_INFRA_REQUEUES
                } else {
                    attempt.saturating_sub(infra_requeues) > retries
                };
                if budget_exhausted {
                    if let Some(node) = self.nodes.get_mut(id) {
                        node.state = NodeState::Failed;
                        node.finished_ns = Some(now_ns);
                        node.failure_reason = Some(format!("runner lost: {reason}"));
                        node.trace.push(TraceEntry {
                            timestamp_ns: now_ns,
                            state: NodeState::Failed,
                            summary: format!("Failed after runner lost: {reason}"),
                            detail: None,
                        });
                    }
                    self.relax_terminal_failure_edges(id, reason, now_ns, decisions);
                    failed_any = true;
                }
            }
        }
        if failed_any {
            self.evaluate_service_teardowns(now_ns, actions, decisions);
        }

        // 2. If any non-terminal work remains in the group, restart the group from its root steps
        let still_has_unfinished = group_nodes
            .iter()
            .any(|id| !self.nodes[id].state.is_terminal());
        if !still_has_unfinished {
            return group_nodes;
        }

        let nodes_to_reset: Vec<NodeId> = group_nodes
            .iter()
            .filter(|id| {
                !matches!(
                    self.nodes[*id].state,
                    NodeState::Failed | NodeState::Skipped | NodeState::Cancelled
                )
            })
            .cloned()
            .collect();
        let reset_set: BTreeSet<NodeId> = nodes_to_reset.iter().cloned().collect();

        // Guard against infinite workspace restarts if runners repeatedly die between steps
        let hit_infra_cap = nodes_to_reset
            .iter()
            .any(|id| self.nodes[id].infra_requeues >= MAX_INFRA_REQUEUES);
        if hit_infra_cap {
            for id in &nodes_to_reset {
                if !self.nodes[id].state.is_terminal() {
                    if let Some(node) = self.nodes.get_mut(id) {
                        node.state = NodeState::Failed;
                        node.finished_ns = Some(now_ns);
                        node.failure_reason = Some(format!(
                            "affinity group `{key}` exceeded restart limit ({MAX_INFRA_REQUEUES}): {reason}"
                        ));
                        node.trace.push(TraceEntry {
                            timestamp_ns: now_ns,
                            state: NodeState::Failed,
                            summary: format!(
                                "Failed after repeated affinity group restarts: {reason}"
                            ),
                            detail: None,
                        });
                    }
                    self.relax_terminal_failure_edges(id, reason, now_ns, decisions);
                }
            }
            self.evaluate_service_teardowns(now_ns, actions, decisions);
            return group_nodes;
        }

        // Reset group nodes (including already-Succeeded ones whose workspace was on the lost runner)
        for id in &nodes_to_reset {
            if let Some(node) = self.nodes.get_mut(id) {
                let prev_state = node.state;
                let count_as_infra = prev_state == NodeState::Succeeded
                    || prev_state == NodeState::Dispatched
                    || (preempted
                        && matches!(
                            prev_state,
                            NodeState::Running | NodeState::Ready | NodeState::Stopping
                        ));
                if count_as_infra {
                    node.infra_requeues += 1;
                }
                node.generation = node.generation.saturating_add(1);
                node.state = NodeState::Pending;
                node.assigned_runner = None;
                node.assigned_gpus.clear();
                node.waiting_reason = None;
                node.started_ns = None;
                node.ready_ns = None;
                node.finished_ns = None;
                node.exit_code = None;
                node.failure_reason = None;
                node.milestones_reached.clear();
                node.degraded_deps
                    .retain(|d| !reset_set.contains(&d.upstream));
                node.trace.push(TraceEntry {
                    timestamp_ns: now_ns,
                    state: NodeState::Pending,
                    summary: format!(
                        "Reset for affinity group `{key}` restart (was {})",
                        prev_state.as_str()
                    ),
                    detail: Some(reason.to_string()),
                });
            }
        }

        // Un-relax outgoing edges from reset nodes to reset nodes or still-Pending external nodes
        let mut affected_targets: BTreeSet<NodeId> = reset_set.clone();
        for edge in &mut self.edges {
            if reset_set.contains(&edge.from)
                && (reset_set.contains(&edge.to)
                    || self
                        .nodes
                        .get(&edge.to)
                        .is_some_and(|n| n.state == NodeState::Pending))
            {
                edge.already_relaxed = false;
                affected_targets.insert(edge.to.clone());
            }
        }

        // Recompute unresolved_count for affected nodes
        for id in &affected_targets {
            let count = self
                .edges
                .iter()
                .filter(|e| e.to == *id && !e.already_relaxed)
                .count();
            if let Some(node) = self.nodes.get_mut(id) {
                node.unresolved_count = count;
            }
        }

        // Admit root steps of the restarted affinity group (unresolved_count == 0)
        let roots: Vec<NodeId> = nodes_to_reset
            .iter()
            .filter(|id| {
                self.nodes
                    .get(*id)
                    .is_some_and(|n| n.state == NodeState::Pending && n.unresolved_count == 0)
            })
            .cloned()
            .collect();

        decisions.push(SchedulerDecision {
            step_id: None,
            decision_type: "sys.scheduler.affinity_group_restart".to_string(),
            reason: format!(
                "Restarted affinity group `{key}` from roots {roots:?} after runner `{lost_runner_id}` lost ({reason})"
            ),
            timestamp_ns: now_ns,
        });

        for root_id in roots {
            self.admit_to_frontier(
                &root_id,
                now_ns,
                &format!("affinity group `{key}` restarted after runner `{lost_runner_id}` lost"),
                decisions,
            );
        }

        group_nodes
    }

    fn relax_terminal_failure_edges(
        &mut self,
        node_id: &str,
        reason: &str,
        now_ns: u64,
        decisions: &mut Vec<SchedulerDecision>,
    ) {
        let outgoing_indices: Vec<usize> = self
            .edges
            .iter()
            .enumerate()
            .filter(|(_, e)| e.from == node_id && !e.already_relaxed)
            .map(|(idx, _)| idx)
            .collect();

        for edge_idx in outgoing_indices {
            let edge_kind = self.edges[edge_idx].kind.clone();
            let target = self.edges[edge_idx].to.clone();
            match edge_kind {
                EdgeKind::Require | EdgeKind::Milestone(_) => {
                    self.edges[edge_idx].already_relaxed = true;
                    self.prune_subgraph(&target, node_id, now_ns, decisions);
                }
                EdgeKind::Want => {
                    self.relax_edge(
                        edge_idx,
                        Some(DegradedReason {
                            upstream: node_id.to_string(),
                            detail: format!("soft dependency runner lost: {reason}"),
                        }),
                        now_ns,
                        decisions,
                    );
                }
                EdgeKind::OrderOnly => {
                    self.relax_edge(edge_idx, None, now_ns, decisions);
                }
            }
        }
    }

    /// Audited dynamic fan-out: validates a pure-TOML subgraph and splices it into the live DAG.
    pub fn splice_subgraph(
        &mut self,
        emitter_step: &str,
        subgraph: &SubgraphSpec,
        toml_digest: &str,
        runners: &mut [RunnerRecord],
        now_ns: u64,
    ) -> Result<FrontierOutcome> {
        let emitter = self
            .nodes
            .get(emitter_step)
            .ok_or_else(|| RciError::UnknownStep(emitter_step.to_string()))?;

        if !emitter.spec.capabilities.iter().any(|c| c == "emit-subgraph") {
            return Err(RciError::PipelineValidation(format!(
                "step `{emitter_step}` does not declare capability `emit-subgraph`"
            )));
        }

        for name in subgraph.steps.keys() {
            if self.nodes.contains_key(name) {
                return Err(RciError::PipelineValidation(format!(
                    "dynamic subgraph step `{name}` collides with existing step"
                )));
            }
        }

        // Clone candidate graph to validate acyclicity atomically before mutating live state
        let mut candidate_nodes = self.nodes.clone();
        let mut candidate_edges = self.edges.clone();
        let mut new_node_ids = Vec::new();

        for (id, step_spec) in &subgraph.steps {
            let est = step_spec.estimated_duration_ms.unwrap_or(10_000);
            new_node_ids.push(id.clone());
            candidate_nodes.insert(
                id.clone(),
                RunNode {
                    id: id.clone(),
                    spec: step_spec.clone(),
                    state: NodeState::Pending,
                    unresolved_count: 0,
                    critical_path_weight: est,
                    est_duration_ms: est,
                    fifo_seq: 0,
                    attempt: 0,
                    infra_requeues: 0,
                    generation: 0,
                    waiting_reason: None,
                    assigned_runner: None,
                    assigned_gpus: vec![],
                    degraded_deps: vec![],
                    milestones_reached: vec![],
                    entered_frontier_ns: None,
                    started_ns: None,
                    ready_ns: None,
                    finished_ns: None,
                    exit_code: None,
                    failure_reason: None,
                    trace: vec![TraceEntry {
                        timestamp_ns: now_ns,
                        state: NodeState::Pending,
                        summary: format!(
                            "Spliced dynamically from `{emitter_step}` ({toml_digest})"
                        ),
                        detail: None,
                    }],
                },
            );
        }

        let start_edge_idx = candidate_edges.len();
        for (step_id, step_spec) in &subgraph.steps {
            add_step_edges(step_id, step_spec, &candidate_nodes, &mut candidate_edges)?;
        }

        // Mark edges whose upstream is already satisfied as already relaxed
        for edge in &mut candidate_edges[start_edge_idx..] {
            if let Some(up) = candidate_nodes.get(&edge.from) {
                let satisfied = match (&edge.kind, up.state) {
                    (EdgeKind::Require | EdgeKind::Want, NodeState::Succeeded) => true,
                    (EdgeKind::Require | EdgeKind::Want, NodeState::Ready) if up.is_service() => {
                        true
                    }
                    (EdgeKind::OrderOnly, s) if s.is_terminal() => true,
                    (EdgeKind::Milestone(m), _) => up.milestones_reached.contains(m),
                    _ => false,
                };
                if satisfied {
                    edge.already_relaxed = true;
                }
            }
        }

        // Validate combined affinity groups do not span multiple targets
        let all_specs: BTreeMap<String, StepSpec> = candidate_nodes
            .iter()
            .map(|(k, v)| (k.clone(), v.spec.clone()))
            .collect();
        crate::pipeline::validate_affinity_groups(&all_specs)?;

        let topo = kahn_topo_sort(&candidate_nodes, &candidate_edges)?;

        // Commit mutated graph
        self.nodes = candidate_nodes;
        self.edges = candidate_edges;
        self.recompute_counts_and_critical_path(&topo);

        let mut decisions = vec![SchedulerDecision {
            step_id: Some(emitter_step.to_string()),
            decision_type: "GraphMutated".to_string(),
            reason: format!(
                "Spliced {} dynamic steps from `{emitter_step}` (digest={toml_digest})",
                new_node_ids.len()
            ),
            timestamp_ns: now_ns,
        }];

        for id in &new_node_ids {
            let should_admit = self
                .nodes
                .get(id)
                .is_some_and(|n| n.state == NodeState::Pending && n.unresolved_count == 0);
            if should_admit {
                self.admit_to_frontier(
                    id,
                    now_ns,
                    &format!("spliced zero-in-degree node from `{emitter_step}`"),
                    &mut decisions,
                );
            }
        }

        let mut outcome = self.try_dispatch_frontier(runners, now_ns);
        decisions.extend(outcome.decisions);
        outcome.decisions = decisions;
        Ok(outcome)
    }

    fn relax_edge(
        &mut self,
        edge_idx: usize,
        degraded: Option<DegradedReason>,
        now_ns: u64,
        decisions: &mut Vec<SchedulerDecision>,
    ) {
        if self.edges[edge_idx].already_relaxed {
            return;
        }
        self.edges[edge_idx].already_relaxed = true;
        let from = self.edges[edge_idx].from.clone();
        let target = self.edges[edge_idx].to.clone();

        let admit = if let Some(node) = self.nodes.get_mut(&target) {
            if let Some(deg) = degraded {
                node.degraded_deps.push(deg);
            }
            node.unresolved_count = node.unresolved_count.saturating_sub(1);
            node.state == NodeState::Pending && node.unresolved_count == 0
        } else {
            false
        };

        if admit {
            self.admit_to_frontier(
                &target,
                now_ns,
                &format!("last blocker `{from}` satisfied"),
                decisions,
            );
        }
    }

    fn prune_subgraph(
        &mut self,
        start_node: &str,
        failed_upstream: &str,
        now_ns: u64,
        decisions: &mut Vec<SchedulerDecision>,
    ) {
        let mut queue = VecDeque::new();
        queue.push_back((start_node.to_string(), failed_upstream.to_string()));

        while let Some((curr, cause)) = queue.pop_front() {
            let transitioned = if let Some(node) = self.nodes.get_mut(&curr) {
                if node.state == NodeState::Pending || node.state == NodeState::Frontier {
                    node.state = NodeState::Skipped;
                    node.finished_ns = Some(now_ns);
                    node.failure_reason = Some(format!("hard upstream `{cause}` failed/skipped"));
                    node.trace.push(TraceEntry {
                        timestamp_ns: now_ns,
                        state: NodeState::Skipped,
                        summary: format!("Pruned: required upstream `{cause}` failed/skipped"),
                        detail: None,
                    });
                    true
                } else {
                    false
                }
            } else {
                false
            };

            if !transitioned {
                continue;
            }

            decisions.push(SchedulerDecision {
                step_id: Some(curr.clone()),
                decision_type: "sys.scheduler.prune".to_string(),
                reason: format!("Pruned due to hard upstream `{cause}`"),
                timestamp_ns: now_ns,
            });

            // Propagate skip along outgoing edges of the pruned node
            let out_indices: Vec<usize> = self
                .edges
                .iter()
                .enumerate()
                .filter(|(_, e)| e.from == curr && !e.already_relaxed)
                .map(|(i, _)| i)
                .collect();

            for idx in out_indices {
                let kind = self.edges[idx].kind.clone();
                let next = self.edges[idx].to.clone();
                match kind {
                    EdgeKind::Require | EdgeKind::Milestone(_) => {
                        self.edges[idx].already_relaxed = true;
                        queue.push_back((next, curr.clone()));
                    }
                    EdgeKind::Want => {
                        self.relax_edge(
                            idx,
                            Some(DegradedReason {
                                upstream: curr.clone(),
                                detail: "soft dependency was skipped".to_string(),
                            }),
                            now_ns,
                            decisions,
                        );
                    }
                    EdgeKind::OrderOnly => {
                        self.relax_edge(idx, None, now_ns, decisions);
                    }
                }
            }
        }
    }

    fn evaluate_service_teardowns(
        &mut self,
        now_ns: u64,
        actions: &mut Vec<SchedulerAction>,
        decisions: &mut Vec<SchedulerDecision>,
    ) {
        let ready_services: Vec<NodeId> = self
            .nodes
            .values()
            .filter(|n| n.is_service() && n.state == NodeState::Ready)
            .map(|n| n.id.clone())
            .collect();

        for svc_id in ready_services {
            let consumers: Vec<NodeId> = self
                .edges
                .iter()
                .filter(|e| e.from == svc_id)
                .map(|e| e.to.clone())
                .collect();

            let all_terminal = consumers.iter().all(|c| {
                self.nodes
                    .get(c)
                    .is_some_and(|n| n.state.is_terminal())
            });

            if all_terminal {
                let runner_id = if let Some(svc) = self.nodes.get_mut(&svc_id) {
                    svc.state = NodeState::Stopping;
                    svc.trace.push(TraceEntry {
                        timestamp_ns: now_ns,
                        state: NodeState::Stopping,
                        summary: "All downstream consumers terminal; reverse-dep teardown"
                            .to_string(),
                        detail: None,
                    });
                    svc.assigned_runner.clone()
                } else {
                    None
                };

                decisions.push(SchedulerDecision {
                    step_id: Some(svc_id.clone()),
                    decision_type: "sys.scheduler.service_teardown".to_string(),
                    reason: "All consumers terminal; reverse-dep teardown".to_string(),
                    timestamp_ns: now_ns,
                });

                actions.push(SchedulerAction::StopService {
                    step_id: svc_id,
                    runner_id,
                    reason: "All downstream consumers terminal".to_string(),
                });
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_supervision_policy(
        &mut self,
        group: &str,
        failed_step: &str,
        reason: &str,
        runners: &mut [RunnerRecord],
        now_ns: u64,
        actions: &mut Vec<SchedulerAction>,
        decisions: &mut Vec<SchedulerDecision>,
    ) -> bool {
        let Some(policy) = self.supervision_groups.get(group).cloned() else {
            return false;
        };

        let tracker = self.supervision_state.entry(group.to_string()).or_default();
        let window_ns = policy.window_secs.saturating_mul(1_000_000_000);
        tracker
            .restart_timestamps_ns
            .retain(|ts| now_ns.saturating_sub(*ts) <= window_ns);

        let within_budget = (tracker.restart_timestamps_ns.len() as u32) < policy.max_restarts;
        let members = self.group_members.get(group).cloned().unwrap_or_default();

        let affected: Vec<NodeId> = match policy.strategy {
            SupervisionStrategy::OneForOne => vec![failed_step.to_string()],
            SupervisionStrategy::OneForAll => members.clone(),
            SupervisionStrategy::RestForOne => {
                let pos = members
                    .iter()
                    .position(|m| m == failed_step)
                    .unwrap_or(0);
                members[pos..].to_vec()
            }
        };

        if within_budget {
            tracker.restart_timestamps_ns.push(now_ns);
            decisions.push(SchedulerDecision {
                step_id: Some(failed_step.to_string()),
                decision_type: "sys.scheduler.supervision_restart".to_string(),
                reason: format!(
                    "Group `{group}` ({:?}) restarting {:?} after `{failed_step}` failed ({reason})",
                    policy.strategy, affected
                ),
                timestamp_ns: now_ns,
            });

            for member in affected {
                if member != failed_step {
                    if let Some(node) = self.nodes.get(&member) {
                        if matches!(
                            node.state,
                            NodeState::Dispatched | NodeState::Running | NodeState::Ready
                        ) {
                            actions.push(SchedulerAction::CancelStep {
                                step_id: member.clone(),
                                runner_id: node.assigned_runner.clone(),
                                attempt: Some(node.attempt),
                                reason: format!("supervision group `{group}` restart"),
                            });
                            self.release_resource_leases(&member, runners, now_ns, decisions);
                        }
                    }
                }
                self.admit_to_frontier(
                    &member,
                    now_ns,
                    &format!("supervision group `{group}` restart"),
                    decisions,
                );
            }
            true
        } else {
            decisions.push(SchedulerDecision {
                step_id: Some(failed_step.to_string()),
                decision_type: "sys.scheduler.supervision_abort".to_string(),
                reason: format!(
                    "Group `{group}` exceeded max_restarts ({}/{:?}s); aborting {:?}",
                    policy.max_restarts, policy.window_secs, affected
                ),
                timestamp_ns: now_ns,
            });
            for member in affected {
                if member == failed_step {
                    continue;
                }
                if let Some(node) = self.nodes.get_mut(&member) {
                    if !node.state.is_terminal() {
                        let runner = node.assigned_runner.clone();
                        let attempt = node.attempt;
                        node.state = NodeState::Cancelled;
                        node.finished_ns = Some(now_ns);
                        node.failure_reason = Some(format!(
                            "supervision group `{group}` aborted after `{failed_step}` failed"
                        ));
                        actions.push(SchedulerAction::CancelStep {
                            step_id: member.clone(),
                            runner_id: runner,
                            attempt: Some(attempt),
                            reason: format!("supervision group `{group}` budget exhausted"),
                        });
                    }
                }
                self.release_resource_leases(&member, runners, now_ns, decisions);
            }
            false
        }
    }

    fn release_resource_leases(
        &mut self,
        node_id: &str,
        runners: &mut [RunnerRecord],
        now_ns: u64,
        decisions: &mut Vec<SchedulerDecision>,
    ) {
        if let Some(node) = self.nodes.get_mut(node_id) {
            if let Some(runner_id) = node.assigned_runner.as_deref() {
                if let Some(runner) = runners.iter_mut().find(|r| r.runner_id == runner_id) {
                    runner.active_steps = runner.active_steps.saturating_sub(1);
                }
            }
        }
        let before = self.active_leases.len();
        self.active_leases.retain(|l| l.step_id != node_id);
        let released = before.saturating_sub(self.active_leases.len());
        if released > 0 {
            decisions.push(SchedulerDecision {
                step_id: Some(node_id.to_string()),
                decision_type: "sys.scheduler.gpu_release".to_string(),
                reason: format!("Released {released} GPU slot lease(s)"),
                timestamp_ns: now_ns,
            });
        }
    }

    pub fn is_finished(&self) -> bool {
        self.nodes.values().all(|n| n.state.is_terminal())
    }

    pub fn run_status(&self) -> String {
        if !self.is_finished() {
            return "running".to_string();
        }
        if self.nodes.values().any(|n| n.state == NodeState::Failed) {
            "failed".to_string()
        } else if self.nodes.values().any(|n| n.state == NodeState::Cancelled) {
            "cancelled".to_string()
        } else {
            "succeeded".to_string()
        }
    }

    /// Computes the sequence of step IDs along the heaviest critical path.
    pub fn critical_path_nodes(&self) -> Vec<NodeId> {
        let mut outgoing: BTreeMap<NodeId, Vec<NodeId>> = BTreeMap::new();
        for e in &self.edges {
            outgoing.entry(e.from.clone()).or_default().push(e.to.clone());
        }
        let Some(mut current) = self
            .nodes
            .values()
            .max_by_key(|n| n.critical_path_weight)
            .map(|n| n.id.clone())
        else {
            return vec![];
        };
        let mut path = vec![current.clone()];
        let mut seen = BTreeSet::new();
        seen.insert(current.clone());
        while let Some(children) = outgoing.get(&current) {
            let next = children
                .iter()
                .filter(|c| !seen.contains(*c))
                .max_by_key(|c| {
                    self.nodes
                        .get(*c)
                        .map(|n| n.critical_path_weight)
                        .unwrap_or(0)
                })
                .cloned();
            match next {
                Some(n) => {
                    seen.insert(n.clone());
                    path.push(n.clone());
                    current = n;
                }
                None => break,
            }
        }
        path
    }

    pub fn snapshot(&self) -> FrontierSnapshot {
        FrontierSnapshot {
            run_id: self.run_id.clone(),
            pipeline_name: self.pipeline_name.clone(),
            is_finished: self.is_finished(),
            status: self.run_status(),
            critical_path: self.critical_path_nodes(),
            active_frontier: self.ordered_frontier(),
            nodes: self.nodes.clone(),
            edges: self.edges.clone(),
            active_gpu_leases: self.active_leases.clone(),
            affinity_pins: self.affinity_pins.clone(),
        }
    }

    pub fn step_trace(&self, step_id: &str) -> Result<StepTrace> {
        let node = self
            .nodes
            .get(step_id)
            .ok_or_else(|| RciError::UnknownStep(step_id.to_string()))?;
        let blocking_edges = self
            .edges
            .iter()
            .filter(|e| e.to == step_id && !e.already_relaxed)
            .cloned()
            .collect();
        Ok(StepTrace {
            run_id: self.run_id.clone(),
            step_id: node.id.clone(),
            state: node.state,
            display_status: node.display_status(),
            unresolved_count: node.unresolved_count,
            blocking_edges,
            waiting_reason: node.waiting_reason.clone(),
            degraded_deps: node.degraded_deps.clone(),
            critical_path_weight: node.critical_path_weight,
            assigned_runner: node.assigned_runner.clone(),
            assigned_gpus: node.assigned_gpus.clone(),
            trace: node.trace.clone(),
        })
    }
}

fn parse_dep_ref(raw: &str) -> (&str, Option<&str>) {
    match raw.split_once(':') {
        Some((step, milestone)) => (step, Some(milestone)),
        None => (raw, None),
    }
}

fn add_step_edges(
    step_id: &str,
    step_spec: &StepSpec,
    nodes: &BTreeMap<NodeId, RunNode>,
    edges: &mut Vec<Edge>,
) -> Result<()> {
    for req in &step_spec.dependencies.requires {
        let (up, milestone) = parse_dep_ref(req);
        if !nodes.contains_key(up) {
            return Err(RciError::UnknownStep(format!(
                "step `{step_id}` requires unknown step `{up}`"
            )));
        }
        let kind = match milestone {
            Some(m) => EdgeKind::Milestone(m.to_string()),
            None => EdgeKind::Require,
        };
        edges.push(Edge {
            id: edges.len(),
            from: up.to_string(),
            to: step_id.to_string(),
            kind,
            already_relaxed: false,
        });
    }

    for want in &step_spec.dependencies.wants {
        let (up, _) = parse_dep_ref(want);
        if !nodes.contains_key(up) {
            return Err(RciError::UnknownStep(format!(
                "step `{step_id}` wants unknown step `{up}`"
            )));
        }
        edges.push(Edge {
            id: edges.len(),
            from: up.to_string(),
            to: step_id.to_string(),
            kind: EdgeKind::Want,
            already_relaxed: false,
        });
    }

    for after in &step_spec.dependencies.after {
        if !nodes.contains_key(after) {
            return Err(RciError::UnknownStep(format!(
                "step `{step_id}` declares after unknown step `{after}`"
            )));
        }
        edges.push(Edge {
            id: edges.len(),
            from: after.clone(),
            to: step_id.to_string(),
            kind: EdgeKind::OrderOnly,
            already_relaxed: false,
        });
    }

    // Normalize `before` into an equivalent `after` (OrderOnly) edge
    for before in &step_spec.dependencies.before {
        if !nodes.contains_key(before) {
            return Err(RciError::UnknownStep(format!(
                "step `{step_id}` declares before unknown step `{before}`"
            )));
        }
        edges.push(Edge {
            id: edges.len(),
            from: step_id.to_string(),
            to: before.clone(),
            kind: EdgeKind::OrderOnly,
            already_relaxed: false,
        });
    }

    Ok(())
}

/// Validates DAG acyclicity via Kahn's algorithm and returns the exact cycle on error.
pub fn kahn_topo_sort(nodes: &BTreeMap<NodeId, RunNode>, edges: &[Edge]) -> Result<Vec<NodeId>> {
    let mut in_deg: BTreeMap<NodeId, usize> = nodes.keys().map(|k| (k.clone(), 0)).collect();
    let mut adj: BTreeMap<NodeId, Vec<NodeId>> = nodes.keys().map(|k| (k.clone(), vec![])).collect();

    for edge in edges {
        if let Some(d) = in_deg.get_mut(&edge.to) {
            *d += 1;
        }
        if let Some(list) = adj.get_mut(&edge.from) {
            list.push(edge.to.clone());
        }
    }

    let mut queue: VecDeque<NodeId> = in_deg
        .iter()
        .filter(|(_, d)| **d == 0)
        .map(|(k, _)| k.clone())
        .collect();
    let mut topo = Vec::with_capacity(nodes.len());

    while let Some(u) = queue.pop_front() {
        topo.push(u.clone());
        if let Some(neighbors) = adj.get(&u) {
            for v in neighbors {
                if let Some(d) = in_deg.get_mut(v) {
                    *d -= 1;
                    if *d == 0 {
                        queue.push_back(v.clone());
                    }
                }
            }
        }
    }

    if topo.len() == nodes.len() {
        return Ok(topo);
    }

    // Extract exact cycle using DFS over remaining nodes with in_deg > 0
    let remaining: BTreeSet<NodeId> = in_deg
        .into_iter()
        .filter(|(_, d)| *d > 0)
        .map(|(k, _)| k)
        .collect();

    let mut color: BTreeMap<NodeId, u8> = BTreeMap::new(); // 0=unvisited, 1=visiting, 2=done
    let mut stack: Vec<NodeId> = Vec::new();

    fn dfs(
        u: &str,
        adj: &BTreeMap<NodeId, Vec<NodeId>>,
        remaining: &BTreeSet<NodeId>,
        color: &mut BTreeMap<NodeId, u8>,
        stack: &mut Vec<NodeId>,
    ) -> Option<Vec<NodeId>> {
        color.insert(u.to_string(), 1);
        stack.push(u.to_string());
        if let Some(neighbors) = adj.get(u) {
            for v in neighbors {
                if !remaining.contains(v) {
                    continue;
                }
                match color.get(v).copied().unwrap_or(0) {
                    1 => {
                        let start = stack.iter().position(|x| x == v).unwrap_or(0);
                        let mut cycle = stack[start..].to_vec();
                        cycle.push(v.clone());
                        return Some(cycle);
                    }
                    0 => {
                        if let Some(cycle) = dfs(v, adj, remaining, color, stack) {
                            return Some(cycle);
                        }
                    }
                    _ => {}
                }
            }
        }
        stack.pop();
        color.insert(u.to_string(), 2);
        None
    }

    for node in &remaining {
        if color.get(node).copied().unwrap_or(0) == 0 {
            if let Some(cycle) = dfs(node, &adj, &remaining, &mut color, &mut stack) {
                return Err(RciError::CycleDetected(cycle.join(" -> ")));
            }
        }
    }

    Err(RciError::CycleDetected(
        remaining.into_iter().collect::<Vec<_>>().join(" -> "),
    ))
}
