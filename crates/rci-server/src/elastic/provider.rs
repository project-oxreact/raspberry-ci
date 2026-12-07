use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::Result;
use rci_core::now_ns;
use rci_core::pipeline::TargetTuple;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Injectable clock for deterministic autoscaling tests.
pub trait Clock: Send + Sync + std::fmt::Debug {
    fn now_ns(&self) -> u64;
}

#[allow(dead_code)]
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ns(&self) -> u64 {
        now_ns()
    }
}

/// Deterministic clock controlled by unit tests.
#[derive(Debug)]
pub struct FakeClock {
    now: AtomicU64,
}

impl FakeClock {
    pub fn new(initial_ns: u64) -> Self {
        Self {
            now: AtomicU64::new(initial_ns),
        }
    }

    #[allow(dead_code)]
    pub fn advance_secs(&self, secs: u64) {
        self.now
            .fetch_add(secs.saturating_mul(1_000_000_000), Ordering::SeqCst);
    }

    #[allow(dead_code)]
    pub fn set_ns(&self, ns: u64) {
        self.now.store(ns, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now_ns(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstanceState {
    Pending,
    Running,
    ShuttingDown,
    Terminated,
}

impl InstanceState {
    pub fn is_live(self) -> bool {
        matches!(self, Self::Pending | Self::Running)
    }
}

#[derive(Debug, Clone)]
pub struct ManagedInstance {
    pub instance_id: String,
    pub runner_id: String,
    pub target: TargetTuple,
    pub instance_type: String,
    pub state: InstanceState,
    pub launched_at_ns: u64,
    pub server_id: String,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct LaunchRequest {
    pub server_id: String,
    pub runner_id: String,
    pub target: TargetTuple,
    pub enrollment_token: String,
    pub tags: BTreeMap<String, String>,
}

/// Abstraction over cloud capacity backends (EC2 Spot in production, in-memory fake in tests).
pub trait CapacityProvider: Send + Sync {
    fn launch(&self, req: LaunchRequest) -> BoxFuture<'_, Result<ManagedInstance>>;
    fn terminate(&self, instance_id: &str) -> BoxFuture<'_, Result<()>>;
    fn list_managed(&self, server_id: &str) -> BoxFuture<'_, Result<Vec<ManagedInstance>>>;
}

#[derive(Debug, Default)]
struct FakeProviderState {
    next_id: u64,
    instances: HashMap<String, ManagedInstance>,
    launches: Vec<LaunchRequest>,
    terminations: Vec<String>,
    fail_next_launch: Option<String>,
}

/// In-memory fake `CapacityProvider` for deterministic unit testing of scaling logic.
#[derive(Debug, Clone)]
pub struct FakeCapacityProvider {
    clock: Arc<dyn Clock>,
    inner: Arc<Mutex<FakeProviderState>>,
}

#[allow(dead_code)]
impl FakeCapacityProvider {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            inner: Arc::new(Mutex::new(FakeProviderState::default())),
        }
    }

    pub fn seed_instance(&self, inst: ManagedInstance) {
        self.inner
            .lock()
            .unwrap()
            .instances
            .insert(inst.instance_id.clone(), inst);
    }

    pub fn fail_next_launch(&self, msg: impl Into<String>) {
        self.inner.lock().unwrap().fail_next_launch = Some(msg.into());
    }

    pub fn launched_requests(&self) -> Vec<LaunchRequest> {
        self.inner.lock().unwrap().launches.clone()
    }

    pub fn terminated_ids(&self) -> Vec<String> {
        self.inner.lock().unwrap().terminations.clone()
    }

    pub fn live_instances(&self) -> Vec<ManagedInstance> {
        self.inner
            .lock()
            .unwrap()
            .instances
            .values()
            .filter(|i| i.state.is_live())
            .cloned()
            .collect()
    }
}

impl CapacityProvider for FakeCapacityProvider {
    fn launch(&self, req: LaunchRequest) -> BoxFuture<'_, Result<ManagedInstance>> {
        Box::pin(async move {
            let mut st = self.inner.lock().unwrap();
            if let Some(err) = st.fail_next_launch.take() {
                anyhow::bail!("{err}");
            }
            st.next_id += 1;
            let instance_id = format!("i-fake{:08}", st.next_id);
            let instance_type = if req.target.arch == "aarch64" {
                "c7g.2xlarge".to_string()
            } else {
                "c7i.2xlarge".to_string()
            };
            let inst = ManagedInstance {
                instance_id: instance_id.clone(),
                runner_id: req.runner_id.clone(),
                target: req.target.clone(),
                instance_type,
                state: InstanceState::Pending,
                launched_at_ns: self.clock.now_ns(),
                server_id: req.server_id.clone(),
            };
            st.launches.push(req);
            st.instances.insert(instance_id, inst.clone());
            Ok(inst)
        })
    }

    fn terminate(&self, instance_id: &str) -> BoxFuture<'_, Result<()>> {
        let id = instance_id.to_string();
        Box::pin(async move {
            let mut st = self.inner.lock().unwrap();
            st.terminations.push(id.clone());
            if let Some(inst) = st.instances.get_mut(&id) {
                inst.state = InstanceState::Terminated;
            }
            Ok(())
        })
    }

    fn list_managed(&self, server_id: &str) -> BoxFuture<'_, Result<Vec<ManagedInstance>>> {
        let sid = server_id.to_string();
        Box::pin(async move {
            let st = self.inner.lock().unwrap();
            let mut out: Vec<ManagedInstance> = st
                .instances
                .values()
                .filter(|i| i.server_id == sid && i.state.is_live())
                .cloned()
                .collect();
            out.sort_by(|a, b| a.launched_at_ns.cmp(&b.launched_at_ns));
            Ok(out)
        })
    }
}
