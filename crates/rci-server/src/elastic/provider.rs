use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::Result;
use rci_core::now_ns;
use rci_core::pipeline::TargetTuple;

use crate::elastic::config::instance_type_vcpus;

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

#[allow(dead_code)]
impl FakeClock {
    pub fn new(initial_ns: u64) -> Self {
        Self {
            now: AtomicU64::new(initial_ns),
        }
    }

    pub fn advance_secs(&self, secs: u64) {
        self.now
            .fetch_add(secs.saturating_mul(1_000_000_000), Ordering::SeqCst);
    }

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

#[derive(Debug)]
pub enum LaunchError {
    /// Transient capacity or vCPU/instance quota limit reached; scaler backs off cleanly.
    NoCapacity(String),
    /// Unexpected provider error (network, auth, misconfiguration).
    #[allow(dead_code)]
    Other(anyhow::Error),
}

impl std::fmt::Display for LaunchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoCapacity(msg) => write!(f, "no capacity/quota available: {msg}"),
            Self::Other(e) => write!(f, "{e}"),
        }
    }
}

/// Outcome classification for a single On-Demand `ec2:RunInstances` attempt for one instance type.
#[allow(dead_code)]
#[derive(Debug)]
pub enum OnDemandAttemptError {
    /// This specific instance type lacks capacity or is unsupported in the target AZ/region;
    /// caller should try the next configured instance type.
    TypeUnavailable { code: String, message: String },
    /// Project-wide vCPU or instance quota exceeded; stop trying other types and back off.
    QuotaExceeded { code: String, message: String },
    /// Non-capacity/non-quota failure (auth, invalid launch template, network, etc.).
    Other(anyhow::Error),
}

/// Returns true when an AWS EC2 error code/message means this specific instance type is
/// unavailable and On-Demand launch should fall back to the next configured instance type.
#[allow(dead_code)]
pub fn is_type_unavailable_error(code: Option<&str>, message: &str) -> bool {
    const CODES: &[&str] = &[
        "InsufficientInstanceCapacity",
        "InsufficientCapacity",
        "Unsupported",
    ];
    if let Some(c) = code
        && CODES.iter().any(|k| c.eq_ignore_ascii_case(k))
    {
        return true;
    }
    let lower = message.to_ascii_lowercase();
    lower.contains("insufficientinstancecapacity")
        || lower.contains("insufficient capacity")
        || lower.contains("insufficient instance capacity")
        || lower.contains("requested configuration is currently not supported")
}

/// Returns true when an AWS EC2 error code/message indicates a vCPU or instance count quota limit.
#[allow(dead_code)]
pub fn is_quota_limit_error(code: Option<&str>, message: &str) -> bool {
    const CODES: &[&str] = &[
        "VcpuLimitExceeded",
        "InstanceLimitExceeded",
        "MaxSpotInstanceCountExceeded",
        "MaxSpotFleetRequestCountExceeded",
    ];
    if let Some(c) = code
        && CODES.iter().any(|k| c.eq_ignore_ascii_case(k))
    {
        return true;
    }
    let lower = message.to_ascii_lowercase();
    lower.contains("vcpu limit")
        || lower.contains("vcpu quota")
        || lower.contains("vcpulimitexceeded")
        || lower.contains("instancelimitexceeded")
        || lower.contains("maxspotinstancecountexceeded")
}

/// Returns true for any capacity or quota error on Spot `CreateFleet`.
#[allow(dead_code)]
pub fn is_spot_capacity_or_quota_error(code: Option<&str>, message: &str) -> bool {
    const SPOT_CODES: &[&str] = &["UnfulfillableCapacity", "SpotMaxPriceTooLow"];
    if is_type_unavailable_error(code, message) || is_quota_limit_error(code, message) {
        return true;
    }
    if let Some(c) = code
        && SPOT_CODES.iter().any(|k| c.eq_ignore_ascii_case(k))
    {
        return true;
    }
    let lower = message.to_ascii_lowercase();
    lower.contains("unfulfillablecapacity")
}

#[allow(dead_code)]
pub fn classify_on_demand_error(
    code: Option<&str>,
    message: &str,
    raw_err: anyhow::Error,
) -> OnDemandAttemptError {
    if is_quota_limit_error(code, message) {
        return OnDemandAttemptError::QuotaExceeded {
            code: code.unwrap_or("QuotaLimitExceeded").to_string(),
            message: message.to_string(),
        };
    }
    if is_type_unavailable_error(code, message) {
        return OnDemandAttemptError::TypeUnavailable {
            code: code.unwrap_or("InsufficientInstanceCapacity").to_string(),
            message: message.to_string(),
        };
    }
    OnDemandAttemptError::Other(raw_err)
}

/// Tries On-Demand `instance_types` strictly in order:
/// - Returns `(instance_id, chosen_type)` on the first successful launch.
/// - Moves to the next type on `InsufficientInstanceCapacity` / `Unsupported`.
/// - Immediately returns `LaunchError::NoCapacity` on `VcpuLimitExceeded` / `InstanceLimitExceeded`
///   or if every configured instance type is unavailable.
/// - Immediately returns `LaunchError::Other` on unexpected errors.
#[allow(dead_code)]
pub async fn launch_on_demand_with_fallback<F, Fut>(
    instance_types: &[String],
    mut try_launch: F,
) -> std::result::Result<(String, String), LaunchError>
where
    F: FnMut(&str) -> Fut,
    Fut: Future<Output = std::result::Result<String, OnDemandAttemptError>>,
{
    if instance_types.is_empty() {
        return Err(LaunchError::Other(anyhow::anyhow!(
            "no instance types configured for On-Demand launch"
        )));
    }

    let mut unavailable_details = Vec::new();
    for itype in instance_types {
        match try_launch(itype).await {
            Ok(instance_id) => return Ok((instance_id, itype.clone())),
            Err(OnDemandAttemptError::TypeUnavailable { code, message }) => {
                tracing::warn!(
                    instance_type = %itype,
                    error_code = %code,
                    error_message = %message,
                    "EC2 On-Demand instance type unavailable; trying next configured type"
                );
                unavailable_details.push(format!("{itype} ({code}: {message})"));
            }
            Err(OnDemandAttemptError::QuotaExceeded { code, message }) => {
                return Err(LaunchError::NoCapacity(format!("{code}: {message}")));
            }
            Err(OnDemandAttemptError::Other(err)) => return Err(LaunchError::Other(err)),
        }
    }

    Err(LaunchError::NoCapacity(format!(
        "all configured On-Demand instance types unavailable: {}",
        unavailable_details.join("; ")
    )))
}

impl std::error::Error for LaunchError {}

#[derive(Debug, Clone)]
pub struct ManagedInstance {
    pub instance_id: String,
    pub runner_id: String,
    pub target: TargetTuple,
    pub instance_type: String,
    pub vcpus: u32,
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
    fn launch(
        &self,
        req: LaunchRequest,
    ) -> BoxFuture<'_, std::result::Result<ManagedInstance, LaunchError>>;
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
    fail_next_launch_no_capacity: Option<String>,
    instance_type_by_arch: HashMap<String, String>,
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

    pub fn set_instance_type(&self, arch: impl Into<String>, instance_type: impl Into<String>) {
        self.inner
            .lock()
            .unwrap()
            .instance_type_by_arch
            .insert(arch.into(), instance_type.into());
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

    pub fn fail_next_launch_no_capacity(&self, msg: impl Into<String>) {
        self.inner.lock().unwrap().fail_next_launch_no_capacity = Some(msg.into());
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
    fn launch(
        &self,
        req: LaunchRequest,
    ) -> BoxFuture<'_, std::result::Result<ManagedInstance, LaunchError>> {
        Box::pin(async move {
            let mut st = self.inner.lock().unwrap();
            if let Some(msg) = st.fail_next_launch_no_capacity.take() {
                return Err(LaunchError::NoCapacity(msg));
            }
            if let Some(err) = st.fail_next_launch.take() {
                return Err(LaunchError::Other(anyhow::anyhow!("{err}")));
            }
            st.next_id += 1;
            let instance_id = format!("i-fake{:08}", st.next_id);
            let instance_type = st
                .instance_type_by_arch
                .get(&req.target.arch)
                .cloned()
                .unwrap_or_else(|| {
                    if req.target.arch == "aarch64" {
                        "c7g.2xlarge".to_string()
                    } else {
                        "c7i.2xlarge".to_string()
                    }
                });
            let vcpus = instance_type_vcpus(&instance_type).unwrap_or(8);
            let inst = ManagedInstance {
                instance_id: instance_id.clone(),
                runner_id: req.runner_id.clone(),
                target: req.target.clone(),
                instance_type,
                vcpus,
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
            out.sort_by_key(|a| a.launched_at_ns);
            Ok(out)
        })
    }
}
