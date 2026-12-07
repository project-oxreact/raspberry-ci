pub mod cas;
pub mod diff;
pub mod error;
pub mod frontier;
pub mod gpu;
pub mod ledger;
pub mod pipeline;
pub mod storage;
pub mod vault;

use std::time::{SystemTime, UNIX_EPOCH};

use rand::RngCore;
use rand::rngs::OsRng;

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

pub fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// Generates a sortable Crockford Base32 ULID-style suffix (12 chars) for crisp human-readable IDs like `run_01JFK8X29M7P`.
pub fn generate_ulid_short() -> String {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let mut rnd = [0u8; 6];
    OsRng.fill_bytes(&mut rnd);

    let mut out = String::with_capacity(14);
    // 8 chars for 40 bits of timestamp (ms)
    for shift in (0..8).rev() {
        let idx = ((ms >> (shift * 5)) & 0x1F) as usize;
        out.push(CROCKFORD[idx] as char);
    }
    // 6 chars for 30 bits of randomness
    let rval = u64::from_be_bytes([0, 0, rnd[0], rnd[1], rnd[2], rnd[3], rnd[4], rnd[5]]);
    for shift in (0..6).rev() {
        let idx = ((rval >> (shift * 5)) & 0x1F) as usize;
        out.push(CROCKFORD[idx] as char);
    }
    out
}

pub fn new_run_id() -> String {
    format!("run_{}", generate_ulid_short())
}

pub fn new_runner_id(os: &str, arch: &str, suffix: &str) -> String {
    let clean: String = suffix
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .take(16)
        .collect();
    format!("rn_{os}_{arch}_{clean}")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crate::cas::{CasStore, LocalCas};
    use crate::diff::diff_runs;
    use crate::frontier::{NodeEvent, NodeState, RunGraph, SchedulerAction};
    use crate::gpu::{GpuApi, GpuBinding, GpuDevice, GpuVendor, RunnerRecord, RunnerStatus};
    use crate::ledger::{
        Actor, ActorKind, EnvVarProvenance, LedgerSigner, StepManifest, export_intoto_jsonl,
        verify_audit_chain, verify_intoto_jsonl,
    };
    use crate::pipeline::{PipelineSpec, SubgraphSpec, TargetTuple};
    use crate::storage::{AuditQuery, SqliteStore};
    use crate::vault::{MasterKey, VaultCrypto};

    fn make_runner(id: &str, os: &str, arch: &str, gpus: Vec<GpuDevice>) -> RunnerRecord {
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
            workspace_fs: "overlayfs".to_string(),
            cpu_cores: 16,
            memory_total_bytes: 32 * 1024 * 1024 * 1024,
            memory_used_bytes: 4 * 1024 * 1024 * 1024,
            load_avg_1m: 0.4,
            max_concurrent_steps: 4,
            active_steps: 0,
            gpus,
            status: RunnerStatus::Online,
            admin_status: None,
            last_heartbeat_ns: 1,
            labels: BTreeMap::new(),
        }
    }

    #[test]
    fn kahn_detects_exact_cycle() {
        let toml = r#"
            [pipeline]
            name = "cycle-test"
            schema_version = 1

            [step.a]
            exec = ["true"]
            [step.a.dependencies]
            requires = ["c"]

            [step.b]
            exec = ["true"]
            [step.b.dependencies]
            requires = ["a"]

            [step.c]
            exec = ["true"]
            [step.c.dependencies]
            requires = ["b"]
        "#;
        let (spec, _) = PipelineSpec::parse_toml(toml).unwrap();
        let err = RunGraph::compile("run_cyc", &spec, &BTreeMap::new(), 1).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("cycle"), "expected cycle error, got: {msg}");
        assert!(msg.contains("->"), "expected cycle path, got: {msg}");
    }

    #[test]
    fn frontier_service_readiness_gpu_lease_soft_dep_and_reverse_teardown() {
        let toml = r#"
            [pipeline]
            name = "engine-gpu-ci"
            schema_version = 1

            [step.postgres]
            kind = "service"
            target = { os = "linux", arch = "x86_64" }
            exec = ["postgres"]
            [step.postgres.readiness]
            type = "tcp-port"
            port = 5432

            [step.warm-cache]
            kind = "task"
            target = { os = "linux", arch = "x86_64" }
            exec = ["rci-cache-prefetch"]

            [step.build]
            kind = "task"
            target = { os = "linux", arch = "x86_64" }
            exec = ["cargo", "build"]
            [step.build.dependencies]
            wants = ["warm-cache"]

            [step.gpu-a]
            kind = "task"
            target = { os = "linux", arch = "x86_64" }
            exec = ["cargo", "test", "gpu_a"]
            [step.gpu-a.resources]
            gpu = 1
            gpu_api = "vulkan"
            gpu_vram_min = "4GiB"
            gpu_exclusive = true
            [step.gpu-a.dependencies]
            requires = ["build", "postgres"]

            [step.gpu-b]
            kind = "task"
            target = { os = "linux", arch = "x86_64" }
            exec = ["cargo", "test", "gpu_b"]
            [step.gpu-b.resources]
            gpu = 1
            gpu_api = "vulkan"
            gpu_vram_min = "4GiB"
            gpu_exclusive = true
            [step.gpu-b.dependencies]
            requires = ["build", "postgres"]
        "#;

        let (spec, _) = PipelineSpec::parse_toml(toml).unwrap();
        let (mut graph, _) = RunGraph::compile("run_sim1", &spec, &BTreeMap::new(), 10).unwrap();

        let gpu0 = GpuDevice {
            device_id: "pci:0000:01:00.0".to_string(),
            index: 0,
            vendor: GpuVendor::Nvidia,
            model: "NVIDIA RTX 4090".to_string(),
            driver: "560.35.03".to_string(),
            vram_total_bytes: 24 * 1024 * 1024 * 1024,
            vram_free_bytes: 23 * 1024 * 1024 * 1024,
            supported_apis: vec![GpuApi::Cuda, GpuApi::Vulkan],
        };
        let mut runners = vec![make_runner("rn_linux_x64_gpu01", "linux", "x86_64", vec![gpu0])];

        // Dispatch initial frontier (postgres + warm-cache)
        let out = graph.try_dispatch_frontier(&mut runners, 20);
        assert_eq!(out.actions.len(), 2);

        // Postgres becomes Ready (stays alive!)
        graph
            .on_node_event("postgres", NodeEvent::Started, &mut runners, 30)
            .unwrap();
        graph
            .on_node_event("postgres", NodeEvent::Ready, &mut runners, 40)
            .unwrap();
        assert_eq!(graph.nodes["postgres"].state, NodeState::Ready);

        // warm-cache fails -> build still enters frontier via `wants` with degraded_deps annotation
        graph
            .on_node_event("warm-cache", NodeEvent::Started, &mut runners, 45)
            .unwrap();
        let out = graph
            .on_node_event(
                "warm-cache",
                NodeEvent::Failed {
                    exit_code: Some(1),
                    reason: "cache miss".to_string(),
                    duration_ms: 5,
                },
                &mut runners,
                50,
            )
            .unwrap();
        assert_eq!(graph.nodes["build"].degraded_deps.len(), 1);
        assert!(out.actions.iter().any(|a| matches!(
            a,
            SchedulerAction::DispatchStep { step_id, .. } if step_id == "build"
        )));

        // build succeeds -> both gpu-a and gpu-b enter frontier, only 1 exclusive GPU exists!
        graph
            .on_node_event("build", NodeEvent::Started, &mut runners, 60)
            .unwrap();
        let out = graph
            .on_node_event(
                "build",
                NodeEvent::Succeeded {
                    exit_code: 0,
                    duration_ms: 100,
                },
                &mut runners,
                70,
            )
            .unwrap();

        let dispatched_gpu_steps: Vec<&str> = out
            .actions
            .iter()
            .filter_map(|a| match a {
                SchedulerAction::DispatchStep { step_id, .. } => Some(step_id.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(dispatched_gpu_steps.len(), 1);
        let first_gpu = dispatched_gpu_steps[0].to_string();
        let second_gpu = if first_gpu == "gpu-a" { "gpu-b" } else { "gpu-a" };

        // Second GPU step must be explicitly waiting on gpu_slot[vulkan]
        assert_eq!(graph.nodes[second_gpu].state, NodeState::Frontier);
        assert!(
            graph.nodes[second_gpu]
                .display_status()
                .contains("FRONTIER (WAITING: gpu_slot[vulkan] on linux/x86_64)"),
            "unexpected display status: {}",
            graph.nodes[second_gpu].display_status()
        );

        // First GPU step finishes -> releases GPU lease -> second GPU step dispatches immediately!
        graph
            .on_node_event(&first_gpu, NodeEvent::Started, &mut runners, 80)
            .unwrap();
        let out = graph
            .on_node_event(
                &first_gpu,
                NodeEvent::Succeeded {
                    exit_code: 0,
                    duration_ms: 50,
                },
                &mut runners,
                90,
            )
            .unwrap();
        assert!(out.actions.iter().any(|a| matches!(
            a,
            SchedulerAction::DispatchStep { step_id, .. } if step_id == second_gpu
        )));

        // Second GPU step finishes -> postgres has no more active consumers -> reverse-dep teardown!
        graph
            .on_node_event(second_gpu, NodeEvent::Started, &mut runners, 100)
            .unwrap();
        let out = graph
            .on_node_event(
                second_gpu,
                NodeEvent::Succeeded {
                    exit_code: 0,
                    duration_ms: 50,
                },
                &mut runners,
                110,
            )
            .unwrap();
        assert_eq!(graph.nodes["postgres"].state, NodeState::Stopping);
        assert!(out.actions.iter().any(|a| matches!(
            a,
            SchedulerAction::StopService { step_id, .. } if step_id == "postgres"
        )));
    }

    #[test]
    fn dynamic_subgraph_splicing_and_milestone_edges() {
        let toml = r#"
            [pipeline]
            name = "fanout-test"
            schema_version = 1

            [step.discover]
            kind = "task"
            exec = ["echo", "discover"]
            capabilities = ["emit-subgraph"]

            [step.after-milestone]
            kind = "task"
            exec = ["echo", "after"]
            [step.after-milestone.dependencies]
            requires = ["discover:shaders-compiled"]
        "#;
        let (spec, _) = PipelineSpec::parse_toml(toml).unwrap();
        let (mut graph, _) = RunGraph::compile("run_fan", &spec, &BTreeMap::new(), 1).unwrap();
        let mut runners = vec![make_runner("rn_1", "linux", "x86_64", vec![])];
        graph.try_dispatch_frontier(&mut runners, 2);
        graph
            .on_node_event("discover", NodeEvent::Started, &mut runners, 3)
            .unwrap();

        // Milestone unblocks downstream before discover finishes!
        let out = graph
            .on_node_event(
                "discover",
                NodeEvent::MilestoneReached {
                    name: "shaders-compiled".to_string(),
                },
                &mut runners,
                4,
            )
            .unwrap();
        assert!(out.actions.iter().any(|a| matches!(
            a,
            SchedulerAction::DispatchStep { step_id, .. } if step_id == "after-milestone"
        )));

        // Splice a pure-TOML dynamic subgraph
        let sub_toml = r#"
            [step.crate-foo]
            exec = ["cargo", "test", "-p", "foo"]
            [step.crate-bar]
            exec = ["cargo", "test", "-p", "bar"]
            [step.crate-bar.dependencies]
            requires = ["crate-foo"]
        "#;
        let (sub, digest) = SubgraphSpec::parse_toml(sub_toml).unwrap();
        let out = graph
            .splice_subgraph("discover", &sub, &digest, &mut runners, 5)
            .unwrap();
        assert!(graph.nodes.contains_key("crate-foo"));
        assert!(graph.nodes.contains_key("crate-bar"));
        assert!(out.actions.iter().any(|a| matches!(
            a,
            SchedulerAction::DispatchStep { step_id, .. } if step_id == "crate-foo"
        )));
    }

    #[test]
    fn sqlite_audit_ledger_append_only_and_intoto_verify() {
        let store = SqliteStore::open_in_memory().unwrap();
        let signer = LedgerSigner::generate();
        let actor = Actor {
            kind: ActorKind::Server,
            id: "rci-server".to_string(),
            cert_fingerprint: None,
        };

        store
            .append_audit_event(
                &signer,
                "run_01TEST",
                None,
                "RunCreated",
                1000,
                actor.clone(),
                serde_json::json!({"pipeline": "demo"}),
            )
            .unwrap();
        store
            .append_audit_event(
                &signer,
                "run_01TEST",
                Some("build".to_string()),
                "StepFinished",
                2000,
                actor,
                serde_json::json!({"exit_code": 0}),
            )
            .unwrap();

        // Verify SQLite append-only triggers reject UPDATE and DELETE
        assert!(
            store
                .exec_raw_for_test("UPDATE audit_events SET event_type = 'Hacked' WHERE seq = 1")
                .is_err()
        );
        assert!(
            store
                .exec_raw_for_test("DELETE FROM audit_events WHERE seq = 1")
                .is_err()
        );

        let events = store
            .query_audit_events(&AuditQuery {
                run_id: Some("run_01TEST".to_string()),
                actor_id: None,
                event_type: None,
                step_id: None,
            })
            .unwrap();
        let report = verify_audit_chain(&events, Some(&signer.pubkey_hex()));
        assert!(report.valid, "errors: {:?}", report.errors);
        assert_eq!(report.event_count, 2);

        // Export and verify SLSA v1.0 .intoto.jsonl bundle offline
        let bundle = export_intoto_jsonl("run_01TEST", "demo", "sha256:abcd", &events, &signer)
            .unwrap();
        let bundle_report = verify_intoto_jsonl(&bundle, Some(&signer.pubkey_hex())).unwrap();
        assert!(bundle_report.valid, "errors: {:?}", bundle_report.errors);
    }

    #[test]
    fn vault_envelope_encryption_dek_rotation_and_policy() {
        let kek1 = MasterKey::generate();
        let vault1 = VaultCrypto::new(kek1);
        let rec = vault1
            .encrypt_secret(
                "default",
                "test_dataset_token",
                1,
                b"super-secret-value-42",
                vec!["vulkan-compute-tests".to_string()],
                100,
                "operator".to_string(),
            )
            .unwrap();

        // Allowed step gets lease
        let lease = vault1
            .mint_step_lease("vulkan-compute-tests", &rec, 300)
            .unwrap();
        assert_eq!(lease.value, "super-secret-value-42");
        assert!(lease.hmac_commitment.starts_with("hmac-sha256:"));

        // Disallowed step is rejected
        assert!(vault1.mint_step_lease("untrusted-step", &rec, 300).is_err());

        // Rotate KEK without re-encrypting payload ciphertext
        let kek2 = MasterKey::generate();
        let rotated = vault1.rewrap_dek(&rec, &kek2).unwrap();
        assert_eq!(rotated.ciphertext, rec.ciphertext);
        let vault2 = VaultCrypto::new(kek2);
        assert_eq!(
            vault2.decrypt_secret(&rotated).unwrap(),
            "super-secret-value-42"
        );
    }

    #[test]
    fn local_cas_and_run_diff_detects_gpu_driver_drift() {
        let dir = tempfile::tempdir().unwrap();
        let cas = LocalCas::open(dir.path()).unwrap();
        let digest = cas.put_bytes(b"hello raspberry cas").unwrap();
        assert!(cas.exists(&digest));
        assert_eq!(cas.get_bytes(&digest).unwrap(), b"hello raspberry cas");

        let toml = r#"
            [pipeline]
            name = "diff-demo"
            schema_version = 1
            [step.shader]
            exec = ["cargo", "test"]
        "#;
        let (spec, _) = PipelineSpec::parse_toml(toml).unwrap();
        let (g1, _) = RunGraph::compile("run_A", &spec, &BTreeMap::new(), 1).unwrap();
        let (g2, _) = RunGraph::compile("run_B", &spec, &BTreeMap::new(), 2).unwrap();

        let mk_manifest = |run_id: &str, driver: &str, hmac: &str| StepManifest {
            run_id: run_id.to_string(),
            step_id: "shader".to_string(),
            attempt: 1,
            kind: "task".to_string(),
            argv: vec!["cargo".to_string(), "test".to_string()],
            shell: None,
            script_sha256: None,
            workdir: "/tmp".to_string(),
            workspace_method: Some("overlayfs".to_string()),
            workspace_snapshot_hash: None,
            env_provenance: vec![EnvVarProvenance {
                key: "API_TOKEN".to_string(),
                origin: "vault:API_TOKEN@v1".to_string(),
                is_secret: true,
                value: None,
                hmac_commitment: Some(hmac.to_string()),
            }],
            env_manifest_digest: "sha256:1".to_string(),
            secret_leases: vec![],
            gpu_binding: Some(GpuBinding {
                device_id: "pci:0000:01:00.0".to_string(),
                device_index: 0,
                vendor: GpuVendor::Nvidia,
                model: "NVIDIA RTX 4090".to_string(),
                driver: driver.to_string(),
                exclusive: true,
                env_vars: BTreeMap::new(),
                vram_before_bytes: Some(100),
                vram_after_bytes: Some(200),
                peak_vram_bytes: Some(4096),
            }),
            runner_id: Some("rn_1".to_string()),
            runner_cert_fingerprint: None,
            exit_code: Some(0),
            duration_ms: Some(1200),
            log_merkle_root: Some("sha256:aa".to_string()),
            resource_usage: None,
            attestation_signature: None,
        };

        let mut ma = BTreeMap::new();
        ma.insert("shader".to_string(), mk_manifest("run_A", "560.35.03", "hmac-sha256:aaa"));
        let mut mb = BTreeMap::new();
        mb.insert("shader".to_string(), mk_manifest("run_B", "565.10.00", "hmac-sha256:bbb"));

        let diff = diff_runs(&g1.snapshot(), &ma, &g2.snapshot(), &mb);
        assert_eq!(diff.step_diffs.len(), 1);
        let sd = &diff.step_diffs[0];
        assert!(sd.gpu_drift.is_some());
        assert_eq!(sd.gpu_drift.as_ref().unwrap().driver_before.as_deref(), Some("560.35.03"));
        assert_eq!(sd.gpu_drift.as_ref().unwrap().driver_after.as_deref(), Some("565.10.00"));
        assert_eq!(sd.env_drifts.len(), 1);
        assert!(sd.env_drifts[0].secret_changed);
    }

    #[test]
    fn matcher_prefers_on_prem_over_elastic_runners() {
        use crate::gpu::{GpuSlotMatcher, SlotMatchResult};
        use crate::pipeline::ResourceSpec;

        let mut on_prem = make_runner("rn_linux_x86_64_workstation", "linux", "x86_64", vec![]);
        on_prem.max_concurrent_steps = 2;
        on_prem.active_steps = 1; // has 1 free slot

        let mut elastic = make_runner("rn_linux_x86_64_ec2_01", "linux", "x86_64", vec![]);
        elastic.max_concurrent_steps = 1;
        elastic.active_steps = 0; // completely idle, lexicographically earlier id
        elastic.labels.insert("elastic".to_string(), "true".to_string());

        let target = TargetTuple {
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
        };
        let runners = vec![elastic.clone(), on_prem.clone()];

        // Even though elastic has 0 active steps and on_prem has 1, on_prem still has a free slot
        let res = GpuSlotMatcher::match_step(Some(&target), &ResourceSpec::default(), &runners, &[]);
        assert_eq!(
            res,
            SlotMatchResult::Matched {
                runner_id: "rn_linux_x86_64_workstation".to_string(),
                gpu_device_ids: vec![],
            }
        );

        // Once on_prem is full, dispatch overflows to elastic
        on_prem.active_steps = 2;
        let runners_full = vec![elastic, on_prem];
        let res2 = GpuSlotMatcher::match_step(Some(&target), &ResourceSpec::default(), &runners_full, &[]);
        assert_eq!(
            res2,
            SlotMatchResult::Matched {
                runner_id: "rn_linux_x86_64_ec2_01".to_string(),
                gpu_device_ids: vec![],
            }
        );
    }

    #[test]
    fn two_runners_of_one_target_never_split_affinity_group() {
        let toml = r#"
            [pipeline]
            name = "strange-quark-track"
            schema_version = 1

            [step.checkout]
            target = { os = "linux", arch = "x86_64" }
            exec = ["git", "fetch"]

            [step.js-build]
            target = { os = "linux", arch = "x86_64" }
            exec = ["npm", "run", "build"]
            [step.js-build.dependencies]
            requires = ["checkout"]

            [step.lint]
            target = { os = "linux", arch = "x86_64" }
            exec = ["cargo", "clippy"]
            [step.lint.dependencies]
            requires = ["checkout"]
        "#;
        let (spec, _) = PipelineSpec::parse_toml(toml).unwrap();
        let (mut graph, _) = RunGraph::compile("run_aff1", &spec, &BTreeMap::new(), 1).unwrap();

        // Two online runners for linux/x86_64, each with max_concurrent_steps = 1
        let mut r1 = make_runner("rn_linux_x86_64_a", "linux", "x86_64", vec![]);
        r1.max_concurrent_steps = 1;
        let mut r2 = make_runner("rn_linux_x86_64_b", "linux", "x86_64", vec![]);
        r2.max_concurrent_steps = 1;
        let mut runners = vec![r1, r2];

        // 1. `checkout` lands on runner A and pins affinity group "linux/x86_64" to runner A
        let out = graph.try_dispatch_frontier(&mut runners, 10);
        assert_eq!(out.actions.len(), 1);
        assert_eq!(
            graph.affinity_pins.get("linux/x86_64").map(String::as_str),
            Some("rn_linux_x86_64_a")
        );

        // 2. `checkout` succeeds -> both `js-build` and `lint` enter frontier.
        // Runner A only has 1 slot, runner B is completely idle:
        // ONE step dispatches to runner A and the OTHER MUST WAIT for runner A (never spill to B!).
        graph
            .on_node_event("checkout", NodeEvent::Started, &mut runners, 15)
            .unwrap();
        let out = graph
            .on_node_event(
                "checkout",
                NodeEvent::Succeeded {
                    exit_code: 0,
                    duration_ms: 10,
                },
                &mut runners,
                20,
            )
            .unwrap();
        assert_eq!(out.actions.len(), 1);
        let first_after = match &out.actions[0] {
            SchedulerAction::DispatchStep {
                step_id, runner_id, ..
            } => {
                assert_eq!(runner_id, "rn_linux_x86_64_a");
                step_id.clone()
            }
            other => panic!("unexpected action: {other:?}"),
        };
        let second_after = if first_after == "js-build" {
            "lint"
        } else {
            "js-build"
        };
        assert_eq!(graph.nodes[second_after].state, NodeState::Frontier);
        assert!(
            graph.nodes[second_after]
                .waiting_reason
                .as_deref()
                .is_some_and(|r| r.contains("pinned_runner_busy[rn_linux_x86_64_a]")),
            "expected pinned_runner_busy, got {:?}",
            graph.nodes[second_after].waiting_reason
        );

        // 3. When first step finishes on runner A, second step also dispatches to runner A
        graph
            .on_node_event(&first_after, NodeEvent::Started, &mut runners, 25)
            .unwrap();
        let out = graph
            .on_node_event(
                &first_after,
                NodeEvent::Succeeded {
                    exit_code: 0,
                    duration_ms: 10,
                },
                &mut runners,
                30,
            )
            .unwrap();
        assert!(out.actions.iter().any(|a| matches!(
            a,
            SchedulerAction::DispatchStep { step_id, runner_id, .. }
                if step_id == second_after && runner_id == "rn_linux_x86_64_a"
        )));
    }

    #[test]
    fn loss_of_pinned_runner_restarts_affinity_group_from_roots_elsewhere() {
        let toml = r#"
            [pipeline]
            name = "restart-affinity-group"
            schema_version = 1

            [step.checkout]
            target = { os = "linux", arch = "x86_64" }
            exec = ["git", "fetch"]
            retries = 0

            [step.js-build]
            target = { os = "linux", arch = "x86_64" }
            exec = ["npm", "run", "build"]
            retries = 1
            [step.js-build.dependencies]
            requires = ["checkout"]

            [step.rust-and-react]
            target = { os = "linux", arch = "x86_64" }
            exec = ["cargo", "test"]
            retries = 0
            [step.rust-and-react.dependencies]
            requires = ["js-build"]
        "#;
        let (spec, _) = PipelineSpec::parse_toml(toml).unwrap();
        let (mut graph, _) = RunGraph::compile("run_aff_loss", &spec, &BTreeMap::new(), 1).unwrap();

        let mut r1 = make_runner("rn_linux_x86_64_a", "linux", "x86_64", vec![]);
        r1.max_concurrent_steps = 1;
        let mut r2 = make_runner("rn_linux_x86_64_b", "linux", "x86_64", vec![]);
        r2.max_concurrent_steps = 1;
        let mut runners = vec![r1, r2];

        // `checkout` runs and succeeds on runner A; `js-build` starts on runner A
        graph.try_dispatch_frontier(&mut runners, 10);
        graph
            .on_node_event("checkout", NodeEvent::Started, &mut runners, 15)
            .unwrap();
        graph
            .on_node_event(
                "checkout",
                NodeEvent::Succeeded {
                    exit_code: 0,
                    duration_ms: 10,
                },
                &mut runners,
                20,
            )
            .unwrap();
        graph
            .on_node_event("js-build", NodeEvent::Started, &mut runners, 25)
            .unwrap();
        assert_eq!(graph.nodes["checkout"].state, NodeState::Succeeded);
        assert_eq!(graph.nodes["js-build"].state, NodeState::Running);
        assert_eq!(graph.nodes["rust-and-react"].state, NodeState::Pending);

        // Runner A goes offline while `js-build` is running (js-build has retries = 1)
        runners[0].status = RunnerStatus::Offline;
        runners[0].active_steps = 0;

        let out = graph.handle_runner_loss(
            "rn_linux_x86_64_a",
            false,
            "heartbeat timeout",
            &mut runners,
            100,
        );

        // Already-finished `checkout` MUST be re-dispatched as root on runner B;
        // `js-build` and `rust-and-react` reset to Pending waiting on `checkout`!
        assert_eq!(
            graph.affinity_pins.get("linux/x86_64").map(String::as_str),
            Some("rn_linux_x86_64_b")
        );
        assert_eq!(graph.nodes["checkout"].state, NodeState::Dispatched);
        assert_eq!(
            graph.nodes["checkout"].assigned_runner.as_deref(),
            Some("rn_linux_x86_64_b")
        );
        assert_eq!(graph.nodes["checkout"].attempt, 2);
        assert_eq!(graph.nodes["checkout"].infra_requeues, 1);
        assert_eq!(graph.nodes["js-build"].state, NodeState::Pending);
        assert_eq!(graph.nodes["js-build"].unresolved_count, 1);
        assert_eq!(graph.nodes["rust-and-react"].state, NodeState::Pending);
        assert_eq!(graph.nodes["rust-and-react"].unresolved_count, 1);
        assert!(out.actions.iter().any(|a| matches!(
            a,
            SchedulerAction::DispatchStep { step_id, runner_id, attempt: 2, .. }
                if step_id == "checkout" && runner_id == "rn_linux_x86_64_b"
        )));

        // Completing checkout -> js-build -> rust-and-react all run on runner B
        graph
            .on_node_event("checkout", NodeEvent::Started, &mut runners, 110)
            .unwrap();
        let out2 = graph
            .on_node_event(
                "checkout",
                NodeEvent::Succeeded {
                    exit_code: 0,
                    duration_ms: 10,
                },
                &mut runners,
                120,
            )
            .unwrap();
        assert!(out2.actions.iter().any(|a| matches!(
            a,
            SchedulerAction::DispatchStep { step_id, runner_id, .. }
                if step_id == "js-build" && runner_id == "rn_linux_x86_64_b"
        )));
    }

    #[test]
    fn affinity_opt_out_steps_spread_across_runners() {
        let toml = r#"
            [pipeline]
            name = "spread-opt-out"
            schema_version = 1

            [step.shard-1]
            target = { os = "linux", arch = "x86_64" }
            affinity = "none"
            exec = ["cargo", "test", "shard1"]

            [step.shard-2]
            target = { os = "linux", arch = "x86_64" }
            affinity = "none"
            exec = ["cargo", "test", "shard2"]
        "#;
        let (spec, _) = PipelineSpec::parse_toml(toml).unwrap();
        let (mut graph, _) = RunGraph::compile("run_spread", &spec, &BTreeMap::new(), 1).unwrap();

        let mut r1 = make_runner("rn_linux_x86_64_a", "linux", "x86_64", vec![]);
        r1.max_concurrent_steps = 1;
        let mut r2 = make_runner("rn_linux_x86_64_b", "linux", "x86_64", vec![]);
        r2.max_concurrent_steps = 1;
        let mut runners = vec![r1, r2];

        let out = graph.try_dispatch_frontier(&mut runners, 10);
        assert_eq!(out.actions.len(), 2);
        assert!(graph.affinity_pins.is_empty());

        let assigned_runners: std::collections::BTreeSet<String> = out
            .actions
            .iter()
            .filter_map(|a| match a {
                SchedulerAction::DispatchStep { runner_id, .. } => Some(runner_id.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(assigned_runners.len(), 2);
        assert!(assigned_runners.contains("rn_linux_x86_64_a"));
        assert!(assigned_runners.contains("rn_linux_x86_64_b"));
    }

    #[test]
    fn review_gpu_step_pins_group_to_gpu_capable_runner() {
        let toml = r#"
            [pipeline]
            name = "gpu-pin"
            schema_version = 1

            [step.checkout]
            target = { os = "linux", arch = "x86_64" }
            exec = ["git", "fetch"]

            [step.gpu-hw]
            target = { os = "linux", arch = "x86_64" }
            exec = ["vulkaninfo"]
            [step.gpu-hw.resources]
            gpu = 1
            gpu_api = "vulkan"
            gpu_exclusive = true
            [step.gpu-hw.dependencies]
            requires = ["checkout"]
        "#;
        let (spec, _) = PipelineSpec::parse_toml(toml).unwrap();
        let (mut graph, _) = RunGraph::compile("run_gpu", &spec, &BTreeMap::new(), 1).unwrap();
        let gpu0 = GpuDevice {
            device_id: "pci:0".to_string(),
            index: 0,
            vendor: GpuVendor::Amd,
            model: "x".to_string(),
            driver: "y".to_string(),
            vram_total_bytes: 8 << 30,
            vram_free_bytes: 8 << 30,
            supported_apis: vec![GpuApi::Vulkan],
        };
        // "rn_..._a_new" (no GPU) sorts before "rn_..._b_ws" (GPU workstation),
        // but the group includes `gpu-hw` so `checkout` MUST pin to the GPU workstation.
        let mut runners = vec![
            make_runner("rn_linux_x86_64_a_new", "linux", "x86_64", vec![]),
            make_runner("rn_linux_x86_64_b_ws", "linux", "x86_64", vec![gpu0]),
        ];
        graph.try_dispatch_frontier(&mut runners, 10);
        assert_eq!(
            graph.affinity_pins.get("linux/x86_64").map(String::as_str),
            Some("rn_linux_x86_64_b_ws")
        );
        graph
            .on_node_event("checkout", NodeEvent::Started, &mut runners, 11)
            .unwrap();
        graph
            .on_node_event(
                "checkout",
                NodeEvent::Succeeded {
                    exit_code: 0,
                    duration_ms: 1,
                },
                &mut runners,
                12,
            )
            .unwrap();
        assert_eq!(graph.nodes["gpu-hw"].state, NodeState::Dispatched);
        assert_eq!(
            graph.nodes["gpu-hw"].assigned_runner.as_deref(),
            Some("rn_linux_x86_64_b_ws")
        );
    }

    #[test]
    fn review_cross_target_custom_key_rejected_at_parse() {
        let toml = r#"
            [pipeline]
            name = "xkey"
            schema_version = 1

            [step.x]
            target = { os = "linux", arch = "x86_64" }
            affinity = "build"
            exec = ["true"]

            [step.y]
            target = { os = "linux", arch = "aarch64" }
            affinity = "build"
            exec = ["true"]
        "#;
        let err = PipelineSpec::parse_toml(toml).unwrap_err();
        assert!(
            err.to_string().contains("spans multiple targets"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn incompatible_pinned_gpu_step_fails_fast_instead_of_hanging() {
        let toml = r#"
            [pipeline]
            name = "splice-gpu-into-cpu-pin"
            schema_version = 1

            [step.discover]
            target = { os = "linux", arch = "x86_64" }
            exec = ["echo", "discover"]
            capabilities = ["emit-subgraph"]
        "#;
        let (spec, _) = PipelineSpec::parse_toml(toml).unwrap();
        let (mut graph, _) = RunGraph::compile("run_incompat", &spec, &BTreeMap::new(), 1).unwrap();
        let mut runners = vec![make_runner("rn_linux_x86_64_cpu", "linux", "x86_64", vec![])];
        graph.try_dispatch_frontier(&mut runners, 2);
        graph
            .on_node_event("discover", NodeEvent::Started, &mut runners, 3)
            .unwrap();

        // Dynamically splice a GPU-requiring step into the already CPU-pinned group
        let sub_toml = r#"
            [step.gpu-late]
            target = { os = "linux", arch = "x86_64" }
            exec = ["vulkaninfo"]
            [step.gpu-late.resources]
            gpu = 1
            gpu_api = "vulkan"
        "#;
        let (sub, digest) = SubgraphSpec::parse_toml(sub_toml).unwrap();
        graph
            .splice_subgraph("discover", &sub, &digest, &mut runners, 4)
            .unwrap();
        assert_eq!(graph.nodes["gpu-late"].state, NodeState::Failed);
        assert!(
            graph.nodes["gpu-late"]
                .failure_reason
                .as_deref()
                .is_some_and(|r| r.contains("no_capable_gpu"))
        );
    }

    #[test]
    fn review_cordoned_or_removed_pinned_runner_restarts_group_elsewhere() {
        let toml = r#"
            [pipeline]
            name = "cordon"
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
        let (spec, _) = PipelineSpec::parse_toml(toml).unwrap();
        let (mut graph, _) = RunGraph::compile("run_c", &spec, &BTreeMap::new(), 1).unwrap();
        let mut runners = vec![
            make_runner("rn_linux_x86_64_a", "linux", "x86_64", vec![]),
            make_runner("rn_linux_x86_64_b", "linux", "x86_64", vec![]),
        ];
        graph.try_dispatch_frontier(&mut runners, 10);
        graph
            .on_node_event("a", NodeEvent::Started, &mut runners, 11)
            .unwrap();
        // Runner A is cordoned while step `a` is running; once `a` finishes, the group must not
        // deadlock waiting on cordoned A — it restarts from root `a` onto online runner B.
        runners[0].status = RunnerStatus::Cordoned;
        graph
            .on_node_event(
                "a",
                NodeEvent::Succeeded {
                    exit_code: 0,
                    duration_ms: 1,
                },
                &mut runners,
                12,
            )
            .unwrap();
        assert_eq!(
            graph.affinity_pins.get("linux/x86_64").map(String::as_str),
            Some("rn_linux_x86_64_b")
        );
        assert_eq!(graph.nodes["a"].state, NodeState::Dispatched);
        assert_eq!(
            graph.nodes["a"].assigned_runner.as_deref(),
            Some("rn_linux_x86_64_b")
        );
        assert_eq!(graph.nodes["b"].state, NodeState::Pending);

        // If runner B is now removed from `runners` completely and runner C arrives,
        // try_dispatch_frontier treats missing pinned runner B as lost and restarts on C.
        runners.retain(|r| r.runner_id != "rn_linux_x86_64_b");
        runners.push(make_runner("rn_linux_x86_64_c", "linux", "x86_64", vec![]));
        graph.try_dispatch_frontier(&mut runners, 13);
        assert_eq!(
            graph.affinity_pins.get("linux/x86_64").map(String::as_str),
            Some("rn_linux_x86_64_c")
        );
        assert_eq!(graph.nodes["a"].state, NodeState::Dispatched);
        assert_eq!(
            graph.nodes["a"].assigned_runner.as_deref(),
            Some("rn_linux_x86_64_c")
        );
    }

    #[test]
    fn stopping_service_completes_cleanly_on_runner_loss() {
        let toml = r#"
            [pipeline]
            name = "stopping-svc"
            schema_version = 1

            [step.db]
            kind = "service"
            target = { os = "linux", arch = "x86_64" }
            exec = ["postgres"]
            [step.db.readiness]
            type = "tcp-port"
            port = 5432

            [step.test]
            target = { os = "linux", arch = "x86_64" }
            exec = ["cargo", "test"]
            [step.test.dependencies]
            requires = ["db"]
        "#;
        let (spec, _) = PipelineSpec::parse_toml(toml).unwrap();
        let (mut graph, _) = RunGraph::compile("run_svc_loss", &spec, &BTreeMap::new(), 1).unwrap();
        let mut runners = vec![make_runner("rn_linux_x86_64_a", "linux", "x86_64", vec![])];

        graph.try_dispatch_frontier(&mut runners, 10);
        graph
            .on_node_event("db", NodeEvent::Started, &mut runners, 11)
            .unwrap();
        graph
            .on_node_event("db", NodeEvent::Ready, &mut runners, 12)
            .unwrap();
        graph
            .on_node_event("test", NodeEvent::Started, &mut runners, 13)
            .unwrap();
        graph
            .on_node_event(
                "test",
                NodeEvent::Succeeded {
                    exit_code: 0,
                    duration_ms: 5,
                },
                &mut runners,
                14,
            )
            .unwrap();
        assert_eq!(graph.nodes["db"].state, NodeState::Stopping);

        // Runner dies while `db` is already Stopping -> must complete cleanly (not fail or restart `test`)
        runners[0].status = RunnerStatus::Offline;
        graph.handle_runner_loss("rn_linux_x86_64_a", false, "heartbeat timeout", &mut runners, 20);
        assert_eq!(graph.nodes["db"].state, NodeState::Succeeded);
        assert_eq!(graph.nodes["test"].state, NodeState::Succeeded);
        assert!(graph.is_finished());
        assert_eq!(graph.run_status(), "succeeded");
    }

    #[test]
    fn finished_affinity_group_clears_pin_for_later_spliced_steps() {
        let toml = r#"
            [pipeline]
            name = "clear-finished-pin"
            schema_version = 1

            [step.prep]
            target = { os = "linux", arch = "x86_64" }
            exec = ["true"]

            [step.driver]
            target = { os = "linux", arch = "aarch64" }
            exec = ["true"]
            capabilities = ["emit-subgraph"]
        "#;
        let (spec, _) = PipelineSpec::parse_toml(toml).unwrap();
        let (mut graph, _) = RunGraph::compile("run_pin_clear", &spec, &BTreeMap::new(), 1).unwrap();
        let mut runners = vec![
            make_runner("rn_linux_x86_64_a", "linux", "x86_64", vec![]),
            make_runner("rn_linux_aarch64_a", "linux", "aarch64", vec![]),
        ];

        graph.try_dispatch_frontier(&mut runners, 10);
        assert_eq!(
            graph.affinity_pins.get("linux/x86_64").map(String::as_str),
            Some("rn_linux_x86_64_a")
        );

        // Finish all x86_64 steps -> pin for linux/x86_64 must be cleared
        graph
            .on_node_event("prep", NodeEvent::Started, &mut runners, 11)
            .unwrap();
        graph
            .on_node_event(
                "prep",
                NodeEvent::Succeeded {
                    exit_code: 0,
                    duration_ms: 1,
                },
                &mut runners,
                12,
            )
            .unwrap();
        assert!(!graph.affinity_pins.contains_key("linux/x86_64"));

        // Original x86_64 runner goes offline; a new x86_64 runner is online when driver splices a new step
        runners[0].status = RunnerStatus::Offline;
        runners.push(make_runner("rn_linux_x86_64_b", "linux", "x86_64", vec![]));

        let sub_toml = r#"
            [step.late-x64]
            target = { os = "linux", arch = "x86_64" }
            exec = ["true"]
        "#;
        let (sub, digest) = SubgraphSpec::parse_toml(sub_toml).unwrap();
        graph
            .splice_subgraph("driver", &sub, &digest, &mut runners, 20)
            .unwrap();
        assert_eq!(graph.nodes["late-x64"].state, NodeState::Dispatched);
        assert_eq!(
            graph.nodes["late-x64"].assigned_runner.as_deref(),
            Some("rn_linux_x86_64_b")
        );
    }

    #[test]
    fn r2_cordon_idle_group_requeues_running_optout_step_on_same_runner() {
        let toml = r#"
            [pipeline]
            name = "mix"
            schema_version = 1

            [step.a]
            target = { os = "linux", arch = "x86_64" }
            exec = ["true"]

            [step.b]
            target = { os = "linux", arch = "x86_64" }
            exec = ["true"]
            [step.b.dependencies]
            requires = ["a"]

            [step.other]
            target = { os = "linux", arch = "x86_64" }
            affinity = "other"
            exec = ["sleep", "100"]

            [step.shard]
            target = { os = "linux", arch = "x86_64" }
            affinity = "none"
            exec = ["sleep", "100"]
            [step.shard.resources]
            gpu = 1
            gpu_api = "vulkan"
            gpu_exclusive = true
        "#;
        let (spec, _) = PipelineSpec::parse_toml(toml).unwrap();
        let (mut graph, _) = RunGraph::compile("run_m", &spec, &BTreeMap::new(), 1).unwrap();
        let gpu0 = GpuDevice {
            device_id: "pci:0".to_string(),
            index: 0,
            vendor: GpuVendor::Amd,
            model: "RX".to_string(),
            driver: "mesa".to_string(),
            vram_total_bytes: 8 << 30,
            vram_free_bytes: 8 << 30,
            supported_apis: vec![GpuApi::Vulkan],
        };
        let mut ra = make_runner("rn_linux_x86_64_a", "linux", "x86_64", vec![gpu0]);
        ra.max_concurrent_steps = 4;
        let mut rb = make_runner("rn_linux_x86_64_b", "linux", "x86_64", vec![]);
        rb.max_concurrent_steps = 4;
        rb.status = RunnerStatus::Offline; // only A online initially
        let mut runners = vec![ra, rb];

        graph.try_dispatch_frontier(&mut runners, 10);
        graph
            .on_node_event("shard", NodeEvent::Started, &mut runners, 11)
            .unwrap();
        graph
            .on_node_event("other", NodeEvent::Started, &mut runners, 11)
            .unwrap();
        graph
            .on_node_event("a", NodeEvent::Started, &mut runners, 11)
            .unwrap();
        graph
            .on_node_event(
                "a",
                NodeEvent::Succeeded {
                    exit_code: 0,
                    duration_ms: 1,
                },
                &mut runners,
                12,
            )
            .unwrap();
        // b is now Dispatched (attempt 1) to A; shard (opt-out + GPU) and other (separate group) are Running on A
        assert_eq!(graph.nodes["b"].state, NodeState::Dispatched);
        assert_eq!(
            graph.nodes["b"].assigned_runner.as_deref(),
            Some("rn_linux_x86_64_a")
        );
        assert_eq!(graph.nodes["shard"].assigned_gpus, vec!["pci:0".to_string()]);
        assert!(graph
            .active_leases
            .iter()
            .any(|l| l.step_id == "shard" && l.device_id == "pci:0"));

        // Operator cordons A while B comes online
        runners[0].status = RunnerStatus::Cordoned;
        runners[1].status = RunnerStatus::Online;
        let out = graph.restart_idle_pinned_groups_for_runner(
            "rn_linux_x86_64_a",
            "cordon",
            &mut runners,
            13,
        );

        // Idle group (a -> b) restarted on B, and CancelStep emitted for reset Dispatched step b (attempt 1)
        assert_eq!(graph.nodes["a"].state, NodeState::Dispatched);
        assert_eq!(
            graph.nodes["a"].assigned_runner.as_deref(),
            Some("rn_linux_x86_64_b")
        );
        assert_eq!(graph.nodes["b"].state, NodeState::Pending);
        assert!(out.actions.iter().any(|act| matches!(
            act,
            SchedulerAction::CancelStep {
                step_id,
                runner_id: Some(rid),
                attempt: Some(1),
                ..
            } if step_id == "b" && rid == "rn_linux_x86_64_a"
        )));

        // Running opt-out step `shard` and running sibling group `other` MUST NOT be touched or lose GPU leases
        assert_eq!(graph.nodes["shard"].state, NodeState::Running);
        assert_eq!(
            graph.nodes["shard"].assigned_runner.as_deref(),
            Some("rn_linux_x86_64_a")
        );
        assert_eq!(graph.nodes["shard"].attempt, 1);
        assert_eq!(graph.nodes["shard"].assigned_gpus, vec!["pci:0".to_string()]);
        assert!(graph
            .active_leases
            .iter()
            .any(|l| l.step_id == "shard" && l.device_id == "pci:0"));
        assert_eq!(graph.nodes["other"].state, NodeState::Running);
        assert_eq!(
            graph.nodes["other"].assigned_runner.as_deref(),
            Some("rn_linux_x86_64_a")
        );
        assert_eq!(graph.nodes["other"].attempt, 1);
        assert_eq!(
            graph.affinity_pins.get("other").map(String::as_str),
            Some("rn_linux_x86_64_a")
        );
    }

    #[test]
    fn record_runner_heartbeat_atomically_preserves_admin_status_and_detects_offline_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(dir.path().join("rci.db")).unwrap();

        let mut r = make_runner("rn_linux_x86_64_hb", "linux", "x86_64", vec![]);
        r.last_heartbeat_ns = 100;
        assert!(!store.record_runner_heartbeat(&mut r).unwrap());
        assert_eq!(r.status, RunnerStatus::Online);
        assert_eq!(r.admin_status, None);

        // Operator cordons runner
        let cordoned = store
            .update_runner_status("rn_linux_x86_64_hb", RunnerStatus::Cordoned)
            .unwrap();
        assert_eq!(cordoned.status, RunnerStatus::Cordoned);
        assert_eq!(cordoned.admin_status, Some(RunnerStatus::Cordoned));

        // Incoming heartbeat claims Online (no admin_status) -> Cordoned is preserved atomically
        let mut hb = make_runner("rn_linux_x86_64_hb", "linux", "x86_64", vec![]);
        hb.last_heartbeat_ns = 200;
        assert!(!store.record_runner_heartbeat(&mut hb).unwrap());
        assert_eq!(hb.status, RunnerStatus::Cordoned);
        assert_eq!(hb.admin_status, Some(RunnerStatus::Cordoned));

        // Runner reaped to Offline -> next heartbeat reports recovered_from_offline == true and stays Cordoned
        let off = store
            .update_runner_status("rn_linux_x86_64_hb", RunnerStatus::Offline)
            .unwrap();
        assert_eq!(off.status, RunnerStatus::Offline);
        assert_eq!(off.admin_status, Some(RunnerStatus::Cordoned));

        let mut hb2 = make_runner("rn_linux_x86_64_hb", "linux", "x86_64", vec![]);
        hb2.last_heartbeat_ns = 300;
        assert!(store.record_runner_heartbeat(&mut hb2).unwrap());
        assert_eq!(hb2.status, RunnerStatus::Cordoned);
        assert_eq!(hb2.admin_status, Some(RunnerStatus::Cordoned));

        // Operator uncordons -> next heartbeat stays Online with admin_status == None
        store
            .update_runner_status("rn_linux_x86_64_hb", RunnerStatus::Online)
            .unwrap();
        let mut hb3 = make_runner("rn_linux_x86_64_hb", "linux", "x86_64", vec![]);
        hb3.last_heartbeat_ns = 400;
        assert!(!store.record_runner_heartbeat(&mut hb3).unwrap());
        assert_eq!(hb3.status, RunnerStatus::Online);
        assert_eq!(hb3.admin_status, None);
    }
}
