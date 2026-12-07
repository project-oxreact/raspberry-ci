use anyhow::{Context, Result};
use aws_config::BehaviorVersion;
use aws_sdk_ec2::error::ProvideErrorMetadata;
use aws_sdk_ec2::types::{
    DefaultTargetCapacityType, Filter, FleetLaunchTemplateConfigRequest,
    FleetLaunchTemplateOverridesRequest, FleetLaunchTemplateSpecificationRequest, FleetType,
    InstanceStateName, InstanceType, ResourceType, SpotAllocationStrategy, SpotOptionsRequest,
    Tag, TagSpecification, TargetCapacitySpecificationRequest,
};
use aws_sdk_ssm::types::ParameterType;
use rci_core::now_ns;
use rci_core::pipeline::TargetTuple;

use crate::elastic::config::{AwsElasticConfig, instance_type_vcpus};
use crate::elastic::provider::{
    BoxFuture, CapacityProvider, InstanceState, LaunchError, LaunchRequest, ManagedInstance,
};

fn is_spot_capacity_or_quota_error(code: Option<&str>, message: &str) -> bool {
    const CODES: &[&str] = &[
        "MaxSpotInstanceCountExceeded",
        "MaxSpotFleetRequestCountExceeded",
        "VcpuLimitExceeded",
        "InstanceLimitExceeded",
        "InsufficientInstanceCapacity",
        "InsufficientCapacity",
        "UnfulfillableCapacity",
        "SpotMaxPriceTooLow",
    ];
    if let Some(c) = code
        && CODES.iter().any(|k| c.eq_ignore_ascii_case(k))
    {
        return true;
    }
    let lower = message.to_ascii_lowercase();
    lower.contains("vcpu limit")
        || lower.contains("vcpu quota")
        || lower.contains("maxspotinstancecountexceeded")
        || lower.contains("vcpulimitexceeded")
        || lower.contains("insufficientinstancecapacity")
        || lower.contains("unfulfillablecapacity")
        || lower.contains("insufficient capacity")
}

pub struct AwsEc2Provider {
    ec2: aws_sdk_ec2::Client,
    ssm: aws_sdk_ssm::Client,
    config: AwsElasticConfig,
}

impl AwsEc2Provider {
    pub async fn new(config: AwsElasticConfig) -> Result<Self> {
        let region = aws_config::Region::new(config.region.clone());
        let shared = aws_config::defaults(BehaviorVersion::latest())
            .region(region)
            .load()
            .await;
        Ok(Self {
            ec2: aws_sdk_ec2::Client::new(&shared),
            ssm: aws_sdk_ssm::Client::new(&shared),
            config,
        })
    }

    fn token_param_name(&self, server_id: &str, runner_id: &str) -> String {
        let prefix = self.config.ssm_token_prefix.trim_end_matches('/');
        format!("{prefix}/{server_id}/{runner_id}")
    }
}

impl CapacityProvider for AwsEc2Provider {
    fn launch(
        &self,
        req: LaunchRequest,
    ) -> BoxFuture<'_, std::result::Result<ManagedInstance, LaunchError>> {
        Box::pin(async move {
            let target_key = req.target.display_key();
            let target_cfg = self.config.targets.get(&target_key).ok_or_else(|| {
                LaunchError::Other(anyhow::anyhow!(
                    "no AWS target config found for `{target_key}`"
                ))
            })?;

            // 1. Store one-time enrollment token in SSM Parameter Store (SecureString)
            let param_name = self.token_param_name(&req.server_id, &req.runner_id);
            self.ssm
                .put_parameter()
                .name(&param_name)
                .r#type(ParameterType::SecureString)
                .value(&req.enrollment_token)
                .overwrite(true)
                .description("Ephemeral one-time Raspberry CI runner enrollment token")
                .send()
                .await
                .with_context(|| format!("failed to write SSM token parameter `{param_name}`"))
                .map_err(LaunchError::Other)?;

            // 2. Build CreateFleet (instant) request with Spot price-capacity-optimized
            let lt_spec = FleetLaunchTemplateSpecificationRequest::builder()
                .launch_template_id(&target_cfg.launch_template_id)
                .version(&target_cfg.launch_template_version)
                .build();

            let overrides: Vec<FleetLaunchTemplateOverridesRequest> = target_cfg
                .instance_types
                .iter()
                .map(|it| {
                    FleetLaunchTemplateOverridesRequest::builder()
                        .instance_type(InstanceType::from(it.as_str()))
                        .build()
                })
                .collect();

            let lt_config = FleetLaunchTemplateConfigRequest::builder()
                .launch_template_specification(lt_spec)
                .set_overrides(Some(overrides))
                .build();

            let ec2_tags: Vec<Tag> = req
                .tags
                .iter()
                .map(|(k, v)| Tag::builder().key(k).value(v).build())
                .collect();

            let instance_tag_spec = TagSpecification::builder()
                .resource_type(ResourceType::Instance)
                .set_tags(Some(ec2_tags.clone()))
                .build();
            let volume_tag_spec = TagSpecification::builder()
                .resource_type(ResourceType::Volume)
                .set_tags(Some(ec2_tags))
                .build();

            let target_cap = TargetCapacitySpecificationRequest::builder()
                .total_target_capacity(1)
                .default_target_capacity_type(DefaultTargetCapacityType::Spot)
                .build();

            let spot_opts = SpotOptionsRequest::builder()
                .allocation_strategy(SpotAllocationStrategy::PriceCapacityOptimized)
                .single_instance_type(true)
                .single_availability_zone(true)
                .build();

            let fleet_res = self
                .ec2
                .create_fleet()
                .r#type(FleetType::Instant)
                .target_capacity_specification(target_cap)
                .spot_options(spot_opts)
                .launch_template_configs(lt_config)
                .tag_specifications(instance_tag_spec)
                .tag_specifications(volume_tag_spec)
                .send()
                .await;

            let fleet_out = match fleet_res {
                Ok(out) => out,
                Err(e) => {
                    let _ = self.ssm.delete_parameter().name(&param_name).send().await;
                    let code = e.code();
                    let msg = e.message().unwrap_or_default().to_string();
                    if is_spot_capacity_or_quota_error(code, &msg) {
                        return Err(LaunchError::NoCapacity(format!(
                            "{}: {msg}",
                            code.unwrap_or("SpotQuotaOrCapacity")
                        )));
                    }
                    return Err(LaunchError::Other(
                        anyhow::Error::new(e).context("EC2 CreateFleet request failed"),
                    ));
                }
            };

            let launched = fleet_out.instances().iter().find_map(|fi| {
                let id = fi.instance_ids().first()?.to_string();
                let itype = fi
                    .instance_type()
                    .map(|t| t.as_str().to_string())
                    .unwrap_or_else(|| "unknown".to_string());
                Some((id, itype))
            });

            let Some((instance_id, instance_type)) = launched else {
                let _ = self.ssm.delete_parameter().name(&param_name).send().await;
                let mut all_capacity_or_quota = !fleet_out.errors().is_empty();
                let err_details: Vec<String> = fleet_out
                    .errors()
                    .iter()
                    .map(|e| {
                        let code = e.error_code();
                        let msg = e.error_message().unwrap_or("no message");
                        if !is_spot_capacity_or_quota_error(code, msg) {
                            all_capacity_or_quota = false;
                        }
                        format!("{}: {msg}", code.unwrap_or("unknown"))
                    })
                    .collect();
                let summary = format!(
                    "EC2 CreateFleet returned 0 Spot instances for `{target_key}` ({})",
                    if err_details.is_empty() {
                        "no error details".to_string()
                    } else {
                        err_details.join("; ")
                    }
                );
                if all_capacity_or_quota || fleet_out.errors().is_empty() {
                    return Err(LaunchError::NoCapacity(summary));
                }
                return Err(LaunchError::Other(anyhow::anyhow!("{summary}")));
            };

            let vcpus = instance_type_vcpus(&instance_type).unwrap_or(16);
            Ok(ManagedInstance {
                instance_id,
                runner_id: req.runner_id,
                target: req.target,
                instance_type,
                vcpus,
                state: InstanceState::Pending,
                launched_at_ns: now_ns(),
                server_id: req.server_id,
            })
        })
    }

    fn terminate(&self, instance_id: &str) -> BoxFuture<'_, Result<()>> {
        let id = instance_id.to_string();
        Box::pin(async move {
            self.ec2
                .terminate_instances()
                .instance_ids(&id)
                .send()
                .await
                .with_context(|| format!("EC2 TerminateInstances failed for `{id}`"))?;
            Ok(())
        })
    }

    fn list_managed(&self, server_id: &str) -> BoxFuture<'_, Result<Vec<ManagedInstance>>> {
        let sid = server_id.to_string();
        Box::pin(async move {
            let mut out = Vec::new();
            let mut paginator = self
                .ec2
                .describe_instances()
                .filters(
                    Filter::builder()
                        .name("tag:rci:managed")
                        .values("true")
                        .build(),
                )
                .filters(
                    Filter::builder()
                        .name("tag:rci:server")
                        .values(&sid)
                        .build(),
                )
                .filters(
                    Filter::builder()
                        .name("instance-state-name")
                        .values("pending")
                        .values("running")
                        .values("stopping")
                        .values("shutting-down")
                        .build(),
                )
                .into_paginator()
                .send();

            while let Some(page) = paginator.try_next().await.context("EC2 DescribeInstances failed")? {
                for res in page.reservations() {
                    for inst in res.instances() {
                        let Some(instance_id) = inst.instance_id() else {
                            continue;
                        };
                        let tags = inst.tags();
                        let tag_val = |key: &str| -> Option<String> {
                            tags.iter()
                                .find(|t| t.key() == Some(key))
                                .and_then(|t| t.value())
                                .map(|s| s.to_string())
                        };

                        let runner_id = tag_val("rci:runner-id")
                            .unwrap_or_else(|| format!("rn_unknown_{instance_id}"));
                        let target = tag_val("rci:target")
                            .and_then(|s| {
                                let (os, arch) = s.split_once('/')?;
                                Some(TargetTuple {
                                    os: os.to_string(),
                                    arch: arch.to_string(),
                                })
                            })
                            .unwrap_or_else(|| TargetTuple {
                                os: "linux".to_string(),
                                arch: "x86_64".to_string(),
                            });
                        let instance_type = inst
                            .instance_type()
                            .map(|t| t.as_str().to_string())
                            .unwrap_or_else(|| "unknown".to_string());
                        let state = match inst.state().and_then(|s| s.name()) {
                            Some(InstanceStateName::Pending) => InstanceState::Pending,
                            Some(InstanceStateName::Running) => InstanceState::Running,
                            Some(InstanceStateName::ShuttingDown | InstanceStateName::Stopping) => {
                                InstanceState::ShuttingDown
                            }
                            _ => InstanceState::Terminated,
                        };
                        let launched_at_ns = inst
                            .launch_time()
                            .and_then(|dt| u64::try_from(dt.as_nanos()).ok())
                            .unwrap_or_else(now_ns);

                        let vcpus = instance_type_vcpus(&instance_type).unwrap_or(16);
                        out.push(ManagedInstance {
                            instance_id: instance_id.to_string(),
                            runner_id,
                            target,
                            instance_type,
                            vcpus,
                            state,
                            launched_at_ns,
                            server_id: sid.clone(),
                        });
                    }
                }
            }
            Ok(out)
        })
    }
}
