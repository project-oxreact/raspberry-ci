pub mod config;
pub mod provider;
pub mod scaler;

#[cfg(feature = "aws-ec2")]
pub mod aws_ec2;

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;

use crate::elastic::config::ElasticConfig;
use crate::elastic::provider::{CapacityProvider, Clock};
use crate::elastic::scaler::ElasticScaler;
use crate::state::ServerState;

#[allow(dead_code)]
pub fn spawn_elastic_scaler<P, C>(
    state: Arc<ServerState>,
    config: ElasticConfig,
    provider: P,
    clock: Arc<C>,
) -> Result<()>
where
    P: CapacityProvider + 'static,
    C: Clock + 'static,
{
    let interval = Duration::from_secs(config.reconcile_interval_secs.max(5));
    let mut scaler = ElasticScaler::new(config, provider, clock);

    tokio::spawn(async move {
        match scaler.reconcile_on_start(&state).await {
            Ok(report) => {
                tracing::info!(
                    adopted = ?report.adopted,
                    terminated = ?report.terminated,
                    pruned_runners = ?report.pruned_runners,
                    "elastic startup reconciliation completed"
                );
            }
            Err(e) => {
                tracing::error!(error = %e, "elastic startup reconciliation failed");
            }
        }

        let mut ticker = tokio::time::interval(interval);
        loop {
            ticker.tick().await;
            match scaler.tick(&state).await {
                Ok(rep) => {
                    if !rep.launched.is_empty()
                        || !rep.terminated.is_empty()
                        || !rep.no_capacity.is_empty()
                        || !rep.launch_errors.is_empty()
                    {
                        tracing::info!(
                            launched = ?rep.launched,
                            terminated = ?rep.terminated,
                            no_capacity = ?rep.no_capacity,
                            launch_errors = ?rep.launch_errors,
                            "elastic scaler tick"
                        );
                    }
                }
                Err(e) => {
                    tracing::error!(error = %e, "elastic scaler tick failed");
                }
            }
        }
    });

    Ok(())
}
