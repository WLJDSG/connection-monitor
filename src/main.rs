mod ai_routes;
mod anytls;
mod device_identity;
mod dhcp_leases;
mod gcp_egress;
mod home_policy;
mod jellyfin_notify;
mod main_router;
mod miwifi_auth;
mod monitor;
mod nas_link;
mod router_flow;
mod services;
mod sync;
mod util;

use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Parser)]
#[command(name = "flow", version, about = "Flow connection monitor, mTLS sync, NAS link recorder & scheduled notifiers")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the Flow connection monitor HTTP server and collectors (default)
    Monitor,
    /// Run the mTLS OpenClash runtime configuration sync receiver (:18127)
    Sync,
    /// Run the NAS physical NIC & router reachability recorder
    NasLink,
    /// Collect GCP monthly egress via read-only SSH and send threshold alerts
    GcpEgress {
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        status_file: Option<PathBuf>,
        #[arg(long)]
        env_file: Option<PathBuf>,
        #[arg(long)]
        alert_state: Option<PathBuf>,
        /// Run continuously every N seconds instead of once
        #[arg(long)]
        daemon: Option<u64>,
    },
    /// Poll Jellyfin for newly added movies/episodes and send email notifications
    JellyfinNotify {
        #[arg(long)]
        init: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        env_file: Option<PathBuf>,
        #[arg(long)]
        state_file: Option<PathBuf>,
        /// Run continuously every N seconds instead of once
        #[arg(long)]
        daemon: Option<u64>,
    },
}

#[tokio::main]
async fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let res: Result<(), Box<dyn std::error::Error>> = match cli.command.unwrap_or(Commands::Monitor) {
        Commands::Monitor => monitor::run().await,
        Commands::Sync => sync::run().await,
        Commands::NasLink => nas_link::run(),
        Commands::GcpEgress {
            dry_run,
            status_file,
            env_file,
            alert_state,
            daemon,
        } => {
            if let Some(secs) = daemon {
                loop {
                    if let Err(e) = gcp_egress::run_once(
                        dry_run,
                        status_file.as_deref(),
                        env_file.as_deref(),
                        alert_state.as_deref(),
                    ) {
                        tracing::error!("gcp-egress error: {e}");
                    }
                    std::thread::sleep(Duration::from_secs(secs.max(30)));
                }
            } else {
                gcp_egress::run_once(
                    dry_run,
                    status_file.as_deref(),
                    env_file.as_deref(),
                    alert_state.as_deref(),
                )
            }
        }
        Commands::JellyfinNotify {
            init,
            dry_run,
            env_file,
            state_file,
            daemon,
        } => {
            if let Some(secs) = daemon {
                loop {
                    if let Err(e) = jellyfin_notify::run_once(
                        init,
                        dry_run,
                        env_file.as_deref(),
                        state_file.as_deref(),
                    ) {
                        tracing::error!("jellyfin-notify error: {e}");
                    }
                    std::thread::sleep(Duration::from_secs(secs.max(60)));
                }
            } else {
                jellyfin_notify::run_once(
                    init,
                    dry_run,
                    env_file.as_deref(),
                    state_file.as_deref(),
                )
            }
        }
    };

    if let Err(err) = res {
        tracing::error!("Fatal: {err}");
        std::process::exit(1);
    }
}
