mod ai_routes;
mod anytls;
mod daily_digest;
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

use chrono::{Local, Timelike};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Parser)]
#[command(name = "flow", version, about = "Flow connection monitor, mTLS sync, NAS link recorder & scheduled jobs")]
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
        #[arg(long)]
        daemon: Option<u64>,
    },
    /// Fetch news/markets, summarize with LLM, and send daily digest email
    DailyDigest {
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        env_file: Option<PathBuf>,
        #[arg(long)]
        out_dir: Option<PathBuf>,
        #[arg(long)]
        gcp_status: Option<PathBuf>,
    },
    /// Unified scheduler running gcp-egress (5m), jellyfin-notify (10m), and daily-digest (08:00)
    Scheduler {
        #[arg(long, default_value = "/config/.env")]
        env_file: PathBuf,
        #[arg(long, default_value = "/state")]
        state_dir: PathBuf,
        #[arg(long, default_value = "/run/gcp-egress/status.json")]
        gcp_status: PathBuf,
        /// Hour (0-23) in local TZ to send daily digest (default 8)
        #[arg(long, default_value_t = 8)]
        digest_hour: u32,
    },
}

fn run_scheduler(
    env_file: PathBuf,
    state_dir: PathBuf,
    gcp_status: PathBuf,
    digest_hour: u32,
) -> Result<(), Box<dyn std::error::Error>> {
    tracing::info!(
        "flow-jobs scheduler started (gcp-egress=5m, jellyfin-notify=10m, daily-digest={:02}:00)",
        digest_hour
    );
    let jf_state = state_dir.join("jellyfin_state.json");
    let alert_state = state_dir.join("gcp_egress_alert_state.json");

    // 1. GCP egress thread (every 5 min)
    {
        let ef = env_file.clone();
        let gs = gcp_status.clone();
        let as_path = alert_state.clone();
        std::thread::spawn(move || loop {
            let start = Instant::now();
            if let Err(e) = gcp_egress::run_once(false, Some(&gs), Some(&ef), Some(&as_path)) {
                tracing::error!("gcp-egress error: {e}");
            }
            let wait = Duration::from_secs(300).saturating_sub(start.elapsed());
            std::thread::sleep(wait.max(Duration::from_secs(10)));
        });
    }

    // 2. Jellyfin notify thread (every 10 min)
    {
        let ef = env_file.clone();
        let jfs = jf_state.clone();
        std::thread::spawn(move || loop {
            let start = Instant::now();
            if let Err(e) = jellyfin_notify::run_once(false, false, Some(&ef), Some(&jfs)) {
                tracing::error!("jellyfin-notify error: {e}");
            }
            let wait = Duration::from_secs(600).saturating_sub(start.elapsed());
            std::thread::sleep(wait.max(Duration::from_secs(30)));
        });
    }

    // 3. Daily digest loop (once per day at digest_hour:00 local time)
    let mut last_digest_day = String::new();
    loop {
        let now = Local::now();
        let today = now.format("%Y-%m-%d").to_string();
        if now.hour() == digest_hour && now.minute() < 5 && last_digest_day != today {
            last_digest_day = today;
            if let Err(e) =
                daily_digest::run_once(false, Some(&env_file), Some(&state_dir), Some(&gcp_status))
            {
                tracing::error!("daily-digest error: {e}");
            }
        }
        std::thread::sleep(Duration::from_secs(30));
    }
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
        Commands::DailyDigest {
            dry_run,
            env_file,
            out_dir,
            gcp_status,
        } => daily_digest::run_once(
            dry_run,
            env_file.as_deref(),
            out_dir.as_deref(),
            gcp_status.as_deref(),
        ),
        Commands::Scheduler {
            env_file,
            state_dir,
            gcp_status,
            digest_hour,
        } => run_scheduler(env_file, state_dir, gcp_status, digest_hour),
    };

    if let Err(err) = res {
        tracing::error!("Fatal: {err}");
        std::process::exit(1);
    }
}
