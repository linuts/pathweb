//! Command line entry points.
//!
//! `daemon` probes and serves. `serve` only serves. `demo` loads the mock
//! fabric and keeps probing it so the dashboard moves without raw sockets.
//! `probe` is one shot, for checking that CAP_NET_RAW works. `target` edits
//! the database the daemon reads; a running daemon picks the row up on its
//! next tick.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use tokio::sync::watch;

use crate::config::Config;
use crate::enrich::{self, NullEnricher};
use crate::error::{Error, Result};
use crate::events::{EventBus, LogSubscriber};
use crate::model::{now_ms, validate_host, RawTrace};
use crate::probe::mock::{self, MockProber};
use crate::probe::{resolve_host, spawn as spawn_prober, TraceJob};
use crate::sched::{Mode, Scheduler};
use crate::store::SqliteStore;
use crate::web::{self, AppState};

#[derive(Parser)]
#[command(
    name = "pathweb",
    version,
    about = "Continuous multipath traceroute mapper"
)]
struct Cli {
    /// TOML config file. Defaults to ./pathweb.toml when that file exists.
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// SQLite database path. Overrides the config file.
    #[arg(long, global = true)]
    db: Option<PathBuf>,

    /// Dashboard listen address, for example 127.0.0.1:8080.
    #[arg(long, global = true)]
    listen: Option<String>,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Probe every target on its interval and serve the dashboard.
    Daemon,
    /// Serve the dashboard without probing.
    Serve,
    /// Seed a simulated multipath fabric and serve it, still "probing" on a timer.
    Demo {
        /// Delete the demo database contents and seed them again.
        #[arg(long)]
        reseed: bool,
    },
    /// Trace one host once, print the paths, and store them.
    Probe {
        host: String,
        /// Override the configured flow count for this run.
        #[arg(long)]
        flows: Option<u16>,
    },
    /// Add, disable, or list monitoring targets.
    Target {
        #[command(subcommand)]
        action: TargetCmd,
    },
}

#[derive(Subcommand)]
enum TargetCmd {
    /// Start monitoring a host. The daemon notices on its next tick.
    Add {
        host: String,
        /// Seconds between probes.
        #[arg(long, default_value_t = 120)]
        interval: u64,
    },
    /// Stop probing a host. History stays in the graph.
    Remove { host: String },
    /// Show configured targets.
    List,
}

pub fn run() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "pathweb=info".into()),
        )
        .init();
    let cli = Cli::parse();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async_main(cli))
}

async fn async_main(cli: Cli) -> Result<()> {
    let mut cfg = Config::load(cli.config.as_deref())?;
    if let Some(db) = &cli.db {
        cfg.server.database = db.display().to_string();
    }
    if let Some(listen) = &cli.listen {
        cfg.server.listen = listen.clone();
    }
    // Demo must not write into a real capture database by accident.
    if matches!(cli.cmd, Cmd::Demo { .. }) && cli.db.is_none() {
        cfg.server.database = "pathweb-demo.db".into();
    }

    match cli.cmd {
        Cmd::Target { action } => target_cmd(&cfg, action),
        Cmd::Probe { host, flows } => probe_once(&cfg, &host, flows).await,
        Cmd::Serve => {
            let store = open_store(&cfg)?;
            import_targets(&store, &cfg)?;
            run_service(cfg, store, None).await
        }
        Cmd::Daemon => {
            let store = open_store(&cfg)?;
            import_targets(&store, &cfg)?;
            let guard = spawn_prober(&cfg.probe.protocols, &cfg.probe.ip_versions, cfg.probe.pps)?;
            // `guard` must stay alive: dropping it aborts the socket task.
            // The scheduler only needs a clone of the command channel.
            let prober = guard.prober.clone();
            run_service(cfg, store, Some(Mode::Live(prober))).await
        }
        Cmd::Demo { reseed } => {
            cfg.probe.protocols = vec![crate::model::Protocol::Udp];
            cfg.probe.flows = 2;
            cfg.probe.ip_versions = vec![4, 6];
            cfg.enrich.reverse_dns = false;
            let store = open_store(&cfg)?;
            if reseed {
                store.clear_all()?;
            }
            let prober = MockProber {
                peer_shift_ms: now_ms() - 90 * 60 * 1000,
            };
            if store.path_count()? == 0 {
                tracing::info!("seeding six hours of simulated multipath history");
                let store_bg = Arc::clone(&store);
                let prober_bg = prober.clone();
                let now = now_ms();
                let n = tokio::task::spawn_blocking(move || {
                    mock::seed_history(&store_bg, &prober_bg, now)
                })
                .await
                .map_err(|err| Error::Msg(format!("seed task failed: {err}")))??;
                tracing::info!(traces = n, "demo history ready");
                store.record_event(&crate::events::PathEvent::ProbeCompleted {
                    ts_ms: now_ms(),
                    target: "demo".into(),
                    traces: n,
                    summary: format!("loaded {n} simulated traces (google, yahoo, cloudflare)"),
                })?;
            } else {
                tracing::info!(
                    "demo database already has paths; not reseeding (pass --reseed to rebuild)"
                );
                mock::apply_labels(&store)?;
            }
            run_service(cfg, store, Some(Mode::Mock(prober))).await
        }
    }
}

fn open_store(cfg: &Config) -> Result<Arc<SqliteStore>> {
    let path = PathBuf::from(&cfg.server.database);
    tracing::info!(db = %path.display(), "opening database");
    Ok(Arc::new(SqliteStore::open(&path)?))
}

fn import_targets(store: &SqliteStore, cfg: &Config) -> Result<()> {
    for target in &cfg.targets {
        let host = validate_host(&target.host).map_err(Error::Config)?;
        store.upsert_target(host, target.interval_secs as i64, target.enabled)?;
    }
    Ok(())
}

fn target_cmd(cfg: &Config, action: TargetCmd) -> Result<()> {
    let store = open_store(cfg)?;
    match action {
        TargetCmd::Add { host, interval } => {
            let host = validate_host(&host).map_err(Error::Config)?;
            if !(5..=86_400).contains(&interval) {
                return Err(Error::Config(
                    "interval must be between 5 and 86400 seconds".into(),
                ));
            }
            let target = store.upsert_target(host, interval as i64, true)?;
            println!(
                "monitoring {} every {}s (id {})",
                target.host, target.interval_secs, target.id
            );
        }
        TargetCmd::Remove { host } => {
            let host = validate_host(&host).map_err(Error::Config)?;
            if store.set_enabled(host, false)? {
                println!("disabled {host} (history kept)");
            } else {
                println!("no target named {host}");
            }
        }
        TargetCmd::List => {
            let targets = store.list_targets()?;
            if targets.is_empty() {
                println!("no targets. add one with: pathweb target add example.com");
            }
            for target in targets {
                let state = if target.enabled { "on" } else { "off" };
                let last = target
                    .last_probe_at_ms
                    .map(|ms| ms.to_string())
                    .unwrap_or_else(|| "never".into());
                println!(
                    "{id:>4}  {state:<3}  every {interval:>5}s  last {last}  {host}",
                    id = target.id,
                    interval = target.interval_secs,
                    host = target.host
                );
            }
        }
    }
    Ok(())
}

async fn probe_once(cfg: &Config, host: &str, flows: Option<u16>) -> Result<()> {
    let host = validate_host(host).map_err(Error::Config)?.to_string();
    let store = open_store(cfg)?;
    let target = store.upsert_target(&host, 3600, true)?;
    let guard = spawn_prober(&cfg.probe.protocols, &cfg.probe.ip_versions, cfg.probe.pps)?;
    let addrs = resolve_host(&host, &cfg.probe.ip_versions).await?;
    store.replace_addrs(target.id, &addrs, now_ms())?;
    println!("tracing {host} via {} addresses", addrs.len());
    let opts = crate::store::IngestOpts::default();
    for addr in addrs {
        for proto in &cfg.probe.protocols {
            let job = TraceJob {
                target_host: host.clone(),
                target_id: target.id,
                dst: addr,
                proto: *proto,
                max_ttl: cfg.probe.max_ttl,
                timeout: Duration::from_millis(cfg.probe.timeout_ms.max(50)),
                flows: flows.unwrap_or(cfg.probe.flows).max(1),
                udp_port: cfg.probe.udp_port,
                tcp_port: cfg.probe.tcp_port,
            };
            let traces = guard.prober.trace(&job).await?;
            for trace in &traces {
                print_trace(trace);
                store.ingest(trace, &opts)?;
            }
        }
    }
    Ok(())
}

fn print_trace(trace: &RawTrace) {
    let flag = if trace.reached {
        "reached"
    } else {
        "incomplete"
    };
    println!(
        "{proto} {dst} flow {src}->{dp} {flag}",
        proto = trace.proto,
        dst = trace.dst,
        src = trace.flow_src_port,
        dp = trace.flow_dst_port
    );
    for hop in &trace.hops {
        match hop.addr {
            None => println!("  {:>2}  *", hop.ttl),
            Some(ip) => {
                let rtt = hop
                    .rtt_us
                    .map(|us| format!("{:.1} ms", us as f64 / 1000.0))
                    .unwrap_or_else(|| "no rtt".into());
                println!("  {:>2}  {ip}  {rtt}", hop.ttl);
            }
        }
    }
}

async fn run_service(cfg: Config, store: Arc<SqliteStore>, mode: Option<Mode>) -> Result<()> {
    let listen: SocketAddr = cfg
        .server
        .listen
        .parse()
        .map_err(|err| Error::Config(format!("listen address {}: {err}", cfg.server.listen)))?;
    let demo = matches!(mode, Some(Mode::Mock(_)));
    let state = AppState {
        store: Arc::clone(&store),
        stale_after_ms: (cfg.probe.stale_after_secs as i64).saturating_mul(1000),
        default_bucket_ms: (cfg.probe.bucket_secs as i64)
            .saturating_mul(1000)
            .max(1000),
        demo,
    };
    let app = web::router(state);
    let listener = tokio::net::TcpListener::bind(listen).await?;
    let bound = listener.local_addr()?;
    println!("dashboard http://{bound}");
    if demo {
        println!("demo mode: simulated paths, no packets will be sent");
    }
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let signal_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = signal_tx.send(true);
        }
    });

    let scheduler = if let Some(mode) = mode {
        let bus = EventBus::new();
        bus.subscribe(Arc::new(LogSubscriber));
        let enricher: Arc<dyn crate::enrich::Enricher> = if demo {
            Arc::new(NullEnricher)
        } else {
            let path = cfg.enrich.asn_tsv.as_deref().map(std::path::Path::new);
            Arc::from(enrich::from_config(cfg.enrich.reverse_dns, path))
        };
        Some(Scheduler::new(
            store,
            bus,
            cfg.probe.clone(),
            mode,
            enricher,
        ))
    } else {
        None
    };

    let mut shutdown_for_sched = shutdown_rx.clone();
    let sched_task = tokio::spawn(async move {
        if let Some(scheduler) = scheduler {
            scheduler.run(shutdown_for_sched).await;
        } else {
            let _ = shutdown_for_sched.changed().await;
        }
    });

    let server = axum::serve(listener, app).with_graceful_shutdown(async move {
        let _ = shutdown_rx.clone().changed().await;
    });

    tokio::select! {
        result = server => {
            let _ = shutdown_tx.send(true);
            let _ = sched_task.await;
            result?;
        }
        _ = shutdown_tx.closed() => {}
    }
    Ok(())
}
