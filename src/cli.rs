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
use crate::events::{EventBus, LiveHub, LogSubscriber, PathEvent};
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
    /// Add, edit, pause, or remove monitoring targets.
    Target {
        #[command(subcommand)]
        action: TargetCmd,
    },
}

#[derive(Subcommand)]
enum TargetCmd {
    /// Start monitoring a host. A running daemon probes it within a second.
    Add {
        host: String,
        /// Seconds between probes.
        #[arg(long, default_value_t = 120)]
        interval: u64,
    },
    /// Change interval, protocols, address family, flows, TTL, or timeout.
    /// Empty `--protocols` or `--ip` clears that override (inherit the daemon config).
    Edit {
        host: String,
        /// Seconds between probes.
        #[arg(long)]
        interval: Option<u64>,
        /// Comma-separated `udp,icmp,tcp`, or empty to inherit.
        #[arg(long)]
        protocols: Option<String>,
        /// `4`, `6`, or `4,6`. Empty inherits.
        #[arg(long)]
        ip: Option<String>,
        /// Distinct flow ids per address and protocol.
        #[arg(long)]
        flows: Option<u16>,
        #[arg(long)]
        max_ttl: Option<u8>,
        #[arg(long)]
        timeout_ms: Option<u64>,
    },
    /// Stop the schedule until `resume`. One `scan` still runs.
    Pause { host: String },
    /// Resume the interval schedule.
    Resume { host: String },
    /// Run one round as soon as the daemon notices, even if the target is paused.
    Scan { host: String },
    /// Stop probing a host. Pass `--keep` to leave its paths, or `--purge --yes` to delete them.
    Remove {
        host: String,
        /// Leave paths in the graph.
        #[arg(long)]
        keep: bool,
        /// Delete paths that only this target used. Shared hops stay.
        #[arg(long)]
        purge: bool,
        /// Required with `--purge`.
        #[arg(long)]
        yes: bool,
    },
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
            // Open every protocol and family so a later edit can use them
            // without restarting. A family the host does not have is skipped.
            let guard = spawn_prober(
                &[
                    crate::model::Protocol::Udp,
                    crate::model::Protocol::Icmp,
                    crate::model::Protocol::Tcp,
                ],
                &[4, 6],
                cfg.probe.pps,
            )?;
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
    let watch = format!("Watch the dashboard at http://{}.", cfg.server.listen);
    match action {
        TargetCmd::Add { host, interval } => {
            let host = validate_host(&host).map_err(Error::Config)?.to_string();
            if !(5..=86_400).contains(&interval) {
                return Err(Error::Config(
                    "interval must be between 5 and 86400 seconds".into(),
                ));
            }
            let target = store.add_target(&host, interval as i64)?;
            note(
                &store,
                &PathEvent::ProbeRequested {
                    ts_ms: now_ms(),
                    target: host.clone(),
                    summary: format!("queued a probe of {host}"),
                },
            )?;
            println!(
                "monitoring {} every {}s (id {})",
                target.host, target.interval_secs, target.id
            );
            println!("A running daemon probes it within a second.");
            println!("{watch}");
        }
        TargetCmd::Edit {
            host,
            interval,
            protocols,
            ip,
            flows,
            max_ttl,
            timeout_ms,
        } => {
            let host = validate_host(&host).map_err(Error::Config)?.to_string();
            let update = crate::store::TargetUpdate {
                interval_secs: interval.map(|v| v as i64),
                protocols,
                ip_versions: ip,
                flows: flows.map(|v| Some(i64::from(v))),
                max_ttl: max_ttl.map(|v| Some(i64::from(v))),
                timeout_ms: timeout_ms.map(|v| Some(v as i64)),
            };
            if update.is_empty() {
                return Err(Error::Config(
                    "pass at least one of --interval, --protocols, --ip, --flows, --max-ttl, --timeout-ms"
                        .into(),
                ));
            }
            let update = update.normalized().map_err(Error::Config)?;
            let Some(target) = store.update_target(&host, &update)? else {
                println!("no target named {host}");
                return Ok(());
            };
            let summary =
                format!(
                "updated {host}: every {}s, protocols {}, ip {}, flows {}, ttl {}, timeout {}ms",
                target.interval_secs,
                target.protocols.as_deref().unwrap_or("default"),
                target.ip_versions.as_deref().unwrap_or("default"),
                target.flows.map(|n| n.to_string()).unwrap_or_else(|| "default".into()),
                target.max_ttl.map(|n| n.to_string()).unwrap_or_else(|| "default".into()),
                target.timeout_ms.map(|n| n.to_string()).unwrap_or_else(|| "default".into()),
            );
            note(
                &store,
                &PathEvent::TargetUpdated {
                    ts_ms: now_ms(),
                    target: host,
                    summary: summary.clone(),
                },
            )?;
            println!("{summary}");
            println!("The running daemon uses this on the next round. {watch}");
        }
        TargetCmd::Pause { host } => {
            let host = validate_host(&host).map_err(Error::Config)?.to_string();
            if !store.set_paused(&host, true)? {
                println!("no target named {host}");
                return Ok(());
            }
            note(
                &store,
                &PathEvent::TargetPaused {
                    ts_ms: now_ms(),
                    target: host.clone(),
                    summary: format!("paused {host}"),
                },
            )?;
            println!("paused {host}. `target scan` still runs one round.");
        }
        TargetCmd::Resume { host } => {
            let host = validate_host(&host).map_err(Error::Config)?.to_string();
            if !store.set_paused(&host, false)? {
                println!("no target named {host}");
                return Ok(());
            }
            note(
                &store,
                &PathEvent::TargetResumed {
                    ts_ms: now_ms(),
                    target: host.clone(),
                    summary: format!("resumed {host}"),
                },
            )?;
            println!("resumed {host}");
        }
        TargetCmd::Scan { host } => {
            let host = validate_host(&host).map_err(Error::Config)?.to_string();
            if !store.request_probe(&host)? {
                println!("no target named {host}");
                return Ok(());
            }
            note(
                &store,
                &PathEvent::ProbeRequested {
                    ts_ms: now_ms(),
                    target: host.clone(),
                    summary: format!("scan now {host}"),
                },
            )?;
            println!("queued a round for {host}. A running daemon starts it within a second.");
            println!("{watch}");
        }
        TargetCmd::Remove {
            host,
            keep,
            purge,
            yes,
        } => {
            let host = validate_host(&host).map_err(Error::Config)?.to_string();
            if keep == purge {
                return Err(Error::Config(
                    "choose one of --keep (leave the paths) or --purge (delete them)".into(),
                ));
            }
            if purge && !yes {
                return Err(Error::Config(
                    "refusing to purge without --yes. This deletes paths only this host used."
                        .into(),
                ));
            }
            let removed = if purge {
                store.purge_target(&host)?
            } else {
                store.archive_target(&host)?
            };
            if !removed {
                println!("no target named {host}");
                return Ok(());
            }
            let summary = if purge {
                format!("removed {host} and deleted paths that only it used")
            } else {
                format!("stopped probing {host}. History stays in the graph")
            };
            note(
                &store,
                &PathEvent::TargetRemoved {
                    ts_ms: now_ms(),
                    target: host,
                    purged: purge,
                    summary: summary.clone(),
                },
            )?;
            println!("{summary}");
        }
        TargetCmd::List => {
            let targets = store.list_targets()?;
            if targets.is_empty() {
                println!("no targets. add one with: pathweb target add example.com");
            }
            for target in targets {
                let state = if target.archived {
                    "archived"
                } else if target.status == "probing" {
                    "probing"
                } else if target.paused {
                    "paused"
                } else if !target.enabled {
                    "off"
                } else {
                    "idle"
                };
                println!(
                    "{id:>4}  {state:<9}  every {interval:>5}s  paths {paths:<4}  {host}",
                    id = target.id,
                    interval = target.interval_secs,
                    paths = target.path_count,
                    host = target.host
                );
                if let Some(err) = &target.last_error {
                    println!("        error: {err}");
                }
            }
        }
    }
    Ok(())
}

fn note(store: &SqliteStore, event: &PathEvent) -> Result<()> {
    store.record_event(event)?;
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
    let bus = EventBus::new();
    bus.subscribe(Arc::new(LogSubscriber));
    let hub = LiveHub::new(bus, store.max_event_id()?);
    let state = AppState {
        store: Arc::clone(&store),
        stale_after_ms: (cfg.probe.stale_after_secs as i64).saturating_mul(1000),
        default_bucket_ms: (cfg.probe.bucket_secs as i64)
            .saturating_mul(1000)
            .max(1000),
        demo,
        hub: hub.clone(),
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
        let enricher: Arc<dyn crate::enrich::Enricher> = if demo {
            Arc::new(NullEnricher)
        } else {
            let path = cfg.enrich.asn_tsv.as_deref().map(std::path::Path::new);
            Arc::from(enrich::from_config(cfg.enrich.reverse_dns, path))
        };
        Some(Scheduler::new(
            Arc::clone(&store),
            hub.clone(),
            cfg.probe.clone(),
            mode,
            enricher,
        ))
    } else {
        None
    };

    let mut shutdown_for_sched = shutdown_rx.clone();
    let drain_store = Arc::clone(&store);
    let drain_hub = hub.clone();
    let mut drain_shutdown = shutdown_rx.clone();
    let probing = scheduler.is_some();
    let drain_task = tokio::spawn(async move {
        // `serve` has no scheduler. This publishes rows the CLI wrote.
        // The scheduler does the same sync when it is running.
        if probing {
            return;
        }
        loop {
            if *drain_shutdown.borrow() {
                break;
            }
            if let Err(err) = drain_hub.sync(&drain_store) {
                tracing::debug!(%err, "could not publish stored events");
            }
            tokio::select! {
                changed = drain_shutdown.changed() => {
                    if changed.is_err() || *drain_shutdown.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep(std::time::Duration::from_millis(200)) => {}
            }
        }
    });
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
            let _ = drain_task.await;
            result?;
        }
        _ = shutdown_tx.closed() => {}
    }
    Ok(())
}
