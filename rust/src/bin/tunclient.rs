use clap::Parser;
use log::{debug, error, info, warn};
use rand::Rng;
use ssh_key::PrivateKey;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Notify};
use tokio::task::JoinSet;
use tunner::{
    auth::{client_authenticate, discover_default_keys, load_private_key},
    configure_tunnel_socket,
    metrics::{spawn_tsdb_reporter, Metrics, MonitoredTcpStream, TsdbConfig},
    mux::{
        run_stream, run_tunnel_with_shutdown, BlockHandler, BoxedIo, Keepalive, Session,
        STREAM_READ_BUF,
    },
    parse_rate,
    prober::{probe_server_with_config, ProbeConfig},
    server_pool::{PoolConfig, ServerPool},
    tls::{build_client_connector, make_server_name},
    ws::ws_client_connect,
    Block, NoiseSource, CODE_ECHO, CODE_NOISE, CODE_START,
};

/// Upper bound on TCP + TLS + WS/SSH handshake when establishing a tunnel.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(12);
/// Max time to drain active streams during a make-before-break rotation before graceful close.
const ROTATE_DRAIN_MAX: Duration = Duration::from_secs(180);
/// Max wait for graceful tunnel close after signaling shutdown.
const GRACEFUL_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
/// Delay before retrying a failed proactive rotation.
const ROTATE_RETRY_COOLDOWN: Duration = Duration::from_secs(30);
/// Maximum number of alternative servers attempted during one proactive rotation.
const ROTATE_MAX_ALTERNATIVES: usize = 2;

/// Tracks real user data activity (excluding background noise and keepalive pings).
struct ActivityTracker {
    metrics: Arc<Metrics>,
    last_data_bytes: AtomicU64,
    last_active_ms: AtomicU64,
}

impl ActivityTracker {
    fn new(metrics: Arc<Metrics>) -> Self {
        let now_ms = metrics.now_micros() / 1000;
        let bytes = metrics.bytes_tx_total.load(Ordering::Relaxed)
            + metrics.bytes_rx_total.load(Ordering::Relaxed);
        Self {
            metrics,
            last_data_bytes: AtomicU64::new(bytes),
            last_active_ms: AtomicU64::new(now_ms),
        }
    }

    fn now_ms(&self) -> u64 {
        self.metrics.now_micros() / 1000
    }

    fn touch(&self) {
        self.last_active_ms.store(self.now_ms(), Ordering::Relaxed);
    }

    fn idle_duration(&self) -> Duration {
        let now = self.now_ms();
        let cur = self.metrics.bytes_tx_total.load(Ordering::Relaxed)
            + self.metrics.bytes_rx_total.load(Ordering::Relaxed);
        let prev = self.last_data_bytes.load(Ordering::Relaxed);
        if cur != prev {
            self.last_data_bytes.store(cur, Ordering::Relaxed);
            self.last_active_ms.store(now, Ordering::Relaxed);
            return Duration::ZERO;
        }
        let last = self.last_active_ms.load(Ordering::Relaxed);
        Duration::from_millis(now.saturating_sub(last))
    }
}

#[derive(Parser, Debug)]
#[command(name = "tunclient", about = "Tunner client daemon")]
struct Args {
    #[arg(short = 'i', long, default_value = "127.0.0.1")]
    interface: String,

    #[arg(short = 'l', long, default_value_t = 8080)]
    listen: u16,

    #[arg(help = "Remote tunnel server address (or use --servers for multiple)")]
    server: Option<String>,

    #[arg(
        short = 's',
        long = "servers",
        help = "Multiple server addresses (comma-separated or repeated flag)"
    )]
    servers: Vec<String>,

    #[arg(short = 'r', long = "remote-port", default_value_t = 8080)]
    remote_port: u16,

    #[arg(short = 'n', long = "min-rate", default_value = "0")]
    min_rate: String,

    #[arg(long = "noise-file")]
    noise_file: Option<String>,

    #[arg(short = 'e', long, default_value_t = false)]
    echo: bool,

    #[arg(long, default_value_t = false, help = "Enable TLS 1.3 transport")]
    tls: bool,

    #[arg(
        short = 'k',
        long = "key",
        help = "Path(s) to SSH private key(s) for client auth (auto-discovers ~/.ssh/id_* if omitted)"
    )]
    key: Vec<String>,

    #[arg(
        long = "passphrase",
        help = "Passphrase for encrypted SSH private key (or set TUNNER_KEY_PASSPHRASE)"
    )]
    passphrase: Option<String>,

    #[arg(
        long = "tls-ca",
        help = "Path to CA/server PEM certificate to verify server"
    )]
    tls_ca: Option<String>,

    #[arg(
        long = "tls-fingerprint",
        help = "Expected SHA-256 hex fingerprint of server TLS certificate"
    )]
    tls_fingerprint: Option<String>,

    #[arg(
        long = "tls-insecure",
        default_value_t = false,
        help = "Skip TLS server certificate verification"
    )]
    tls_insecure: bool,

    #[arg(
        long = "ws-path",
        help = "Connect over WebSocket on this HTTP path (e.g. /ws) for CDN/Cloudflare compatibility"
    )]
    ws_path: Option<String>,

    #[arg(
        long = "keepalive",
        default_value_t = 20,
        help = "Keepalive ping interval in seconds (0 to disable)"
    )]
    keepalive: u64,

    #[arg(
        long = "no-reconnect",
        default_value_t = false,
        help = "Exit instead of auto-reconnecting when tunnel drops"
    )]
    no_reconnect: bool,

    #[arg(
        long = "tsdb-url",
        help = "Optional TSDB base or push URL (e.g. https://tsdb.zoomphant.com)"
    )]
    tsdb_url: Option<String>,

    #[arg(
        long = "tsdb-token",
        help = "Optional TSDB bearer token (or set TUNNER_TSDB_TOKEN / ~/.tunner/tsdb.conf)"
    )]
    tsdb_token: Option<String>,

    #[arg(
        long = "tsdb-interval",
        help = "TSDB push interval in seconds (default: 15)"
    )]
    tsdb_interval: Option<u64>,

    // Multi-server pool configuration
    #[arg(
        long = "probe-interval",
        default_value_t = 0,
        help = "Background probe interval in seconds for fallback server (0 = zero background probing)"
    )]
    probe_interval: u64,

    #[arg(
        long = "rotate-min",
        default_value_t = 300,
        help = "Min tunnel lifetime in seconds before idle short-connection rotation (0 to disable)"
    )]
    rotate_min: u64,

    #[arg(
        long = "rotate-max",
        default_value_t = 900,
        help = "Max soft tunnel lifetime in seconds for randomized rotation window"
    )]
    rotate_max: u64,

    #[arg(
        long = "idle-grace",
        default_value_t = 12,
        help = "Seconds without real Data traffic before considered idle (for rotation and pausing noise)"
    )]
    idle_grace: u64,

    #[arg(
        long = "hibernate-idle",
        default_value_t = 300,
        help = "Seconds of continuous idle before closing tunnel until next local connection (0 to disable)"
    )]
    hibernate_idle: u64,

    #[arg(
        long = "switch-threshold",
        default_value_t = 20,
        help = "Min improvement percentage to trigger server switch"
    )]
    switch_threshold: u32,

    #[arg(
        long = "switch-hysteresis",
        default_value_t = 15,
        help = "Bonus percentage for current server during post-switch cooldown to prevent flapping"
    )]
    switch_hysteresis: u32,

    #[arg(
        long = "rtt-history-size",
        default_value_t = 10,
        help = "Number of RTT samples to track per server"
    )]
    rtt_history_size: usize,

    #[arg(
        long = "disable-auto-switch",
        default_value_t = false,
        help = "Disable automatic server switching"
    )]
    disable_auto_switch: bool,
}

static CONN_COUNTER: AtomicU32 = AtomicU32::new(1);

struct ClientHandler;
impl BlockHandler for ClientHandler {}

async fn establish_tunnel(
    args: &Args,
    server_addr: &str,
    use_tls: bool,
    candidate_keys: &[(PathBuf, PrivateKey)],
    metrics: &Arc<Metrics>,
) -> Result<BoxedIo, Box<dyn std::error::Error + Send + Sync>> {
    tokio::time::timeout(
        CONNECT_TIMEOUT,
        establish_tunnel_inner(args, server_addr, use_tls, candidate_keys, metrics),
    )
    .await
    .map_err(|_| -> Box<dyn std::error::Error + Send + Sync> {
        format!(
            "Timed out connecting to {}:{} after {}s",
            server_addr,
            args.remote_port,
            CONNECT_TIMEOUT.as_secs()
        )
        .into()
    })?
}

async fn establish_tunnel_inner(
    args: &Args,
    server_addr: &str,
    use_tls: bool,
    candidate_keys: &[(PathBuf, PrivateKey)],
    metrics: &Arc<Metrics>,
) -> Result<BoxedIo, Box<dyn std::error::Error + Send + Sync>> {
    let (host, port) = tunner::split_host_port(server_addr, args.remote_port);
    let full_addr = tunner::format_host_port(&host, port);
    let tcp_stream = TcpStream::connect(&full_addr).await?;
    configure_tunnel_socket(&tcp_stream);
    let tcp_stream = MonitoredTcpStream::new(tcp_stream, Arc::clone(metrics));
    debug!("Connected TCP to tunnel server at {}", full_addr);

    if use_tls {
        let connector = build_client_connector(
            args.tls_ca.as_deref(),
            args.tls_fingerprint.as_deref(),
            args.tls_insecure,
        )
        .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.to_string().into() })?;
        let server_name = make_server_name(&host);
        let mut tls_stream = connector.connect(server_name, tcp_stream).await?;
        debug!("TLS 1.3 handshake completed with {}", full_addr);

        if let Some(ref path) = args.ws_path {
            let ws_stream =
                ws_client_connect(tls_stream, &host, path, candidate_keys).await?;
            Ok(Box::new(ws_stream))
        } else {
            match client_authenticate(&mut tls_stream, candidate_keys).await {
                Ok(Some(matched)) => {
                    debug!(
                        "SSH key authentication succeeded using {}",
                        matched.display()
                    );
                }
                Ok(None) => {
                    debug!("Server does not require SSH key authentication.");
                }
                Err(e) => {
                    return Err(format!("SSH key authentication failed: {}", e).into());
                }
            }
            Ok(Box::new(tls_stream))
        }
    } else if let Some(ref path) = args.ws_path {
        let ws_stream = ws_client_connect(tcp_stream, &host, path, candidate_keys).await?;
        Ok(Box::new(ws_stream))
    } else {
        Ok(Box::new(tcp_stream))
    }
}

/// Probe a list of server addresses concurrently and return all results.
async fn probe_servers_parallel(
    addresses: Vec<String>,
    probe_cfg: ProbeConfig,
) -> Vec<tunner::server_pool::ProbeResult> {
    let mut set = JoinSet::new();
    for addr in addresses {
        let cfg = probe_cfg.clone();
        set.spawn(async move { probe_server_with_config(&addr, &cfg).await });
    }
    let mut results = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(r) = res {
            results.push(r);
        }
    }
    results
}

fn spawn_noise_task(
    min_rate: u64,
    echo: bool,
    noise_source: Arc<NoiseSource>,
    session: Session,
    real_bytes: Arc<AtomicU64>,
    activity: Arc<ActivityTracker>,
    idle_pause: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let base_tick_ms: u64 = if min_rate < 1000 { 500 } else { 100 };
        let target_bytes = ((min_rate * base_tick_ms) / 1000).max(1);
        let code = if echo { CODE_ECHO } else { CODE_NOISE };

        debug!(
            "Noise generator active: target ~{} bytes every ~{} ms (with jitter, idle pause={}s)",
            target_bytes,
            base_tick_ms,
            idle_pause.as_secs()
        );

        loop {
            let jittered_ms = {
                let mut rng = rand::thread_rng();
                let low = (base_tick_ms * 3) / 4;
                let high = (base_tick_ms * 5) / 4;
                rng.gen_range(low..=high.max(low + 1))
            };

            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(jittered_ms)) => {}
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }

            if *shutdown_rx.borrow() {
                break;
            }

            if !idle_pause.is_zero()
                && session.active_streams() == 0
                && activity.idle_duration() >= idle_pause
            {
                real_bytes.swap(0, Ordering::Relaxed);
                continue;
            }

            let real_sent = real_bytes.swap(0, Ordering::Relaxed);
            if real_sent >= target_bytes || session.data.capacity() < 32 {
                continue;
            }

            let mut deficit = (target_bytes - real_sent) as usize;
            while deficit > 0 {
                let max_chunk = deficit.min(STREAM_READ_BUF);
                let chunk_size = if max_chunk > 512 {
                    rand::thread_rng().gen_range(512..=max_chunk)
                } else {
                    max_chunk
                };
                let dummy_bytes = noise_source.get_bytes(chunk_size);
                let noise_block = Block::new_control_with_data(0, code, dummy_bytes);
                if session.data.try_send(noise_block).is_err() {
                    break;
                }
                deficit -= chunk_size;
            }
        }
    });
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let args = Arc::new(Args::parse());
    let min_rate = parse_rate(&args.min_rate);

    let server_addresses: Vec<String> = if !args.servers.is_empty() {
        args.servers
            .iter()
            .flat_map(|s| s.split(',').map(|addr| addr.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect()
    } else if let Some(ref server) = args.server {
        vec![server.clone()]
    } else {
        return Err("No server address provided. Use positional arg or --servers flag".into());
    };

    if server_addresses.is_empty() {
        return Err("No valid server addresses provided".into());
    }

    let use_multi_server = server_addresses.len() > 1;

    let use_tls = args.tls
        || (!args.key.is_empty() && args.ws_path.is_none())
        || args.tls_ca.is_some()
        || args.tls_fingerprint.is_some()
        || args.tls_insecure;

    let want_keys = use_tls || args.ws_path.is_some() || !args.key.is_empty();
    let candidate_keys: Arc<Vec<(PathBuf, PrivateKey)>> = Arc::new(if !args.key.is_empty() {
        let mut keys = Vec::new();
        for path in &args.key {
            let k = load_private_key(Path::new(path), args.passphrase.as_deref())?;
            debug!("Loaded SSH private key from {}", path);
            keys.push((PathBuf::from(path), k));
        }
        keys
    } else if want_keys {
        let keys = discover_default_keys(args.passphrase.as_deref());
        if !keys.is_empty() {
            debug!(
                "Auto-discovered {} SSH private key(s) from ~/.ssh/",
                keys.len()
            );
        }
        keys
    } else {
        Vec::new()
    });

    info!("Starting Tunner Client on {}:{}", args.interface, args.listen);

    if use_multi_server {
        info!(
            "Multi-server pool: {} candidates (auto-switch: {}, probe: {}s, rotate: {}-{}s, hibernate: {}s)",
            server_addresses.len(),
            !args.disable_auto_switch,
            args.probe_interval,
            args.rotate_min,
            args.rotate_max.max(args.rotate_min),
            args.hibernate_idle
        );
        for (idx, addr) in server_addresses.iter().enumerate() {
            let (h, p) = tunner::split_host_port(addr, args.remote_port);
            debug!("  [{}] {}", idx + 1, tunner::format_host_port(&h, p));
        }
    } else {
        let (h, p) = tunner::split_host_port(&server_addresses[0], args.remote_port);
        info!(
            "Single-server: {} (rotate: {}-{}s, hibernate: {}s)",
            tunner::format_host_port(&h, p),
            args.rotate_min,
            args.rotate_max.max(args.rotate_min),
            args.hibernate_idle
        );
    }

    debug!(
        "Transport: TLS={}, WS={:?}, keys={}, rate={}B/s, keepalive={}s",
        use_tls,
        args.ws_path,
        candidate_keys.len(),
        min_rate,
        args.keepalive
    );

    let metrics = Metrics::new();
    let transport_mode: &'static str = match (use_tls, args.ws_path.is_some()) {
        (true, true) => "ws-tls",
        (true, false) => "tls",
        (false, true) => "ws",
        (false, false) => "tcp",
    };

    let probe_cfg = ProbeConfig {
        port: args.remote_port,
        use_tls,
        tls_ca: args.tls_ca.clone(),
        tls_fingerprint: args.tls_fingerprint.clone(),
        tls_insecure: args.tls_insecure,
        ws_path: args.ws_path.clone(),
        candidate_keys: Arc::clone(&candidate_keys),
        timeout: Duration::from_secs(5),
    };

    let pool_config = PoolConfig {
        rtt_history_size: args.rtt_history_size,
        switch_threshold_pct: args.switch_threshold,
        hysteresis_bonus_pct: args.switch_hysteresis,
        probe_interval: Duration::from_secs(args.probe_interval),
        probe_timeout: Duration::from_secs(5),
        auto_switch_enabled: use_multi_server && !args.disable_auto_switch,
    };
    let server_pool = Arc::new(Mutex::new(ServerPool::new(
        server_addresses.clone(),
        pool_config,
    )));

    // 1. Pick a random initial (major, fallback) pair.
    // With default probe_interval=0 (zero background probing), we do NOT touch any other server.
    let startup_candidates: Vec<String> = server_pool.lock().unwrap().pick_initial_or_wake_order();

    if use_multi_server && args.probe_interval > 0 {
        if let Some(fb) = server_pool.lock().unwrap().fallback_server().map(str::to_string) {
            info!("Probing selected fallback server {}...", fb);
            let results = probe_servers_parallel(vec![fb], probe_cfg.clone()).await;
            let mut p = server_pool.lock().unwrap();
            for res in &results {
                p.record_probe(res);
                if res.success {
                    info!(
                        "  probe OK: {} (rtt={}ms, handshake={}ms)",
                        res.address, res.rtt_ms, res.handshake_ms
                    );
                } else {
                    warn!(
                        "  probe FAIL: {} ({})",
                        res.address,
                        res.error.as_deref().unwrap_or("unknown error")
                    );
                }
            }
            metrics.update_server_pool_stats(p.get_stats());
        }
    }

    // Establish initial tunnel (sequentially trying the chosen pair / remaining candidates on failure)
    let mut initial_conn: Option<(BoxedIo, String, u64)> = None;
    let mut last_err: Option<String> = None;
    for candidate in &startup_candidates {
        let hs_start = Instant::now();
        match establish_tunnel(&args, candidate, use_tls, &candidate_keys, &metrics).await {
            Ok(stream) => {
                let handshake_ms = hs_start.elapsed().as_millis() as u64;
                initial_conn = Some((stream, candidate.clone(), handshake_ms));
                break;
            }
            Err(e) => {
                warn!("Initial connect to {} failed: {}", candidate, e);
                server_pool.lock().unwrap().record_failure(candidate);
                last_err = Some(e.to_string());
            }
        }
    }

    let (initial_stream, initial_server, handshake_ms) = initial_conn.ok_or_else(|| {
        last_err.unwrap_or_else(|| "Failed to connect to any tunnel server".to_string())
    })?;

    metrics
        .handshake_last_ms
        .store(handshake_ms, Ordering::Relaxed);
    let (init_host, init_port) = tunner::split_host_port(&initial_server, args.remote_port);
    let init_endpoint = tunner::format_host_port(&init_host, init_port);
    metrics.log_event(
        "info",
        format!("connected to {} ({})", init_endpoint, transport_mode),
    );
    let initial_fallback = {
        let mut p = server_pool.lock().unwrap();
        p.record_connect(&initial_server, handshake_ms);
        p.set_current(&initial_server);
        if use_multi_server {
            metrics.update_server_pool_stats(p.get_stats());
        }
        p.fallback_server().map(str::to_string)
    };
    if let Some(ref fb) = initial_fallback {
        info!(
            "Connected to {} ({}ms; fallback: {})",
            init_endpoint, handshake_ms, fb
        );
    } else {
        info!("Connected to {} ({}ms)", init_endpoint, handshake_ms);
    }

    let noise_source = if min_rate > 0 {
        Some(Arc::new(NoiseSource::new(args.noise_file.as_deref())))
    } else {
        None
    };

    let activity = Arc::new(ActivityTracker::new(Arc::clone(&metrics)));
    let (initial_session, initial_io) = Session::new_with_metrics(Arc::clone(&metrics));
    let (session_tx, session_rx) = watch::channel::<Option<Session>>(Some(initial_session.clone()));
    let wake_notify = Arc::new(Notify::new());
    let current_server: Arc<Mutex<String>> = Arc::new(Mutex::new(initial_server.clone()));
    let (fatal_tx, mut fatal_rx) = watch::channel(false);
    let eval_notify = Arc::new(Notify::new());

    // 2. Bind local listener once
    let local_addr = format!("{}:{}", args.interface, args.listen);
    let listener = TcpListener::bind(&local_addr).await?;
    info!("✓ Tunnel ready, listening on {}", local_addr);

    if let Some(tsdb_cfg) = TsdbConfig::resolve(
        args.tsdb_url.as_deref(),
        args.tsdb_token.as_deref(),
        args.tsdb_interval,
    ) {
        let route_label = match args.ws_path.as_deref() {
            Some(p) => format!("{}{}", init_host, tunner::ws::normalize_ws_path(p)),
            None => init_endpoint.clone(),
        };
        spawn_tsdb_reporter(
            tsdb_cfg,
            Arc::clone(&metrics),
            "client",
            transport_mode,
            Some(route_label),
            fatal_rx.clone(),
        );
    }

    // 3. Optional background prober: only active when --probe-interval > 0 (probes fallback only)
    if use_multi_server && args.probe_interval > 0 {
        let pool_clone = Arc::clone(&server_pool);
        let metrics_clone = Arc::clone(&metrics);
        let probe_interval_secs = args.probe_interval.max(10);
        let probe_cfg_bg = probe_cfg.clone();
        let notify_bg = Arc::clone(&eval_notify);

        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(probe_interval_secs));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await;

            loop {
                interval.tick().await;

                let addresses_to_probe = pool_clone.lock().unwrap().servers_needing_probe();
                if addresses_to_probe.is_empty() {
                    continue;
                }

                let results =
                    probe_servers_parallel(addresses_to_probe, probe_cfg_bg.clone()).await;

                {
                    let mut p = pool_clone.lock().unwrap();
                    for res in &results {
                        p.record_probe(res);
                    }
                    metrics_clone.update_server_pool_stats(p.get_stats());
                }

                notify_bg.notify_one();
            }
        });
    }

    // 4. Active-tunnel RTT, hang/stall, and stream-outcome monitor (hibernation-safe)
    if use_multi_server {
        let pool_clone = Arc::clone(&server_pool);
        let metrics_clone = Arc::clone(&metrics);
        let current_server_clone = Arc::clone(&current_server);
        let session_rx_mon = session_rx.clone();
        let notify_rtt = Arc::clone(&eval_notify);
        let keepalive_secs = args.keepalive;
        // Matches mux.rs `rtt_every = min(keepalive, 15s)` with +50% + 8s headroom for jitter
        let rtt_every_secs = if keepalive_secs > 0 {
            keepalive_secs.min(15).max(1)
        } else {
            0
        };
        let pong_timeout = Duration::from_secs((rtt_every_secs * 3 / 2) + 8);

        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(2));
            let mut last_rtt_count = metrics_clone.rtt_count.load(Ordering::Relaxed);
            let mut last_graceful = metrics_clone.conn_graceful_total.load(Ordering::Relaxed);
            let mut last_bad = metrics_clone.conn_timeout_total.load(Ordering::Relaxed)
                + metrics_clone
                    .conn_remote_abort_total
                    .load(Ordering::Relaxed);
            let mut observed_server = current_server_clone.lock().unwrap().clone();
            let mut last_pong_at = Instant::now();

            loop {
                interval.tick().await;

                let has_active_tunnel = session_rx_mon
                    .borrow()
                    .as_ref()
                    .map(|s| !s.is_closed())
                    .unwrap_or(false);
                if !has_active_tunnel {
                    last_pong_at = Instant::now();
                    continue;
                }

                let server = current_server_clone.lock().unwrap().clone();
                if server != observed_server {
                    observed_server = server.clone();
                    last_pong_at = Instant::now();
                }

                let mut changed = false;

                // Track active RTT pongs
                let rtt_count = metrics_clone.rtt_count.load(Ordering::Relaxed);
                if rtt_count > last_rtt_count {
                    let rtt_us = metrics_clone.rtt_last_us.load(Ordering::Relaxed);
                    let rtt_ms = (rtt_us / 1000).max(1);
                    pool_clone.lock().unwrap().record_rtt(&server, rtt_ms);
                    last_rtt_count = rtt_count;
                    last_pong_at = Instant::now();
                    changed = true;
                } else if rtt_every_secs > 0 && last_pong_at.elapsed() >= pong_timeout {
                    // Expected keepalive pong did not arrive -> active tunnel may be hung
                    pool_clone.lock().unwrap().record_missed_pong(&server);
                    last_pong_at = Instant::now();
                    changed = true;
                    notify_rtt.notify_one();
                }

                // Track inner stream health (graceful vs timeout/remote-abort)
                let graceful = metrics_clone.conn_graceful_total.load(Ordering::Relaxed);
                let bad = metrics_clone.conn_timeout_total.load(Ordering::Relaxed)
                    + metrics_clone
                        .conn_remote_abort_total
                        .load(Ordering::Relaxed);
                if graceful > last_graceful || bad > last_bad {
                    let ok_delta = (graceful - last_graceful).min(20);
                    let bad_delta = (bad - last_bad).min(20);
                    {
                        let mut p = pool_clone.lock().unwrap();
                        for _ in 0..ok_delta {
                            p.record_stream_outcome(&server, true);
                        }
                        for _ in 0..bad_delta {
                            p.record_stream_outcome(&server, false);
                        }
                    }
                    last_graceful = graceful;
                    last_bad = bad;
                    changed = true;
                    if bad_delta > 0 {
                        notify_rtt.notify_one();
                    }
                }

                if changed {
                    let stats = pool_clone.lock().unwrap().get_stats();
                    metrics_clone.update_server_pool_stats(stats);
                }
            }
        });
    }

    // 5. Tunnel supervisor: manages active pair, idle rotation, hibernation, and failover
    let sup_args = Arc::clone(&args);
    let sup_keys = Arc::clone(&candidate_keys);
    let sup_session_tx = session_tx.clone();
    let sup_metrics = Arc::clone(&metrics);
    let sup_pool = Arc::clone(&server_pool);
    let sup_current_server = Arc::clone(&current_server);
    let sup_notify = Arc::clone(&eval_notify);
    let sup_wake = Arc::clone(&wake_notify);
    let sup_activity = Arc::clone(&activity);
    let keepalive = Keepalive::from_secs(args.keepalive);

    tokio::spawn(async move {
        let mut current_stream = Some((initial_stream, initial_session, initial_io, initial_server));
        let mut backoff_secs = 1u64;
        let mut hibernating = false;
        let mut wake_mode = false;

        loop {
            if hibernating {
                sup_session_tx.send_replace(None);
                sup_wake.notified().await;
                hibernating = false;
                wake_mode = true;
                sup_activity.touch();
                info!("Waking tunnel from hibernation due to incoming local connection");
            }

            let (stream, session, io, server_addr) = match current_stream.take() {
                Some(initial) => {
                    backoff_secs = 1;
                    initial
                }
                None => {
                    let candidates: Vec<String> = {
                        let mut p = sup_pool.lock().unwrap();
                        let list = if wake_mode {
                            wake_mode = false;
                            p.pick_initial_or_wake_order()
                        } else {
                            p.pick_failover_order()
                        };
                        if list.is_empty() {
                            p.ranked_servers()
                        } else {
                            list
                        }
                    };

                    let mut reconnected = None;
                    for target_server in &candidates {
                        let hs_t0 = Instant::now();
                        match establish_tunnel(
                            &sup_args,
                            target_server,
                            use_tls,
                            &sup_keys,
                            &sup_metrics,
                        )
                        .await
                        {
                            Ok(s) => {
                                let hs_ms = hs_t0.elapsed().as_millis() as u64;
                                let (th, tp) =
                                    tunner::split_host_port(target_server, sup_args.remote_port);
                                let endpoint = tunner::format_host_port(&th, tp);
                                sup_metrics
                                    .handshake_last_ms
                                    .store(hs_ms, Ordering::Relaxed);
                                sup_metrics
                                    .tunnel_reconnects_total
                                    .fetch_add(1, Ordering::Relaxed);
                                sup_metrics
                                    .log_event("info", format!("connected to {}", endpoint));

                                let fallback = {
                                    let mut p = sup_pool.lock().unwrap();
                                    p.record_connect(target_server, hs_ms);
                                    p.set_current(target_server);
                                    if use_multi_server {
                                        sup_metrics.update_server_pool_stats(p.get_stats());
                                    }
                                    p.fallback_server().map(str::to_string)
                                };
                                *sup_current_server.lock().unwrap() = target_server.clone();

                                if let Some(fb) = fallback {
                                    info!(
                                        "Connected tunnel to {} ({}ms; fallback: {})",
                                        endpoint, hs_ms, fb
                                    );
                                } else {
                                    info!("Connected tunnel to {} ({}ms)", endpoint, hs_ms);
                                }

                                backoff_secs = 1;
                                let (sess, sess_io) =
                                    Session::new_with_metrics(Arc::clone(&sup_metrics));
                                sup_session_tx.send_replace(Some(sess.clone()));
                                reconnected = Some((s, sess, sess_io, target_server.clone()));
                                break;
                            }
                            Err(e) => {
                                {
                                    let mut p = sup_pool.lock().unwrap();
                                    p.record_failure(target_server);
                                    if use_multi_server {
                                        sup_metrics.update_server_pool_stats(p.get_stats());
                                    }
                                }
                                warn!("Connect failed to {} ({})", target_server, e);
                                sup_metrics.log_event(
                                    "warn",
                                    format!("connect failed ({}): {}", target_server, e),
                                );
                            }
                        }
                    }

                    match reconnected {
                        Some(conn) => conn,
                        None => {
                            let jitter_ms = rand::thread_rng().gen_range(0..500);
                            warn!(
                                "All attempted tunnel servers failed; retrying in ~{}s...",
                                backoff_secs
                            );
                            tokio::time::sleep(
                                Duration::from_secs(backoff_secs)
                                    + Duration::from_millis(jitter_ms),
                            )
                            .await;
                            backoff_secs = (backoff_secs * 2).min(30);
                            continue;
                        }
                    }
                }
            };

            let (noise_stop_tx, noise_stop_rx) = watch::channel(false);
            let real_bytes = Arc::new(AtomicU64::new(0));
            if let Some(ref ns) = noise_source {
                spawn_noise_task(
                    min_rate,
                    sup_args.echo,
                    Arc::clone(ns),
                    session.clone(),
                    Arc::clone(&real_bytes),
                    Arc::clone(&sup_activity),
                    Duration::from_secs(sup_args.idle_grace),
                    noise_stop_rx,
                );
            }

            let rotate_enabled = sup_args.rotate_min > 0;
            let (soft_ttl, hard_ttl) = if rotate_enabled {
                let mut rng = rand::thread_rng();
                let rot_min = sup_args.rotate_min;
                let rot_max = sup_args.rotate_max.max(rot_min);
                let soft = rng.gen_range(rot_min..=rot_max);
                let hard_span = (rot_max - rot_min).max(rot_min).max(1);
                let hard = rng.gen_range(rot_max..=rot_max.saturating_add(hard_span));
                (Duration::from_secs(soft), Duration::from_secs(hard))
            } else {
                (Duration::MAX, Duration::MAX)
            };
            let tunnel_started = Instant::now();
            let mut rotate_retry_after: Option<Instant> = None;

            if rotate_enabled {
                debug!(
                    "Tunnel {} lifecycle: soft_ttl={}s, hard_ttl={}s, idle_grace={}s, hibernate={}s",
                    server_addr,
                    soft_ttl.as_secs(),
                    hard_ttl.as_secs(),
                    sup_args.idle_grace,
                    sup_args.hibernate_idle
                );
            }

            let (tunnel_shutdown_tx, tunnel_shutdown_rx) = watch::channel(false);
            let session_for_drain = session.clone();
            let mut tunnel_handle = Some(tokio::spawn(run_tunnel_with_shutdown(
                stream,
                session,
                io,
                ClientHandler,
                keepalive,
                Some(real_bytes),
                Some(tunnel_shutdown_rx),
            )));

            let mut lifecycle_tick = tokio::time::interval(Duration::from_secs(1));
            lifecycle_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            lifecycle_tick.tick().await; // Skip immediate tick

            let mut switched = false;
            let mut entered_hibernation = false;
            let mut disconnect_reason = String::new();

            'active: loop {
                tokio::select! {
                    res = tunnel_handle.as_mut().expect("active tunnel handle") => {
                        disconnect_reason = match res {
                            Ok(r) => r,
                            Err(e) => format!("tunnel task panicked/cancelled: {}", e),
                        };
                        break 'active;
                    }
                    _ = lifecycle_tick.tick() => {}
                    _ = sup_notify.notified(), if use_multi_server => {}
                }

                // 1. Deep-idle hibernation check
                if sup_args.hibernate_idle > 0 {
                    let idle = sup_activity.idle_duration();
                    let active_cnt = session_for_drain.active_streams();
                    let hib_dur = Duration::from_secs(sup_args.hibernate_idle);
                    if (active_cnt == 0 && idle >= hib_dur)
                        || (active_cnt > 0 && idle >= hib_dur.saturating_mul(2))
                    {
                        sup_session_tx.send_replace(None);
                        let _ = noise_stop_tx.send(true);
                        let _ = tunnel_shutdown_tx.send(true);
                        if let Some(mut handle) = tunnel_handle.take() {
                            let abort_handle = handle.abort_handle();
                            if tokio::time::timeout(Duration::from_secs(1), &mut handle)
                                .await
                                .is_err()
                            {
                                abort_handle.abort();
                            }
                        }
                        info!(
                            "Tunnel idle for {}s; hibernating until next local connection (closed {})",
                            idle.as_secs(),
                            server_addr
                        );
                        sup_metrics.log_event(
                            "info",
                            format!(
                                "hibernating after {}s idle (closed {})",
                                idle.as_secs(),
                                server_addr
                            ),
                        );
                        hibernating = true;
                        entered_hibernation = true;
                        break 'active;
                    }
                }

                // 2. Evaluate health/stall switch OR opportunistic/hard short-connection rotation
                let switch_decision = if use_multi_server {
                    sup_pool.lock().unwrap().should_switch()
                } else {
                    None
                };

                let (targets, urgent, is_rotation, reason) = if let Some(decision) = switch_decision
                {
                    (
                        vec![decision.new_server],
                        decision.urgent,
                        false,
                        decision.reason,
                    )
                } else if rotate_enabled
                    && rotate_retry_after
                        .map(|t| Instant::now() >= t)
                        .unwrap_or(true)
                {
                    let age = tunnel_started.elapsed();
                    let idle = sup_activity.idle_duration();
                    let had_traffic = session_for_drain.data_bytes() > 0;
                    let idle_ready = idle >= Duration::from_secs(sup_args.idle_grace);
                    if (age >= soft_ttl && had_traffic && idle_ready) || age >= hard_ttl {
                        let why = if age >= hard_ttl {
                            format!(
                                "hard rotation TTL reached (age={}s >= {}s)",
                                age.as_secs(),
                                hard_ttl.as_secs()
                            )
                        } else {
                            format!(
                                "idle rotation (age={}s >= {}s, idle={}s)",
                                age.as_secs(),
                                soft_ttl.as_secs(),
                                idle.as_secs()
                            )
                        };
                        let cands = sup_pool
                            .lock()
                            .unwrap()
                            .pick_rotation_candidates(ROTATE_MAX_ALTERNATIVES);
                        (cands, false, true, why)
                    } else {
                        continue;
                    }
                } else {
                    continue;
                };

                if targets.is_empty() {
                    continue;
                }

                if is_rotation {
                    info!("Rotating tunnel from {}: {}", server_addr, reason);
                } else {
                    info!("Switching server from {}: {}", server_addr, reason);
                }

                for target in targets {
                    let switch_start = Instant::now();
                    match establish_tunnel(
                        &sup_args,
                        &target,
                        use_tls,
                        &sup_keys,
                        &sup_metrics,
                    )
                    .await
                    {
                        Ok(new_stream) => {
                            let switch_ms = switch_start.elapsed().as_millis() as u64;
                            let (new_sess, new_io) =
                                Session::new_with_metrics(Arc::clone(&sup_metrics));

                            // Atomically route all new local connections to the new session
                            sup_session_tx.send_replace(Some(new_sess.clone()));
                            *sup_current_server.lock().unwrap() = target.clone();
                            sup_metrics
                                .handshake_last_ms
                                .store(switch_ms, Ordering::Relaxed);

                            let new_fallback = {
                                let mut p = sup_pool.lock().unwrap();
                                p.record_connect(&target, switch_ms);
                                if is_rotation {
                                    p.activate_rotated(&target);
                                } else {
                                    p.set_current(&target);
                                }
                                if use_multi_server {
                                    sup_metrics.update_server_pool_stats(p.get_stats());
                                }
                                p.fallback_server().map(str::to_string)
                            };

                            if let Some(ref fb) = new_fallback {
                                info!(
                                    "✓ {} to {} complete in {}ms (fallback: {}); closing old tunnel ({})",
                                    if is_rotation { "Rotation" } else { "Switch" },
                                    target,
                                    switch_ms,
                                    fb,
                                    server_addr
                                );
                            } else {
                                info!(
                                    "✓ {} to {} complete in {}ms; closing old tunnel ({})",
                                    if is_rotation { "Rotation" } else { "Switch" },
                                    target,
                                    switch_ms,
                                    server_addr
                                );
                            }
                            sup_metrics.log_event(
                                "info",
                                format!(
                                    "{} {} -> {} ({}ms)",
                                    if is_rotation { "rotated" } else { "switched" },
                                    server_addr,
                                    target,
                                    switch_ms
                                ),
                            );

                            // Stop noise on old tunnel and gracefully drain/close it in the background
                            let _ = noise_stop_tx.send(true);
                            let drain_idle_limit = Duration::from_secs(sup_args.idle_grace.max(15));
                            let drain_session = session_for_drain.clone();
                            let drain_shutdown_tx = tunnel_shutdown_tx.clone();
                            let old_handle = tunnel_handle.take();
                            tokio::spawn(async move {
                                if !urgent && drain_session.active_streams() > 0 {
                                    let drain_start = Instant::now();
                                    let mut last_bytes = drain_session.data_bytes();
                                    let mut last_progress = Instant::now();
                                    while drain_session.active_streams() > 0
                                        && drain_start.elapsed() < ROTATE_DRAIN_MAX
                                        && last_progress.elapsed() < drain_idle_limit
                                    {
                                        tokio::time::sleep(Duration::from_millis(250)).await;
                                        let cur = drain_session.data_bytes();
                                        if cur != last_bytes {
                                            last_bytes = cur;
                                            last_progress = Instant::now();
                                        }
                                    }
                                }
                                let _ = drain_shutdown_tx.send(true);
                                if let Some(mut handle) = old_handle {
                                    let abort_handle = handle.abort_handle();
                                    if tokio::time::timeout(GRACEFUL_CLOSE_TIMEOUT, &mut handle)
                                        .await
                                        .is_err()
                                    {
                                        abort_handle.abort();
                                    }
                                }
                            });

                            current_stream = Some((new_stream, new_sess, new_io, target));
                            switched = true;
                            break 'active;
                        }
                        Err(e) => {
                            warn!(
                                "{} to {} failed: {}",
                                if is_rotation { "Rotation" } else { "Switch" },
                                target,
                                e
                            );
                            let mut p = sup_pool.lock().unwrap();
                            p.record_failure(&target);
                            if use_multi_server {
                                sup_metrics.update_server_pool_stats(p.get_stats());
                            }
                        }
                    }
                }

                if is_rotation {
                    rotate_retry_after = Some(Instant::now() + ROTATE_RETRY_COOLDOWN);
                }
            }

            if switched || entered_hibernation {
                continue;
            }

            let _ = noise_stop_tx.send(true);
            sup_session_tx.send_replace(None);

            {
                let mut p = sup_pool.lock().unwrap();
                p.record_disconnect(&server_addr);
                if use_multi_server {
                    sup_metrics.update_server_pool_stats(p.get_stats());
                }
            }

            sup_metrics.log_event(
                "warn",
                format!("tunnel disconnected ({}): {}", server_addr, disconnect_reason),
            );

            if sup_args.no_reconnect {
                error!(
                    "Tunnel disconnected from {} ({}); shutting down.",
                    server_addr, disconnect_reason
                );
                let _ = fatal_tx.send(true);
                return;
            }

            warn!(
                "Tunnel disconnected from {} ({}); reconnecting...",
                server_addr, disconnect_reason
            );
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });

    // 6. Accept local connections; wake hibernating tunnel on demand and wait seamlessly
    loop {
        let (socket, peer_addr) = tokio::select! {
            res = listener.accept() => {
                match res {
                    Ok(conn) => conn,
                    Err(e) => {
                        error!("Failed to accept local connection: {}", e);
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                }
            }
            _ = fatal_rx.changed() => {
                if *fatal_rx.borrow() {
                    return Err("Tunnel connection closed".into());
                }
                continue;
            }
        };

        let _ = socket.set_nodelay(true);
        activity.touch();
        wake_notify.notify_one();

        let mut sess_rx = session_rx.clone();
        let wake = Arc::clone(&wake_notify);
        let act = Arc::clone(&activity);
        let mut conn_fatal_rx = fatal_rx.clone();

        tokio::spawn(async move {
            let initial = sess_rx.borrow().clone().filter(|s| !s.is_closed());
            let session = match initial {
                Some(s) => s,
                None => {
                    let deadline = Instant::now() + CONNECT_TIMEOUT * 2;
                    loop {
                        let current = sess_rx
                            .borrow_and_update()
                            .clone()
                            .filter(|s| !s.is_closed());
                        if let Some(s) = current {
                            break s;
                        }
                        let is_fatal = *conn_fatal_rx.borrow();
                        if is_fatal {
                            return;
                        }
                        wake.notify_one();
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            warn!(
                                "Rejecting connection from {}: timed out waiting for tunnel",
                                peer_addr
                            );
                            return;
                        }
                        tokio::select! {
                            res = tokio::time::timeout(remaining, sess_rx.changed()) => {
                                if !matches!(res, Ok(Ok(()))) {
                                    warn!(
                                        "Rejecting connection from {}: tunnel unavailable",
                                        peer_addr
                                    );
                                    return;
                                }
                            }
                            _ = conn_fatal_rx.changed() => {
                                let is_fatal = *conn_fatal_rx.borrow();
                                if is_fatal {
                                    return;
                                }
                            }
                        }
                    }
                }
            };

            act.touch();
            let conn_id = CONN_COUNTER.fetch_add(1, Ordering::Relaxed);
            debug!("Accepted connection {:08x} from {}", conn_id, peer_addr);

            let rx = session.register(conn_id);
            if session
                .data
                .send(Block::new_control(conn_id, CODE_START))
                .await
                .is_err()
            {
                session.unregister(conn_id);
                return;
            }
            run_stream(conn_id, socket, rx, session).await;
        });
    }
}
