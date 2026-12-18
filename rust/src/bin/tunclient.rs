use clap::Parser;
use log::{error, info, warn};
use rand::Rng;
use ssh_key::PrivateKey;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tunner::{
    auth::{client_authenticate, discover_default_keys, load_private_key},
    configure_tunnel_socket,
    metrics::{spawn_tsdb_reporter, Metrics, MonitoredTcpStream, TsdbConfig},
    mux::{run_stream, run_tunnel, BlockHandler, BoxedIo, Keepalive, Session, STREAM_READ_BUF},
    parse_rate,
    prober::probe_server,
    server_pool::{PoolConfig, ServerPool},
    tls::{build_client_connector, make_server_name},
    ws::ws_client_connect,
    Block, NoiseSource, CODE_ECHO, CODE_NOISE, CODE_START,
};

#[derive(Parser, Debug)]
#[command(name = "tunclient", about = "Tunner client daemon")]
struct Args {
    #[arg(short = 'i', long, default_value = "127.0.0.1")]
    interface: String,

    #[arg(short = 'l', long, default_value_t = 8080)]
    listen: u16,

    #[arg(help = "Remote tunnel server address (or use --servers for multiple)")]
    server: Option<String>,
    
    #[arg(short = 's', long = "servers", help = "Multiple server addresses (comma-separated or repeated flag)")]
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

    #[arg(short = 'k', long = "key", help = "Path(s) to SSH private key(s) for client auth (auto-discovers ~/.ssh/id_* if omitted)")]
    key: Vec<String>,

    #[arg(long = "passphrase", help = "Passphrase for encrypted SSH private key (or set TUNNER_KEY_PASSPHRASE)")]
    passphrase: Option<String>,

    #[arg(long = "tls-ca", help = "Path to CA/server PEM certificate to verify server")]
    tls_ca: Option<String>,

    #[arg(long = "tls-fingerprint", help = "Expected SHA-256 hex fingerprint of server TLS certificate")]
    tls_fingerprint: Option<String>,

    #[arg(long = "tls-insecure", default_value_t = false, help = "Skip TLS server certificate verification")]
    tls_insecure: bool,

    #[arg(long = "ws-path", help = "Connect over WebSocket on this HTTP path (e.g. /ws) for CDN/Cloudflare compatibility")]
    ws_path: Option<String>,

    #[arg(long = "keepalive", default_value_t = 20, help = "Keepalive ping interval in seconds (0 to disable)")]
    keepalive: u64,

    #[arg(long = "no-reconnect", default_value_t = false, help = "Exit instead of auto-reconnecting when tunnel drops")]
    no_reconnect: bool,

    #[arg(long = "tsdb-url", help = "Optional TSDB base or push URL (e.g. https://tsdb.zoomphant.com)")]
    tsdb_url: Option<String>,

    #[arg(long = "tsdb-token", help = "Optional TSDB bearer token (or set TUNNER_TSDB_TOKEN / ~/.tunner/tsdb.conf)")]
    tsdb_token: Option<String>,

    #[arg(long = "tsdb-interval", help = "TSDB push interval in seconds (default: 15)")]
    tsdb_interval: Option<u64>,
    
    // Multi-server pool configuration
    #[arg(long = "probe-interval", default_value_t = 60, help = "Background probe interval in seconds for inactive servers")]
    probe_interval: u64,
    
    #[arg(long = "switch-threshold", default_value_t = 20, help = "Min improvement percentage to trigger server switch")]
    switch_threshold: u32,
    
    #[arg(long = "switch-hysteresis", default_value_t = 15, help = "Bonus percentage for current server to prevent flapping")]
    switch_hysteresis: u32,
    
    #[arg(long = "rtt-history-size", default_value_t = 10, help = "Number of RTT samples to track per server")]
    rtt_history_size: usize,
    
    #[arg(long = "disable-auto-switch", default_value_t = false, help = "Disable automatic server switching")]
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
    let full_addr = format!("{}:{}", server_addr, args.remote_port);
    let tcp_stream = TcpStream::connect(&full_addr).await?;
    configure_tunnel_socket(&tcp_stream);
    let tcp_stream = MonitoredTcpStream::new(tcp_stream, Arc::clone(metrics));
    info!("Connected TCP to tunnel server at {}", full_addr);

    if use_tls {
        let connector = build_client_connector(
            args.tls_ca.as_deref(),
            args.tls_fingerprint.as_deref(),
            args.tls_insecure,
        )
        .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.to_string().into() })?;
        let server_name = make_server_name(server_addr);
        let mut tls_stream = connector.connect(server_name, tcp_stream).await?;
        info!("TLS 1.3 handshake completed with {}", full_addr);

        if let Some(ref path) = args.ws_path {
            let ws_stream =
                ws_client_connect(tls_stream, server_addr, path, candidate_keys).await?;
            Ok(Box::new(ws_stream))
        } else {
            match client_authenticate(&mut tls_stream, candidate_keys).await {
                Ok(Some(matched)) => {
                    info!(
                        "SSH key authentication succeeded using {}",
                        matched.display()
                    );
                }
                Ok(None) => {
                    info!("Server does not require SSH key authentication.");
                }
                Err(e) => {
                    return Err(format!("SSH key authentication failed: {}", e).into());
                }
            }
            Ok(Box::new(tls_stream))
        }
    } else if let Some(ref path) = args.ws_path {
        let ws_stream = ws_client_connect(tcp_stream, server_addr, path, candidate_keys).await?;
        Ok(Box::new(ws_stream))
    } else {
        Ok(Box::new(tcp_stream))
    }
}

fn spawn_noise_task(
    min_rate: u64,
    echo: bool,
    noise_source: Arc<NoiseSource>,
    session: Session,
    real_bytes: Arc<AtomicU64>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let base_tick_ms: u64 = if min_rate < 1000 { 500 } else { 100 };
        let target_bytes = ((min_rate * base_tick_ms) / 1000).max(1);
        let code = if echo { CODE_ECHO } else { CODE_NOISE };

        info!(
            "Noise generator active: target ~{} bytes every ~{} ms (with jitter)",
            target_bytes, base_tick_ms
        );

        loop {
            // Apply ±25% random timing jitter to avoid a fixed metronome signature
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

            let real_sent = real_bytes.swap(0, Ordering::Relaxed);
            // Skip noise injection if real traffic already met the rate or the data queue is busy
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

    // Parse server addresses (backward compatible)
    let server_addresses: Vec<String> = if !args.servers.is_empty() {
        // Use --servers flag (can be comma-separated or repeated)
        args.servers
            .iter()
            .flat_map(|s| s.split(',').map(|addr| addr.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect()
    } else if let Some(ref server) = args.server {
        // Use positional server argument (backward compatibility)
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
            info!("Loaded SSH private key from {}", path);
            keys.push((PathBuf::from(path), k));
        }
        keys
    } else if want_keys {
        let keys = discover_default_keys(args.passphrase.as_deref());
        if !keys.is_empty() {
            info!(
                "Auto-discovered {} SSH private key(s) from ~/.ssh/",
                keys.len()
            );
        }
        keys
    } else {
        Vec::new()
    });

    info!("Starting Tunner Client...");
    info!("Local listen address: {}:{}", args.interface, args.listen);
    
    if use_multi_server {
        info!(
            "Multi-server mode: {} candidates, auto-switch={}",
            server_addresses.len(),
            !args.disable_auto_switch
        );
        for (idx, addr) in server_addresses.iter().enumerate() {
            info!("  [{}] {}:{}", idx + 1, addr, args.remote_port);
        }
    } else {
        info!(
            "Single-server mode: {}:{}",
            server_addresses[0], args.remote_port
        );
    }
    
    info!(
        "Transport: TLS={}, WS={:?}, candidate-keys={}",
        use_tls,
        args.ws_path,
        candidate_keys.len()
    );
    info!(
        "Min rate floor: {} bytes/s, echo requested: {}, keepalive: {}s",
        min_rate, args.echo, args.keepalive
    );

    let metrics = Metrics::new();
    let transport_mode: &'static str = match (use_tls, args.ws_path.is_some()) {
        (true, true) => "ws-tls",
        (true, false) => "tls",
        (false, true) => "ws",
        (false, false) => "tcp",
    };

    // Create server pool if multi-server mode
    let server_pool: Option<Arc<Mutex<ServerPool>>> = if use_multi_server {
        let pool_config = PoolConfig {
            rtt_history_size: args.rtt_history_size,
            switch_threshold_pct: args.switch_threshold,
            hysteresis_bonus_pct: args.switch_hysteresis,
            probe_interval: Duration::from_secs(args.probe_interval),
            probe_timeout: Duration::from_secs(5),
            auto_switch_enabled: !args.disable_auto_switch,
        };
        let pool = ServerPool::new(server_addresses.clone(), pool_config);
        info!(
            "Server pool configured: probe_interval={}s, switch_threshold={}%, hysteresis={}%",
            args.probe_interval, args.switch_threshold, args.switch_hysteresis
        );
        Some(Arc::new(Mutex::new(pool)))
    } else {
        None
    };

    // 1. Establish initial tunnel connection before binding local port
    let initial_server = if let Some(ref pool) = server_pool {
        let best = pool.lock().unwrap().get_best_server()
            .map(|s| s.address.clone())
            .unwrap_or_else(|| server_addresses[0].clone());
        best
    } else {
        server_addresses[0].clone()
    };

    let hs_start = Instant::now();
    let initial_stream = establish_tunnel(&args, &initial_server, use_tls, &candidate_keys, &metrics)
        .await
        .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() })?;
    let handshake_ms = hs_start.elapsed().as_millis() as u64;
    
    metrics
        .handshake_last_ms
        .store(handshake_ms, Ordering::Relaxed);
    metrics.log_event(
        "info",
        format!("connected to {}:{} ({})", initial_server, args.remote_port, transport_mode),
    );

    // Record initial connection in pool
    if let Some(ref pool) = server_pool {
        let mut p = pool.lock().unwrap();
        p.record_connect(&initial_server, handshake_ms);
        p.set_current(&initial_server);
    }

    let noise_source = if min_rate > 0 {
        Some(Arc::new(NoiseSource::new(args.noise_file.as_deref())))
    } else {
        None
    };

    let (initial_session, initial_io) = Session::new_with_metrics(Arc::clone(&metrics));
    let active_session: Arc<Mutex<Option<Session>>> =
        Arc::new(Mutex::new(Some(initial_session.clone())));
    let current_server: Arc<Mutex<String>> = Arc::new(Mutex::new(initial_server.clone()));
    let (fatal_tx, mut fatal_rx) = watch::channel(false);

    // 2. Bind local listener once
    let local_addr = format!("{}:{}", args.interface, args.listen);
    let listener = TcpListener::bind(&local_addr).await?;
    info!("Tunnel client listening on {}", local_addr);

    if let Some(tsdb_cfg) = TsdbConfig::resolve(
        args.tsdb_url.as_deref(),
        args.tsdb_token.as_deref(),
        args.tsdb_interval,
    ) {
        let route_label = match args.ws_path.as_deref() {
            Some(p) => format!("{}{}", initial_server, tunner::ws::normalize_ws_path(p)),
            None => format!("{}:{}", initial_server, args.remote_port),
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

    // 3. Spawn background prober for multi-server mode
    if let Some(ref pool) = server_pool {
        let pool_clone = Arc::clone(pool);
        let metrics_clone = Arc::clone(&metrics);
        let args_clone = Arc::clone(&args);
        
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(args_clone.probe_interval));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await; // Skip first immediate tick
            
            loop {
                interval.tick().await;
                
                let addresses_to_probe = pool_clone.lock().unwrap().servers_needing_probe();
                
                for address in addresses_to_probe {
                    let result = probe_server(
                        &address,
                        args_clone.remote_port,
                        use_tls,
                        args_clone.tls_insecure,
                        Duration::from_secs(5),
                    ).await;
                    
                    pool_clone.lock().unwrap().record_probe(&result);
                }
                
                // Update TSDB with pool stats
                let stats = pool_clone.lock().unwrap().get_stats();
                metrics_clone.update_server_pool_stats(stats);
            }
        });
    }

    // 4. Spawn RTT collector for active tunnel (feeds server pool)
    if let Some(ref pool) = server_pool {
        let pool_clone = Arc::clone(pool);
        let metrics_clone = Arc::clone(&metrics);
        let current_server_clone = Arc::clone(&current_server);
        
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            let mut last_rtt_count = 0u64;
            
            loop {
                interval.tick().await;
                
                let rtt_count = metrics_clone.rtt_count.load(Ordering::Relaxed);
                if rtt_count > last_rtt_count {
                    let rtt_us = metrics_clone.rtt_last_us.load(Ordering::Relaxed);
                    let rtt_ms = (rtt_us / 1000) as u64;
                    let server = current_server_clone.lock().unwrap().clone();
                    pool_clone.lock().unwrap().record_rtt(&server, rtt_ms);
                    last_rtt_count = rtt_count;
                }
            }
        });
    }

    // 5. Spawn tunnel supervisor with optional server switching
    let sup_args = Arc::clone(&args);
    let sup_keys = Arc::clone(&candidate_keys);
    let sup_session = Arc::clone(&active_session);
    let sup_metrics = Arc::clone(&metrics);
    let sup_pool = server_pool.clone();
    let sup_current_server = Arc::clone(&current_server);
    let keepalive = Keepalive::from_secs(args.keepalive);

    tokio::spawn(async move {
        let mut current_stream = Some((initial_stream, initial_session, initial_io, initial_server));
        let mut backoff_secs = 1u64;

        loop {
            let (stream, session, io, server_addr) = match current_stream.take() {
                Some(initial) => {
                    backoff_secs = 1;
                    initial
                }
                None => {
                    // Select best server for reconnection
                    let target_server = if let Some(ref pool) = sup_pool {
                        pool.lock().unwrap()
                            .get_best_server()
                            .map(|s| s.address.clone())
                            .unwrap_or_else(|| server_addresses[0].clone())
                    } else {
                        server_addresses[0].clone()
                    };

                    let hs_t0 = Instant::now();
                    match establish_tunnel(&sup_args, &target_server, use_tls, &sup_keys, &sup_metrics).await {
                        Ok(s) => {
                            let hs_ms = hs_t0.elapsed().as_millis() as u64;
                            info!("Reconnected tunnel to {}:{} ({}ms)", target_server, sup_args.remote_port, hs_ms);
                            
                            sup_metrics
                                .handshake_last_ms
                                .store(hs_ms, Ordering::Relaxed);
                            sup_metrics
                                .tunnel_reconnects_total
                                .fetch_add(1, Ordering::Relaxed);
                            sup_metrics.log_event(
                                "info",
                                format!("reconnected to {}:{}", target_server, sup_args.remote_port),
                            );
                            
                            if let Some(ref pool) = sup_pool {
                                let mut p = pool.lock().unwrap();
                                p.record_connect(&target_server, hs_ms);
                                p.set_current(&target_server);
                            }
                            *sup_current_server.lock().unwrap() = target_server.clone();
                            
                            backoff_secs = 1;
                            let (sess, sess_io) = Session::new_with_metrics(Arc::clone(&sup_metrics));
                            *sup_session.lock().unwrap() = Some(sess.clone());
                            (s, sess, sess_io, target_server)
                        }
                        Err(e) => {
                            if let Some(ref pool) = sup_pool {
                                pool.lock().unwrap().record_failure(&target_server);
                            }
                            
                            let jitter_ms = rand::thread_rng().gen_range(0..500);
                            warn!("Reconnect failed to {} ({}); retrying in ~{}s...", target_server, e, backoff_secs);
                            sup_metrics.log_event("warn", format!("reconnect failed: {}", e));
                            tokio::time::sleep(
                                Duration::from_secs(backoff_secs) + Duration::from_millis(jitter_ms),
                            ).await;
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
                    noise_stop_rx,
                );
            }

            // Spawn switch evaluator if multi-server
            let switch_handle = if let Some(ref pool) = sup_pool {
                let pool_clone = Arc::clone(pool);
                let session_arc = Arc::clone(&sup_session);
                let metrics_clone = Arc::clone(&sup_metrics);
                let args_clone = Arc::clone(&sup_args);
                let keys_clone = Arc::clone(&sup_keys);
                let current_srv = Arc::clone(&sup_current_server);
                
                Some(tokio::spawn(async move {
                    let mut interval = tokio::time::interval(Duration::from_secs(30));
                    interval.tick().await; // Skip first tick
                    
                    loop {
                        interval.tick().await;
                        
                        // Check if we should switch (release lock immediately)
                        let decision = {
                            let mut pool = pool_clone.lock().unwrap();
                            pool.should_switch()
                        };
                        
                        if let Some(decision) = decision {
                            let current = pool_clone.lock().unwrap().current_server().map(|s| s.to_string());
                            
                            info!("🔄 Switching server: {}", decision.reason);
                            info!(
                                "   Current: {} (score: {:.3}) → New: {} (score: {:.3})",
                                current.as_deref().unwrap_or("unknown"),
                                decision.current_score,
                                decision.new_server,
                                decision.new_score
                            );
                            
                            // Establish new tunnel
                            let switch_start = Instant::now();
                            match establish_tunnel(&args_clone, &decision.new_server, use_tls, &keys_clone, &metrics_clone).await {
                                Ok(new_stream) => {
                                    let switch_ms = switch_start.elapsed().as_millis();
                                    let (new_sess, new_io) = Session::new_with_metrics(Arc::clone(&metrics_clone));
                                    
                                    // Atomic session swap
                                    {
                                        let mut guard = session_arc.lock().unwrap();
                                        guard.replace(new_sess.clone());
                                    }
                                    
                                    *current_srv.lock().unwrap() = decision.new_server.clone();
                                    pool_clone.lock().unwrap().set_current(&decision.new_server);
                                    
                                    info!("✓ Switch complete in {}ms, new session active", switch_ms);
                                    metrics_clone.log_event("info", format!("switched to {}", decision.new_server));
                                    
                                    // Start the new tunnel in the background
                                    let args_for_tunnel = Arc::clone(&args_clone);
                                    tokio::spawn(async move {
                                        let _ = run_tunnel(
                                            new_stream,
                                            new_sess,
                                            new_io,
                                            ClientHandler,
                                            Keepalive::from_secs(args_for_tunnel.keepalive),
                                            None, // No noise for switched tunnels
                                        ).await;
                                    });
                                }
                                Err(e) => {
                                    warn!("Switch to {} failed: {}", decision.new_server, e);
                                    pool_clone.lock().unwrap().record_failure(&decision.new_server);
                                }
                            }
                        }
                    }
                }))
            } else {
                None
            };

            let reason = run_tunnel(
                stream,
                session,
                io,
                ClientHandler,
                keepalive,
                Some(real_bytes),
            )
            .await;

            if let Some(handle) = switch_handle {
                handle.abort();
            }
            let _ = noise_stop_tx.send(true);
            *sup_session.lock().unwrap() = None;
            
            // Record disconnect in pool
            if let Some(ref pool) = sup_pool {
                pool.lock().unwrap().record_disconnect(&server_addr);
            }
            
            sup_metrics.log_event("warn", format!("tunnel disconnected: {}", reason));

            if sup_args.no_reconnect {
                error!("Tunnel disconnected ({}); shutting down.", reason);
                let _ = fatal_tx.send(true);
                return;
            }

            warn!("Tunnel disconnected ({}); reconnecting...", reason);
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });

    // 6. Accept local connections and multiplex onto the current active session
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
        let maybe_session = active_session.lock().unwrap().clone();
        let Some(session) = maybe_session.filter(|s| !s.is_closed()) else {
            warn!(
                "Rejecting connection from {} while tunnel is reconnecting",
                peer_addr
            );
            continue;
        };

        let conn_id = CONN_COUNTER.fetch_add(1, Ordering::Relaxed);
        info!("Accepted connection {:08x} from {}", conn_id, peer_addr);

        let rx = session.register(conn_id);
        tokio::spawn(async move {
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
