//! Background server health probing for multi-server client.
//!
//! Performs an end-to-end probe matching the client's actual transport (TCP, TLS,
//! optional WebSocket upgrade + SSH key auth) followed by a single `CODE_PING` ->
//! `CODE_PONG` round-trip so standby server RTT is measured on the exact same
//! scale as the active tunnel's keepalive RTT (even behind Cloudflare/CDNs).

use crate::auth::client_authenticate;
use crate::block::{Block, BlockType, CODE_PING, CODE_PONG};
use crate::codec::{encode_block, read_block};
use crate::configure_tunnel_socket;
use crate::mux::TunnelIo;
use crate::server_pool::ProbeResult;
use crate::tls::{build_client_connector, make_server_name};
use crate::ws::ws_client_connect;
use bytes::{Bytes, BytesMut};
use log::debug;
use ssh_key::PrivateKey;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Transport settings used by background probes so they match `establish_tunnel`.
#[derive(Clone)]
pub struct ProbeConfig {
    pub port: u16,
    pub use_tls: bool,
    pub tls_ca: Option<String>,
    pub tls_fingerprint: Option<String>,
    pub tls_insecure: bool,
    pub ws_path: Option<String>,
    pub candidate_keys: Arc<Vec<(PathBuf, PrivateKey)>>,
    pub timeout: Duration,
}

/// Send a single `CODE_PING` and wait for `CODE_PONG` to measure true end-to-end RTT.
async fn measure_ping_rtt<S: TunnelIo>(
    mut stream: S,
    ping_timeout: Duration,
) -> Result<u64, String> {
    let ping_start = Instant::now();
    let payload = [0u8; 8];
    let ping = Block::new_control_with_data(0, CODE_PING, Bytes::copy_from_slice(&payload));
    let mut buf = BytesMut::with_capacity(32);
    encode_block(&ping, &mut buf).map_err(|e| format!("encode ping failed: {}", e))?;

    timeout(ping_timeout, async {
        stream
            .write_all(&buf)
            .await
            .map_err(|e| format!("ping write failed: {}", e))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("ping flush failed: {}", e))?;

        let mut reader = BufReader::new(&mut stream);
        loop {
            match read_block(&mut reader).await {
                Ok(Some(blk)) => {
                    if let BlockType::Control { code } = blk.block_type() {
                        if code == CODE_PONG {
                            let rtt_ms = ping_start.elapsed().as_millis().max(1) as u64;
                            return Ok(rtt_ms);
                        }
                    }
                }
                Ok(None) => return Err("EOF waiting for PONG".to_string()),
                Err(e) => return Err(format!("read error waiting for PONG: {}", e)),
            }
        }
    })
    .await
    .map_err(|_| "PING/PONG timeout".to_string())?
}

/// Probe a server's health end-to-end (TCP + TLS + WS/SSH auth + PING/PONG).
pub async fn probe_server_with_config(address: &str, cfg: &ProbeConfig) -> ProbeResult {
    let (host, port) = crate::split_host_port(address, cfg.port);
    let server_addr = crate::format_host_port(&host, port);
    let total_start = Instant::now();

    let tcp_stream = match timeout(cfg.timeout, TcpStream::connect(&server_addr)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            return ProbeResult {
                address: address.to_string(),
                success: false,
                handshake_ms: 0,
                rtt_ms: 0,
                error: Some(format!("TCP connect failed: {}", e)),
            };
        }
        Err(_) => {
            return ProbeResult {
                address: address.to_string(),
                success: false,
                handshake_ms: 0,
                rtt_ms: 0,
                error: Some("TCP connect timeout".to_string()),
            };
        }
    };

    configure_tunnel_socket(&tcp_stream);

    let ping_result: Result<(u64, u64), String> = if cfg.use_tls {
        let connector = match build_client_connector(
            cfg.tls_ca.as_deref(),
            cfg.tls_fingerprint.as_deref(),
            cfg.tls_insecure,
        ) {
            Ok(c) => c,
            Err(e) => {
                return ProbeResult {
                    address: address.to_string(),
                    success: false,
                    handshake_ms: 0,
                    rtt_ms: 0,
                    error: Some(format!("TLS connector init failed: {}", e)),
                };
            }
        };

        let server_name = make_server_name(&host);
        let mut tls_stream = match timeout(cfg.timeout, connector.connect(server_name, tcp_stream)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                return ProbeResult {
                    address: address.to_string(),
                    success: false,
                    handshake_ms: 0,
                    rtt_ms: 0,
                    error: Some(format!("TLS handshake failed: {}", e)),
                };
            }
            Err(_) => {
                return ProbeResult {
                    address: address.to_string(),
                    success: false,
                    handshake_ms: 0,
                    rtt_ms: 0,
                    error: Some("TLS handshake timeout".to_string()),
                };
            }
        };

        if let Some(ref path) = cfg.ws_path {
            match timeout(
                cfg.timeout,
                ws_client_connect(tls_stream, &host, path, &cfg.candidate_keys),
            )
            .await
            {
                Ok(Ok(ws_stream)) => {
                    let handshake_ms = total_start.elapsed().as_millis() as u64;
                    measure_ping_rtt(ws_stream, cfg.timeout)
                        .await
                        .map(|rtt| (handshake_ms, rtt))
                }
                Ok(Err(e)) => Err(format!("WS upgrade failed: {}", e)),
                Err(_) => Err("WS upgrade timeout".to_string()),
            }
        } else {
            match timeout(
                cfg.timeout,
                client_authenticate(&mut tls_stream, &cfg.candidate_keys),
            )
            .await
            {
                Ok(Ok(_)) => {
                    let handshake_ms = total_start.elapsed().as_millis() as u64;
                    measure_ping_rtt(tls_stream, cfg.timeout)
                        .await
                        .map(|rtt| (handshake_ms, rtt))
                }
                Ok(Err(e)) => Err(format!("SSH auth failed: {}", e)),
                Err(_) => Err("SSH auth timeout".to_string()),
            }
        }
    } else if let Some(ref path) = cfg.ws_path {
        match timeout(
            cfg.timeout,
            ws_client_connect(tcp_stream, &host, path, &cfg.candidate_keys),
        )
        .await
        {
            Ok(Ok(ws_stream)) => {
                let handshake_ms = total_start.elapsed().as_millis() as u64;
                measure_ping_rtt(ws_stream, cfg.timeout)
                    .await
                    .map(|rtt| (handshake_ms, rtt))
            }
            Ok(Err(e)) => Err(format!("WS upgrade failed: {}", e)),
            Err(_) => Err("WS upgrade timeout".to_string()),
        }
    } else {
        let handshake_ms = total_start.elapsed().as_millis() as u64;
        measure_ping_rtt(tcp_stream, cfg.timeout)
            .await
            .map(|rtt| (handshake_ms, rtt))
    };

    match ping_result {
        Ok((handshake_ms, rtt_ms)) => {
            debug!(
                "Probe OK: {} (handshake={}ms, rtt={}ms)",
                server_addr, handshake_ms, rtt_ms
            );
            ProbeResult {
                address: address.to_string(),
                success: true,
                handshake_ms,
                rtt_ms,
                error: None,
            }
        }
        Err(e) => ProbeResult {
            address: address.to_string(),
            success: false,
            handshake_ms: 0,
            rtt_ms: 0,
            error: Some(e),
        },
    }
}

/// Legacy helper kept for compatibility: probes with TCP+TLS only.
pub async fn probe_server(
    address: &str,
    port: u16,
    use_tls: bool,
    tls_insecure: bool,
    probe_timeout: Duration,
) -> ProbeResult {
    let cfg = ProbeConfig {
        port,
        use_tls,
        tls_ca: None,
        tls_fingerprint: None,
        tls_insecure,
        ws_path: None,
        candidate_keys: Arc::new(Vec::new()),
        timeout: probe_timeout,
    };
    probe_server_with_config(address, &cfg).await
}
