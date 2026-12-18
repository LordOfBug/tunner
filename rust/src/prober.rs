//! Background server health probing for multi-server client.

use crate::configure_tunnel_socket;
use crate::server_pool::ProbeResult;
use crate::tls::build_client_connector;
use log::debug;
use std::time::Instant;
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Probe a server's health with a quick TCP+TLS handshake
pub async fn probe_server(
    address: &str,
    port: u16,
    use_tls: bool,
    tls_insecure: bool,
    probe_timeout: std::time::Duration,
) -> ProbeResult {
    let server_addr = format!("{}:{}", address, port);
    let start = Instant::now();
    
    // Try TCP connect with timeout
    let tcp_result = timeout(probe_timeout, TcpStream::connect(&server_addr)).await;
    
    let tcp_stream = match tcp_result {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            return ProbeResult {
                address: address.to_string(),
                success: false,
                handshake_ms: 0,
                error: Some(format!("TCP connect failed: {}", e)),
            };
        }
        Err(_) => {
            return ProbeResult {
                address: address.to_string(),
                success: false,
                handshake_ms: 0,
                error: Some("TCP connect timeout".to_string()),
            };
        }
    };
    
    configure_tunnel_socket(&tcp_stream);
    
    // If TLS is enabled, do TLS handshake
    if use_tls {
        let connector = match build_client_connector(None, None, tls_insecure) {
            Ok(c) => c,
            Err(e) => {
                return ProbeResult {
                    address: address.to_string(),
                    success: false,
                    handshake_ms: 0,
                    error: Some(format!("TLS connector init failed: {}", e)),
                };
            }
        };
        
        let server_name = crate::tls::make_server_name(address);
        let tls_result = timeout(probe_timeout, connector.connect(server_name, tcp_stream)).await;
        
        match tls_result {
            Ok(Ok(_)) => {
                let handshake_ms = start.elapsed().as_millis() as u64;
                debug!("Probe successful: {} ({}ms)", server_addr, handshake_ms);
                ProbeResult {
                    address: address.to_string(),
                    success: true,
                    handshake_ms,
                    error: None,
                }
            }
            Ok(Err(e)) => ProbeResult {
                address: address.to_string(),
                success: false,
                handshake_ms: 0,
                error: Some(format!("TLS handshake failed: {}", e)),
            },
            Err(_) => ProbeResult {
                address: address.to_string(),
                success: false,
                handshake_ms: 0,
                error: Some("TLS handshake timeout".to_string()),
            },
        }
    } else {
        // For non-TLS, just TCP handshake is enough
        let handshake_ms = start.elapsed().as_millis() as u64;
        debug!("Probe successful: {} ({}ms, TCP only)", server_addr, handshake_ms);
        ProbeResult {
            address: address.to_string(),
            success: true,
            handshake_ms,
            error: None,
        }
    }
}

/// Spawn background probing task for inactive servers
pub fn spawn_prober(
    addresses: Vec<String>,
    port: u16,
    use_tls: bool,
    tls_insecure: bool,
    probe_timeout: std::time::Duration,
    callback: impl Fn(ProbeResult) + Send + Sync + 'static,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            for address in &addresses {
                let result = probe_server(address, port, use_tls, tls_insecure, probe_timeout).await;
                callback(result);
            }
            
            // Wait before next probe cycle
            tokio::time::sleep(probe_timeout).await;
        }
    })
}
