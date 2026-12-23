pub mod auth;
pub mod block;
pub mod codec;
pub mod metrics;
pub mod mux;
pub mod noise;
pub mod prober;
pub mod server_pool;
pub mod tls;
pub mod ws;

pub use auth::*;
pub use block::*;
pub use codec::*;
pub use metrics::*;
pub use mux::*;
pub use noise::*;
pub use prober::*;
pub use server_pool::*;
pub use tls::*;
pub use ws::*;

/// Split an address string into `(host, port)`, falling back to `default_port`.
///
/// Supports bare hostnames/IPs, `host:port`, `[ipv6]:port`, `[ipv6]`, and unbracketed IPv6.
pub fn split_host_port(addr: &str, default_port: u16) -> (String, u16) {
    let trimmed = addr.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = &rest[..end];
            let port = rest[end + 1..]
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(default_port);
            return (host.to_string(), port);
        }
        return (trimmed.to_string(), default_port);
    }

    if trimmed.matches(':').count() > 1 {
        return (trimmed.to_string(), default_port);
    }

    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if !host.is_empty() {
            if let Ok(port) = port_str.parse::<u16>() {
                return (host.to_string(), port);
            }
        }
    }

    (trimmed.to_string(), default_port)
}

/// Format `(host, port)` for `TcpStream::connect`, bracketing IPv6 literals.
pub fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{}]:{}", host, port)
    } else {
        format!("{}:{}", host, port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_split_host_port() {
        assert_eq!(
            split_host_port("example.com", 443),
            ("example.com".to_string(), 443)
        );
        assert_eq!(
            split_host_port("example.com:8443", 443),
            ("example.com".to_string(), 8443)
        );
        assert_eq!(
            split_host_port("127.0.0.1:18900", 443),
            ("127.0.0.1".to_string(), 18900)
        );
        assert_eq!(
            split_host_port("[::1]:8443", 443),
            ("::1".to_string(), 8443)
        );
        assert_eq!(split_host_port("[::1]", 443), ("::1".to_string(), 443));
        assert_eq!(split_host_port("::1", 443), ("::1".to_string(), 443));
    }
}
