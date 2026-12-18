//! Multi-server pool with health tracking and intelligent selection.
//!
//! Monitors latency, jitter, stability of multiple tunnel servers and automatically
//! selects the best candidate. Telemetry is exported to TSDB for historical analysis.

use log::{debug, info, warn};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Configuration for server pool behavior
#[derive(Debug, Clone)]
pub struct PoolConfig {
    /// How many RTT samples to track per server (rolling window)
    pub rtt_history_size: usize,
    
    /// Minimum improvement percentage to trigger a switch (e.g., 20 = 20%)
    pub switch_threshold_pct: u32,
    
    /// Hysteresis bonus percentage for current server (e.g., 15 = 15%)
    pub hysteresis_bonus_pct: u32,
    
    /// Interval between background probes of inactive servers
    pub probe_interval: Duration,
    
    /// Timeout for health check probes
    pub probe_timeout: Duration,
    
    /// Whether automatic switching is enabled
    pub auto_switch_enabled: bool,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            rtt_history_size: 10,
            switch_threshold_pct: 20,
            hysteresis_bonus_pct: 15,
            probe_interval: Duration::from_secs(60),
            probe_timeout: Duration::from_secs(5),
            auto_switch_enabled: true,
        }
    }
}

/// Health metrics for a single server
#[derive(Debug, Clone)]
pub struct ServerHealth {
    /// Server address (domain or IP)
    pub address: String,
    
    /// Rolling window of recent RTT samples (milliseconds)
    rtt_history: VecDeque<u64>,
    
    /// Total connection attempts
    connect_attempts: u32,
    
    /// Failed connection attempts
    connect_failures: u32,
    
    /// Last successful connection timestamp
    last_connect_time: Option<Instant>,
    
    /// Most recent handshake duration
    last_handshake_ms: u64,
    
    /// Total number of disconnects
    total_disconnects: u32,
    
    /// Cumulative uptime in seconds
    uptime_seconds: u64,
    
    /// Last disconnect timestamp
    last_disconnect_time: Option<Instant>,
    
    /// When this server was last probed
    last_probe_time: Option<Instant>,
    
    /// Computed average RTT
    avg_rtt_ms: f64,
    
    /// RTT standard deviation (jitter)
    rtt_jitter: f64,
    
    /// Composite health score (0.0-1.0, higher is better)
    health_score: f64,
}

impl ServerHealth {
    pub fn new(address: String, history_size: usize) -> Self {
        Self {
            address,
            rtt_history: VecDeque::with_capacity(history_size),
            connect_attempts: 0,
            connect_failures: 0,
            last_connect_time: None,
            last_handshake_ms: 0,
            total_disconnects: 0,
            uptime_seconds: 0,
            last_disconnect_time: None,
            last_probe_time: None,
            avg_rtt_ms: 0.0,
            rtt_jitter: 0.0,
            health_score: 0.0,
        }
    }
    
    /// Add a new RTT sample and recompute statistics
    pub fn record_rtt(&mut self, rtt_ms: u64, max_history: usize) {
        self.rtt_history.push_back(rtt_ms);
        if self.rtt_history.len() > max_history {
            self.rtt_history.pop_front();
        }
        self.recompute_stats();
    }
    
    /// Record a successful connection
    pub fn record_connect(&mut self, handshake_ms: u64) {
        self.connect_attempts += 1;
        self.last_connect_time = Some(Instant::now());
        self.last_handshake_ms = handshake_ms;
        
        // Initialize RTT with handshake estimate if no samples yet
        if self.rtt_history.is_empty() {
            self.avg_rtt_ms = (handshake_ms / 2) as f64;
        }
        
        self.recompute_stats();
    }
    
    /// Record a failed connection attempt
    pub fn record_failure(&mut self) {
        self.connect_attempts += 1;
        self.connect_failures += 1;
        self.recompute_stats();
    }
    
    /// Record a disconnect event
    pub fn record_disconnect(&mut self, uptime: Duration) {
        self.total_disconnects += 1;
        self.uptime_seconds += uptime.as_secs();
        self.last_disconnect_time = Some(Instant::now());
        self.recompute_stats();
    }
    
    /// Update probe timestamp
    pub fn record_probe(&mut self) {
        self.last_probe_time = Some(Instant::now());
    }
    
    /// Recompute derived statistics
    fn recompute_stats(&mut self) {
        // Compute average RTT
        if !self.rtt_history.is_empty() {
            let sum: u64 = self.rtt_history.iter().sum();
            self.avg_rtt_ms = sum as f64 / self.rtt_history.len() as f64;
            
            // Compute standard deviation (jitter)
            let variance: f64 = self.rtt_history
                .iter()
                .map(|&rtt| {
                    let diff = rtt as f64 - self.avg_rtt_ms;
                    diff * diff
                })
                .sum::<f64>() / self.rtt_history.len() as f64;
            self.rtt_jitter = variance.sqrt();
        }
        
        // Compute composite health score
        self.health_score = self.calculate_score();
    }
    
    /// Calculate composite health score (0.0-1.0, higher is better)
    fn calculate_score(&self) -> f64 {
        // If no data yet, return neutral score
        if self.connect_attempts == 0 {
            return 0.5;
        }
        
        // RTT score: lower is better (normalize to 0-1 range)
        let rtt_score = if self.avg_rtt_ms > 0.0 {
            1.0 / (1.0 + self.avg_rtt_ms / 100.0)
        } else {
            0.5
        };
        
        // Jitter penalty: lower jitter is better
        let jitter_score = if self.rtt_jitter > 0.0 {
            1.0 / (1.0 + self.rtt_jitter / 50.0)
        } else {
            1.0
        };
        
        // Connection success rate
        let connect_rate = if self.connect_attempts > 0 {
            1.0 - (self.connect_failures as f64 / self.connect_attempts as f64)
        } else {
            0.5
        };
        
        // Stability score based on uptime vs disconnect frequency
        let stability = if self.total_disconnects > 0 {
            self.uptime_seconds as f64 / 
                (self.uptime_seconds + self.total_disconnects as u64 * 300).max(1) as f64
        } else {
            1.0
        };
        
        // Recent failure penalty: exponential decay
        let recency_penalty = if let Some(last_fail) = self.last_disconnect_time {
            let secs_ago = last_fail.elapsed().as_secs();
            if secs_ago < 30 {
                0.5 // Heavy penalty for recent failures
            } else if secs_ago < 300 {
                // Gradual recovery over 5 minutes
                0.5 + (secs_ago - 30) as f64 / 270.0 * 0.5
            } else {
                1.0
            }
        } else {
            1.0
        };
        
        // Weighted composite score
        let raw_score = rtt_score * 0.4 + jitter_score * 0.2 + connect_rate * 0.2 + stability * 0.2;
        raw_score * recency_penalty
    }
    
    /// Get current health score
    pub fn score(&self) -> f64 {
        self.health_score
    }
    
    /// Check if this server is due for a probe
    pub fn needs_probe(&self, interval: Duration) -> bool {
        match self.last_probe_time {
            Some(last) => last.elapsed() >= interval,
            None => true,
        }
    }
}

/// Result of a server health probe
#[derive(Debug, Clone)]
pub struct ProbeResult {
    pub address: String,
    pub success: bool,
    pub handshake_ms: u64,
    pub error: Option<String>,
}

/// Decision about whether to switch servers
#[derive(Debug, Clone)]
pub struct SwitchDecision {
    pub should_switch: bool,
    pub new_server: String,
    pub current_score: f64,
    pub new_score: f64,
    pub reason: String,
}

/// Pool of tunnel servers with health tracking
pub struct ServerPool {
    servers: Vec<ServerHealth>,
    current_index: Option<usize>,
    config: PoolConfig,
    
    // Timestamp when current server became active
    current_server_start: Option<Instant>,
}

impl ServerPool {
    /// Create a new server pool
    pub fn new(addresses: Vec<String>, config: PoolConfig) -> Self {
        let servers = addresses
            .into_iter()
            .map(|addr| ServerHealth::new(addr, config.rtt_history_size))
            .collect();
        
        Self {
            servers,
            current_index: None,
            config,
            current_server_start: None,
        }
    }
    
    /// Get the number of servers in the pool
    pub fn len(&self) -> usize {
        self.servers.len()
    }
    
    /// Check if pool is empty
    pub fn is_empty(&self) -> bool {
        self.servers.is_empty()
    }
    
    /// Get all server addresses
    pub fn addresses(&self) -> Vec<String> {
        self.servers.iter().map(|s| s.address.clone()).collect()
    }
    
    /// Get current active server address
    pub fn current_server(&self) -> Option<&str> {
        self.current_index.map(|idx| self.servers[idx].address.as_str())
    }
    
    /// Get the best server for initial connection (highest score or first if no data)
    pub fn get_best_server(&self) -> Option<&ServerHealth> {
        if self.servers.is_empty() {
            return None;
        }
        
        // Find server with highest score
        let best = self.servers
            .iter()
            .enumerate()
            .max_by(|(_, a), (_, b)| {
                a.score().partial_cmp(&b.score()).unwrap_or(std::cmp::Ordering::Equal)
            })
            .map(|(_, server)| server);
        
        best
    }
    
    /// Set the current active server
    pub fn set_current(&mut self, address: &str) -> bool {
        if let Some(idx) = self.servers.iter().position(|s| s.address == address) {
            self.current_index = Some(idx);
            self.current_server_start = Some(Instant::now());
            info!("Active server set to: {} (score: {:.3})", address, self.servers[idx].score());
            return true;
        }
        false
    }
    
    /// Record RTT sample for a server
    pub fn record_rtt(&mut self, address: &str, rtt_ms: u64) {
        if let Some(server) = self.servers.iter_mut().find(|s| s.address == address) {
            server.record_rtt(rtt_ms, self.config.rtt_history_size);
            debug!(
                "RTT sample: {} = {}ms (avg: {:.1}ms, jitter: {:.1}ms, score: {:.3})",
                address, rtt_ms, server.avg_rtt_ms, server.rtt_jitter, server.score()
            );
        }
    }
    
    /// Record successful connection
    pub fn record_connect(&mut self, address: &str, handshake_ms: u64) {
        if let Some(server) = self.servers.iter_mut().find(|s| s.address == address) {
            server.record_connect(handshake_ms);
            info!(
                "Connection successful: {} (handshake: {}ms, score: {:.3})",
                address, handshake_ms, server.score()
            );
        }
    }
    
    /// Record connection failure
    pub fn record_failure(&mut self, address: &str) {
        if let Some(server) = self.servers.iter_mut().find(|s| s.address == address) {
            server.record_failure();
            warn!("Connection failed: {} (score: {:.3})", address, server.score());
        }
    }
    
    /// Record disconnect event
    pub fn record_disconnect(&mut self, address: &str) {
        if let Some(server) = self.servers.iter_mut().find(|s| s.address == address) {
            let uptime = self.current_server_start
                .map(|start| start.elapsed())
                .unwrap_or(Duration::ZERO);
            server.record_disconnect(uptime);
            info!(
                "Disconnected from {} (uptime: {}s, score: {:.3})",
                address, uptime.as_secs(), server.score()
            );
        }
    }
    
    /// Record probe result
    pub fn record_probe(&mut self, result: &ProbeResult) {
        if let Some(server) = self.servers.iter_mut().find(|s| s.address == result.address) {
            server.record_probe();
            if result.success {
                // Estimate RTT from handshake time
                let estimated_rtt = result.handshake_ms / 2;
                server.record_rtt(estimated_rtt, self.config.rtt_history_size);
                debug!(
                    "Probe successful: {} (handshake: {}ms, estimated RTT: {}ms)",
                    result.address, result.handshake_ms, estimated_rtt
                );
            } else {
                server.record_failure();
                debug!("Probe failed: {} - {:?}", result.address, result.error);
            }
        }
    }
    
    /// Evaluate if we should switch to a different server
    pub fn should_switch(&mut self) -> Option<SwitchDecision> {
        if !self.config.auto_switch_enabled {
            return None;
        }
        
        let current_idx = self.current_index?;
        let current = &self.servers[current_idx];
        
        // Apply hysteresis bonus to current server
        let hysteresis_multiplier = 1.0 + (self.config.hysteresis_bonus_pct as f64 / 100.0);
        let current_score = current.score() * hysteresis_multiplier;
        
        // Find best alternative
        let best_alternative = self.servers
            .iter()
            .enumerate()
            .filter(|(idx, _)| *idx != current_idx)
            .max_by(|(_, a), (_, b)| {
                a.score().partial_cmp(&b.score()).unwrap_or(std::cmp::Ordering::Equal)
            });
        
        if let Some((_best_idx, best)) = best_alternative {
            let best_score = best.score();
            
            // Check if improvement meets threshold
            let improvement = (best_score - current_score) / current_score;
            let threshold = self.config.switch_threshold_pct as f64 / 100.0;
            
            if improvement > threshold {
                return Some(SwitchDecision {
                    should_switch: true,
                    new_server: best.address.clone(),
                    current_score,
                    new_score: best_score,
                    reason: format!(
                        "Better candidate found: score {:.3} vs current {:.3} ({:.1}% improvement)",
                        best_score, current_score, improvement * 100.0
                    ),
                });
            }
        }
        
        None
    }
    
    /// Get servers that need probing
    pub fn servers_needing_probe(&self) -> Vec<String> {
        self.servers
            .iter()
            .enumerate()
            .filter(|(idx, server)| {
                // Don't probe the currently active server
                self.current_index != Some(*idx) && server.needs_probe(self.config.probe_interval)
            })
            .map(|(_, server)| server.address.clone())
            .collect()
    }
    
    /// Get pool statistics for telemetry
    pub fn get_stats(&self) -> PoolStats {
        PoolStats {
            servers: self.servers.iter().map(|s| ServerStats {
                address: s.address.clone(),
                is_active: self.current_index.map(|idx| self.servers[idx].address == s.address).unwrap_or(false),
                avg_rtt_ms: s.avg_rtt_ms,
                rtt_jitter: s.rtt_jitter,
                health_score: s.health_score,
                connect_attempts: s.connect_attempts,
                connect_failures: s.connect_failures,
                total_disconnects: s.total_disconnects,
                uptime_seconds: s.uptime_seconds,
            }).collect(),
        }
    }
}

/// Statistics for telemetry export
#[derive(Debug, Clone)]
pub struct PoolStats {
    pub servers: Vec<ServerStats>,
}

#[derive(Debug, Clone)]
pub struct ServerStats {
    pub address: String,
    pub is_active: bool,
    pub avg_rtt_ms: f64,
    pub rtt_jitter: f64,
    pub health_score: f64,
    pub connect_attempts: u32,
    pub connect_failures: u32,
    pub total_disconnects: u32,
    pub uptime_seconds: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_server_health_scoring() {
        let mut health = ServerHealth::new("test.com".to_string(), 10);
        
        // Initial state
        assert_eq!(health.score(), 0.5); // Neutral
        
        // Add some RTT samples
        health.record_rtt(50, 10);
        health.record_rtt(52, 10);
        health.record_rtt(48, 10);
        
        // Score should improve with consistent low RTT
        assert!(health.score() > 0.5);
        
        // Record a disconnect - score should drop
        let initial_score = health.score();
        health.record_disconnect(Duration::from_secs(60));
        assert!(health.score() < initial_score);
    }
    
    #[test]
    fn test_pool_selection() {
        let config = PoolConfig::default();
        let mut pool = ServerPool::new(
            vec!["server1.com".to_string(), "server2.com".to_string()],
            config,
        );
        
        // Add samples to make server2 clearly better
        pool.record_connect("server1.com", 100);
        pool.record_rtt("server1.com", 100);
        
        pool.record_connect("server2.com", 50);
        pool.record_rtt("server2.com", 25);
        pool.record_rtt("server2.com", 25);
        
        let best = pool.get_best_server().unwrap();
        assert_eq!(best.address, "server2.com");
    }
}
