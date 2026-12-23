//! Multi-server pool with health tracking, stall detection, and intelligent switching.
//!
//! Monitors latency, jitter, stream health, and stability of multiple tunnel servers
//! and automatically selects the best candidate. Telemetry is exported to TSDB.

use log::{debug, warn};
use rand::seq::SliceRandom;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Rolling window size for tracking recent inner stream outcomes (success vs error/timeout).
const STREAM_OUTCOME_WINDOW: usize = 20;
/// Cooldown after a switch during which `hysteresis_bonus_pct` is applied to prevent flapping.
const SWITCH_HYSTERESIS_COOLDOWN: Duration = Duration::from_secs(120);
/// Base exponential cooldown after a connection or probe failure.
const FAILURE_COOLDOWN_BASE_SECS: u64 = 15;
/// Maximum cooldown after repeated consecutive failures.
const FAILURE_COOLDOWN_MAX_SECS: u64 = 600;

/// Configuration for server pool behavior
#[derive(Debug, Clone)]
pub struct PoolConfig {
    /// How many RTT samples to track per server (rolling window)
    pub rtt_history_size: usize,

    /// Minimum improvement percentage to trigger a switch (e.g., 20 = 20%)
    pub switch_threshold_pct: u32,

    /// Extra bonus percentage for current server during post-switch cooldown to prevent flapping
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
            probe_interval: Duration::ZERO,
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

    /// Rolling window of recent stream outcomes (true = graceful, false = timeout/abort)
    stream_outcomes: VecDeque<bool>,

    /// Total connection + probe attempts
    connect_attempts: u32,

    /// Failed connection + probe attempts
    connect_failures: u32,

    /// Consecutive recent failures (reset on any successful connect, probe, or RTT)
    consecutive_failures: u32,

    /// Consecutive missed keepalive pongs while active (reset on any RTT pong or connect)
    missed_pongs: u32,

    /// Last successful connection timestamp
    last_connect_time: Option<Instant>,

    /// Most recent handshake duration
    last_handshake_ms: u64,

    /// Total number of disconnects
    total_disconnects: u32,

    /// Cumulative uptime in seconds
    uptime_seconds: u64,

    /// Last disconnect or failure timestamp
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
            stream_outcomes: VecDeque::with_capacity(STREAM_OUTCOME_WINDOW),
            connect_attempts: 0,
            connect_failures: 0,
            consecutive_failures: 0,
            missed_pongs: 0,
            last_connect_time: None,
            last_handshake_ms: 0,
            total_disconnects: 0,
            uptime_seconds: 0,
            last_disconnect_time: None,
            last_probe_time: None,
            avg_rtt_ms: 0.0,
            rtt_jitter: 0.0,
            health_score: 0.5,
        }
    }

    /// True once we have at least one RTT sample or connection/probe attempt.
    pub fn has_samples(&self) -> bool {
        self.connect_attempts > 0 || !self.rtt_history.is_empty()
    }

    /// True when the active tunnel has missed one or more expected keepalive pongs.
    pub fn is_stalled(&self) -> bool {
        self.missed_pongs > 0
    }

    /// Add a new RTT sample and recompute statistics
    pub fn record_rtt(&mut self, rtt_ms: u64, max_history: usize) {
        self.missed_pongs = 0;
        self.consecutive_failures = 0;
        self.rtt_history.push_back(rtt_ms);
        if self.rtt_history.len() > max_history {
            self.rtt_history.pop_front();
        }
        self.recompute_stats();
    }

    /// Record a missed keepalive pong on the active tunnel (indicates hang/stall)
    pub fn record_missed_pong(&mut self) {
        self.missed_pongs = self.missed_pongs.saturating_add(1);
        self.recompute_stats();
    }

    /// Record an inner stream outcome (true = graceful, false = timeout/abort)
    pub fn record_stream_outcome(&mut self, ok: bool) {
        self.stream_outcomes.push_back(ok);
        if self.stream_outcomes.len() > STREAM_OUTCOME_WINDOW {
            self.stream_outcomes.pop_front();
        }
        self.recompute_stats();
    }

    /// Record a successful connection
    pub fn record_connect(&mut self, handshake_ms: u64) {
        self.connect_attempts += 1;
        self.consecutive_failures = 0;
        self.missed_pongs = 0;
        self.last_connect_time = Some(Instant::now());
        self.last_handshake_ms = handshake_ms;

        // Initialize RTT with handshake estimate if no samples yet
        if self.rtt_history.is_empty() && handshake_ms > 0 {
            self.avg_rtt_ms = (handshake_ms / 2).max(1) as f64;
        }

        self.recompute_stats();
    }

    /// Record a successful probe with measured end-to-end RTT
    pub fn record_probe_success(&mut self, handshake_ms: u64, rtt_ms: u64, max_history: usize) {
        self.connect_attempts += 1;
        self.consecutive_failures = 0;
        self.missed_pongs = 0;
        self.last_handshake_ms = handshake_ms;
        self.last_probe_time = Some(Instant::now());
        let sample = if rtt_ms > 0 {
            rtt_ms
        } else {
            (handshake_ms / 2).max(1)
        };
        self.rtt_history.push_back(sample);
        if self.rtt_history.len() > max_history {
            self.rtt_history.pop_front();
        }
        self.recompute_stats();
    }

    /// Record a failed connection or probe attempt
    pub fn record_failure(&mut self) {
        self.connect_attempts += 1;
        self.connect_failures += 1;
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.last_disconnect_time = Some(Instant::now());
        self.recompute_stats();
    }

    /// Record a disconnect event
    pub fn record_disconnect(&mut self, uptime: Duration) {
        self.total_disconnects += 1;
        self.uptime_seconds += uptime.as_secs();
        self.last_disconnect_time = Some(Instant::now());
        self.missed_pongs = 0;
        self.recompute_stats();
    }

    /// Update probe timestamp
    pub fn record_probe(&mut self) {
        self.last_probe_time = Some(Instant::now());
    }

    /// Recompute derived statistics
    fn recompute_stats(&mut self) {
        if !self.rtt_history.is_empty() {
            let sum: u64 = self.rtt_history.iter().sum();
            self.avg_rtt_ms = sum as f64 / self.rtt_history.len() as f64;

            let variance: f64 = self
                .rtt_history
                .iter()
                .map(|&rtt| {
                    let diff = rtt as f64 - self.avg_rtt_ms;
                    diff * diff
                })
                .sum::<f64>()
                / self.rtt_history.len() as f64;
            self.rtt_jitter = variance.sqrt();
        }

        self.health_score = self.calculate_score();
    }

    /// Calculate composite health score (0.0-1.0, higher is better)
    fn calculate_score(&self) -> f64 {
        if !self.has_samples() {
            return 0.5;
        }

        // RTT score (0..1): 50ms -> 0.75, 150ms -> 0.50, 300ms -> 0.33, 600ms -> 0.20
        let rtt_score = if self.avg_rtt_ms > 0.0 {
            1.0 / (1.0 + self.avg_rtt_ms / 150.0)
        } else {
            0.5
        };

        // Jitter score (0..1)
        let jitter_score = if self.rtt_jitter > 0.0 {
            1.0 / (1.0 + self.rtt_jitter / 50.0)
        } else {
            1.0
        };

        // Historical connect/probe success rate
        let connect_rate = if self.connect_attempts > 0 {
            1.0 - (self.connect_failures as f64 / self.connect_attempts as f64)
        } else {
            1.0
        };

        // Recent stream success rate (only penalize once we have >= 4 outcomes)
        let stream_rate = if self.stream_outcomes.len() >= 4 {
            let ok = self.stream_outcomes.iter().filter(|&&b| b).count();
            ok as f64 / self.stream_outcomes.len() as f64
        } else {
            1.0
        };

        let reliability = connect_rate * 0.5 + stream_rate * 0.5;

        // Weighted base score: RTT dominates so faster servers cleanly outscore slower ones
        let raw_score = rtt_score * 0.55 + jitter_score * 0.15 + reliability * 0.30;

        // Stall penalty: missed keepalive pongs drop score sharply to trigger fast failover
        let stall_penalty = match self.missed_pongs {
            0 => 1.0,
            1 => 0.35,
            _ => 0.10,
        };

        // Consecutive failure penalty: dead/unreachable servers drop near 0 immediately
        let failure_penalty = if self.consecutive_failures > 0 {
            0.25_f64.powi(self.consecutive_failures.min(4) as i32)
        } else {
            1.0
        };

        // Recent disconnect penalty: decays back to 1.0 over 2 minutes
        let recency_penalty = if let Some(last_fail) = self.last_disconnect_time {
            let secs_ago = last_fail.elapsed().as_secs();
            if secs_ago < 30 {
                0.5
            } else if secs_ago < 120 {
                0.5 + (secs_ago - 30) as f64 / 90.0 * 0.5
            } else {
                1.0
            }
        } else {
            1.0
        };

        raw_score * stall_penalty * failure_penalty * recency_penalty
    }

    /// Get current health score (recomputes time-dependent decay on read)
    pub fn score(&self) -> f64 {
        self.calculate_score()
    }

    /// Check if this server is due for a probe
    pub fn needs_probe(&self, interval: Duration) -> bool {
        match self.last_probe_time {
            Some(last) => last.elapsed() >= interval,
            None => true,
        }
    }

    /// Remaining exponential cooldown duration after recent consecutive failures.
    pub fn cooldown_remaining(&self) -> Duration {
        if self.consecutive_failures == 0 {
            return Duration::ZERO;
        }
        let exp = (self.consecutive_failures - 1).min(6);
        let backoff_secs = FAILURE_COOLDOWN_BASE_SECS
            .saturating_mul(1u64 << exp)
            .min(FAILURE_COOLDOWN_MAX_SECS);
        let elapsed = self
            .last_disconnect_time
            .map(|t| t.elapsed())
            .unwrap_or(Duration::ZERO);
        Duration::from_secs(backoff_secs).saturating_sub(elapsed)
    }

    /// True while this server is temporarily quarantined due to recent failures.
    pub fn is_in_cooldown(&self) -> bool {
        !self.cooldown_remaining().is_zero()
    }
}

/// Result of a server health probe
#[derive(Debug, Clone)]
pub struct ProbeResult {
    pub address: String,
    pub success: bool,
    pub handshake_ms: u64,
    pub rtt_ms: u64,
    pub error: Option<String>,
}

/// Decision about whether to switch servers
#[derive(Debug, Clone)]
pub struct SwitchDecision {
    pub should_switch: bool,
    pub urgent: bool,
    pub new_server: String,
    pub current_score: f64,
    pub new_score: f64,
    pub reason: String,
}

/// Pool of tunnel servers with health tracking and active `(major, fallback)` pair rotation.
pub struct ServerPool {
    servers: Vec<ServerHealth>,
    current_index: Option<usize>,
    fallback_index: Option<usize>,
    config: PoolConfig,

    // Timestamp when current server became active
    current_server_start: Option<Instant>,
}

impl ServerPool {
    /// Create a new server pool (deduplicating addresses while preserving order)
    pub fn new(addresses: Vec<String>, config: PoolConfig) -> Self {
        let mut unique = Vec::with_capacity(addresses.len());
        for addr in addresses {
            if !unique.iter().any(|existing: &String| existing == &addr) {
                unique.push(addr);
            }
        }
        let servers = unique
            .into_iter()
            .map(|addr| ServerHealth::new(addr, config.rtt_history_size))
            .collect();

        Self {
            servers,
            current_index: None,
            fallback_index: None,
            config,
            current_server_start: None,
        }
    }

    pub fn len(&self) -> usize {
        self.servers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.servers.is_empty()
    }

    pub fn addresses(&self) -> Vec<String> {
        self.servers.iter().map(|s| s.address.clone()).collect()
    }

    pub fn current_server(&self) -> Option<&str> {
        self.current_index
            .map(|idx| self.servers[idx].address.as_str())
    }

    pub fn fallback_server(&self) -> Option<&str> {
        self.fallback_index
            .map(|idx| self.servers[idx].address.as_str())
    }

    fn pick_fallback_excluding(&mut self, major_idx: usize, extra_avoid: &[usize]) {
        if self.servers.len() <= 1 {
            self.fallback_index = None;
            return;
        }
        let mut rng = rand::thread_rng();
        let tier1: Vec<usize> = (0..self.servers.len())
            .filter(|&i| {
                i != major_idx && !self.servers[i].is_in_cooldown() && !extra_avoid.contains(&i)
            })
            .collect();
        if let Some(&picked) = tier1.choose(&mut rng) {
            self.fallback_index = Some(picked);
            return;
        }
        let tier2: Vec<usize> = (0..self.servers.len())
            .filter(|&i| i != major_idx && !self.servers[i].is_in_cooldown())
            .collect();
        if let Some(&picked) = tier2.choose(&mut rng) {
            self.fallback_index = Some(picked);
            return;
        }
        let mut tier3: Vec<usize> = (0..self.servers.len()).filter(|&i| i != major_idx).collect();
        tier3.sort_by_key(|&i| self.servers[i].consecutive_failures);
        self.fallback_index = tier3.first().copied();
    }

    /// Build a connection order starting with a random healthy `(major, fallback)` pair.
    ///
    /// When waking from hibernation or starting fresh, prefers servers outside the previous
    /// active server when alternatives exist.
    pub fn pick_initial_or_wake_order(&mut self) -> Vec<String> {
        let n = self.servers.len();
        if n == 0 {
            return Vec::new();
        }
        if n == 1 {
            self.fallback_index = None;
            return vec![self.servers[0].address.clone()];
        }

        let mut rng = rand::thread_rng();
        let prev_major = self.current_index;

        let mut fresh_healthy: Vec<usize> = (0..n)
            .filter(|&i| !self.servers[i].is_in_cooldown() && Some(i) != prev_major)
            .collect();
        fresh_healthy.shuffle(&mut rng);

        let mut prev_healthy: Vec<usize> = (0..n)
            .filter(|&i| !self.servers[i].is_in_cooldown() && Some(i) == prev_major)
            .collect();
        prev_healthy.shuffle(&mut rng);

        let mut cooled: Vec<usize> = (0..n)
            .filter(|&i| self.servers[i].is_in_cooldown())
            .collect();
        cooled.shuffle(&mut rng);
        cooled.sort_by_key(|&i| self.servers[i].consecutive_failures);

        let mut order: Vec<usize> = Vec::with_capacity(n);
        order.extend(fresh_healthy);
        order.extend(prev_healthy);
        order.extend(cooled);

        self.fallback_index = order.get(1).copied();
        order
            .into_iter()
            .map(|i| self.servers[i].address.clone())
            .collect()
    }

    /// Build a failover order after an unexpected disconnect: tries `fallback` first,
    /// then shuffled healthy alternatives, then cooling-down servers.
    pub fn pick_failover_order(&self) -> Vec<String> {
        let n = self.servers.len();
        if n == 0 {
            return Vec::new();
        }
        if n == 1 {
            return vec![self.servers[0].address.clone()];
        }

        let mut rng = rand::thread_rng();
        let mut order: Vec<usize> = Vec::with_capacity(n);

        if let Some(fb) = self.fallback_index {
            if Some(fb) != self.current_index && !self.servers[fb].is_in_cooldown() {
                order.push(fb);
            }
        }

        let mut others_healthy: Vec<usize> = (0..n)
            .filter(|&i| {
                Some(i) != self.current_index
                    && !order.contains(&i)
                    && !self.servers[i].is_in_cooldown()
            })
            .collect();
        others_healthy.shuffle(&mut rng);
        order.extend(others_healthy);

        if let Some(cur) = self.current_index {
            if !self.servers[cur].is_in_cooldown() && !order.contains(&cur) {
                order.push(cur);
            }
        }

        let mut cooled: Vec<usize> = (0..n).filter(|i| !order.contains(i)).collect();
        cooled.shuffle(&mut rng);
        cooled.sort_by_key(|&i| self.servers[i].consecutive_failures);
        order.extend(cooled);

        order
            .into_iter()
            .map(|i| self.servers[i].address.clone())
            .collect()
    }

    /// Build candidate targets for proactive make-before-break rotation.
    ///
    /// Caps alternative attempts to `max_alternatives` (avoiding bursts across the whole pool)
    /// and prefers healthy servers outside the retiring `(major, fallback)` pair, appending
    /// the current server last so single-server or isolated deployments cycle a short connection.
    pub fn pick_rotation_candidates(&self, max_alternatives: usize) -> Vec<String> {
        let n = self.servers.len();
        if n == 0 {
            return Vec::new();
        }
        if n == 1 {
            return vec![self.servers[0].address.clone()];
        }

        let mut rng = rand::thread_rng();
        let mut fresh_healthy: Vec<usize> = (0..n)
            .filter(|&i| {
                Some(i) != self.current_index
                    && Some(i) != self.fallback_index
                    && !self.servers[i].is_in_cooldown()
            })
            .collect();
        fresh_healthy.shuffle(&mut rng);

        let mut alts: Vec<usize> = fresh_healthy;
        if let Some(fb) = self.fallback_index {
            if Some(fb) != self.current_index && !self.servers[fb].is_in_cooldown() {
                alts.push(fb);
            }
        }
        alts.truncate(max_alternatives);

        let mut result: Vec<String> = alts
            .into_iter()
            .map(|i| self.servers[i].address.clone())
            .collect();
        if let Some(cur) = self.current_index {
            result.push(self.servers[cur].address.clone());
        }
        result
    }

    /// Get servers ordered from best score to worst score (useful for startup / reconnect fallback)
    pub fn ranked_servers(&self) -> Vec<String> {
        let mut indexed: Vec<(usize, f64)> = self
            .servers
            .iter()
            .enumerate()
            .map(|(i, s)| (i, s.score()))
            .collect();
        indexed.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        indexed
            .into_iter()
            .map(|(i, _)| self.servers[i].address.clone())
            .collect()
    }

    /// Get the best server for initial connection or reconnect
    pub fn get_best_server(&self) -> Option<&ServerHealth> {
        if self.servers.is_empty() {
            return None;
        }

        self.servers.iter().max_by(|a, b| {
            a.score()
                .partial_cmp(&b.score())
                .unwrap_or(std::cmp::Ordering::Equal)
        })
    }

    /// Set the current active server and ensure a valid fallback is selected.
    pub fn set_current(&mut self, address: &str) -> bool {
        if let Some(idx) = self.servers.iter().position(|s| s.address == address) {
            self.current_index = Some(idx);
            self.current_server_start = Some(Instant::now());
            if self.servers.len() > 1 {
                let need_new_fallback = match self.fallback_index {
                    None => true,
                    Some(fb) => fb == idx || self.servers[fb].is_in_cooldown(),
                };
                if need_new_fallback {
                    self.pick_fallback_excluding(idx, &[]);
                }
            } else {
                self.fallback_index = None;
            }
            debug!(
                "Active server: {} (fallback: {:?}, score: {:.3})",
                address,
                self.fallback_server(),
                self.servers[idx].score()
            );
            return true;
        }
        false
    }

    /// Activate a rotated server as the new `major` and select a fresh `fallback` avoiding
    /// the retiring `(major, fallback)` pair whenever possible.
    pub fn activate_rotated(&mut self, new_major_addr: &str) -> bool {
        if let Some(idx) = self.servers.iter().position(|s| s.address == new_major_addr) {
            let mut old_pair = Vec::with_capacity(2);
            if let Some(prev_cur) = self.current_index {
                old_pair.push(prev_cur);
            }
            if let Some(prev_fb) = self.fallback_index {
                old_pair.push(prev_fb);
            }
            self.current_index = Some(idx);
            self.current_server_start = Some(Instant::now());
            self.pick_fallback_excluding(idx, &old_pair);
            debug!(
                "Rotated active pair -> major: {}, fallback: {:?}",
                new_major_addr,
                self.fallback_server()
            );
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
                address,
                rtt_ms,
                server.avg_rtt_ms,
                server.rtt_jitter,
                server.score()
            );
        }
    }

    /// Record a missed keepalive pong on the active server (hang/stall signal)
    pub fn record_missed_pong(&mut self, address: &str) {
        if let Some(server) = self.servers.iter_mut().find(|s| s.address == address) {
            server.record_missed_pong();
            warn!(
                "Missed keepalive pong from {} (missed={}, score={:.3})",
                address,
                server.missed_pongs,
                server.score()
            );
        }
    }

    /// Record an inner stream outcome for a server
    pub fn record_stream_outcome(&mut self, address: &str, ok: bool) {
        if let Some(server) = self.servers.iter_mut().find(|s| s.address == address) {
            server.record_stream_outcome(ok);
        }
    }

    /// Record successful connection
    pub fn record_connect(&mut self, address: &str, handshake_ms: u64) {
        if let Some(server) = self.servers.iter_mut().find(|s| s.address == address) {
            server.record_connect(handshake_ms);
            debug!(
                "Connected: {} (handshake: {}ms, score: {:.3})",
                address,
                handshake_ms,
                server.score()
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
            let uptime = self
                .current_server_start
                .map(|start| start.elapsed())
                .unwrap_or(Duration::ZERO);
            server.record_disconnect(uptime);
            debug!(
                "Disconnected: {} (uptime: {}s, score: {:.3})",
                address,
                uptime.as_secs(),
                server.score()
            );
        }
    }

    /// Record probe result
    pub fn record_probe(&mut self, result: &ProbeResult) {
        if let Some(server) = self.servers.iter_mut().find(|s| s.address == result.address) {
            if result.success {
                server.record_probe_success(
                    result.handshake_ms,
                    result.rtt_ms,
                    self.config.rtt_history_size,
                );
                debug!(
                    "Probe successful: {} (handshake: {}ms, rtt: {}ms, score: {:.3})",
                    result.address,
                    result.handshake_ms,
                    result.rtt_ms,
                    server.score()
                );
            } else {
                server.record_probe();
                server.record_failure();
                debug!(
                    "Probe failed: {} - {:?} (score: {:.3})",
                    result.address,
                    result.error,
                    server.score()
                );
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
        let current_raw_score = current.score();
        let current_stalled = current.is_stalled();

        // Urgent failover: if current server is stalled (missed pongs), switch immediately
        // to the healthy fallback (even if unprobed in zero-probing mode) or any healthy standby.
        if current_stalled {
            let fallback_candidate = self.fallback_index.filter(|&fb_idx| {
                fb_idx != current_idx
                    && self.servers[fb_idx].consecutive_failures == 0
                    && !self.servers[fb_idx].is_in_cooldown()
            });
            let chosen_idx = fallback_candidate.or_else(|| {
                self.servers
                    .iter()
                    .enumerate()
                    .filter(|(idx, s)| {
                        *idx != current_idx
                            && s.consecutive_failures == 0
                            && !s.is_in_cooldown()
                    })
                    .max_by(|(_, a), (_, b)| {
                        a.score()
                            .partial_cmp(&b.score())
                            .unwrap_or(std::cmp::Ordering::Equal)
                    })
                    .map(|(idx, _)| idx)
            });

            if let Some(best_idx) = chosen_idx {
                let best = &self.servers[best_idx];
                let best_score = best.score();
                if best_score > current_raw_score || !best.has_samples() {
                    return Some(SwitchDecision {
                        should_switch: true,
                        urgent: true,
                        new_server: best.address.clone(),
                        current_score: current_raw_score,
                        new_score: best_score,
                        reason: format!(
                            "Current server stalled (missed_pongs={}); failing over to {} (score {:.3} vs {:.3})",
                            current.missed_pongs, best.address, best_score, current_raw_score
                        ),
                    });
                }
            }
            return None;
        }

        // Only consider standby candidates that have been probed/measured and aren't currently failing
        let best_alternative = self
            .servers
            .iter()
            .enumerate()
            .filter(|(idx, s)| {
                *idx != current_idx && s.has_samples() && s.consecutive_failures == 0
            })
            .max_by(|(_, a), (_, b)| {
                a.score()
                    .partial_cmp(&b.score())
                    .unwrap_or(std::cmp::Ordering::Equal)
            });

        let (_best_idx, best) = best_alternative?;
        let best_score = best.score();

        // Apply hysteresis bonus only during the post-switch cooldown to avoid flapping,
        // rather than compounding it permanently on top of switch_threshold_pct.
        let in_cooldown = self
            .current_server_start
            .map(|t| t.elapsed() < SWITCH_HYSTERESIS_COOLDOWN)
            .unwrap_or(false);
        let effective_current = if in_cooldown {
            current_raw_score * (1.0 + self.config.hysteresis_bonus_pct as f64 / 100.0)
        } else {
            current_raw_score
        };

        let improvement = if effective_current > 0.0 {
            (best_score - effective_current) / effective_current
        } else {
            1.0
        };
        let threshold = self.config.switch_threshold_pct as f64 / 100.0;

        if improvement > threshold {
            return Some(SwitchDecision {
                should_switch: true,
                urgent: false,
                new_server: best.address.clone(),
                current_score: current_raw_score,
                new_score: best_score,
                reason: format!(
                    "Better candidate {}: score {:.3} ({:.0}ms) vs current {:.3} ({:.0}ms, +{:.1}%)",
                    best.address,
                    best_score,
                    best.avg_rtt_ms,
                    current_raw_score,
                    current.avg_rtt_ms,
                    improvement * 100.0
                ),
            });
        }

        None
    }

    /// Get the inactive fallback server if probing is enabled and it is due for a probe.
    ///
    /// Returns an empty list when `probe_interval` is zero (zero background probing mode).
    pub fn servers_needing_probe(&self) -> Vec<String> {
        if self.config.probe_interval.is_zero() {
            return Vec::new();
        }
        let Some(fb_idx) = self.fallback_index else {
            return Vec::new();
        };
        if self.current_index == Some(fb_idx) {
            return Vec::new();
        }
        let server = &self.servers[fb_idx];
        if server.needs_probe(self.config.probe_interval) {
            vec![server.address.clone()]
        } else {
            Vec::new()
        }
    }

    /// Get pool statistics for telemetry
    pub fn get_stats(&self) -> PoolStats {
        PoolStats {
            servers: self
                .servers
                .iter()
                .map(|s| ServerStats {
                    address: s.address.clone(),
                    is_active: self
                        .current_index
                        .map(|idx| self.servers[idx].address == s.address)
                        .unwrap_or(false),
                    avg_rtt_ms: s.avg_rtt_ms,
                    rtt_jitter: s.rtt_jitter,
                    health_score: s.score(),
                    connect_attempts: s.connect_attempts,
                    connect_failures: s.connect_failures,
                    total_disconnects: s.total_disconnects,
                    uptime_seconds: s.uptime_seconds,
                })
                .collect(),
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

        // Initial state is neutral
        assert_eq!(health.score(), 0.5);

        // Consistent low RTT improves score
        health.record_rtt(50, 10);
        health.record_rtt(52, 10);
        health.record_rtt(48, 10);
        assert!(health.score() > 0.7);

        // Disconnect drops score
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

        pool.record_connect("server1.com", 100);
        pool.record_rtt("server1.com", 100);

        pool.record_connect("server2.com", 50);
        pool.record_rtt("server2.com", 25);
        pool.record_rtt("server2.com", 25);

        let best = pool.get_best_server().unwrap();
        assert_eq!(best.address, "server2.com");
    }

    #[test]
    fn test_probed_standby_triggers_switch_over_slow_active() {
        let config = PoolConfig {
            switch_threshold_pct: 20,
            hysteresis_bonus_pct: 15,
            ..Default::default()
        };
        let mut pool = ServerPool::new(
            vec!["slow.example".to_string(), "fast.example".to_string()],
            config,
        );

        pool.record_connect("slow.example", 600);
        pool.set_current("slow.example");
        // Simulate past cooldown
        pool.current_server_start = Some(Instant::now() - Duration::from_secs(180));
        pool.record_rtt("slow.example", 400);
        pool.record_rtt("slow.example", 420);

        // Background probe discovers fast standby
        pool.record_probe(&ProbeResult {
            address: "fast.example".to_string(),
            success: true,
            handshake_ms: 120,
            rtt_ms: 50,
            error: None,
        });

        let decision = pool
            .should_switch()
            .expect("fast probed standby should beat slow active server");
        assert_eq!(decision.new_server, "fast.example");
        assert!(!decision.urgent);
    }

    #[test]
    fn test_stalled_active_server_triggers_urgent_switch() {
        let mut pool = ServerPool::new(
            vec!["hung.example".to_string(), "backup.example".to_string()],
            PoolConfig::default(),
        );

        pool.record_connect("hung.example", 80);
        pool.set_current("hung.example");
        pool.record_rtt("hung.example", 40);

        // Even a slower healthy standby should take over when active server stalls
        pool.record_probe(&ProbeResult {
            address: "backup.example".to_string(),
            success: true,
            handshake_ms: 300,
            rtt_ms: 150,
            error: None,
        });

        // Healthy active server (40ms) should NOT switch to slower backup (150ms)
        assert!(pool.should_switch().is_none());

        // Active server misses a keepalive pong -> urgent failover
        pool.record_missed_pong("hung.example");
        let decision = pool
            .should_switch()
            .expect("stalled active server must urgently switch to healthy standby");
        assert_eq!(decision.new_server, "backup.example");
        assert!(decision.urgent);
    }

    #[test]
    fn test_failing_standby_is_never_selected_for_switch() {
        let mut pool = ServerPool::new(
            vec!["active.example".to_string(), "dead.example".to_string()],
            PoolConfig::default(),
        );

        pool.record_connect("active.example", 200);
        pool.set_current("active.example");
        pool.record_missed_pong("active.example");

        pool.record_probe(&ProbeResult {
            address: "dead.example".to_string(),
            success: false,
            handshake_ms: 0,
            rtt_ms: 0,
            error: Some("timeout".to_string()),
        });

        assert!(pool.should_switch().is_none());
    }

    #[test]
    fn test_zero_probing_default_and_fallback_only_when_enabled() {
        let addrs: Vec<String> = (1..=6).map(|i| format!("s{}.example", i)).collect();
        let mut pool = ServerPool::new(addrs, PoolConfig::default());
        pool.set_current("s1.example");
        assert!(pool.fallback_server().is_some());
        assert_ne!(pool.fallback_server(), Some("s1.example"));
        assert!(
            pool.servers_needing_probe().is_empty(),
            "zero background probing must be default"
        );

        let probing_cfg = PoolConfig {
            probe_interval: Duration::from_secs(60),
            ..Default::default()
        };
        let addrs2: Vec<String> = (1..=6).map(|i| format!("s{}.example", i)).collect();
        let mut pool2 = ServerPool::new(addrs2, probing_cfg);
        pool2.set_current("s1.example");
        let to_probe = pool2.servers_needing_probe();
        assert_eq!(to_probe.len(), 1, "only fallback server should be probed");
        assert_eq!(Some(to_probe[0].as_str()), pool2.fallback_server());
    }

    #[test]
    fn test_pair_rotation_prefers_fresh_servers_and_caps_alternatives() {
        let addrs: Vec<String> = (1..=6).map(|i| format!("s{}.example", i)).collect();
        let mut pool = ServerPool::new(addrs, PoolConfig::default());
        let wake = pool.pick_initial_or_wake_order();
        assert_eq!(wake.len(), 6);
        let old_major = wake[0].clone();
        pool.set_current(&old_major);
        let old_fallback = pool.fallback_server().unwrap().to_string();

        let rot = pool.pick_rotation_candidates(2);
        // Up to 2 fresh alternatives + current server appended last
        assert_eq!(rot.len(), 3);
        assert_eq!(rot.last().map(|s| s.as_str()), Some(old_major.as_str()));
        assert_ne!(rot[0], old_major);
        assert_ne!(rot[0], old_fallback);
        assert_ne!(rot[1], old_major);
        assert_ne!(rot[1], old_fallback);

        let new_major = rot[0].clone();
        assert!(pool.activate_rotated(&new_major));
        let new_fb = pool.fallback_server().unwrap().to_string();
        assert_ne!(new_fb, old_major);
        assert_ne!(new_fb, old_fallback);
        assert_ne!(new_fb, new_major);
    }

    #[test]
    fn test_single_server_rotation_returns_self() {
        let mut pool = ServerPool::new(vec!["solo.example".to_string()], PoolConfig::default());
        pool.set_current("solo.example");
        assert!(pool.fallback_server().is_none());
        assert_eq!(pool.pick_rotation_candidates(2), vec!["solo.example".to_string()]);
    }

    #[test]
    fn test_urgent_stall_failover_uses_unprobed_fallback_and_skips_failed() {
        let mut pool = ServerPool::new(
            vec!["major.example".to_string(), "fallback.example".to_string()],
            PoolConfig::default(),
        );
        pool.record_connect("major.example", 80);
        pool.set_current("major.example");
        pool.record_rtt("major.example", 40);
        assert_eq!(pool.fallback_server(), Some("fallback.example"));

        // Unprobed fallback is NOT used when healthy
        assert!(pool.should_switch().is_none());

        // When major stalls, unprobed healthy fallback takes over immediately
        pool.record_missed_pong("major.example");
        let decision = pool
            .should_switch()
            .expect("stalled major should fail over to unprobed fallback");
        assert_eq!(decision.new_server, "fallback.example");
        assert!(decision.urgent);

        // If fallback recently failed (in cooldown), do not select it
        pool.record_failure("fallback.example");
        assert!(pool.should_switch().is_none());
    }
}
