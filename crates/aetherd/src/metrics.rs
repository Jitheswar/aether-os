use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use aether_proto::{LatencyStats, MetricsSnapshot};

#[derive(Default)]
pub struct LatencyRecorder {
    count: AtomicU64,
    sum_ms: AtomicU64,
    max_ms: AtomicU64,
}

impl LatencyRecorder {
    pub fn record_ms(&self, ms: u64) {
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum_ms.fetch_add(ms, Ordering::Relaxed);
        self.max_ms.fetch_max(ms, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> LatencyStats {
        LatencyStats {
            count: self.count.load(Ordering::Relaxed),
            sum_ms: self.sum_ms.load(Ordering::Relaxed),
            max_ms: self.max_ms.load(Ordering::Relaxed),
        }
    }
}

pub struct Metrics {
    pub syscalls_total: AtomicU64,
    pub syscall_errors_total: AtomicU64,
    pub active_connections: AtomicU64,
    pub active_turns: AtomicU64,
    pub turns_completed: AtomicU64,
    pub turns_preempted: AtomicU64,
    pub turns_cancelled: AtomicU64,
    pub tools_executed: AtomicU64,
    pub sandbox_denials: AtomicU64,
    pub net_requests_total: AtomicU64,
    pub net_denials_total: AtomicU64,
    pub delegations_total: AtomicU64,
    pub swarm_posts_total: AtomicU64,
    pub parallel_delegations_total: AtomicU64,
    pub checkpoints_total: AtomicU64,
    pub vcm_compactions_total: AtomicU64,
    pub approvals_approved_total: AtomicU64,
    pub approvals_denied_total: AtomicU64,
    pub approvals_expired_total: AtomicU64,
    pub trigger_fires_total: AtomicU64,
    pub trigger_skips_total: AtomicU64,
    pub trigger_auto_pauses_total: AtomicU64,
    pub secrets_stored: AtomicU64,
    pub secret_injections_total: AtomicU64,
    pub secret_denials_total: AtomicU64,
    pub rate_limit_denials_total: AtomicU64,
    pub provider_fallbacks_total: AtomicU64,
    pub budget_topups_total: AtomicU64,
    pub agents_pruned_total: AtomicU64,
    pub cli_spawns_total: AtomicU64,
    pub cli_failures_total: AtomicU64,
    pub cli_output_truncations_total: AtomicU64,
    pub cli_auth_lock_wait_ms_total: AtomicU64,
    pub inference_retries_total: Arc<AtomicU64>,
    pub inference_latency: LatencyRecorder,
    pub exec_latency: LatencyRecorder,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            syscalls_total: AtomicU64::new(0),
            syscall_errors_total: AtomicU64::new(0),
            active_connections: AtomicU64::new(0),
            active_turns: AtomicU64::new(0),
            turns_completed: AtomicU64::new(0),
            turns_preempted: AtomicU64::new(0),
            turns_cancelled: AtomicU64::new(0),
            tools_executed: AtomicU64::new(0),
            sandbox_denials: AtomicU64::new(0),
            net_requests_total: AtomicU64::new(0),
            net_denials_total: AtomicU64::new(0),
            delegations_total: AtomicU64::new(0),
            swarm_posts_total: AtomicU64::new(0),
            parallel_delegations_total: AtomicU64::new(0),
            checkpoints_total: AtomicU64::new(0),
            vcm_compactions_total: AtomicU64::new(0),
            approvals_approved_total: AtomicU64::new(0),
            approvals_denied_total: AtomicU64::new(0),
            approvals_expired_total: AtomicU64::new(0),
            trigger_fires_total: AtomicU64::new(0),
            trigger_skips_total: AtomicU64::new(0),
            trigger_auto_pauses_total: AtomicU64::new(0),
            secrets_stored: AtomicU64::new(0),
            secret_injections_total: AtomicU64::new(0),
            secret_denials_total: AtomicU64::new(0),
            rate_limit_denials_total: AtomicU64::new(0),
            provider_fallbacks_total: AtomicU64::new(0),
            budget_topups_total: AtomicU64::new(0),
            agents_pruned_total: AtomicU64::new(0),
            cli_spawns_total: AtomicU64::new(0),
            cli_failures_total: AtomicU64::new(0),
            cli_output_truncations_total: AtomicU64::new(0),
            cli_auth_lock_wait_ms_total: AtomicU64::new(0),
            inference_retries_total: Arc::new(AtomicU64::new(0)),
            inference_latency: LatencyRecorder::default(),
            exec_latency: LatencyRecorder::default(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn snapshot(
        &self,
        start_instant: Instant,
        agent_count: u64,
        active_agent_count: u64,
        swarms_active: u64,
        turn_queue_depth: u64,
        approvals_pending: u64,
        triggers_active: u64,
        state_db_path: &Path,
        audit_db_path: &Path,
        semfs_db_path: &Path,
    ) -> MetricsSnapshot {
        MetricsSnapshot {
            uptime_ms: start_instant.elapsed().as_millis() as u64,
            agent_count,
            active_agent_count,
            syscalls_total: self.syscalls_total.load(Ordering::Relaxed),
            syscall_errors_total: self.syscall_errors_total.load(Ordering::Relaxed),
            active_connections: self.active_connections.load(Ordering::Relaxed),
            active_turns: self.active_turns.load(Ordering::Relaxed),
            turns_completed: self.turns_completed.load(Ordering::Relaxed),
            turns_preempted: self.turns_preempted.load(Ordering::Relaxed),
            turns_cancelled: self.turns_cancelled.load(Ordering::Relaxed),
            tools_executed: self.tools_executed.load(Ordering::Relaxed),
            sandbox_denials: self.sandbox_denials.load(Ordering::Relaxed),
            net_requests_total: self.net_requests_total.load(Ordering::Relaxed),
            net_denials_total: self.net_denials_total.load(Ordering::Relaxed),
            delegations_total: self.delegations_total.load(Ordering::Relaxed),
            inference_retries_total: self.inference_retries_total.load(Ordering::Relaxed),
            inference_latency: self.inference_latency.snapshot(),
            exec_latency: self.exec_latency.snapshot(),
            state_db_bytes: db_file_size_bytes(state_db_path),
            audit_db_bytes: db_file_size_bytes(audit_db_path),
            semfs_db_bytes: db_file_size_bytes(semfs_db_path),
            swarms_active,
            swarm_posts_total: self.swarm_posts_total.load(Ordering::Relaxed),
            parallel_delegations_total: self.parallel_delegations_total.load(Ordering::Relaxed),
            turn_queue_depth,
            checkpoints_total: self.checkpoints_total.load(Ordering::Relaxed),
            vcm_compactions_total: self.vcm_compactions_total.load(Ordering::Relaxed),
            approvals_pending,
            approvals_approved_total: self.approvals_approved_total.load(Ordering::Relaxed),
            approvals_denied_total: self.approvals_denied_total.load(Ordering::Relaxed),
            approvals_expired_total: self.approvals_expired_total.load(Ordering::Relaxed),
            triggers_active,
            trigger_fires_total: self.trigger_fires_total.load(Ordering::Relaxed),
            trigger_skips_total: self.trigger_skips_total.load(Ordering::Relaxed),
            trigger_auto_pauses_total: self.trigger_auto_pauses_total.load(Ordering::Relaxed),
            secrets_stored: self.secrets_stored.load(Ordering::Relaxed),
            secret_injections_total: self.secret_injections_total.load(Ordering::Relaxed),
            secret_denials_total: self.secret_denials_total.load(Ordering::Relaxed),
            rate_limit_denials_total: self.rate_limit_denials_total.load(Ordering::Relaxed),
            provider_fallbacks_total: self.provider_fallbacks_total.load(Ordering::Relaxed),
            budget_topups_total: self.budget_topups_total.load(Ordering::Relaxed),
            agents_pruned_total: self.agents_pruned_total.load(Ordering::Relaxed),
            cli_spawns_total: self.cli_spawns_total.load(Ordering::Relaxed),
            cli_failures_total: self.cli_failures_total.load(Ordering::Relaxed),
            cli_output_truncations_total: self.cli_output_truncations_total.load(Ordering::Relaxed),
            cli_auth_lock_wait_ms_total: self.cli_auth_lock_wait_ms_total.load(Ordering::Relaxed),
        }
    }
}

pub fn db_file_size_bytes(path: &Path) -> u64 {
    let mut total = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let base = path.as_os_str().to_string_lossy();
    for suffix in ["-wal", "-shm"] {
        total = total.saturating_add(
            std::fs::metadata(format!("{base}{suffix}"))
                .map(|m| m.len())
                .unwrap_or(0),
        );
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latency_recorder_tracks_count_sum_and_max() {
        let rec = LatencyRecorder::default();
        rec.record_ms(10);
        rec.record_ms(50);
        rec.record_ms(20);
        let snap = rec.snapshot();
        assert_eq!(snap.count, 3);
        assert_eq!(snap.sum_ms, 80);
        assert_eq!(snap.max_ms, 50);
    }

    #[test]
    fn snapshot_includes_v4_series() {
        let m = Metrics::new();
        m.secrets_stored.store(3, Ordering::Relaxed);
        m.secret_injections_total.fetch_add(1, Ordering::Relaxed);
        m.secret_denials_total.fetch_add(2, Ordering::Relaxed);
        m.rate_limit_denials_total.fetch_add(3, Ordering::Relaxed);
        m.provider_fallbacks_total.fetch_add(4, Ordering::Relaxed);
        m.budget_topups_total.fetch_add(5, Ordering::Relaxed);
        m.agents_pruned_total.fetch_add(6, Ordering::Relaxed);
        m.cli_spawns_total.fetch_add(7, Ordering::Relaxed);
        m.cli_failures_total.fetch_add(8, Ordering::Relaxed);
        m.cli_output_truncations_total
            .fetch_add(9, Ordering::Relaxed);
        m.cli_auth_lock_wait_ms_total
            .fetch_add(10, Ordering::Relaxed);
        let p = Path::new("/nonexistent/x.db");
        let snap = m.snapshot(Instant::now(), 0, 0, 0, 0, 0, 0, p, p, p);
        assert_eq!(snap.secrets_stored, 3);
        assert_eq!(snap.secret_injections_total, 1);
        assert_eq!(snap.secret_denials_total, 2);
        assert_eq!(snap.rate_limit_denials_total, 3);
        assert_eq!(snap.provider_fallbacks_total, 4);
        assert_eq!(snap.budget_topups_total, 5);
        assert_eq!(snap.agents_pruned_total, 6);
        assert_eq!(snap.cli_spawns_total, 7);
        assert_eq!(snap.cli_failures_total, 8);
        assert_eq!(snap.cli_output_truncations_total, 9);
        assert_eq!(snap.cli_auth_lock_wait_ms_total, 10);
    }

    #[test]
    fn fresh_metrics_v4_series_start_at_zero() {
        let m = Metrics::default();
        assert_eq!(m.secrets_stored.load(Ordering::Relaxed), 0);
        assert_eq!(m.agents_pruned_total.load(Ordering::Relaxed), 0);
    }
}
