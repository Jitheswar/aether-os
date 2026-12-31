use aether_proto::{AgentId, KernelEvent};
use std::collections::VecDeque;
use std::sync::Arc;
use tokio::sync::Notify;

pub const DEFAULT_EVENT_CAPACITY: usize = 256;

/// Lean in-memory bounded ring buffer for kernel lifecycle events (`SubscribeEvents`).
pub struct KernelEventBus {
    buffer: VecDeque<KernelEvent>,
    capacity: usize,
    next_seq: u64,
    dropped_up_to_seq: u64,
    notify: Arc<Notify>,
}

impl Default for KernelEventBus {
    fn default() -> Self {
        Self::new(DEFAULT_EVENT_CAPACITY)
    }
}

impl KernelEventBus {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            buffer: VecDeque::with_capacity(cap),
            capacity: cap,
            next_seq: 1,
            dropped_up_to_seq: 0,
            notify: Arc::new(Notify::new()),
        }
    }

    pub fn notify_handle(&self) -> Arc<Notify> {
        self.notify.clone()
    }

    pub fn publish(
        &mut self,
        kind: impl Into<String>,
        agent_id: Option<AgentId>,
        detail: serde_json::Value,
        timestamp_ms: i64,
    ) -> KernelEvent {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let event = KernelEvent {
            seq,
            timestamp_ms,
            kind: kind.into(),
            agent_id,
            detail,
        };
        if self.buffer.len() >= self.capacity {
            if let Some(dropped) = self.buffer.pop_front() {
                self.dropped_up_to_seq = dropped.seq;
            }
        }
        self.buffer.push_back(event.clone());
        self.notify.notify_waiters();
        event
    }

    /// Returns `(events, dropped_before_seq)` for events with `seq > after_seq`.
    pub fn events_after(&self, after_seq: u64, limit: usize) -> (Vec<KernelEvent>, Option<u64>) {
        let dropped_before_seq = if self.dropped_up_to_seq > 0 && after_seq < self.dropped_up_to_seq
        {
            Some(self.dropped_up_to_seq)
        } else {
            None
        };
        let events = self
            .buffer
            .iter()
            .filter(|e| e.seq > after_seq)
            .take(limit)
            .cloned()
            .collect();
        (events, dropped_before_seq)
    }

    pub fn len(&self) -> usize {
        self.buffer.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buffer.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_overflow_tracks_dropped_before_seq() {
        let mut bus = KernelEventBus::new(3);
        for i in 1..=5 {
            bus.publish("Tick", None, serde_json::json!({ "i": i }), i * 10);
        }
        assert_eq!(bus.len(), 3);

        let (events, dropped) = bus.events_after(0, 10);
        assert_eq!(dropped, Some(2));
        assert_eq!(
            events.iter().map(|e| e.seq).collect::<Vec<_>>(),
            vec![3, 4, 5]
        );

        let (events2, dropped2) = bus.events_after(2, 10);
        assert_eq!(dropped2, None);
        assert_eq!(
            events2.iter().map(|e| e.seq).collect::<Vec<_>>(),
            vec![3, 4, 5]
        );

        let (events3, dropped3) = bus.events_after(3, 1);
        assert_eq!(dropped3, None);
        assert_eq!(events3.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![4]);
    }

    #[tokio::test]
    async fn publish_wakes_notify_waiters() {
        let mut bus = KernelEventBus::new(8);
        let notify = bus.notify_handle();
        let fut = notify.notified();
        tokio::pin!(fut);
        fut.as_mut().enable();
        bus.publish("TurnStarted", None, serde_json::json!({}), 100);
        tokio::time::timeout(std::time::Duration::from_millis(200), fut)
            .await
            .expect("publish must wake notified waiter");
    }
}
