use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use dashmap::DashMap;
use netlens_proto::{EngineEvent, InterceptDecision, PendingIntercept};
use tokio::sync::{broadcast, oneshot};

/// Coordinates real-time interception between network handlers and the connected Slint GUI.
/// Interception is strictly disabled in CLI-only `record` mode; it can only be enabled
/// when the IPC server is active and a GUI client toggles it on.
pub struct InterceptController {
    /// True only when running in `serve` mode where a GUI is allowed to intercept.
    allow_interception: bool,
    enabled: AtomicBool,
    pending: DashMap<String, oneshot::Sender<InterceptDecision>>,
    events: broadcast::Sender<EngineEvent>,
}

impl InterceptController {
    pub fn new(allow_interception: bool, events: broadcast::Sender<EngineEvent>) -> Arc<Self> {
        Arc::new(Self {
            allow_interception,
            enabled: AtomicBool::new(false),
            pending: DashMap::new(),
            events,
        })
    }

    pub fn is_allowed(&self) -> bool {
        self.allow_interception
    }

    pub fn is_enabled(&self) -> bool {
        self.allow_interception && self.enabled.load(Ordering::Relaxed)
    }

    pub fn set_enabled(&self, enabled: bool) -> bool {
        if !self.allow_interception {
            return false;
        }
        self.enabled.store(enabled, Ordering::Relaxed);
        if !enabled {
            self.forward_all();
        }
        true
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Pause a matching network item until the Slint GUI sends `Forward`, `Modify`, or `Drop`.
    pub async fn intercept(&self, item: PendingIntercept) -> InterceptDecision {
        if !self.is_enabled() {
            return InterceptDecision::Forward;
        }
        let id = item.intercept_id.clone();
        let (tx, rx) = oneshot::channel();
        self.pending.insert(id.clone(), tx);
        let _ = self.events.send(EngineEvent::InterceptPaused { item });

        match rx.await {
            Ok(decision) => decision,
            Err(_) => InterceptDecision::Forward,
        }
    }

    pub fn resolve(&self, intercept_id: &str, decision: InterceptDecision) -> bool {
        if let Some((_, tx)) = self.pending.remove(intercept_id) {
            let _ = tx.send(decision);
            let _ = self.events.send(EngineEvent::InterceptResolved {
                intercept_id: intercept_id.to_string(),
            });
            true
        } else {
            false
        }
    }

    pub fn forward_all(&self) {
        let keys: Vec<String> = self.pending.iter().map(|e| e.key().clone()).collect();
        for key in keys {
            self.resolve(&key, InterceptDecision::Forward);
        }
    }
}
