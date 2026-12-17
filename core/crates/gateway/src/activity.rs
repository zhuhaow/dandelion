//! Shared idle deadline for TCP relays and HTTP uploads.
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use tokio::time::Instant;

pub(crate) struct ActivityTracker {
    epoch: Instant,
    last_active_ns: AtomicU64,
}

impl ActivityTracker {
    pub(crate) fn new() -> Self {
        Self {
            epoch: Instant::now(),
            last_active_ns: AtomicU64::new(0),
        }
    }

    pub(crate) fn touch(&self) {
        let elapsed = self.epoch.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        self.last_active_ns.store(elapsed, Ordering::Release);
    }

    pub(crate) async fn wait_idle(&self, timeout: Duration) {
        loop {
            let last_ns = self.last_active_ns.load(Ordering::Acquire);
            let now = Instant::now();
            match self
                .epoch
                .checked_add(Duration::from_nanos(last_ns).saturating_add(timeout))
            {
                Some(deadline) if now < deadline => {
                    tokio::time::sleep_until(deadline).await;
                }
                None => {
                    tokio::time::sleep_until(now + timeout).await;
                }
                _ => return,
            }
        }
    }
}
