//! Initial policy budgets (doc 01/04/05). Proposed defaults, not measured maxima.

pub const KIB: u64 = 1024;
pub const MIB: u64 = 1024 * KIB;
pub const GIB: u64 = 1024 * MIB;

/// Product cap on a single transfer and the ETA input range.
pub const MAX_TRANSFER_BYTES: u64 = 20 * GIB;
/// Largest integer exactly representable in a JS number.
pub const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
pub const MAX_FILES_PER_SHARE: usize = 100;
pub const MAX_SHARE_TOTAL_BYTES: u64 = 20 * GIB;
pub const MAX_RECEIPTS_PER_SHARE: usize = 32;
pub const MAX_BLOB_FILES_PER_TAB: usize = 100;
pub const PRE_AUTH_QUEUE_PER_SHARE: usize = 16;
pub const ACTIVE_PAKE_PER_SHARE: usize = 2;
pub const AUTH_WAITING_PER_SHARE: usize = 8;
pub const QUEUE_TIMEOUT_S: f64 = 90.0;
pub const PAKE_DEADLINE_S: f64 = 15.0;
pub const ICE_DEADLINE_S: f64 = 30.0;
pub const RECONNECT_DEADLINE_S: f64 = 90.0;
pub const RECONNECTING_AFTER_S: f64 = 10.0;
pub const MAX_RETRIES: u32 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceClass {
    Desktop,
    Mobile,
}

/// Per-device resource policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub device: DeviceClass,
    pub active_shares: usize,
    pub active_receivers_per_share: usize,
    pub transfer_slots: usize,
    pub blob_cap: u64,
    pub initial_window: u64,
    pub max_window: u64,
    pub ack_bytes: u64,
    pub ack_interval_ms: u32,
    pub high_watermark: u64,
    pub low_watermark: u64,
    pub aggregate_budget: u64,
}

impl Policy {
    pub const fn desktop() -> Self {
        Self {
            device: DeviceClass::Desktop,
            active_shares: 4,
            active_receivers_per_share: 3,
            transfer_slots: 4,
            blob_cap: 256 * MIB,
            initial_window: 2 * MIB,
            max_window: 4 * MIB,
            ack_bytes: 256 * KIB,
            ack_interval_ms: 100,
            high_watermark: 512 * KIB,
            low_watermark: 128 * KIB,
            aggregate_budget: 16 * MIB,
        }
    }

    pub const fn mobile() -> Self {
        Self {
            device: DeviceClass::Mobile,
            active_shares: 2,
            active_receivers_per_share: 1,
            transfer_slots: 2,
            blob_cap: 64 * MIB,
            initial_window: 512 * KIB,
            max_window: 2 * MIB,
            ack_bytes: 64 * KIB,
            ack_interval_ms: 50,
            high_watermark: 256 * KIB,
            low_watermark: 64 * KIB,
            aggregate_budget: 8 * MIB,
        }
    }

    pub const fn for_device(device: DeviceClass) -> Self {
        match device {
            DeviceClass::Desktop => Self::desktop(),
            DeviceClass::Mobile => Self::mobile(),
        }
    }
}

/// Retry backoff of 1, 2, 4 s, jittered uniformly into `[base/2, base]`.
pub fn retry_delay_ms(attempt: u32, jitter_unit: f64) -> Option<u32> {
    if attempt >= MAX_RETRIES {
        return None;
    }
    let base = 1000u32 << attempt;
    let j = jitter_unit.clamp(0.0, 1.0);
    Some(base / 2 + (f64::from(base / 2) * j) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mobile_is_tighter() {
        let (d, m) = (Policy::desktop(), Policy::mobile());
        assert!(m.blob_cap < d.blob_cap && m.aggregate_budget < d.aggregate_budget);
        assert!(m.initial_window <= m.max_window && d.initial_window <= d.max_window);
    }

    #[test]
    fn retry_schedule() {
        assert_eq!(retry_delay_ms(0, 1.0), Some(1000));
        assert_eq!(retry_delay_ms(1, 0.0), Some(1000));
        assert_eq!(retry_delay_ms(2, 1.0), Some(4000));
        assert_eq!(retry_delay_ms(3, 0.5), None);
    }

    #[test]
    fn caps_are_safe_integers() {
        const { assert!(MAX_TRANSFER_BYTES < MAX_SAFE_INTEGER) };
    }
}
