//! Hysteria's Brutal congestion control: send at the agreed rate whatever the
//! loss, sizing the window from the RTT and inflating it by the loss rate.
//! Until authentication settles on Brutal, the connection runs BBR.

use quinn::congestion::{BbrConfig, Controller, ControllerFactory};
use quinn_proto::RttEstimator;
use std::{
    any::Any,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

/// Seconds of ack and loss history the ack rate is computed over.
const SLOTS: usize = 5;
/// Below this many samples the loss rate is too noisy to act on.
const MIN_SAMPLES: u64 = 50;
/// Hysteria never assumes more than 20% loss when inflating the window.
const MIN_ACK_RATE: f64 = 0.8;
/// quinn-proto's Pacer refills at 1.25 * window / RTT (RFC draft N = 5/4).
const PACER_GAIN: f64 = 1.25;
/// Compensate for quinn-proto's 1.25x pacer refill so effective send rate is
/// `1.25 * window / rtt == 1.0 * rate / ack_rate` (matching upstream brutal.go).
const WINDOW_GAIN: f64 = 1.0 / PACER_GAIN;

/// Shared with the connection's controller: 0 keeps BBR, otherwise Brutal at
/// this many bytes per second.
#[derive(Clone, Debug, Default)]
pub struct Rate(Arc<AtomicU64>);
impl Rate {
    pub fn set(&self, bytes_per_second: u64) {
        self.0.store(bytes_per_second, Ordering::Relaxed);
    }
    fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

pub struct Factory {
    pub rate: Rate,
    pub initial_cwnd: Option<u64>,
    pub disable_loss_compensation: bool,
}
impl ControllerFactory for Factory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let mut bbr_cfg = BbrConfig::default();
        if let Some(cwnd) = self.initial_cwnd.filter(|&v| v > 0) {
            let initial_bytes = cwnd.saturating_mul(u64::from(current_mtu.max(1200)));
            bbr_cfg.initial_window(initial_bytes);
        }
        Box::new(Adaptive {
            rate: self.rate.clone(),
            bbr: Arc::new(bbr_cfg).build(now, current_mtu),
            brutal: Brutal::new(current_mtu, self.disable_loss_compensation),
        })
    }
}

/// BBR until a Brutal rate is set, then Brutal. Both see every event so the
/// switch needs no warm-up.
struct Adaptive {
    rate: Rate,
    bbr: Box<dyn Controller>,
    brutal: Brutal,
}
impl Controller for Adaptive {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.bbr.on_sent(now, bytes, last_packet_number);
    }
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.bbr.on_ack(now, sent, bytes, app_limited, rtt);
        self.brutal.on_ack(now, bytes, rtt.get());
    }
    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.bbr
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
    }
    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.bbr
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
        self.brutal.on_loss(now, lost_bytes);
    }
    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.bbr.on_mtu_update(new_mtu);
        self.brutal.mtu = u64::from(new_mtu);
    }
    fn window(&self) -> u64 {
        match self.rate.get() {
            0 => self.bbr.window(),
            rate => self.brutal.window(rate),
        }
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            rate: self.rate.clone(),
            bbr: self.bbr.clone_box(),
            brutal: self.brutal.clone(),
        })
    }
    fn initial_window(&self) -> u64 {
        self.bbr.initial_window()
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[derive(Clone)]
struct Brutal {
    mtu: u64,
    rtt: Option<Duration>,
    start: Option<Instant>,
    last_event: Option<Instant>,
    disable_loss_compensation: bool,
    /// (second, acked packets, lost packets), indexed by second modulo SLOTS.
    slots: [(u64, u64, u64); SLOTS],
}
impl Brutal {
    fn new(mtu: u16, disable_loss_compensation: bool) -> Self {
        Self {
            mtu: u64::from(mtu),
            rtt: None,
            start: None,
            last_event: None,
            disable_loss_compensation,
            slots: [(u64::MAX, 0, 0); SLOTS],
        }
    }
    fn slot(&mut self, now: Instant) -> &mut (u64, u64, u64) {
        self.last_event = Some(self.last_event.map_or(now, |prev| prev.max(now)));
        let start = *self.start.get_or_insert(now);
        let second = now.saturating_duration_since(start).as_secs();
        let slot = &mut self.slots[(second % SLOTS as u64) as usize];
        if slot.0 != second {
            *slot = (second, 0, 0);
        }
        slot
    }
    fn packets_for_bytes(&self, bytes: u64) -> u64 {
        if bytes == 0 {
            0
        } else {
            bytes.div_ceil(self.mtu.max(1))
        }
    }
    fn on_ack(&mut self, now: Instant, bytes: u64, rtt: Duration) {
        self.rtt = Some(rtt);
        let pkts = self.packets_for_bytes(bytes);
        if pkts > 0 {
            self.slot(now).1 += pkts;
        }
    }
    fn on_loss(&mut self, now: Instant, bytes: u64) {
        let pkts = self.packets_for_bytes(bytes);
        if pkts > 0 {
            self.slot(now).2 += pkts;
        }
    }
    fn ack_rate_at(&self, now: Instant) -> f64 {
        if self.disable_loss_compensation {
            return 1.0;
        }
        let Some(start) = self.start else {
            return 1.0;
        };
        let effective_now = self.last_event.map_or(now, |last| last.max(now));
        let current_sec = effective_now.saturating_duration_since(start).as_secs();
        let (acked, lost) = self
            .slots
            .iter()
            .filter(|s| s.0 != u64::MAX && s.0 <= current_sec && current_sec - s.0 < SLOTS as u64)
            .fold((0u64, 0u64), |(a, l), s| (a + s.1, l + s.2));
        let samples = acked + lost;
        if samples < MIN_SAMPLES {
            return 1.0;
        }
        (acked as f64 / samples as f64).max(MIN_ACK_RATE)
    }
    fn window_at(&self, rate: u64, now: Instant) -> u64 {
        let floor = 2 * self.mtu;
        let Some(rtt) = self.rtt else {
            return floor.max((rate as f64 * 0.1 * WINDOW_GAIN) as u64);
        };
        let window = rate as f64 * rtt.as_secs_f64() * WINDOW_GAIN / self.ack_rate_at(now);
        (window as u64).max(floor)
    }
    fn window(&self, rate: u64) -> u64 {
        self.window_at(rate, Instant::now())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_matches_target_pacing_rate_under_quinn_pacer() {
        let start = Instant::now();
        let mut brutal = Brutal::new(1200, false);
        let rate = 10_000_000u64; // 10 MB/s
        let rtt = Duration::from_millis(100);

        // Before any RTT sample: 100ms at target rate compensated by WINDOW_GAIN.
        assert_eq!(brutal.window_at(rate, start), 800_000);

        // With 0% loss, quinn-proto's Pacer refills at 1.25 * window / rtt == 1.0 * rate.
        brutal.on_ack(start, 1200 * 100, rtt);
        let win = brutal.window_at(rate, start);
        assert_eq!(win, 800_000);
        let effective_send_rate = PACER_GAIN * win as f64 / rtt.as_secs_f64();
        assert!((effective_send_rate - rate as f64).abs() < 1.0);

        // 11 lost of 111 packets -> ack_rate = 100 / 111; effective pacing rate = rate / ack_rate.
        brutal.on_loss(start, 1200 * 11);
        let win_loss = brutal.window_at(rate, start);
        assert_eq!(win_loss, 888_000);
        let expected_rate = rate as f64 / (100.0 / 111.0);
        let effective_loss_rate = PACER_GAIN * win_loss as f64 / rtt.as_secs_f64();
        assert!((effective_loss_rate - expected_rate).abs() < 10.0);

        // Loss beyond 20% is capped at MIN_ACK_RATE = 0.8 -> window = 800_000 / 0.8 = 1_000_000.
        brutal.on_loss(start, 1200 * 1000);
        let win_capped = brutal.window_at(rate, start);
        assert_eq!(win_capped, 1_000_000);
        let effective_capped_rate = PACER_GAIN * win_capped as f64 / rtt.as_secs_f64();
        assert!((effective_capped_rate - (rate as f64 / MIN_ACK_RATE)).abs() < 1.0);

        // Stale loss slots expire against current `now` even with no new ACK/loss events!
        assert_eq!(
            brutal.ack_rate_at(start + Duration::from_secs(SLOTS as u64)),
            1.0
        );
        assert_eq!(
            brutal.window_at(rate, start + Duration::from_secs(SLOTS as u64)),
            800_000
        );

        // The window floor matches upstream brutal.go (2 * mtu).
        assert_eq!(brutal.window_at(1, start), 2400);
    }

    #[test]
    fn small_packets_and_zero_byte_ecn_events_count_cleanly() {
        let start = Instant::now();
        let mut brutal = Brutal::new(1200, false);
        let rtt = Duration::from_millis(50);
        // 50 small 100-byte packets + 10 lost 100-byte packets = 60 packet samples >= MIN_SAMPLES.
        for _ in 0..50 {
            brutal.on_ack(start, 100, rtt);
        }
        // ECN CE mark with 0 lost bytes must not affect loss rate.
        brutal.on_loss(start, 0);
        assert_eq!(brutal.ack_rate_at(start), 1.0);

        for _ in 0..10 {
            brutal.on_loss(start, 100);
        }
        let expected_ack_rate = 50.0 / 60.0;
        assert!((brutal.ack_rate_at(start) - expected_ack_rate).abs() < 1e-6);
    }

    #[test]
    fn disable_loss_compensation_keeps_ack_rate_at_one() {
        let start = Instant::now();
        let mut brutal = Brutal::new(1200, true);
        let rate = 10_000_000u64;
        let rtt = Duration::from_millis(100);
        brutal.on_ack(start, 1200 * 80, rtt);
        brutal.on_loss(start, 1200 * 20);
        assert!((brutal.ack_rate_at(start) - 1.0).abs() < 1e-6);
        assert_eq!(brutal.window_at(rate, start), 800_000);
    }
}
