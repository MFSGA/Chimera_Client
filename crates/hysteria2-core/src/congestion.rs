use std::{
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

use quinn_proto::congestion::{
    Bbr, BbrConfig, Controller, ControllerFactory, ControllerMetrics,
};

const DEFAULT_CWND_PACKETS: u64 = 32;

pub struct DynCongestion {
    cwnd_packets: u64,
}

impl DynCongestion {
    pub fn new(cwnd_packets: Option<u64>) -> Self {
        Self {
            cwnd_packets: cwnd_packets
                .filter(|value| *value > 0)
                .unwrap_or(DEFAULT_CWND_PACKETS),
        }
    }
}

impl ControllerFactory for DynCongestion {
    fn build(
        self: Arc<Self>,
        _now: Instant,
        current_mtu: u16,
    ) -> Box<dyn Controller> {
        let mut bbr_config = BbrConfig::default();
        let cwnd_bytes = self.cwnd_packets.saturating_mul(current_mtu as u64);
        let min_cwnd_bytes = 2 * current_mtu as u64;
        bbr_config
            .initial_window(cwnd_bytes.clamp(min_cwnd_bytes, MAX_PACED_WINDOW));

        let bbr = Bbr::new(Arc::new(bbr_config), current_mtu);
        Box::new(DynController::new(Box::new(bbr)))
    }
}

const SLOT_COUNT: u64 = 5;
const MIN_SAMPLE_PACKETS: u64 = 50;
const MIN_ACK_RATE: f64 = 0.8;
// Quinn already paces from cwnd/RTT. Allow for delayed ACKs without doubling
// the negotiated rate. Bound the window where Quinn still enables pacing.
const CONGESTION_WINDOW_MULTIPLIER: f64 = 1.25;
const MAX_PACED_WINDOW: u64 = u32::MAX as u64;

#[derive(Copy, Clone)]
struct SlotInfo {
    time: u64,
    acked_bytes: u64,
    lost_bytes: u64,
}

#[derive(Clone)]
pub struct Brutal {
    bps: u64,
    acked_bytes: u64,
    slots: [SlotInfo; SLOT_COUNT as usize],
    ack_rate: f64,
    max_datagram_size: u64,
    rtt: Duration,
    start_time: Instant,
}

impl Brutal {
    pub fn new(bps: u64, current_mtu: u16) -> Self {
        Self {
            bps,
            acked_bytes: 0,
            slots: [SlotInfo {
                time: 0,
                acked_bytes: 0,
                lost_bytes: 0,
            }; SLOT_COUNT as usize],
            ack_rate: 1.0,
            max_datagram_size: u64::from(current_mtu),
            rtt: Duration::ZERO,
            start_time: Instant::now(),
        }
    }

    fn record_congestion_sample(&mut self, now: Instant, lost_bytes: u64) {
        let slot_time = now.saturating_duration_since(self.start_time).as_secs();
        let slot_idx = (slot_time % SLOT_COUNT) as usize;

        if self.slots[slot_idx].time != slot_time {
            self.slots[slot_idx] = SlotInfo {
                time: slot_time,
                acked_bytes: self.acked_bytes,
                lost_bytes,
            };
        } else {
            self.slots[slot_idx].acked_bytes = self.slots[slot_idx]
                .acked_bytes
                .saturating_add(self.acked_bytes);
            self.slots[slot_idx].lost_bytes =
                self.slots[slot_idx].lost_bytes.saturating_add(lost_bytes);
        }

        self.acked_bytes = 0;

        let (acked_bytes, lost_bytes) = self
            .slots
            .iter()
            .filter(|slot| slot_time.saturating_sub(slot.time) < SLOT_COUNT)
            .fold((0_u64, 0_u64), |(acked, lost), slot| {
                (
                    acked.saturating_add(slot.acked_bytes),
                    lost.saturating_add(slot.lost_bytes),
                )
            });

        let sample_bytes = acked_bytes.saturating_add(lost_bytes);
        let min_sample_bytes =
            MIN_SAMPLE_PACKETS.saturating_mul(self.max_datagram_size);
        self.ack_rate = if sample_bytes < min_sample_bytes {
            1.0
        } else {
            (acked_bytes as f64 / sample_bytes as f64).max(MIN_ACK_RATE)
        };
    }
}

impl Controller for Brutal {
    fn initial_window(&self) -> u64 {
        self.window()
    }

    fn window(&self) -> u64 {
        // Quinn blocks at >= cwnd, and can account for both the next
        // datagram and one coalesced segment. Pacing belongs to Quinn:
        // a zero window cannot be refilled from a future on_sent callback.
        let floor = 2 * self.max_datagram_size + 1;
        if self.rtt.is_zero() {
            return 10_240.max(floor);
        }
        let window =
            self.bps as f64 * self.rtt.as_secs_f64() * CONGESTION_WINDOW_MULTIPLIER
                / self.ack_rate;
        (window as u64).clamp(floor, MAX_PACED_WINDOW)
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.max_datagram_size = new_mtu as u64;
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        _in_flight: u64,
        _app_limited: bool,
        _largest_packet_num_acked: Option<u64>,
    ) {
        // Age out loss compensation even if no new packets were lost.
        self.record_congestion_sample(now, 0);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.record_congestion_sample(now, lost_bytes);
    }

    fn on_ack(
        &mut self,
        _now: Instant,
        _sent: Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        self.rtt = rtt.get();
        self.acked_bytes = self.acked_bytes.saturating_add(bytes);
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

pub struct DynController(Arc<RwLock<Box<dyn Controller>>>);

impl DynController {
    fn new(controller: Box<dyn Controller>) -> Self {
        Self(Arc::new(RwLock::new(controller)))
    }

    pub fn set_controller(&self, controller: Box<dyn Controller>) {
        *self
            .0
            .write()
            .expect("hysteria2 dyn controller lock poisoned") = controller;
    }
}

impl Controller for DynController {
    fn initial_window(&self) -> u64 {
        self.0
            .read()
            .expect("hysteria2 dyn controller lock poisoned")
            .initial_window()
    }

    fn window(&self) -> u64 {
        self.0
            .read()
            .expect("hysteria2 dyn controller lock poisoned")
            .window()
            .min(MAX_PACED_WINDOW)
    }

    fn metrics(&self) -> ControllerMetrics {
        self.0
            .read()
            .expect("hysteria2 dyn controller lock poisoned")
            .metrics()
    }

    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.0
            .write()
            .expect("hysteria2 dyn controller lock poisoned")
            .on_sent(now, bytes, last_packet_number);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.0
            .write()
            .expect("hysteria2 dyn controller lock poisoned")
            .on_mtu_update(new_mtu);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.0
            .write()
            .expect("hysteria2 dyn controller lock poisoned")
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.0
            .write()
            .expect("hysteria2 dyn controller lock poisoned")
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        self.0
            .write()
            .expect("hysteria2 dyn controller lock poisoned")
            .on_ack(now, sent, bytes, app_limited, rtt);
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self(self.0.clone()))
    }

    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INITIAL_PACKET_SIZE_IPV4: u64 = 1252;

    #[derive(Clone)]
    struct MetricsController;

    impl Controller for MetricsController {
        fn on_sent(&mut self, _now: Instant, _bytes: u64, _last_packet_number: u64) {
        }

        fn on_congestion_event(
            &mut self,
            _now: Instant,
            _sent: Instant,
            _is_persistent_congestion: bool,
            _lost_bytes: u64,
        ) {
        }

        fn on_mtu_update(&mut self, _new_mtu: u16) {}

        fn window(&self) -> u64 {
            123
        }

        fn metrics(&self) -> ControllerMetrics {
            let mut metrics = ControllerMetrics::default();
            metrics.congestion_window = 123;
            metrics.ssthresh = Some(456);
            metrics.pacing_rate = Some(789);
            metrics
        }

        fn clone_box(&self) -> Box<dyn Controller> {
            Box::new(self.clone())
        }

        fn initial_window(&self) -> u64 {
            123
        }

        fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
            self
        }
    }

    #[test]
    fn dyn_controller_forwards_controller_metrics() {
        let controller = DynController::new(Box::new(MetricsController));
        let metrics = controller.metrics();

        assert_eq!(metrics.congestion_window, 123);
        assert_eq!(metrics.ssthresh, Some(456));
        assert_eq!(metrics.pacing_rate, Some(789));
    }

    #[test]
    fn oversized_windows_keep_quinn_pacing_enabled() {
        let now = Instant::now();
        let controller =
            Arc::new(DynCongestion::new(Some(u64::MAX))).build(now, 1452);
        assert_eq!(controller.initial_window(), MAX_PACED_WINDOW);

        // Model the larger window that BBR can reach after startup ACKs.
        let mut config = BbrConfig::default();
        config.initial_window(MAX_PACED_WINDOW + 1452);
        let grown = Bbr::new(Arc::new(config), 1452);
        assert!(grown.window() > MAX_PACED_WINDOW);
        assert_eq!(
            DynController::new(Box::new(grown)).window(),
            MAX_PACED_WINDOW
        );

        let mut brutal = Brutal::new(u64::MAX, 1452);
        brutal.rtt = Duration::from_secs(1);
        assert_eq!(brutal.window(), MAX_PACED_WINDOW);
    }

    #[test]
    fn cloned_quinn_state_installs_brutal_on_the_live_controller() {
        let live = Arc::new(DynCongestion::new(None)).build(Instant::now(), 1252);
        let state = live
            .clone_box()
            .into_any()
            .downcast::<DynController>()
            .expect("dynamic congestion controller");
        state.set_controller(Box::new(Brutal::new(1_000_000, 1252)));
        assert_eq!(live.window(), 10_240);
    }

    #[test]
    fn brutal_burst_does_not_permanently_close_the_send_window() {
        let mut controller = Brutal::new(1_000_000, 1252);
        let now = controller.start_time;
        for packet in 0..10 {
            controller.on_sent(now, INITIAL_PACKET_SIZE_IPV4, packet);
        }
        controller.on_end_acks(now + Duration::from_millis(30), 0, false, Some(9));
        assert!(controller.window() > 2 * INITIAL_PACKET_SIZE_IPV4);
    }

    #[test]
    fn brutal_low_rate_still_allows_a_coalesced_datagram() {
        let mut controller = Brutal::new(1, 1252);
        controller.rtt = Duration::from_millis(10);
        controller.on_mtu_update(1452);
        assert!(controller.window() > 2 * 1452);
    }

    #[test]
    fn brutal_ack_only_batches_expire_loss_compensation() {
        let mut controller = Brutal::new(1_000_000, 1252);
        let start = controller.start_time;
        controller.acked_bytes = 40 * INITIAL_PACKET_SIZE_IPV4;
        controller.on_congestion_event(
            start,
            start,
            false,
            10 * INITIAL_PACKET_SIZE_IPV4,
        );
        assert_eq!(controller.ack_rate, MIN_ACK_RATE);
        controller.acked_bytes = 50 * INITIAL_PACKET_SIZE_IPV4;
        controller.on_end_acks(
            start + Duration::from_secs(SLOT_COUNT),
            0,
            false,
            Some(100),
        );
        assert_eq!(controller.ack_rate, 1.0);
        assert_eq!(controller.acked_bytes, 0);
    }

    #[test]
    fn brutal_records_acknowledged_and_lost_bytes_without_connection_stats() {
        let mut controller = Brutal::new(1_000_000, 1252);
        let now = Instant::now();
        controller.acked_bytes = 45 * INITIAL_PACKET_SIZE_IPV4;

        controller.record_congestion_sample(now, 5 * INITIAL_PACKET_SIZE_IPV4);

        assert!((controller.ack_rate - 0.9).abs() < f64::EPSILON);
        assert_eq!(controller.acked_bytes, 0);
    }

    #[test]
    fn brutal_ignores_small_byte_samples_until_enough_data_is_observed() {
        let mut controller = Brutal::new(1_000_000, 1252);
        let now = Instant::now();
        controller.acked_bytes =
            MIN_SAMPLE_PACKETS * controller.max_datagram_size - 1;

        controller.record_congestion_sample(now, 0);

        assert_eq!(controller.ack_rate, 1.0);
    }

    #[test]
    fn dyn_congestion_applies_cwnd_packets() {
        let mtu = 1_250;
        let controller =
            Arc::new(DynCongestion::new(Some(8))).build(Instant::now(), mtu);
        assert_eq!(controller.initial_window(), 8 * mtu as u64);
    }

    #[test]
    fn dyn_congestion_uses_mihomo_default_cwnd_packets() {
        let mtu = 1_250;
        let controller =
            Arc::new(DynCongestion::new(None)).build(Instant::now(), mtu);
        assert_eq!(
            controller.initial_window(),
            DEFAULT_CWND_PACKETS * mtu as u64
        );
    }

    #[test]
    fn dyn_congestion_treats_zero_cwnd_as_default() {
        let mtu = 1_250;
        let controller =
            Arc::new(DynCongestion::new(Some(0))).build(Instant::now(), mtu);
        assert_eq!(
            controller.initial_window(),
            DEFAULT_CWND_PACKETS * mtu as u64
        );
    }

    #[test]
    fn dyn_congestion_enforces_two_packet_minimum() {
        let mtu = 1_250;
        let controller =
            Arc::new(DynCongestion::new(Some(1))).build(Instant::now(), mtu);
        assert_eq!(controller.initial_window(), 2 * mtu as u64);
    }
}
