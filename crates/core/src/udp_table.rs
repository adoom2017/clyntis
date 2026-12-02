//! UDP bookkeeping for the TUN loop: sessions (one per source and target),
//! and why a new one is refused.
//!
//! Admission order for a datagram that has no session yet: the memory guard
//! (ordinary sessions only), then the session budget (a few sessions stay
//! reserved for hijacked DNS so data flows cannot starve name lookups).
use super::Flow;
use std::{
    collections::HashMap,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use tokio::{sync::mpsc, time::Instant};

/// Sessions only hijacked DNS may use once data flows fill the rest.
pub(super) const DNS_RESERVE: usize = 16;
/// One ICMP error per refused flow and window: enough for the app to give up
/// or fall back, without answering every retransmission.
pub(super) const REFUSAL_NOTICE_EVERY: Duration = Duration::from_secs(1);
/// Unreplied probes older than this can be evicted when the table or a source
/// hits its cap.
pub(super) const UNREPLIED_EVICT_AFTER: Duration = Duration::from_secs(3);
/// Idle replied QUIC (UDP/443) sessions older than this can be evicted under
/// global pressure before touching non-443 long-lived UDP flows.
pub(super) const QUIC_IDLE_EVICT_AFTER: Duration = Duration::from_secs(6);
/// Idle replied sessions older than this can be evicted under global pressure.
pub(super) const IDLE_EVICT_AFTER: Duration = Duration::from_secs(15);
/// Per-source replied sessions idle this long can be evicted when that single
/// source hits its per-source cap.
pub(super) const PER_SOURCE_EVICT_IDLE: Duration = Duration::from_secs(2);
const HEAVY_SOURCE_THRESHOLD: usize = 16;

pub(super) struct UdpFlow {
    pub(super) input: mpsc::Sender<Vec<u8>>,
    pub(super) task: tokio::task::AbortHandle,
    /// Tells this session's completion and replies from a later session that
    /// reuses the same source and target.
    pub(super) generation: u64,
    dns: bool,
    last_active: Instant,
    replied: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Admit {
    Existing,
    AdmitNew { evicted: bool },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Refusal {
    /// The memory guard refuses new flows.
    Memory,
    /// Every session slot is in use.
    Sessions,
}

/// Datagrams dropped or refused, by where, since the TUN started. Session
/// tasks hold a reference to count their own drops.
#[derive(Default, Debug)]
pub(super) struct Drops {
    pub(super) memory: AtomicU64,
    pub(super) sessions: AtomicU64,
    pub(super) evicted: AtomicU64,
    /// A session's upload queue was full.
    pub(super) input_full: AtomicU64,
    /// The shared reply queue to the TUN loop was full.
    pub(super) reply_full: AtomicU64,
    /// Hijacked DNS queries the resolver failed or did not answer in time.
    /// Logged as a periodic summary: one line per failure floods the log,
    /// none left resolver outages invisible at the info level.
    pub(super) dns_failed: AtomicU64,
    pub(super) dns_timed_out: AtomicU64,
    pub(super) last_dns_error: std::sync::Mutex<Option<String>>,
}
impl Drops {
    pub(super) fn dns_failure(&self, error: Option<&anyhow::Error>) {
        match error {
            Some(error) => {
                self.dns_failed.fetch_add(1, Ordering::Relaxed);
                *self.last_dns_error.lock().unwrap() = Some(format!("{error:#}"));
            }
            None => {
                self.dns_timed_out.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    pub(super) fn refused(&self, refusal: Refusal) {
        match refusal {
            Refusal::Memory => &self.memory,
            Refusal::Sessions => &self.sessions,
        }
        .fetch_add(1, Ordering::Relaxed);
    }
    pub(super) fn snapshot(&self) -> [u64; 7] {
        let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        [
            load(&self.memory),
            load(&self.sessions),
            load(&self.input_full),
            load(&self.reply_full),
            clyntis_protocol::drops::XUDP_INBOX_FULL.load(Ordering::Relaxed),
            clyntis_protocol::drops::HYSTERIA2_INBOX_FULL.load(Ordering::Relaxed),
            load(&self.evicted),
        ]
    }
}

pub(super) struct UdpTable {
    pub(super) flows: HashMap<Flow, UdpFlow>,
    max_sessions: usize,
    max_per_source: usize,
    dns_sessions: usize,
    by_source: HashMap<smoltcp::wire::IpEndpoint, usize>,
    next_generation: u64,
    noticed: HashMap<Flow, Instant>,
}

impl UdpTable {
    pub(super) fn new(max_sessions: usize, max_per_source: usize) -> Self {
        Self {
            flows: HashMap::new(),
            max_sessions,
            max_per_source,
            dns_sessions: 0,
            by_source: HashMap::new(),
            next_generation: 0,
            noticed: HashMap::new(),
        }
    }

    fn find_per_source_victim(
        &self,
        source: smoltcp::wire::IpEndpoint,
        now: Instant,
    ) -> Option<Flow> {
        let oldest_unreplied = self
            .flows
            .iter()
            .filter(|(k, f)| !f.dns && k.source == source && !f.replied)
            .min_by_key(|(_, f)| f.last_active)
            .map(|(k, _)| *k);
        if oldest_unreplied.is_some() {
            return oldest_unreplied;
        }
        self.flows
            .iter()
            .filter(|(k, f)| {
                !f.dns
                    && k.source == source
                    && f.replied
                    && now.saturating_duration_since(f.last_active) >= PER_SOURCE_EVICT_IDLE
            })
            .min_by_key(|(_, f)| f.last_active)
            .map(|(k, _)| *k)
    }

    fn find_global_victim_with_rank(&self, now: Instant) -> Option<(u8, Instant, Flow)> {
        if let Some((k, f)) = self
            .flows
            .iter()
            .filter(|(_, f)| {
                !f.dns
                    && !f.replied
                    && now.saturating_duration_since(f.last_active) >= UNREPLIED_EVICT_AFTER
            })
            .min_by_key(|(_, f)| f.last_active)
        {
            return Some((0, f.last_active, *k));
        }
        if let Some((&heavy_source, _)) = self
            .by_source
            .iter()
            .filter(|(_, count)| **count >= HEAVY_SOURCE_THRESHOLD)
            .max_by_key(|(_, count)| *count)
            && let Some((k, f)) = self
                .flows
                .iter()
                .filter(|(k, f)| {
                    !f.dns
                        && k.source == heavy_source
                        && now.saturating_duration_since(f.last_active) >= UNREPLIED_EVICT_AFTER
                })
                .min_by_key(|(_, f)| f.last_active)
        {
            return Some((1, f.last_active, *k));
        }
        if let Some((k, f)) = self
            .flows
            .iter()
            .filter(|(k, f)| {
                !f.dns
                    && f.replied
                    && k.target.port == 443
                    && now.saturating_duration_since(f.last_active) >= QUIC_IDLE_EVICT_AFTER
            })
            .min_by_key(|(_, f)| f.last_active)
        {
            return Some((2, f.last_active, *k));
        }
        self.flows
            .iter()
            .filter(|(_, f)| {
                !f.dns
                    && f.replied
                    && now.saturating_duration_since(f.last_active) >= IDLE_EVICT_AFTER
            })
            .min_by_key(|(_, f)| f.last_active)
            .map(|(k, f)| (3, f.last_active, *k))
    }

    fn find_global_victim(&self, now: Instant) -> Option<Flow> {
        self.find_global_victim_with_rank(now)
            .map(|(_, _, flow)| flow)
    }

    pub(super) fn data_sessions(&self) -> usize {
        self.flows.len() - self.dns_sessions
    }

    pub(super) fn data_limit(&self) -> usize {
        self.max_sessions.saturating_sub(DNS_RESERVE)
    }

    pub(super) fn max_sessions(&self) -> usize {
        self.max_sessions
    }

    pub(super) fn peek_global_victim(&self, now: Instant) -> Option<(u8, Instant)> {
        self.find_global_victim_with_rank(now)
            .map(|(tier, active, _)| (tier, active))
    }

    pub(super) fn evict_global(&mut self, now: Instant) -> bool {
        let Some(victim) = self.find_global_victim(now) else {
            return false;
        };
        if let Some(removed) = self.remove(&victim) {
            removed.task.abort();
            return true;
        }
        false
    }

    /// Enforces the per-source session cap for a non-DNS flow, evicting a
    /// stale flow from the same source if needed. Returns `Ok(true)` if a flow
    /// was evicted, `Ok(false)` if the source is below cap, or `Err` if the
    /// source is at cap with no evictable victim.
    pub(super) fn evict_per_source(
        &mut self,
        source: smoltcp::wire::IpEndpoint,
        now: Instant,
    ) -> Result<bool, Refusal> {
        if self.by_source.get(&source).copied().unwrap_or(0) < self.max_per_source {
            return Ok(false);
        }
        let Some(victim) = self.find_per_source_victim(source, now) else {
            return Err(Refusal::Sessions);
        };
        if let Some(removed) = self.remove(&victim) {
            removed.task.abort();
            return Ok(true);
        }
        Ok(false)
    }

    /// Whether `flow` may have a new session, evicting a stale flow if needed.
    #[cfg(test)]
    pub(super) fn admit_or_evict(
        &mut self,
        flow: &Flow,
        dns: bool,
        shedding: bool,
        now: Instant,
    ) -> Result<Admit, Refusal> {
        self.admit_or_evict_with_extra(flow, dns, shedding, 0, now)
    }

    /// Same as [`Self::admit_or_evict`], accounting for `extra_data` sessions
    /// held outside `UdpTable` (such as multiplexed direct UDP source ports).
    pub(super) fn admit_or_evict_with_extra(
        &mut self,
        flow: &Flow,
        dns: bool,
        shedding: bool,
        extra_data: usize,
        now: Instant,
    ) -> Result<Admit, Refusal> {
        if self.flows.contains_key(flow) {
            return Ok(Admit::Existing);
        }
        // DNS keeps working under memory pressure: its sessions are small,
        // short (15 s idle) and every other flow needs names.
        if shedding && !dns {
            return Err(Refusal::Memory);
        }
        let mut evicted = if dns {
            false
        } else {
            self.evict_per_source(flow.source, now)?
        };
        let used = self.flows.len() + extra_data;
        let limit = if dns {
            self.max_sessions
        } else {
            self.max_sessions.saturating_sub(DNS_RESERVE)
        };
        let counted = if dns {
            used
        } else {
            (self.flows.len() - self.dns_sessions) + extra_data
        };
        if counted >= limit || used >= self.max_sessions {
            if dns {
                return Err(Refusal::Sessions);
            }
            let Some(victim) = self.find_global_victim(now) else {
                return Err(Refusal::Sessions);
            };
            if let Some(removed) = self.remove(&victim) {
                removed.task.abort();
                evicted = true;
            }
        }
        Ok(Admit::AdmitNew { evicted })
    }

    /// Records a new session.
    pub(super) fn insert(
        &mut self,
        flow: Flow,
        dns: bool,
        now: Instant,
        input: mpsc::Sender<Vec<u8>>,
        task: impl FnOnce(u64) -> tokio::task::AbortHandle,
    ) -> u64 {
        self.next_generation += 1;
        let generation = self.next_generation;
        if dns {
            self.dns_sessions += 1;
        } else {
            *self.by_source.entry(flow.source).or_insert(0) += 1;
        }
        self.flows.insert(
            flow,
            UdpFlow {
                input,
                task: task(generation),
                generation,
                dns,
                last_active: now,
                replied: false,
            },
        );
        generation
    }

    pub(super) fn touch_uplink(&mut self, flow: &Flow, now: Instant) {
        if let Some(state) = self.flows.get_mut(flow) {
            state.last_active = now;
        }
    }

    pub(super) fn touch_reply(&mut self, flow: &Flow, generation: u64, now: Instant) {
        if let Some(state) = self.flows.get_mut(flow)
            && state.generation == generation
        {
            state.last_active = now;
            state.replied = true;
        }
    }

    /// A session task finished. A stale completion (the flow already has a
    /// newer session) changes nothing.
    pub(super) fn ended(&mut self, flow: &Flow, generation: u64) -> bool {
        if self
            .flows
            .get(flow)
            .is_none_or(|f| f.generation != generation)
        {
            return false;
        }
        self.remove(flow);
        true
    }

    fn remove(&mut self, flow: &Flow) -> Option<UdpFlow> {
        let state = self.flows.remove(flow)?;
        if state.dns {
            self.dns_sessions -= 1;
        } else if let Some(count) = self.by_source.get_mut(&flow.source) {
            if *count <= 1 {
                self.by_source.remove(&flow.source);
            } else {
                *count -= 1;
            }
        }
        Some(state)
    }

    /// Purges stale non-DNS sessions under memory pressure; returns count freed.
    pub(super) fn purge_stale(&mut self, now: Instant, max_idle: Duration) -> usize {
        let quic_max_idle = QUIC_IDLE_EVICT_AFTER.min(max_idle);
        let victims: Vec<Flow> = self
            .flows
            .iter()
            .filter(|(k, f)| {
                !f.dns && {
                    let idle = now.saturating_duration_since(f.last_active);
                    (!f.replied && idle >= PER_SOURCE_EVICT_IDLE)
                        || (k.target.port == 443 && idle >= quic_max_idle)
                        || idle >= max_idle
                }
            })
            .map(|(k, _)| *k)
            .collect();
        let count = victims.len();
        for flow in victims {
            if let Some(removed) = self.remove(&flow) {
                removed.task.abort();
            }
        }
        count
    }

    /// Whether a reply from `generation` belongs to an older session than the
    /// flow's current one. Replies of a session that just ended, with nothing
    /// newer on its source and target, are still delivered.
    pub(super) fn superseded(&self, flow: &Flow, generation: u64) -> bool {
        self.flows
            .get(flow)
            .is_some_and(|f| f.generation != generation)
    }

    /// Whether a refused flow gets an ICMP error now (at most once a window).
    pub(super) fn notice(&mut self, flow: Flow, now: Instant) -> bool {
        match self.noticed.get(&flow) {
            Some(at) if now.duration_since(*at) < REFUSAL_NOTICE_EVERY => false,
            _ => {
                self.noticed.insert(flow, now);
                true
            }
        }
    }

    /// Drops old refusal notices.
    pub(super) fn expire(&mut self, now: Instant) {
        self.noticed
            .retain(|_, at| now.duration_since(*at) < REFUSAL_NOTICE_EVERY);
    }

    /// Ends every session (connected or still dialing). Returns how many
    /// sessions were released.
    pub(super) fn purge(&mut self) -> usize {
        let sessions = self.flows.len();
        for (_, state) in self.flows.drain() {
            state.task.abort();
        }
        self.dns_sessions = 0;
        self.by_source.clear();
        sessions
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::wire::{IpAddress, IpEndpoint};

    /// Room for a few data sessions besides the DNS reserve.
    const SESSIONS: usize = DNS_RESERVE + 8;

    fn endpoint(last: u8, port: u16) -> IpEndpoint {
        IpEndpoint::new(IpAddress::v4(203, 0, 113, last), port)
    }
    fn flow(source_port: u16, target: IpEndpoint) -> Flow {
        Flow {
            source: IpEndpoint::new(IpAddress::v4(198, 18, 0, 2), source_port),
            target,
            tcp: false,
        }
    }
    fn task() -> tokio::task::AbortHandle {
        tokio::spawn(std::future::pending::<()>()).abort_handle()
    }
    fn open(table: &mut UdpTable, flow: Flow, dns: bool, now: Instant) -> u64 {
        let (input, _) = mpsc::channel(1);
        table.insert(flow, dns, now, input, |_| task())
    }

    #[tokio::test]
    async fn data_flows_leave_room_for_dns() {
        let now = Instant::now();
        let mut table = UdpTable::new(DNS_RESERVE + 2, DNS_RESERVE + 2);
        let target = endpoint(1, 443);
        let dns = endpoint(53, 53);
        for port in 0..2 {
            let flow = flow(40000 + port, target);
            assert_eq!(
                table.admit_or_evict(&flow, false, false, now),
                Ok(Admit::AdmitNew { evicted: false })
            );
            open(&mut table, flow, false, now);
        }
        assert_eq!(
            table.admit_or_evict(&flow(40100, target), false, false, now),
            Err(Refusal::Sessions)
        );
        for port in 0..DNS_RESERVE as u16 {
            let flow = flow(50000 + port, dns);
            assert_eq!(
                table.admit_or_evict(&flow, true, false, now),
                Ok(Admit::AdmitNew { evicted: false })
            );
            open(&mut table, flow, true, now);
        }
        assert_eq!(
            table.admit_or_evict(&flow(51000, dns), true, false, now),
            Err(Refusal::Sessions)
        );
        // An existing session is never refused, whatever the budget.
        assert_eq!(
            table.admit_or_evict(&flow(40000, target), false, false, now),
            Ok(Admit::Existing)
        );
    }

    #[tokio::test]
    async fn memory_pressure_refuses_new_sessions_on_known_targets_too() {
        let now = Instant::now();
        let mut table = UdpTable::new(SESSIONS, SESSIONS);
        let target = endpoint(1, 443);
        open(&mut table, flow(40000, target), false, now);
        assert_eq!(
            table.admit_or_evict(&flow(40000, target), false, true, now),
            Ok(Admit::Existing)
        );
        assert_eq!(
            table.admit_or_evict(&flow(40001, target), false, true, now),
            Err(Refusal::Memory)
        );
        // Name lookups go on.
        let dns = endpoint(53, 53);
        assert_eq!(
            table.admit_or_evict(&flow(50000, dns), true, true, now),
            Ok(Admit::AdmitNew { evicted: false })
        );
    }

    #[tokio::test]
    async fn a_stale_completion_or_reply_does_not_touch_a_newer_session() {
        let now = Instant::now();
        let mut table = UdpTable::new(SESSIONS, SESSIONS);
        let target = endpoint(1, 443);
        let reused = flow(40000, target);
        let old = open(&mut table, reused, false, now);
        assert!(table.ended(&reused, old));
        let new = open(&mut table, reused, false, now);
        assert!(
            !table.ended(&reused, old),
            "an old completion removed the new session"
        );
        assert!(table.superseded(&reused, old) && !table.superseded(&reused, new));
        table.ended(&reused, new);
        assert!(
            !table.superseded(&reused, new),
            "the last session's replies still go out"
        );
    }

    #[tokio::test]
    async fn purging_releases_sessions() {
        let now = Instant::now();
        let mut table = UdpTable::new(SESSIONS, SESSIONS);
        for last in 1..=3 {
            let target = endpoint(last, 443);
            open(&mut table, flow(40000, target), false, now);
        }
        assert_eq!(table.purge(), 3);
        assert!(table.flows.is_empty());
        assert_eq!(
            table.admit_or_evict(&flow(40000, endpoint(1, 443)), false, false, now),
            Ok(Admit::AdmitNew { evicted: false })
        );
    }

    #[test]
    fn refusals_are_noticed_at_most_once_a_window() {
        let mut table = UdpTable::new(1, 1);
        let refused = flow(40000, endpoint(1, 443));
        let start = Instant::now();
        assert!(table.notice(refused, start));
        assert!(!table.notice(refused, start + Duration::from_millis(500)));
        assert!(table.notice(refused, start + REFUSAL_NOTICE_EVERY));
    }

    #[tokio::test(start_paused = true)]
    async fn single_source_pcdn_flood_evicts_own_stale_flows_without_starving_others() {
        let t0 = Instant::now();
        let mut table = UdpTable::new(DNS_RESERVE + 10, 4);
        for last in 1..=4 {
            let f = flow(40000, endpoint(last, 443));
            let at = t0 + Duration::from_millis(u64::from(last));
            assert_eq!(
                table.admit_or_evict(&f, false, false, at),
                Ok(Admit::AdmitNew { evicted: false })
            );
            open(&mut table, f, false, at);
        }
        // Same source hits per-source cap (4): evicts its own oldest unreplied flow.
        let fifth = flow(40000, endpoint(5, 443));
        assert_eq!(
            table.admit_or_evict(&fifth, false, false, t0 + Duration::from_millis(10)),
            Ok(Admit::AdmitNew { evicted: true })
        );
        open(&mut table, fifth, false, t0 + Duration::from_millis(10));
        assert!(!table.flows.contains_key(&flow(40000, endpoint(1, 443))));

        // Another source still has plenty of room in the global table.
        let other = flow(40001, endpoint(6, 443));
        assert_eq!(
            table.admit_or_evict(&other, false, false, t0 + Duration::from_millis(10)),
            Ok(Admit::AdmitNew { evicted: false })
        );
    }

    #[tokio::test(start_paused = true)]
    async fn full_table_evicts_stale_unreplied_probe_for_new_flow() {
        let t0 = Instant::now();
        let mut table = UdpTable::new(DNS_RESERVE + 2, 10);
        let f1 = flow(40000, endpoint(1, 443));
        let f2 = flow(40001, endpoint(2, 443));
        open(&mut table, f1, false, t0);
        let g2 = open(&mut table, f2, false, t0);
        table.touch_reply(&f2, g2, t0);

        let t1 = t0 + UNREPLIED_EVICT_AFTER;
        let f3 = flow(40002, endpoint(3, 443));
        assert_eq!(
            table.admit_or_evict(&f3, false, false, t1),
            Ok(Admit::AdmitNew { evicted: true })
        );
        // Unreplied probe f1 was evicted; replied session f2 stayed.
        assert!(!table.flows.contains_key(&f1));
        assert!(table.flows.contains_key(&f2));
    }

    #[tokio::test(start_paused = true)]
    async fn purge_stale_drops_unreplied_and_idle_keeps_active_and_dns() {
        let t0 = Instant::now();
        let mut table = UdpTable::new(DNS_RESERVE + 8, 8);
        let unreplied = flow(40000, endpoint(1, 443));
        let idle_replied = flow(40001, endpoint(2, 443));
        let active_replied = flow(40002, endpoint(3, 443));
        let dns_flow = flow(50000, endpoint(53, 53));

        open(&mut table, unreplied, false, t0);
        let g_idle = open(&mut table, idle_replied, false, t0);
        table.touch_reply(&idle_replied, g_idle, t0);
        let g_active = open(&mut table, active_replied, false, t0);
        open(&mut table, dns_flow, true, t0);

        let t1 = t0 + Duration::from_secs(11);
        table.touch_reply(&active_replied, g_active, t1);
        assert_eq!(table.purge_stale(t1, Duration::from_secs(10)), 2);
        assert!(!table.flows.contains_key(&unreplied));
        assert!(!table.flows.contains_key(&idle_replied));
        assert!(table.flows.contains_key(&active_replied));
        assert!(table.flows.contains_key(&dns_flow));
    }

    #[tokio::test(start_paused = true)]
    async fn full_table_evicts_idle_quic_before_non_quic_replied_flow() {
        let t0 = Instant::now();
        let mut table = UdpTable::new(DNS_RESERVE + 2, 10);
        let voip = flow(40000, endpoint(1, 5004));
        let quic = flow(40001, endpoint(2, 443));
        let g_voip = open(&mut table, voip, false, t0);
        table.touch_reply(&voip, g_voip, t0);
        let g_quic = open(&mut table, quic, false, t0 + Duration::from_secs(1));
        table.touch_reply(&quic, g_quic, t0 + Duration::from_secs(1));

        // At t0 + 7s: voip is 7s idle (< 15s), quic is 6s idle (>= 6s).
        // Even though voip is older, QUIC/443 is evicted first.
        let t1 = t0 + Duration::from_secs(7);
        let newcomer = flow(40002, endpoint(3, 8443));
        assert_eq!(
            table.admit_or_evict(&newcomer, false, false, t1),
            Ok(Admit::AdmitNew { evicted: true })
        );
        let g_newcomer = open(&mut table, newcomer, false, t1);
        table.touch_reply(&newcomer, g_newcomer, t1);
        assert!(!table.flows.contains_key(&quic));
        assert!(table.flows.contains_key(&voip));

        // Next arrival at t1 cannot evict voip yet (only 7s idle < 15s).
        let blocked = flow(40003, endpoint(4, 8443));
        assert_eq!(
            table.admit_or_evict(&blocked, false, false, t1),
            Err(Refusal::Sessions)
        );

        // Once voip reaches IDLE_EVICT_AFTER (15s), it becomes evictable.
        let t2 = t0 + IDLE_EVICT_AFTER;
        assert_eq!(
            table.admit_or_evict(&blocked, false, false, t2),
            Ok(Admit::AdmitNew { evicted: true })
        );
        assert!(!table.flows.contains_key(&voip));
    }

    #[tokio::test(start_paused = true)]
    async fn purge_stale_evicts_quic_at_six_seconds_while_keeping_non_quic() {
        let t0 = Instant::now();
        let mut table = UdpTable::new(DNS_RESERVE + 8, 8);
        let quic = flow(40000, endpoint(1, 443));
        let voip = flow(40001, endpoint(2, 5004));
        let dns_flow = flow(50000, endpoint(53, 53));

        let g_quic = open(&mut table, quic, false, t0);
        table.touch_reply(&quic, g_quic, t0);
        let g_voip = open(&mut table, voip, false, t0);
        table.touch_reply(&voip, g_voip, t0);
        open(&mut table, dns_flow, true, t0);

        let t1 = t0 + QUIC_IDLE_EVICT_AFTER;
        assert_eq!(table.purge_stale(t1, Duration::from_secs(10)), 1);
        assert!(!table.flows.contains_key(&quic));
        assert!(table.flows.contains_key(&voip));
        assert!(table.flows.contains_key(&dns_flow));
    }
}
