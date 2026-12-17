//! Upstream server selection by smoothed round-trip time (SRTT).
//!
//! Every server we query gets an SRTT. Fast servers are asked first, servers
//! that keep failing are held back for a while, and servers we haven't
//! measured get a small random SRTT so they are tried early. The SRTT of a
//! server that is passed over decays slowly, so a server that was slow once
//! is eventually given another chance.

use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::lru::Lru;

/// Servers remembered at once.
const MAX_SERVERS: usize = 10_000;
/// Unmeasured servers get a random SRTT below this.
const UNKNOWN_SRTT_MAX_MS: u64 = 32;
/// Upper bound for any SRTT.
const MAX_SRTT: Duration = Duration::from_secs(10);
/// Weight of a new sample in the SRTT (the rest is history).
const SAMPLE_WEIGHT: f64 = 0.3;
/// Per selection a server is not picked first, its SRTT shrinks by this.
const DECAY: f64 = 0.98;
/// Consecutive failures before a server is held back.
const FAILURES_BEFORE_HOLD: u32 = 3;
const MAX_HOLD: Duration = Duration::from_secs(300);
/// Bounds for how long to wait on a server before also asking the next.
const MIN_HEDGE: Duration = Duration::from_millis(30);
const UNKNOWN_HEDGE: Duration = Duration::from_millis(400);

#[derive(Clone, Copy, Debug)]
struct Info {
    srtt: Duration,
    failures: u32,
    held_until: Option<Instant>,
}

pub(crate) struct ServerStats {
    servers: Mutex<Lru<SocketAddr, Info>>,
}

impl Default for ServerStats {
    fn default() -> Self {
        ServerStats {
            servers: Mutex::new(Lru::new(MAX_SERVERS)),
        }
    }
}

impl ServerStats {
    /// Orders `servers` best first: lowest SRTT, with held-back servers
    /// last. Decays the SRTT of every server that isn't first.
    pub(crate) fn order(&self, servers: &[SocketAddr]) -> Vec<SocketAddr> {
        let now = Instant::now();
        let mut map = self.servers.lock().expect("server stats lock");
        let mut scored: Vec<(bool, Duration, SocketAddr)> = servers
            .iter()
            .map(|&addr| match map.get_mut(&addr) {
                Some(info) => (info.held_until.is_some_and(|t| t > now), info.srtt, addr),
                None => (
                    false,
                    Duration::from_millis(rand::random_range(1..=UNKNOWN_SRTT_MAX_MS)),
                    addr,
                ),
            })
            .collect();
        scored.sort_by_key(|&(held, srtt, _)| (held, srtt));
        for &(_, _, addr) in scored.iter().skip(1) {
            if let Some(info) = map.get_mut(&addr) {
                info.srtt = info.srtt.mul_f64(DECAY);
            }
        }
        scored.into_iter().map(|(_, _, addr)| addr).collect()
    }

    /// How long to wait for `server` before also asking the next one.
    pub(crate) fn hedge_delay(&self, server: SocketAddr, timeout: Duration) -> Duration {
        let map = self.servers.lock().expect("server stats lock");
        let delay = match map.peek(&server) {
            Some(info) => (info.srtt * 2 + Duration::from_millis(10)).max(MIN_HEDGE),
            None => UNKNOWN_HEDGE,
        };
        delay.min(timeout / 2)
    }

    /// A reply arrived after `rtt`.
    pub(crate) fn success(&self, server: SocketAddr, rtt: Duration) {
        let mut map = self.servers.lock().expect("server stats lock");
        let srtt = match map.get_mut(&server) {
            Some(info) if info.failures == 0 => {
                info.srtt.mul_f64(1.0 - SAMPLE_WEIGHT) + rtt.mul_f64(SAMPLE_WEIGHT)
            }
            _ => rtt,
        };
        map.insert(
            server,
            Info {
                srtt: srtt.min(MAX_SRTT),
                failures: 0,
                held_until: None,
            },
        );
    }

    /// The server timed out or answered with an error after `waited`.
    pub(crate) fn failure(&self, server: SocketAddr, waited: Duration) {
        let mut map = self.servers.lock().expect("server stats lock");
        let old = map.get_mut(&server).copied();
        let failures = old.map_or(0, |i| i.failures) + 1;
        let srtt = old
            .map_or(waited, |i| (i.srtt * 2).max(waited))
            .min(MAX_SRTT);
        let held_until = (failures >= FAILURES_BEFORE_HOLD).then(|| {
            let exp = (failures - FAILURES_BEFORE_HOLD).min(10);
            Instant::now() + (Duration::from_secs(5) * (1 << exp)).min(MAX_HOLD)
        });
        map.insert(
            server,
            Info {
                srtt,
                failures,
                held_until,
            },
        );
    }

    /// Another server answered first while this one had been waited on for
    /// `waited`: its round trip is at least that long.
    pub(crate) fn outrun(&self, server: SocketAddr, waited: Duration) {
        let mut map = self.servers.lock().expect("server stats lock");
        match map.get_mut(&server) {
            Some(info) => info.srtt = info.srtt.max(waited).min(MAX_SRTT),
            None => {
                map.insert(
                    server,
                    Info {
                        srtt: waited.min(MAX_SRTT),
                        failures: 0,
                        held_until: None,
                    },
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(n: u8) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, n], 53))
    }

    #[test]
    fn prefers_the_fastest_server() {
        let stats = ServerStats::default();
        stats.success(addr(1), Duration::from_millis(80));
        stats.success(addr(2), Duration::from_millis(5));
        stats.success(addr(3), Duration::from_millis(40));
        assert_eq!(
            stats.order(&[addr(1), addr(2), addr(3)]),
            [addr(2), addr(3), addr(1)]
        );
    }

    #[test]
    fn tries_unmeasured_servers_before_slow_ones() {
        let stats = ServerStats::default();
        stats.success(addr(1), Duration::from_millis(200));
        assert_eq!(stats.order(&[addr(1), addr(2)])[0], addr(2));
    }

    #[test]
    fn holds_back_failing_servers() {
        let stats = ServerStats::default();
        stats.success(addr(2), Duration::from_millis(900));
        for _ in 0..FAILURES_BEFORE_HOLD {
            stats.failure(addr(1), Duration::from_millis(1));
        }
        assert_eq!(stats.order(&[addr(1), addr(2)]), [addr(2), addr(1)]);
        // A held server is still used when it is the only one.
        assert_eq!(stats.order(&[addr(1)]), [addr(1)]);
        // One success clears the record.
        stats.success(addr(1), Duration::from_millis(1));
        assert_eq!(stats.order(&[addr(1), addr(2)])[0], addr(1));
    }

    #[test]
    fn slow_servers_get_another_chance() {
        let stats = ServerStats::default();
        stats.success(addr(1), Duration::from_millis(10));
        stats.outrun(addr(2), Duration::from_millis(400));
        let mut rounds = 0;
        while stats.order(&[addr(1), addr(2)])[0] == addr(1) {
            rounds += 1;
            assert!(rounds < 500, "the slow server is never retried");
        }
        assert!(rounds > 50, "the slow server came back too soon: {rounds}");
    }

    #[test]
    fn hedge_delay_follows_the_srtt() {
        let stats = ServerStats::default();
        let timeout = Duration::from_millis(1500);
        assert_eq!(stats.hedge_delay(addr(1), timeout), UNKNOWN_HEDGE);
        stats.success(addr(1), Duration::from_millis(1));
        assert_eq!(stats.hedge_delay(addr(1), timeout), MIN_HEDGE);
        stats.success(addr(2), Duration::from_millis(100));
        assert_eq!(
            stats.hedge_delay(addr(2), timeout),
            Duration::from_millis(210)
        );
        stats.failure(addr(3), Duration::from_secs(5));
        assert_eq!(stats.hedge_delay(addr(3), timeout), timeout / 2);
    }
}
