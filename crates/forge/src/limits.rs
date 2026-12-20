//! Abuse limits: password-attempt backoff, the global Argon2 concurrency cap,
//! and trusted-proxy source resolution.

use std::collections::HashMap;
use std::hash::BuildHasher;
use std::net::IpAddr;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

/// Counting gate that bounds concurrent password verifications.
pub struct Gate {
    free: Mutex<usize>,
    cv: Condvar,
}

/// A held slot in a [`Gate`]; released on drop.
pub struct Permit<'a>(&'a Gate);

impl Gate {
    /// A gate with `slots` concurrent permits.
    pub fn new(slots: usize) -> Gate {
        Gate {
            free: Mutex::new(slots.max(1)),
            cv: Condvar::new(),
        }
    }

    /// Wait up to `deadline` for a slot; `None` when none became free (the caller answers
    /// 503 instead of queueing without bound).
    pub fn acquire_timeout(&self, deadline: Duration) -> Option<Permit<'_>> {
        let end = Instant::now() + deadline;
        let mut n = self.free.lock().unwrap_or_else(|e| e.into_inner());
        while *n == 0 {
            let left = end.checked_duration_since(Instant::now())?;
            let (g, res) = self
                .cv
                .wait_timeout(n, left)
                .unwrap_or_else(|e| e.into_inner());
            n = g;
            if res.timed_out() && *n == 0 {
                return None;
            }
        }
        *n -= 1;
        Some(Permit(self))
    }

    /// Block until a slot is free.
    pub fn acquire(&self) -> Permit<'_> {
        let mut n = self.free.lock().unwrap_or_else(|e| e.into_inner());
        while *n == 0 {
            n = self.cv.wait(n).unwrap_or_else(|e| e.into_inner());
        }
        *n -= 1;
        Permit(self)
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        *self.0.free.lock().unwrap_or_else(|e| e.into_inner()) += 1;
        self.0.cv.notify_one();
    }
}

const WINDOW: Duration = Duration::from_secs(600);
const SOURCE_WINDOW: Duration = Duration::from_secs(60);
const MAX_ENTRIES: usize = 10_000;
const MAX_KEY: usize = 128;

/// Failure bookkeeping for password logins. Not a lockout: a stranger failing
/// against `alice` slows other *wrong* guesses but never blocks alice's right
/// one. At saturation, new sources share bounded overflow budgets.
pub struct Backoff {
    source_cap: usize,
    max_delay: Duration,
    by_login: Mutex<Table<String, Instant>>,
    by_source: Mutex<Table<Source, (u64, Instant)>>,
    next_id: std::sync::atomic::AtomicU64,
}

impl Default for Backoff {
    /// 30 attempts per source per minute, delays doubling from 50 ms to 2 s.
    fn default() -> Backoff {
        Backoff::new(30, Duration::from_secs(2))
    }
}

fn prune<T: Stamped>(v: &mut Vec<T>, window: Duration) {
    let now = Instant::now();
    v.retain(|t| now.duration_since(t.at()) < window);
}

/// An entry of a failure list: when it was recorded.
trait Stamped {
    fn at(&self) -> Instant;
}

impl Stamped for Instant {
    fn at(&self) -> Instant {
        *self
    }
}

impl Stamped for (u64, Instant) {
    fn at(&self) -> Instant {
        self.1
    }
}

/// One reserved password attempt of a source, returned by [`Backoff::begin`] and given back by
/// exactly this value, so a refund never erases another request's reservation.
#[derive(Debug)]
pub struct Reservation {
    source: Source,
    id: u64,
}

#[derive(Debug, Clone, Copy, Hash, Eq, PartialEq)]
enum Source {
    Exact(IpAddr),
    Overflow(u8),
}

struct Table<K, T> {
    keys: HashMap<K, Vec<T>>,
    swept: Option<Instant>,
}

impl<K, T> Default for Table<K, T> {
    fn default() -> Self {
        Self {
            keys: HashMap::new(),
            swept: None,
        }
    }
}

impl<K, T: Stamped> Table<K, T> {
    // At capacity, reclaim expired keys at most once a second. Never evict
    // a live attempt to admit another key.
    fn full(&mut self, window: Duration) -> bool {
        if self.keys.len() >= MAX_ENTRIES
            && self
                .swept
                .is_none_or(|last| last.elapsed() >= Duration::from_secs(1))
        {
            self.swept = Some(Instant::now());
            self.keys.retain(|_, v| {
                prune(v, window);
                !v.is_empty()
            });
        }
        self.keys.len() >= MAX_ENTRIES
    }
}

/// IPv6 sources are keyed by their /64, since one host usually holds a whole
/// /64 and could otherwise mint endless distinct keys.
fn source_key(ip: IpAddr) -> IpAddr {
    // A dual-stack socket reports IPv4 clients as ::ffff:a.b.c.d; treat those as
    // the IPv4 address they are, or every one of them would share one /64 key.
    match ip.to_canonical() {
        // RFC 6052's well-known NAT64 /96 embeds the original IPv4 address.
        IpAddr::V6(a) if (u128::from(a) >> 32) == (0x0064_ff9b_u128 << 64) => {
            IpAddr::V4((u128::from(a) as u32).into())
        }
        IpAddr::V6(a) => IpAddr::V6((u128::from(a) & (u128::MAX << 64)).into()),
        v4 => v4,
    }
}

impl Backoff {
    /// A policy allowing `source_cap` attempts per source per minute, with failure delays capped at `max_delay`.
    pub fn new(source_cap: usize, max_delay: Duration) -> Backoff {
        Backoff {
            source_cap,
            max_delay,
            by_login: Mutex::default(),
            by_source: Mutex::default(),
            next_id: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Reserve one password attempt for `ip`. `None` when the source has used
    /// its per-minute budget; the check and the reservation are one step, so
    /// concurrent requests cannot all slip under the cap. A failure keeps the
    /// reservation as its record; [`Backoff::success`] and [`Backoff::cancel`] give it back.
    pub fn begin(&self, ip: IpAddr) -> Option<Reservation> {
        let ip = source_key(ip);
        let mut m = self.by_source.lock().unwrap_or_else(|e| e.into_inner());
        let mut source = Source::Exact(ip);
        if !m.keys.contains_key(&source) {
            // Use the map's randomized hash to split new sources across 256
            // shared counters. Stay there until the bucket drains even if an
            // exact slot opens, so switching buckets cannot reset the limit.
            let shared = Source::Overflow(m.keys.hasher().hash_one(ip) as u8);
            if m.full(SOURCE_WINDOW)
                || m.keys.get_mut(&shared).is_some_and(|v| {
                    prune(v, SOURCE_WINDOW);
                    !v.is_empty()
                })
            {
                source = shared;
            }
        }
        let v = m.keys.entry(source).or_default();
        prune(v, SOURCE_WINDOW);
        if v.len() >= self.source_cap {
            return None;
        }
        let id = self
            .next_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        v.push((id, Instant::now()));
        Some(Reservation { source, id })
    }

    fn release(&self, r: &Reservation) {
        let mut m = self.by_source.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(v) = m.keys.get_mut(&r.source) {
            v.retain(|(id, _)| *id != r.id);
            if v.is_empty() {
                m.keys.remove(&r.source);
            }
        }
    }

    /// Record a failed attempt; returns how long to delay the failure response
    /// (doubling from 50 ms, capped).
    pub fn failure(&self, login: &str, _ip: IpAddr) -> Duration {
        let mut m = self.by_login.lock().unwrap_or_else(|e| e.into_inner());
        let key: String = login.to_lowercase().chars().take(MAX_KEY).collect();
        if !m.keys.contains_key(&key) && m.full(WINDOW) {
            return self.max_delay;
        }
        let v = m.keys.entry(key).or_default();
        prune(v, WINDOW);
        // Older failures cannot affect the capped exponent before they expire.
        if v.len() == 17 {
            v.remove(0);
        }
        v.push(Instant::now());
        let n = v.len() as u32;
        Duration::from_millis(50u64.saturating_mul(1u64 << (n - 1).min(16))).min(self.max_delay)
    }

    /// Give back a reservation for an attempt that failed on our side (a database
    /// error, a busy gate), which says nothing about the credential and must not
    /// count against the source.
    pub fn cancel(&self, r: &Reservation) {
        self.release(r);
    }

    /// A success clears the login's failures and returns the source's reservation.
    pub fn success(&self, login: &str, r: &Reservation) {
        let key: String = login.to_lowercase().chars().take(MAX_KEY).collect();
        self.by_login
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys
            .remove(&key);
        self.release(r);
    }
}

/// One CIDR block, e.g. `10.0.0.0/8` or `::1/128`.
#[derive(Clone, Debug)]
pub struct Cidr {
    net: IpAddr,
    bits: u8,
}

impl Cidr {
    /// Parse `addr` or `addr/bits`.
    pub fn parse(s: &str) -> Result<Cidr, String> {
        let (addr, bits) = s.split_once('/').unwrap_or((s, ""));
        let net: IpAddr = addr
            .parse()
            .map_err(|_| format!("bad address in CIDR {s:?}"))?;
        let max = if net.is_ipv4() { 32 } else { 128 };
        let bits = if bits.is_empty() {
            max
        } else {
            bits.parse()
                .map_err(|_| format!("bad prefix in CIDR {s:?}"))?
        };
        if bits > max {
            return Err(format!("prefix too long in CIDR {s:?}"));
        }
        Ok(Cidr { net, bits })
    }

    /// Is `ip` inside this block? IPv4-mapped IPv6 addresses are matched as the IPv4 they are.
    pub fn contains(&self, ip: IpAddr) -> bool {
        fn v(ip: IpAddr) -> u128 {
            match ip {
                IpAddr::V4(a) => u128::from(u32::from(a)),
                IpAddr::V6(a) => u128::from(a),
            }
        }
        // A dual-stack socket reports an IPv4 peer as ::ffff:a.b.c.d.
        let ip = ip.to_canonical();
        if self.net.is_ipv4() != ip.is_ipv4() {
            return false;
        }
        let width = if ip.is_ipv4() { 32 } else { 128 };
        let shift = width - u32::from(self.bits);
        shift == width || (v(self.net) >> shift) == (v(ip) >> shift)
    }
}

/// Trusted-proxy configuration for resolving the real client address.
#[derive(Clone, Default)]
pub struct Proxies {
    pub header: Option<String>,
    pub cidrs: Vec<Cidr>,
}

impl Proxies {
    /// The address to rate-limit: the forwarded-for value only when the header
    /// is configured **and** the connection's peer is inside a trusted CIDR;
    /// otherwise the peer. (A header from any other peer is ignored, so a
    /// client cannot spoof its address into the limiter.)
    pub fn resolve(&self, peer: IpAddr, header_value: Option<&str>) -> IpAddr {
        match header_value {
            Some(v) => self.resolve_values(peer, &[v.as_bytes()]),
            None => peer,
        }
    }

    /// [`Proxies::resolve`] over every field of a repeated header, in the order received, as raw
    /// bytes: the fields join into one chain, and an entry that is not valid text is a stopping
    /// point like any other unparsable one, never silently dropped.
    pub fn resolve_values(&self, peer: IpAddr, values: &[&[u8]]) -> IpAddr {
        if values.is_empty()
            || self.header.is_none()
            || !self.cidrs.iter().any(|c| c.contains(peer))
        {
            return peer;
        }
        // Walk from the right: the first address that is not one of our own
        // trusted proxies is the client as the outermost proxy saw it. An entry that
        // does not parse is client-controlled text: stop there and key on the last
        // trusted hop, never on anything to its left.
        let mut hop = peer;
        for entry in values.iter().rev().flat_map(|v| v.rsplit(|b| *b == b',')) {
            let addr = std::str::from_utf8(entry)
                .ok()
                .and_then(|s| hop_addr(s.trim()));
            match addr {
                None => return hop,
                Some(a) if self.cidrs.iter().any(|c| c.contains(a)) => hop = a,
                Some(a) => return a,
            }
        }
        peer
    }
}

/// An address as a proxy may append it: `ip`, `ip:port`, `[v6]` or `[v6]:port`.
fn hop_addr(s: &str) -> Option<IpAddr> {
    s.parse::<IpAddr>()
        .ok()
        .or_else(|| s.parse::<std::net::SocketAddr>().ok().map(|a| a.ip()))
        .or_else(|| s.strip_prefix('[')?.strip_suffix(']')?.parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn delay_doubles_and_caps_and_success_resets() {
        let b = Backoff::default();
        let d: Vec<u128> = (0..8)
            .map(|_| b.failure("Alice", ip("1.1.1.1")).as_millis())
            .collect();
        assert_eq!(d, vec![50, 100, 200, 400, 800, 1600, 2000, 2000]);
        let r = b.begin(ip("1.1.1.1")).unwrap();
        b.success("alice", &r); // case-insensitive key
        assert_eq!(b.failure("alice", ip("1.1.1.1")).as_millis(), 50);
    }

    #[test]
    fn the_source_budget_is_reserved_atomically_and_per_source() {
        let b = Backoff::new(3, Duration::ZERO);
        let held: Vec<_> = (0..3).map(|_| b.begin(ip("9.9.9.9"))).collect();
        assert!(held.iter().all(Option::is_some));
        assert!(
            b.begin(ip("9.9.9.9")).is_none(),
            "the fourth attempt is refused before any verification ran"
        );
        assert!(
            b.begin(ip("8.8.8.8")).is_some(),
            "other sources are unaffected"
        );
        b.success("u", held[0].as_ref().unwrap()); // a success gives its reservation back
        assert!(b.begin(ip("9.9.9.9")).is_some());
    }

    #[test]
    fn a_cancelled_reservation_is_returned() {
        let b = Backoff::new(1, Duration::ZERO);
        let r = b.begin(ip("7.7.7.7")).unwrap();
        assert!(b.begin(ip("7.7.7.7")).is_none());
        b.cancel(&r);
        assert!(b.begin(ip("7.7.7.7")).is_some());
    }

    #[test]
    fn a_refund_gives_back_exactly_its_own_reservation() {
        let b = Backoff::new(3, Duration::ZERO);
        let first = b.begin(ip("6.6.6.6")).unwrap();
        let second = b.begin(ip("6.6.6.6")).unwrap(); // a later attempt that stays charged
        b.cancel(&first);
        let left: Vec<u64> = b.by_source.lock().unwrap().keys[&second.source]
            .iter()
            .map(|(id, _)| *id)
            .collect();
        assert_eq!(
            left,
            vec![second.id],
            "the newest reservation must survive an older refund"
        );
        b.cancel(&first); // refunding twice changes nothing
        assert_eq!(b.by_source.lock().unwrap().keys[&second.source].len(), 1);
    }

    #[test]
    fn one_ipv6_64_shares_a_budget() {
        let b = Backoff::new(2, Duration::ZERO);
        assert!(b.begin(ip("2001:db8::1")).is_some() && b.begin(ip("2001:db8::2")).is_some());
        assert!(b.begin(ip("2001:db8::ffff:1")).is_none(), "same /64");
        assert!(b.begin(ip("2001:db8:0:1::1")).is_some(), "a different /64");
    }

    #[test]
    fn ipv4_mapped_addresses_keep_their_own_budget() {
        let b = Backoff::new(1, Duration::ZERO);
        assert!(b.begin(ip("::ffff:1.2.3.4")).is_some());
        assert!(
            b.begin(ip("::ffff:5.6.7.8")).is_some(),
            "a different IPv4 client is a different source"
        );
        assert!(
            b.begin(ip("1.2.3.4")).is_none(),
            "mapped and plain forms of one client share a budget"
        );
    }

    #[test]
    fn well_known_nat64_uses_the_embedded_ipv4_budget() {
        let b = Backoff::new(1, Duration::ZERO);
        assert!(b.begin(ip("64:ff9b::192.0.2.1")).is_some());
        assert!(b.begin(ip("64:ff9b::192.0.2.2")).is_some());
        assert!(b.begin(ip("192.0.2.1")).is_none());
        assert!(b.begin(ip("::ffff:192.0.2.2")).is_none());
        assert!(b.begin(ip("64:ff9b:1::1")).is_some());
        assert!(b.begin(ip("64:ff9b:1::2")).is_none());
    }

    #[test]
    fn source_pressure_preserves_live_budgets_and_refunds() {
        let b = Backoff::new(1, Duration::ZERO);
        let source = |i: usize| IpAddr::V4((i as u32).into());
        let mut held: Vec<_> = (0..MAX_ENTRIES)
            .map(|i| b.begin(source(i)).unwrap())
            .collect();
        let newcomer = ip("192.0.2.1");
        let shared = b.begin(newcomer).unwrap();
        assert!(matches!(shared.source, Source::Overflow(_)));
        for i in MAX_ENTRIES..MAX_ENTRIES * 2 {
            let _ = b.begin(source(i));
        }
        assert!(b.by_source.lock().unwrap().keys.len() <= MAX_ENTRIES + 256);
        assert!(b.begin(source(0)).is_none());
        for r in held.drain(1..300) {
            b.cancel(&r);
        }
        assert!(
            b.begin(newcomer).is_none(),
            "slot recovery must not reset a budget"
        );
        b.cancel(&shared);
        assert_eq!(b.begin(newcomer).unwrap().source, Source::Exact(newcomer));
        assert!(b.begin(source(0)).is_none());
    }

    #[test]
    fn maps_stay_bounded_under_a_flood_of_distinct_keys() {
        let b = Backoff::default();
        b.failure("alice", ip("1.1.1.1"));
        for i in 0..(MAX_ENTRIES + 50) {
            b.failure(&format!("login-{i}-{}", "x".repeat(500)), ip("1.1.1.1"));
        }
        assert_eq!(b.failure("alice", ip("1.1.1.1")).as_millis(), 100);
        assert_eq!(b.failure("overflow", ip("1.1.1.1")), b.max_delay);
        for _ in 0..100 {
            b.failure("alice", ip("1.1.1.1"));
        }
        let m = b.by_login.lock().unwrap();
        assert_eq!(m.keys.len(), MAX_ENTRIES);
        assert_eq!(m.keys["alice"].len(), 17);
        assert!(m.keys.keys().all(|k| k.len() <= MAX_KEY));
    }

    #[test]
    fn cidr_membership() {
        let c = Cidr::parse("10.0.0.0/8").unwrap();
        assert!(c.contains(ip("10.1.2.3")));
        assert!(!c.contains(ip("11.0.0.1")));
        assert!(!c.contains(ip("::1")));
        assert!(Cidr::parse("::1/128").unwrap().contains(ip("::1")));
        assert!(Cidr::parse("0.0.0.0/0")
            .unwrap()
            .contains(ip("203.0.113.9")));
        assert!(Cidr::parse("10.0.0.0/33").is_err());
    }

    #[test]
    fn mapped_ipv4_peers_match_ipv4_cidrs() {
        let c = Cidr::parse("10.0.0.0/8").unwrap();
        assert!(c.contains(ip("::ffff:10.0.0.5")));
        assert!(!c.contains(ip("::ffff:11.0.0.5")));
        let p = Proxies {
            header: Some("x-forwarded-for".into()),
            cidrs: vec![c],
        };
        assert_eq!(
            p.resolve(ip("::ffff:10.0.0.5"), Some("203.0.113.9")),
            ip("203.0.113.9")
        );
    }

    #[test]
    fn forwarded_for_is_trusted_only_from_a_trusted_peer() {
        let p = Proxies {
            header: Some("x-forwarded-for".into()),
            cidrs: vec![Cidr::parse("127.0.0.1/32").unwrap()],
        };
        assert_eq!(
            p.resolve(ip("127.0.0.1"), Some("6.6.6.6, 5.5.5.5")),
            ip("5.5.5.5")
        );
        // a chain of our own proxies is skipped from the right
        assert_eq!(
            p.resolve(ip("127.0.0.1"), Some("6.6.6.6, 5.5.5.5, 127.0.0.1")),
            ip("5.5.5.5")
        );
        assert_eq!(p.resolve(ip("7.7.7.7"), Some("6.6.6.6")), ip("7.7.7.7"));
        assert_eq!(p.resolve(ip("127.0.0.1"), None), ip("127.0.0.1"));
        assert_eq!(
            Proxies::default().resolve(ip("127.0.0.1"), Some("6.6.6.6")),
            ip("127.0.0.1")
        );
    }

    #[test]
    fn forwarded_for_ports_are_parsed_and_junk_stops_the_walk() {
        let p = Proxies {
            header: Some("x-forwarded-for".into()),
            cidrs: vec![Cidr::parse("127.0.0.1/32").unwrap()],
        };
        let peer = ip("127.0.0.1");
        // a proxy that appends ip:port, in either family
        assert_eq!(
            p.resolve(peer, Some("6.6.6.6, 5.5.5.5:4711")),
            ip("5.5.5.5")
        );
        assert_eq!(
            p.resolve(peer, Some("6.6.6.6, [2001:db8::5]:80")),
            ip("2001:db8::5")
        );
        assert_eq!(
            p.resolve(peer, Some("6.6.6.6, [2001:db8::5]")),
            ip("2001:db8::5")
        );
        assert_eq!(
            p.resolve(peer, Some("6.6.6.6, 127.0.0.1:9, 5.5.5.5:1")),
            ip("5.5.5.5")
        );
        // an unparsable entry no longer lets the walk fall through to a client-chosen one
        assert_eq!(p.resolve(peer, Some("6.6.6.6, unknown")), peer);
        assert_eq!(
            p.resolve(peer, Some("6.6.6.6, 5.5.5.5, unknown, 127.0.0.1")),
            peer
        );
        assert_eq!(p.resolve(peer, Some("6.6.6.6, junk, 127.0.0.1")), peer);
    }

    #[test]
    fn repeated_and_non_utf8_forwarded_for_fields_are_one_ordered_chain() {
        let p = Proxies {
            header: Some("x-forwarded-for".into()),
            cidrs: vec![Cidr::parse("127.0.0.1/32").unwrap()],
        };
        let peer = ip("127.0.0.1");
        // repeated fields join in order: the last field is the rightmost hop
        assert_eq!(
            p.resolve_values(peer, &[b"6.6.6.6", b"5.5.5.5"]),
            ip("5.5.5.5")
        );
        assert_eq!(
            p.resolve_values(peer, &[b"6.6.6.6, 5.5.5.5", b"127.0.0.1"]),
            ip("5.5.5.5")
        );
        // a later field that is not text stops the walk; the earlier entry is not reached
        assert_eq!(p.resolve_values(peer, &[b"5.5.5.5", b"\xff\xfe"]), peer);
        assert_eq!(p.resolve_values(peer, &[b"5.5.5.5", b"junk"]), peer);
        assert_eq!(
            p.resolve_values(peer, &[b"5.5.5.5, \xff", b"127.0.0.1"]),
            peer
        );
        // a non-text entry to the left of a good client address is never read
        assert_eq!(
            p.resolve_values(peer, &[b"\xff", b"5.5.5.5"]),
            ip("5.5.5.5")
        );
        assert_eq!(
            p.resolve_values(ip("7.7.7.7"), &[b"5.5.5.5"]),
            ip("7.7.7.7")
        );
        assert_eq!(p.resolve_values(peer, &[]), peer);
    }

    #[test]
    fn gate_acquire_times_out_instead_of_queueing() {
        let g = Gate::new(1);
        let held = g.acquire();
        let t = Instant::now();
        assert!(g.acquire_timeout(Duration::from_millis(60)).is_none());
        assert!(t.elapsed() >= Duration::from_millis(55));
        drop(held);
        assert!(g.acquire_timeout(Duration::from_millis(60)).is_some());
    }

    #[test]
    fn gate_bounds_concurrency() {
        let g = Gate::new(1);
        let p = g.acquire();
        std::thread::scope(|s| {
            let h = s.spawn(|| {
                let _q = g.acquire();
            });
            std::thread::sleep(Duration::from_millis(50));
            assert!(
                !h.is_finished(),
                "second acquire must wait for the first permit"
            );
            drop(p);
        });
    }
}
