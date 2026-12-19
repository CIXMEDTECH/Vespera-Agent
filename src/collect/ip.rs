//! Public IP detection.
//!
//! Each address family is looked up on its own, over a connection pinned to
//! that family, trying a list of endpoints in order: Cloudflare's trace by IP
//! literal first (no DNS needed), then by host name (for networks that block
//! or hijack 1.1.1.1, common on NAT hosts), then other providers. An answer is
//! only accepted if it holds a globally routable address of the family asked
//! for, so a transparent proxy that answers over the other family, or a
//! captive page, is skipped instead of being reported.
//!
//! The last good address of a family is kept when a later round fails, so a
//! short outage does not blank it on the panel (which would then fall back to
//! the connection address, i.e. a CDN edge when the panel is behind one).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use tokio::sync::watch;

use super::Filters;
use crate::net::Family;
use crate::net::http::{get, parse_url};

pub const V4_ENDPOINTS: &[&str] = &[
    "https://1.1.1.1/cdn-cgi/trace",
    "https://1.0.0.1/cdn-cgi/trace",
    "https://www.cloudflare.com/cdn-cgi/trace",
    // A Cloudflare-fronted site that is reachable from mainland China.
    "https://www.visa.cn/cdn-cgi/trace",
    "https://api.ipify.org/",
    "https://api-ipv4.ip.sb/ip",
];

pub const V6_ENDPOINTS: &[&str] = &[
    "https://[2606:4700:4700::1111]/cdn-cgi/trace",
    "https://[2606:4700:4700::1001]/cdn-cgi/trace",
    "https://www.cloudflare.com/cdn-cgi/trace",
    "https://api6.ipify.org/",
    "https://api-ipv6.ip.sb/ip",
];

/// Per endpoint, connect included.
const TIMEOUT: Duration = Duration::from_secs(5);
/// Normal refresh period.
pub const REFRESH: Duration = Duration::from_secs(1800);
/// Delays before the next round after a failed one, then [`REFRESH`].
const RETRY: [Duration; 3] = [Duration::from_secs(60), Duration::from_secs(300), Duration::from_secs(900)];
/// Failed rounds in a row after which a known address is dropped (the host
/// really lost it, e.g. IPv6 was removed).
const FORGET_AFTER: u32 = 6;

pub type Ips = (Option<String>, Option<String>);

/// What the lookup loop should do.
pub struct Options {
    /// Families set by hand (`--ipv4` / `--ipv6`) are not looked up.
    pub skip_v4: bool,
    pub skip_v6: bool,
    /// Prefer a public address configured on a local interface.
    pub from_nic: bool,
    pub filters: Filters,
}

/// Look up the public addresses forever, publishing changes on `tx`.
pub async fn run(opts: Options, tx: watch::Sender<Ips>) {
    let mut tracker = Tracker::default();
    loop {
        let (nic4, nic6) = if opts.from_nic { nic::public_addrs(&opts.filters) } else { (None, None) };
        let one = |skip: bool, nic: Option<IpAddr>, family: Family| async move {
            if skip {
                None
            } else if nic.is_some() {
                nic
            } else {
                lookup(family).await
            }
        };
        let (v4, v6) = tokio::join!(one(opts.skip_v4, nic4, Family::V4), one(opts.skip_v6, nic6, Family::V6));
        let delay = tracker.record(v4, v6);
        let ips = tracker.current();
        tx.send_if_modified(|cur| {
            if *cur == ips {
                return false;
            }
            tracing::info!(ipv4 = ?ips.0, ipv6 = ?ips.1, "public address");
            *cur = ips;
            true
        });
        tokio::time::sleep(delay).await;
    }
}

/// Ask the endpoints of `family` in turn for our public address.
pub async fn lookup(family: Family) -> Option<IpAddr> {
    let list = match family {
        Family::V4 => V4_ENDPOINTS,
        Family::V6 => V6_ENDPOINTS,
    };
    for ep in list {
        if let Some(ip) = ask(ep, family).await {
            tracing::debug!(endpoint = ep, %ip, "public ip");
            return Some(ip);
        }
    }
    tracing::debug!(?family, "public ip: no endpoint gave an answer");
    None
}

async fn ask(endpoint: &str, family: Family) -> Option<IpAddr> {
    let url = parse_url(endpoint)?;
    let resp = match get(&url, Some(family), TIMEOUT, true).await {
        Ok(r) => r,
        Err(e) => {
            tracing::debug!(endpoint, "public ip: {e}");
            return None;
        }
    };
    if resp.status != 200 {
        tracing::debug!(endpoint, status = resp.status, "public ip: unexpected status");
        return None;
    }
    let ip = extract(&String::from_utf8_lossy(&resp.body), family);
    if ip.is_none() {
        tracing::debug!(endpoint, "public ip: no public {family:?} address in the answer");
    }
    ip
}

/// The address in a lookup answer: the `ip=` line of a Cloudflare trace, or
/// else the first token that parses as an address. `None` unless it is a
/// public address of `family`.
pub fn extract(body: &str, family: Family) -> Option<IpAddr> {
    let ip = match body.lines().find_map(|l| l.trim().strip_prefix("ip=")) {
        Some(v) => v.trim().parse::<IpAddr>().ok()?,
        // Plain-text or JSON answer, possibly in chunked framing: split on
        // anything that cannot be part of an address.
        None => body
            .split(|c: char| !(c.is_ascii_hexdigit() || c == '.' || c == ':'))
            .find_map(|t| t.parse::<IpAddr>().ok())?,
    };
    (family_of(&ip) == family && is_public(&ip)).then_some(ip)
}

fn family_of(ip: &IpAddr) -> Family {
    if ip.is_ipv4() { Family::V4 } else { Family::V6 }
}

/// Globally routable unicast address.
pub fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_public_v4(ip: &Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a == 10
        || a == 127
        || a >= 224
        || (a == 100 && (64..128).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..32).contains(&b))
        || (a == 192 && b == 168)
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 198 && (18..20).contains(&b))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113))
}

fn is_public_v6(ip: &Ipv6Addr) -> bool {
    let s = ip.segments();
    // Global unicast is 2000::/3; drop the documentation range inside it.
    (s[0] & 0xe000) == 0x2000 && !(s[0] == 0x2001 && s[1] == 0x0db8)
}

/// Keeps the last good address per family across failed rounds and picks the
/// delay before the next round.
#[derive(Default)]
pub struct Tracker {
    v4: Slot,
    v6: Slot,
    retries: usize,
}

#[derive(Default)]
struct Slot {
    ip: Option<IpAddr>,
    misses: u32,
}

impl Slot {
    /// Returns true when a known address could not be confirmed.
    fn record(&mut self, found: Option<IpAddr>) -> bool {
        match found {
            Some(ip) => {
                self.ip = Some(ip);
                self.misses = 0;
                false
            }
            None if self.ip.is_none() => false,
            None => {
                self.misses += 1;
                if self.misses >= FORGET_AFTER {
                    self.ip = None;
                    self.misses = 0;
                }
                true
            }
        }
    }
}

impl Tracker {
    /// Record one round of lookups and return the delay until the next.
    pub fn record(&mut self, v4: Option<IpAddr>, v6: Option<IpAddr>) -> Duration {
        let nothing = v4.is_none() && v6.is_none();
        let missed_v4 = self.v4.record(v4);
        let missed_v6 = self.v6.record(v6);
        if nothing || missed_v4 || missed_v6 {
            let d = RETRY.get(self.retries).copied().unwrap_or(REFRESH);
            self.retries += 1;
            d
        } else {
            self.retries = 0;
            REFRESH
        }
    }

    pub fn current(&self) -> Ips {
        (self.v4.ip.map(|i| i.to_string()), self.v6.ip.map(|i| i.to_string()))
    }
}

/// Public addresses configured on local interfaces.
mod nic {
    use super::*;

    /// First public IPv4 and IPv6 on an up, non-loopback interface allowed by
    /// the NIC filters.
    pub fn public_addrs(filters: &Filters) -> (Option<IpAddr>, Option<IpAddr>) {
        let mut v4 = None;
        let mut v6 = None;
        for (name, ip) in addrs() {
            if !filters.nic_allowed(&name) || !is_public(&ip) {
                continue;
            }
            match ip {
                IpAddr::V4(_) if v4.is_none() => v4 = Some(ip),
                IpAddr::V6(_) if v6.is_none() => v6 = Some(ip),
                _ => {}
            }
        }
        (v4, v6)
    }

    #[cfg(unix)]
    fn addrs() -> Vec<(String, IpAddr)> {
        let mut out = Vec::new();
        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        // SAFETY: getifaddrs fills `head` with a list we free below.
        if unsafe { libc::getifaddrs(&mut head) } != 0 {
            return out;
        }
        let mut cur = head;
        while !cur.is_null() {
            // SAFETY: `cur` is a node of the list returned by getifaddrs.
            let ifa = unsafe { &*cur };
            cur = ifa.ifa_next;
            let flags = ifa.ifa_flags as libc::c_int;
            if ifa.ifa_addr.is_null() || flags & libc::IFF_UP == 0 || flags & libc::IFF_LOOPBACK != 0 {
                continue;
            }
            // SAFETY: ifa_name is a NUL-terminated string owned by the list.
            let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }.to_string_lossy().into_owned();
            // SAFETY: ifa_addr is non-null and its family says which sockaddr it is.
            let ip = unsafe {
                match (*ifa.ifa_addr).sa_family as libc::c_int {
                    libc::AF_INET => {
                        let sa = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                        IpAddr::V4(Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr)))
                    }
                    libc::AF_INET6 => {
                        let sa = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                        IpAddr::V6(Ipv6Addr::from(sa.sin6_addr.s6_addr))
                    }
                    _ => continue,
                }
            };
            out.push((name, ip));
        }
        // SAFETY: `head` came from getifaddrs and is freed once.
        unsafe { libc::freeifaddrs(head) };
        out
    }

    #[cfg(windows)]
    fn addrs() -> Vec<(String, IpAddr)> {
        crate::collect::windows::interface_addrs()
    }

    #[cfg(not(any(unix, windows)))]
    fn addrs() -> Vec<(String, IpAddr)> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn trace() {
        let body = "fl=1\nh=1.1.1.1\nip=203.0.114.5\nts=1\n";
        assert_eq!(extract(body, Family::V4), Some(ip("203.0.114.5")));
        // A proxy answered over IPv6 although we asked over IPv4.
        assert_eq!(extract("h=x\nip=2a09:bac5::1\n", Family::V4), None);
        assert_eq!(extract("h=x\nip=2a09:bac5::1\n", Family::V6), Some(ip("2a09:bac5::1")));
    }

    #[test]
    fn plain_json_and_chunked() {
        assert_eq!(extract("45.125.44.183\n", Family::V4), Some(ip("45.125.44.183")));
        assert_eq!(extract(r#"{"ip":"45.125.44.183"}"#, Family::V4), Some(ip("45.125.44.183")));
        assert_eq!(extract("d\r\n45.125.44.183\r\n0\r\n\r\n", Family::V4), Some(ip("45.125.44.183")));
        assert_eq!(extract("27\r\n2001:470::1\r\n0\r\n", Family::V6), Some(ip("2001:470::1")));
        assert_eq!(extract("<html>blocked</html>", Family::V4), None);
    }

    #[test]
    fn rejects_non_public() {
        for s in ["10.1.2.3", "172.16.0.25", "192.168.1.1", "100.64.0.1", "127.0.0.1", "169.254.1.1", "198.18.9.175"] {
            assert_eq!(extract(s, Family::V4), None, "{s}");
        }
        for s in ["::1", "fe80::1", "fd00::1", "2001:db8::1", "::ffff:1.2.3.4"] {
            assert_eq!(extract(s, Family::V6), None, "{s}");
        }
        assert!(is_public(&ip("8.8.8.8")));
        assert!(is_public(&ip("2606:4700::1111")));
    }

    #[test]
    fn keeps_last_good_address() {
        let mut t = Tracker::default();
        assert_eq!(t.record(Some(ip("8.8.8.8")), None), REFRESH);
        // One failed round: the address stays and we retry soon.
        assert_eq!(t.record(None, None), RETRY[0]);
        assert_eq!(t.current(), (Some("8.8.8.8".into()), None));
        assert_eq!(t.record(None, None), RETRY[1]);
        // Recovery resets the backoff.
        assert_eq!(t.record(Some(ip("8.8.4.4")), None), REFRESH);
        assert_eq!(t.current(), (Some("8.8.4.4".into()), None));
    }

    #[test]
    fn missing_family_is_not_a_failure() {
        let mut t = Tracker::default();
        // No IPv6 at all on this host: v4 alone is a normal round.
        for _ in 0..3 {
            assert_eq!(t.record(Some(ip("8.8.8.8")), None), REFRESH);
        }
    }

    /// Asks every endpoint over the network: `cargo test live_endpoints -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore = "needs internet access"]
    async fn live_endpoints() {
        for (family, list) in [(Family::V4, V4_ENDPOINTS), (Family::V6, V6_ENDPOINTS)] {
            for ep in list {
                println!("{family:?} {ep:<48} {:?}", ask(ep, family).await);
            }
        }
    }

    #[test]
    fn forgets_after_many_failures() {
        let mut t = Tracker::default();
        t.record(Some(ip("8.8.8.8")), Some(ip("2606:4700::1")));
        for _ in 0..FORGET_AFTER - 1 {
            t.record(Some(ip("8.8.8.8")), None);
        }
        assert_eq!(t.current().1.as_deref(), Some("2606:4700::1"));
        t.record(Some(ip("8.8.8.8")), None);
        assert_eq!(t.current(), (Some("8.8.8.8".into()), None));
        // Once forgotten, the missing family no longer counts as a failure.
        assert_eq!(t.record(Some(ip("8.8.8.8")), None), REFRESH);
    }
}
