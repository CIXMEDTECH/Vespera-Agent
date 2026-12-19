use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use surge_ping::{Client, Config, ICMP, PingIdentifier, PingSequence};
    use tokio::sync::OnceCell;

    #[derive(Clone, Default)]
    pub struct Icmp {
        v4: Arc<OnceCell<Option<Client>>>,
        v6: Arc<OnceCell<Option<Client>>>,
    }

    impl Icmp {
        pub fn new() -> Self {
            Self::default()
        }

        async fn client(&self, v6: bool) -> Option<&Client> {
            let cell = if v6 { &self.v6 } else { &self.v4 };
            cell.get_or_init(|| async move {
                let cfg = if v6 { Config::builder().kind(ICMP::V6).build() } else { Config::default() };
                match Client::new(&cfg) {
                    Ok(c) => Some(c),
                    Err(e) => {
                        tracing::warn!("icmp: cannot open socket (need root or ping_group_range): {e}");
                        None
                    }
                }
            })
            .await
            .as_ref()
        }

        pub async fn ping(&self, target: &str, seq: u16, timeout: Duration) -> Option<u32> {
            let ip = resolve(target).await?;
            let client = self.client(ip.is_ipv6()).await?;
            let mut pinger = client.pinger(ip, PingIdentifier(fastrand::u16(..))).await;
            pinger.timeout(timeout);
            let (_, rtt) = pinger.ping(PingSequence(seq), &[0u8; 32]).await.ok()?;
            Some(rtt.as_micros().min(u32::MAX as u128) as u32)
        }
    }
}

/// Windows: the ICMP helper API (`IcmpSendEcho2`), which, unlike a raw
/// socket, needs no administrator rights. The call blocks, so it runs on the
/// blocking pool.
#[cfg(windows)]
mod imp {
    use super::*;
    use std::mem::{size_of, zeroed};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::ptr::{null, null_mut};
    use std::time::Instant;

    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ICMP_ECHO_REPLY, ICMPV6_ECHO_REPLY_LH, IP_SUCCESS, Icmp6CreateFile, Icmp6ParseReplies, Icmp6SendEcho2,
        IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET6, SOCKADDR_IN6};

    const PAYLOAD: [u8; 32] = [0; 32];

    #[derive(Clone, Default)]
    pub struct Icmp(Arc<()>);

    impl Icmp {
        pub fn new() -> Self {
            Self::default()
        }

        pub async fn ping(&self, target: &str, _seq: u16, timeout: Duration) -> Option<u32> {
            let ip = resolve(target).await?;
            let ms = timeout.as_millis().clamp(1, u32::MAX as u128) as u32;
            tokio::task::spawn_blocking(move || match ip {
                IpAddr::V4(v4) => echo_v4(v4, ms),
                IpAddr::V6(v6) => echo_v6(v6, ms),
            })
            .await
            .ok()?
        }
    }

    /// Reply buffer: the reply struct, the echoed payload, 8 bytes for an
    /// ICMP error and some slack, 8-byte aligned.
    fn reply_buf() -> Vec<u64> {
        vec![0u64; (size_of::<ICMP_ECHO_REPLY>() + size_of::<ICMPV6_ECHO_REPLY_LH>() + PAYLOAD.len() + 64).div_ceil(8)]
    }

    fn micros(start: Instant) -> u32 {
        start.elapsed().as_micros().min(u32::MAX as u128) as u32
    }

    fn echo_v4(ip: Ipv4Addr, timeout_ms: u32) -> Option<u32> {
        let mut buf = reply_buf();
        let size = (buf.len() * 8) as u32;
        // SAFETY: the handle is closed below; buffers are valid for their sizes.
        unsafe {
            let h = IcmpCreateFile();
            if h == INVALID_HANDLE_VALUE {
                return None;
            }
            let start = Instant::now();
            let n = IcmpSendEcho2(
                h,
                null_mut(),
                None,
                null(),
                u32::from_ne_bytes(ip.octets()),
                PAYLOAD.as_ptr().cast(),
                PAYLOAD.len() as u16,
                null(),
                buf.as_mut_ptr().cast(),
                size,
                timeout_ms,
            );
            let rtt = micros(start);
            IcmpCloseHandle(h);
            let reply = &*(buf.as_ptr() as *const ICMP_ECHO_REPLY);
            (n > 0 && reply.Status == IP_SUCCESS).then_some(rtt)
        }
    }

    fn echo_v6(ip: Ipv6Addr, timeout_ms: u32) -> Option<u32> {
        let mut buf = reply_buf();
        let size = (buf.len() * 8) as u32;
        // SAFETY: as in echo_v4; the source is the unspecified address.
        unsafe {
            let h = Icmp6CreateFile();
            if h == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut src: SOCKADDR_IN6 = zeroed();
            src.sin6_family = AF_INET6;
            let mut dst: SOCKADDR_IN6 = zeroed();
            dst.sin6_family = AF_INET6;
            dst.sin6_addr.u.Byte = ip.octets();
            let start = Instant::now();
            let n = Icmp6SendEcho2(
                h,
                null_mut(),
                None,
                null(),
                &src,
                &dst,
                PAYLOAD.as_ptr().cast(),
                PAYLOAD.len() as u16,
                null(),
                buf.as_mut_ptr().cast(),
                size,
                timeout_ms,
            );
            let rtt = micros(start);
            let ok = n > 0 && Icmp6ParseReplies(buf.as_mut_ptr().cast(), size) > 0 && {
                let reply = &*(buf.as_ptr() as *const ICMPV6_ECHO_REPLY_LH);
                reply.Status == IP_SUCCESS
            };
            IcmpCloseHandle(h);
            ok.then_some(rtt)
        }
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod imp {
    use super::*;

    /// No ICMP implementation here; fall back to a TCP/80 probe.
    #[derive(Clone, Default)]
    pub struct Icmp(Arc<()>);

    impl Icmp {
        pub fn new() -> Self {
            Self::default()
        }

        pub async fn ping(&self, target: &str, _seq: u16, timeout: Duration) -> Option<u32> {
            let ip = resolve(target).await?;
            let start = std::time::Instant::now();
            crate::net::connect(&ip.to_string(), 80, None, timeout).await.ok()?;
            Some(start.elapsed().as_micros() as u32)
        }
    }
}

pub use imp::Icmp;

async fn resolve(target: &str) -> Option<IpAddr> {
    let host = target.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host.parse() {
        return Some(ip);
    }
    tokio::net::lookup_host((host, 0)).await.ok()?.next().map(|a| a.ip())
}
