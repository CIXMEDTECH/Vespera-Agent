//! Windows collector, on plain Win32 calls (no WMI, no PDH, no subprocesses):
//! `GetSystemTimes` for CPU, `GlobalMemoryStatusEx` for memory and page file,
//! `GetIfTable2` for traffic, `GetDiskFreeSpaceExW` for fixed drives,
//! `GetPerformanceInfo` for the process count and the registry for host facts.
//!
//! Windows has no load average; load is reported as 0.

use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use anyhow::Result;
use vespera_proto::{BasicInfo, Report};
use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, FILETIME, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses,
    GetIfTable2, GetTcpStatisticsEx, GetUdpStatisticsEx, IF_TYPE_SOFTWARE_LOOPBACK, IP_ADAPTER_ADDRESSES_LH,
    MIB_IF_TABLE2, MIB_TCPSTATS_LH, MIB_UDPSTATS,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, IpSuffixOriginRandom, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
};
use windows_sys::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDriveStringsW};
use windows_sys::Win32::System::ProcessStatus::{K32GetPerformanceInfo, PERFORMANCE_INFORMATION};
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegGetValueW};
use windows_sys::Win32::System::SystemInformation::{GetTickCount64, GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows_sys::Win32::System::Threading::GetSystemTimes;

use super::{Filters, now_ms, sysinfo};

const DRIVE_REFRESH: Duration = Duration::from_secs(60);
const DISK_REFRESH: Duration = Duration::from_secs(10);
const DRIVE_FIXED: u32 = 3;
/// `MIB_IF_ROW2.InterfaceAndOperStatusFlags` bits.
const IF_HARDWARE: u8 = 1 << 0;
const IF_FILTER: u8 = 1 << 1;

const CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

struct Host {
    cpu_name: String,
    os: String,
    kernel: String,
    virtualization: String,
}

pub struct Collector {
    filters: Filters,
    host: Host,
    prev_cpu: Option<(u64, u64)>,
    prev_net: Option<(u64, u64, Instant)>,
    drives: Vec<Vec<u16>>,
    drives_at: Option<Instant>,
    disk_usage: (u64, u64),
    disk_at: Option<Instant>,
}

impl Collector {
    pub fn new(filters: Filters) -> Result<Self> {
        let mut c = Self {
            filters,
            host: Host {
                cpu_name: cpu_name(),
                os: os_name(),
                kernel: kernel_version(),
                virtualization: virtualization(),
            },
            prev_cpu: None,
            prev_net: None,
            drives: Vec::new(),
            drives_at: None,
            disk_usage: (0, 0),
            disk_at: None,
        };
        // Prime the delta-based counters so the first report is meaningful.
        c.cpu();
        c.net();
        Ok(c)
    }

    pub fn basic_info(&mut self) -> BasicInfo {
        let mem = memory();
        let (_, disk_total) = self.disk();
        BasicInfo {
            cpu_name: self.host.cpu_name.clone(),
            cpu_cores: sysinfo::cpu_cores(),
            arch: std::env::consts::ARCH.to_string(),
            os: self.host.os.clone(),
            kernel: self.host.kernel.clone(),
            virtualization: self.host.virtualization.clone(),
            mem_total: mem.total,
            swap_total: mem.swap_total,
            disk_total,
            ipv4: None,
            ipv6: None,
            boot_time: (now_ms() / 1000).saturating_sub(uptime()),
        }
    }

    pub fn report(&mut self) -> Report {
        let cpu = self.cpu();
        let mem = memory();
        let (disk_used, disk_total) = self.disk();
        let (net_rx, net_tx, net_rx_total, net_tx_total) = self.net();
        let (tcp, udp) = sockets();
        Report {
            ts_ms: now_ms(),
            cpu,
            mem_used: mem.used,
            mem_total: mem.total,
            swap_used: mem.swap_used,
            swap_total: mem.swap_total,
            disk_used,
            disk_total,
            net_rx,
            net_tx,
            net_rx_total,
            net_tx_total,
            load1: 0.0,
            load5: 0.0,
            load15: 0.0,
            tcp,
            udp,
            procs: process_count(),
            uptime: uptime(),
        }
    }

    fn cpu(&mut self) -> f32 {
        let (mut idle, mut kernel, mut user): (FILETIME, FILETIME, FILETIME) = unsafe { zeroed() };
        // SAFETY: three valid out pointers.
        if unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) } == 0 {
            return 0.0;
        }
        let ft = |t: FILETIME| ((t.dwHighDateTime as u64) << 32) | t.dwLowDateTime as u64;
        // Kernel time includes idle time.
        let cur = (ft(idle), ft(kernel) + ft(user));
        let usage = match self.prev_cpu {
            Some((pi, pt)) => {
                let total = cur.1.saturating_sub(pt);
                let idle = cur.0.saturating_sub(pi);
                if total == 0 { 0.0 } else { (100.0 * (1.0 - idle as f64 / total as f64)).clamp(0.0, 100.0) as f32 }
            }
            None => 0.0,
        };
        self.prev_cpu = Some(cur);
        usage
    }

    fn net(&mut self) -> (u64, u64, u64, u64) {
        let (rx, tx) = traffic(&self.filters);
        let now = Instant::now();
        let speed = match self.prev_net {
            Some((prx, ptx, at)) => {
                let secs = now.duration_since(at).as_secs_f64().max(0.001);
                ((rx.saturating_sub(prx) as f64 / secs) as u64, (tx.saturating_sub(ptx) as f64 / secs) as u64)
            }
            None => (0, 0),
        };
        self.prev_net = Some((rx, tx, now));
        (speed.0, speed.1, rx, tx)
    }

    fn disk(&mut self) -> (u64, u64) {
        let now = Instant::now();
        if self.drives_at.is_none_or(|t| now.duration_since(t) >= DRIVE_REFRESH) {
            self.drives = fixed_drives(&self.filters.mount_include);
            self.drives_at = Some(now);
            self.disk_at = None;
        }
        if self.disk_at.is_none_or(|t| now.duration_since(t) >= DISK_REFRESH) {
            let (mut used, mut total) = (0u64, 0u64);
            for root in &self.drives {
                let (mut t, mut free) = (0u64, 0u64);
                // SAFETY: `root` is NUL-terminated; out pointers are valid.
                if unsafe { GetDiskFreeSpaceExW(root.as_ptr(), null_mut(), &mut t, &mut free) } != 0 {
                    used += t.saturating_sub(free);
                    total += t;
                }
            }
            self.disk_usage = (used, total);
            self.disk_at = Some(now);
        }
        self.disk_usage
    }
}

#[derive(Default)]
struct Mem {
    total: u64,
    used: u64,
    swap_total: u64,
    swap_used: u64,
}

fn memory() -> Mem {
    let mut ms: MEMORYSTATUSEX = unsafe { zeroed() };
    ms.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
    // SAFETY: `ms` is a valid MEMORYSTATUSEX with its length set.
    if unsafe { GlobalMemoryStatusEx(&mut ms) } == 0 {
        return Mem::default();
    }
    let total = ms.ullTotalPhys;
    let used = total.saturating_sub(ms.ullAvailPhys);
    // The commit limit is RAM plus page files; what is committed beyond the
    // RAM in use is (at most) what sits in the page file.
    let swap_total = ms.ullTotalPageFile.saturating_sub(total);
    let committed = ms.ullTotalPageFile.saturating_sub(ms.ullAvailPageFile);
    let swap_used = committed.saturating_sub(used).min(swap_total);
    Mem { total, used, swap_total, swap_used }
}

fn uptime() -> u64 {
    // SAFETY: no arguments.
    (unsafe { GetTickCount64() }) / 1000
}

fn process_count() -> u32 {
    let mut pi: PERFORMANCE_INFORMATION = unsafe { zeroed() };
    let cb = size_of::<PERFORMANCE_INFORMATION>() as u32;
    // SAFETY: `pi` is a valid out struct of `cb` bytes.
    if unsafe { K32GetPerformanceInfo(&mut pi, cb) } == 0 { 0 } else { pi.ProcessCount }
}

/// Open TCP connections and UDP listeners, IPv4 plus IPv6.
fn sockets() -> (u32, u32) {
    let (mut tcp, mut udp) = (0, 0);
    for family in [AF_INET, AF_INET6] {
        let mut t: MIB_TCPSTATS_LH = unsafe { zeroed() };
        // SAFETY: valid out struct.
        if unsafe { GetTcpStatisticsEx(&mut t, family as u32) } == NO_ERROR {
            tcp += t.dwNumConns;
        }
        let mut u: MIB_UDPSTATS = unsafe { zeroed() };
        // SAFETY: valid out struct.
        if unsafe { GetUdpStatisticsEx(&mut u, family as u32) } == NO_ERROR {
            udp += u.dwNumAddrs;
        }
    }
    (tcp, udp)
}

/// Byte counters summed over physical interfaces (or the ones named in
/// `--nic-include`). `GetIfTable2` also lists every filter driver bound to an
/// adapter (QoS, WFP, ...) with the same counters; those rows are skipped so
/// traffic is not counted several times.
fn traffic(filters: &Filters) -> (u64, u64) {
    let mut table: *mut MIB_IF_TABLE2 = null_mut();
    // SAFETY: GetIfTable2 allocates the table, freed below with FreeMibTable.
    if unsafe { GetIfTable2(&mut table) } != NO_ERROR || table.is_null() {
        return (0, 0);
    }
    // SAFETY: the table holds NumEntries rows.
    let rows = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize) };
    let (mut rx, mut tx) = (0u64, 0u64);
    for row in rows {
        let flags = row.InterfaceAndOperStatusFlags._bitfield;
        if flags & IF_FILTER != 0 || row.Type == IF_TYPE_SOFTWARE_LOOPBACK {
            continue;
        }
        let name = from_wide(&row.Alias);
        let wanted = if filters.nic_include.is_empty() {
            flags & IF_HARDWARE != 0 && filters.nic_allowed(&name)
        } else {
            filters.nic_allowed(&name)
        };
        if wanted {
            rx += row.InOctets;
            tx += row.OutOctets;
        }
    }
    // SAFETY: allocated by GetIfTable2, freed once.
    unsafe { FreeMibTable(table as *const _) };
    (rx, tx)
}

/// Root paths (`C:\`) of fixed drives, NUL-terminated, limited to
/// `--mount-include` when it is given (`C:`, `C:\` or `C` all match).
fn fixed_drives(include: &[String]) -> Vec<Vec<u16>> {
    let mut buf = vec![0u16; 512];
    // SAFETY: `buf` has room for the length we pass.
    let n = unsafe { GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) } as usize;
    if n == 0 || n > buf.len() {
        return Vec::new();
    }
    buf[..n]
        .split(|c| *c == 0)
        .filter(|s| !s.is_empty())
        .map(|s| s.iter().copied().chain([0]).collect::<Vec<u16>>())
        // SAFETY: each root is NUL-terminated.
        .filter(|root| unsafe { GetDriveTypeW(root.as_ptr()) } == DRIVE_FIXED)
        .filter(|root| {
            let letter = from_wide(root).trim_end_matches(['\\', ':']).to_ascii_uppercase();
            include.is_empty()
                || include.iter().any(|i| i.trim_end_matches(['\\', '/', ':']).eq_ignore_ascii_case(&letter))
        })
        .collect()
}

/// Every unicast address of every up, non-loopback adapter, by adapter name.
/// Temporary (privacy) IPv6 addresses are left out: they change daily.
pub fn interface_addrs() -> Vec<(String, IpAddr)> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size: u32 = 16 * 1024;
    let mut buf: Vec<u64>;
    loop {
        buf = vec![0u64; (size as usize).div_ceil(8)];
        // SAFETY: `buf` is 8-byte aligned and `size` bytes long.
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                null(),
                buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut size,
            )
        };
        match rc {
            NO_ERROR => break,
            ERROR_BUFFER_OVERFLOW if size as usize > buf.len() * 8 => continue,
            _ => return Vec::new(),
        }
    }
    let mut out = Vec::new();
    let mut adapter = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    // SAFETY: a linked list inside `buf`, built by GetAdaptersAddresses.
    unsafe {
        while !adapter.is_null() {
            let a = &*adapter;
            adapter = a.Next;
            if a.OperStatus != IfOperStatusUp || a.IfType == IF_TYPE_SOFTWARE_LOOPBACK {
                continue;
            }
            let name = from_pwstr(a.FriendlyName);
            let mut ua = a.FirstUnicastAddress;
            while !ua.is_null() {
                let u = &*ua;
                ua = u.Next;
                if u.SuffixOrigin == IpSuffixOriginRandom {
                    continue;
                }
                if let Some(ip) = sockaddr_ip(u.Address.lpSockaddr) {
                    out.push((name.clone(), ip));
                }
            }
        }
    }
    out
}

/// # Safety
/// `sa` must be null or point to a SOCKADDR_IN / SOCKADDR_IN6 as its family says.
unsafe fn sockaddr_ip(sa: *const SOCKADDR) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    // SAFETY: per the contract above.
    unsafe {
        match (*sa).sa_family {
            AF_INET => {
                let v4 = &*(sa as *const SOCKADDR_IN);
                Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(v4.sin_addr.S_un.S_addr))))
            }
            AF_INET6 => {
                let v6 = &*(sa as *const SOCKADDR_IN6);
                Some(IpAddr::V6(Ipv6Addr::from(v6.sin6_addr.u.Byte)))
            }
            _ => None,
        }
    }
}

fn cpu_name() -> String {
    reg_sz(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0", "ProcessorNameString")
        .map(|s| s.split_ascii_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{} CPU", std::env::consts::ARCH))
}

fn os_name() -> String {
    let product = reg_sz(CURRENT_VERSION, "ProductName").unwrap_or_default();
    let display = reg_sz(CURRENT_VERSION, "DisplayVersion").or_else(|| reg_sz(CURRENT_VERSION, "ReleaseId"));
    let build = reg_sz(CURRENT_VERSION, "CurrentBuildNumber").and_then(|b| b.trim().parse().ok()).unwrap_or(0);
    sysinfo::windows_os_name(&product, display.as_deref(), build)
}

/// `10.0.22631.4602`: major.minor.build.update-revision.
fn kernel_version() -> String {
    let major = reg_dword(CURRENT_VERSION, "CurrentMajorVersionNumber");
    let minor = reg_dword(CURRENT_VERSION, "CurrentMinorVersionNumber");
    let build = reg_sz(CURRENT_VERSION, "CurrentBuildNumber");
    let ubr = reg_dword(CURRENT_VERSION, "UBR");
    match (major, minor, build) {
        (Some(ma), Some(mi), Some(b)) => match ubr {
            Some(u) => format!("{ma}.{mi}.{b}.{u}"),
            None => format!("{ma}.{mi}.{b}"),
        },
        _ => reg_sz(CURRENT_VERSION, "CurrentVersion").unwrap_or_default(),
    }
}

fn virtualization() -> String {
    const BIOS: &str = r"HARDWARE\DESCRIPTION\System\BIOS";
    sysinfo::windows_virtualization(
        sysinfo::cpuid_hypervisor(),
        &reg_sz(BIOS, "SystemManufacturer").unwrap_or_default(),
        &reg_sz(BIOS, "SystemProductName").unwrap_or_default(),
    )
}

fn reg_sz(key: &str, value: &str) -> Option<String> {
    let (key, value) = (wide(key), wide(value));
    let mut buf = vec![0u16; 512];
    let mut size = (buf.len() * 2) as u32;
    // SAFETY: NUL-terminated names, `buf` holds `size` bytes.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    (rc == NO_ERROR).then(|| from_wide(&buf).trim().to_string())
}

fn reg_dword(key: &str, value: &str) -> Option<u32> {
    let (key, value) = (wide(key), wide(value));
    let mut v: u32 = 0;
    let mut size = size_of::<u32>() as u32;
    // SAFETY: NUL-terminated names, `v` holds `size` bytes.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_DWORD,
            null_mut(),
            (&mut v as *mut u32).cast(),
            &mut size,
        )
    };
    (rc == NO_ERROR).then_some(v)
}

/// NUL-terminated UTF-16.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// UTF-16 up to the first NUL.
pub fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// # Safety
/// `p` must be null or a NUL-terminated UTF-16 string.
unsafe fn from_pwstr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0;
    // SAFETY: per the contract, the string ends with a NUL.
    unsafe {
        while *p.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
    }
}
