//! Local / enterprise network reconnaissance.
//!
//! Scans a CIDR range for live hosts (TCP connect sweep), fingerprints open
//! services from their banners, infers a device type (Windows / router /
//! printer / …) and matches service versions against a small embedded
//! vulnerability signature database (with CVE references).
//!
//! No root required: discovery relies on TCP connect() + the device's ARP
//! cache (best-effort). Per-IP/per-host failures are collected as soft errors
//! so a partial scan still returns usable results.

use crate::models::*;
use crate::recon::dns::create_resolver;
use futures::stream::{self, StreamExt};
use hickory_proto::rr::RData;
use ipnet::IpNet;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tracing::debug;

/// Ports probed during phase A to decide if a host is alive.
const ALIVE_PORTS: &[u16] = &[22, 53, 80, 443, 445, 3389, 8080];

/// Ports + default service names scanned in detail on live hosts.
const COMMON_PORTS: &[(u16, &str)] = &[
    (21, "ftp"), (22, "ssh"), (23, "telnet"), (25, "smtp"), (53, "dns"),
    (80, "http"), (110, "pop3"), (139, "netbios"), (143, "imap"),
    (161, "snmp"), (389, "ldap"), (443, "https"), (445, "smb"),
    (587, "submission"), (631, "ipp"), (873, "rsync"), (993, "imaps"),
    (995, "pop3s"), (1433, "mssql"), (1723, "pptp"), (3306, "mysql"),
    (3389, "rdp"), (5432, "postgresql"), (5900, "vnc"), (6379, "redis"),
    (8080, "http-proxy"), (8443, "https-alt"), (9100, "jetdirect"),
    (27017, "mongodb"),
];

/// Embedded vulnerability signatures: (service, version fingerprint, title,
/// CVE, severity). An empty fingerprint matches whenever the service is up.
const VULN_DB: &[(&str, &str, &str, &str, &str)] = &[
    ("ssh", "openssh_7.2", "OpenSSH 7.2 — user enumeration side-channel", "CVE-2016-6210", "high"),
    ("ssh", "openssh_7.1", "OpenSSH 7.1 — CVE-2016-6210", "CVE-2016-6210", "high"),
    ("ssh", "openssh_6.", "OpenSSH 6.x obsolète", "CVE-2016-6210", "medium"),
    ("ssh", "openssh_5.", "OpenSSH 5.x obsolète — CVE-2008-1657", "CVE-2008-1657", "high"),
    ("ftp", "vsftpd 2.3.4", "vsFTPd 2.3.4 backdoor — CVE-2011-2523", "CVE-2011-2523", "high"),
    ("ftp", "proftpd 1.3.3", "ProFTPD 1.3.3c — CVE-2010-4221", "CVE-2010-4221", "high"),
    ("ftp", "", "FTP exposé (trafic en clair)", "", "low"),
    ("http", "nginx/1.4", "nginx 1.4.x obsolète — CVE-2013-4547", "CVE-2013-4547", "medium"),
    ("http", "nginx/1.0", "nginx 1.0.x obsolète", "CVE-2013-4547", "medium"),
    ("http", "apache/2.2", "Apache 2.2 obsolète — CVE-2017-7679", "CVE-2017-7679", "medium"),
    ("http", "apache/2.0", "Apache 2.0 obsolète", "CVE-2004-0940", "medium"),
    ("http", "lighttpd/1.4", "Lighttpd 1.4 obsolète — CVE-2014-3566", "CVE-2014-3566", "medium"),
    ("telnet", "", "Telnet en clair (aucun chiffrement)", "", "medium"),
    ("smb", "", "SMB exposé (potentiellement SMBv1)", "", "medium"),
    ("snmp", "", "SNMP exposé (risque de communauté publique)", "", "medium"),
    ("rdp", "", "RDP exposé sur le réseau", "", "low"),
    ("vnc", "", "VNC exposé (authentification faible)", "", "medium"),
    ("mysql", "", "MySQL exposé", "", "low"),
    ("mongodb", "", "MongoDB exposé (risque auth désactivée)", "", "high"),
    ("redis", "", "Redis exposé (risque RCE sans auth)", "", "high"),
    ("imap", "", "IMAP exposé", "", "low"),
    ("smtp", "", "SMTP exposé (open relay possible)", "", "low"),
];

/// OUI prefixes (first 3 MAC octets) → vendor name.
const VENDOR_OUI: &[(&str, &str)] = &[
    ("00:1a:2b", "TP-Link"), ("9c:c8:fc", "TP-Link"), ("d8:32:14", "TP-Link"),
    ("00:26:ab", "TP-Link"), ("c0:25:a5", "TP-Link"), ("50:c7:bf", "Asus"),
    ("28:87:ba", "Asus"), ("10:bf:48", "Asus"), ("3c:22:fb", "Asus"),
    ("00:0c:29", "VMware"), ("52:54:00", "QEMU/KVM"), ("00:16:3e", "VM (Xen)"),
    ("3c:07:54", "Intel"), ("00:1b:21", "Intel"), ("b0:6e:bf", "Intel"),
    ("00:11:32", "Apple"), ("a4:83:e7", "Apple"), ("5c:f9:38", "Apple"),
    ("00:03:93", "Apple"), ("ac:bc:32", "Apple"), ("cc:2d:e0", "Ubiquiti"),
    ("78:8a:20", "Ubiquiti"), ("04:18:d6", "Ubiquiti"), ("00:19:07", "Hikvision"),
    ("c4:2f:90", "Hikvision"), ("44:19:b6", "Hikvision"), ("00:1f:3f", "MikroTik"),
    ("48:8f:5a", "MikroTik"), ("d4:ca:6d", "MikroTik"), ("ec:8e:b5", "D-Link"),
    ("00:1e:58", "D-Link"), ("28:10:7b", "D-Link"), ("18:0f:76", "Samsung"),
    ("00:1e:c2", "Samsung"), ("ac:5f:3e", "Samsung"), ("a4:77:33", "Huawei"),
    ("00:25:9c", "Huawei"), ("00:3a:98", "Huawei"), ("00:18:82", "HP"),
    ("3c:d9:2b", "HP"), ("00:26:73", "HP"),
];

/// Scan `cidr` for live hosts, open ports, banners, device types and known
/// vulnerabilities. `max_hosts = 0` means no cap.
pub async fn run_lan_scan(cidr: &str, timeout_ms: u64, max_hosts: u32) -> Result<NetResult> {
    let start = Instant::now();
    let errors = Vec::new();

    let net: IpNet = IpNet::from_str(cidr)
        .map_err(|e| ReconError::NetScanFailed(format!("Invalid CIDR '{}': {}", cidr, e)))?;
    let timeout_dur = Duration::from_millis(timeout_ms.max(200));

    // Build the list of addresses to probe (network/broadcast excluded by
    // `IpNet::hosts()`, capped by `max_hosts`), skipping our own interface IP.
    let own_ip = local_ip();
    let mut ips: Vec<IpAddr> = Vec::new();
    for ip in net.hosts() {
        if Some(ip) == own_ip {
            continue;
        }
        ips.push(ip);
        if max_hosts > 0 && ips.len() >= max_hosts as usize {
            break;
        }
    }
    let total_ips = ips.len() as i32;

    // Best-effort ARP cache → MAC + vendor lookup.
    let arp: HashMap<String, ArpEntry> = read_arp_cache()
        .into_iter()
        .map(|e| (e.ip.clone(), e))
        .collect();

    // Phase A: find live hosts by connecting to a few common ports.
    let alive_results = stream::iter(ips.iter().cloned())
        .map(|ip| {
            async move {
                let alive = check_alive(ip, timeout_dur).await;
                (ip, alive)
            }
        })
        .buffer_unordered(256)
        .collect::<Vec<_>>()
        .await;

    let alive_ips: Vec<IpAddr> = alive_results
        .into_iter()
        .filter(|(_, alive)| *alive)
        .map(|(ip, _)| ip)
        .collect();

    // Phase B: detail-scan each live host (ports + banners + version + vulns).
    let host_results = stream::iter(alive_ips.into_iter())
        .map(|ip| {
            let arp = &arp;
            async move { scan_host_detail(ip, timeout_dur, arp).await }
        })
        .buffer_unordered(16)
        .collect::<Vec<_>>()
        .await;

    let mut hosts: Vec<NetHost> = host_results.into_iter().filter_map(|h| h).collect();

    // Re-read the ARP cache *after* the sweep: the connect attempts force the
    // kernel to resolve ARP for every host that is actually up, so this pass
    // (a) attaches MAC/vendor to hosts we already found and (b) adds hosts
    // that are alive but have no open TCP port (smartphones, IoT, …). On
    // non-rooted Android 11+ this read is empty (SELinux), so it's a no-op.
    let end_arp = read_arp_entries();
    if !end_arp.is_empty() {
        let arp_by_ip: HashMap<&str, (&str, bool)> = end_arp
            .iter()
            .map(|(ip, mac, reachable)| (ip.as_str(), (mac.as_str(), *reachable)))
            .collect();

        for host in &mut hosts {
            if host.mac.is_none() {
                if let Some((mac, _)) = arp_by_ip.get(host.ip.as_str()) {
                    host.mac = Some(mac.to_string());
                    host.vendor = vendor_from_mac(mac);
                }
            }
        }

        let host_ips: HashSet<String> = hosts.iter().map(|h| h.ip.clone()).collect();
        for (ip, mac, reachable) in &end_arp {
            if *reachable && !host_ips.contains(ip) {
                hosts.push(NetHost {
                    ip: ip.clone(),
                    mac: Some(mac.clone()),
                    vendor: vendor_from_mac(mac),
                    hostname: None,
                    device_type: None,
                    is_alive: true,
                    open_ports: Vec::new(),
                });
            }
        }
    }

    let live_hosts = hosts.len() as i32;

    if hosts.is_empty() && !errors.is_empty() {
        debug!("LAN scan finished with errors only");
    }

    debug!(
        "LAN scan of {} ({} IPs) took {}ms, {} live hosts",
        cidr,
        total_ips,
        start.elapsed().as_millis(),
        live_hosts
    );

    Ok(NetResult {
        target_cidr: cidr.to_string(),
        hosts,
        total_ips,
        live_hosts,
        errors,
        scan_duration_ms: start.elapsed().as_millis() as i64,
    })
}

// ─────────────────────────────────────────────────────────────
// Host discovery (phase A)
// ─────────────────────────────────────────────────────────────

/// A host is alive if any of `ALIVE_PORTS` accepts a TCP connection.
async fn check_alive(ip: IpAddr, t: Duration) -> bool {
    let checks = ALIVE_PORTS
        .iter()
        .map(|&p| connect_quick(ip, p, t));
    let results = futures::future::join_all(checks).await;
    results.iter().any(|ok| *ok)
}

/// Single connect attempt, `false` if refused/timed out.
async fn connect_quick(ip: IpAddr, port: u16, t: Duration) -> bool {
    let addr = SocketAddr::new(ip, port);
    match timeout(t, TcpStream::connect(addr)).await {
        Ok(Ok(_)) => true,
        _ => false,
    }
}

// ─────────────────────────────────────────────────────────────
// Host detail (phase B)
// ─────────────────────────────────────────────────────────────

async fn scan_host_detail(ip: IpAddr, t: Duration, arp: &HashMap<String, ArpEntry>) -> Option<NetHost> {
    // Owned tuples so the map closure captures no references (mirrors ports.rs).
    let ports: Vec<(u16, String)> = COMMON_PORTS
        .iter()
        .map(|(p, s)| (*p, s.to_string()))
        .collect();

    let port_results = stream::iter(ports)
        .map(|(port, service)| {
            let ip = ip;
            async move { probe_port(ip, port, service, t).await }
        })
        .buffer_unordered(32)
        .collect::<Vec<_>>()
        .await;

    let open_ports: Vec<NetPort> = port_results.into_iter().flatten().collect();
    if open_ports.is_empty() {
        return None;
    }

    let device_type = fingerprint_device(&open_ports);
    let hostname = reverse_lookup(ip).await;

    let arp_entry = arp.get(&ip.to_string());
    let mac = arp_entry.and_then(|e| e.mac.clone());
    let vendor = arp_entry.and_then(|e| e.vendor.clone());

    Some(NetHost {
        ip: ip.to_string(),
        mac,
        vendor,
        hostname,
        device_type,
        is_alive: true,
        open_ports,
    })
}

/// Connect, grab a one-line banner, then identify service/version/vulns.
async fn probe_port(ip: IpAddr, port: u16, service: String, t: Duration) -> Option<NetPort> {
    let addr = SocketAddr::new(ip, port);
    match timeout(t, TcpStream::connect(addr)).await {
        Ok(Ok(mut stream)) => {
            let banner = grab_banner(&mut stream, port, t).await;
            let version = extract_version(banner.as_deref().unwrap_or(""), &service);
            let vulns = match_vulns(&service, version.as_deref().unwrap_or(""), banner.as_deref().unwrap_or(""));
            Some(NetPort {
                port: port as i32,
                protocol: "TCP".to_string(),
                service: Some(service),
                version,
                banner,
                vulnerabilities: vulns,
            })
        }
        _ => None,
    }
}

/// Read up to ~2 KiB and return the most informative line (for HTTP: the
/// `Server:` header, otherwise the first banner line).
async fn grab_banner(stream: &mut TcpStream, port: u16, t: Duration) -> Option<String> {
    let probe: Option<Vec<u8>> = match port {
        21 => Some(b"QUIT\r\n".to_vec()),
        22 => None, // SSH pushes its banner immediately
        25 | 587 => Some(b"EHLO recon\r\n".to_vec()),
        80 | 8080 | 8443 => Some(b"GET / HTTP/1.0\r\n\r\n".to_vec()),
        110 => Some(b"QUIT\r\n".to_vec()),
        143 => Some(b"A001 LOGOUT\r\n".to_vec()),
        443 => None,  // TLS handshake — banner rarely readable without ClientHello
        3306 => None, // MySQL custom protocol
        5432 => None, // PostgreSQL custom protocol
        6379 => Some(b"PING\r\n".to_vec()),
        _ => None,
    };

    if let Some(data) = probe {
        if stream.write_all(&data).await.is_err() {
            return None;
        }
    } else if port != 22 {
        if stream.write_all(b"\r\n").await.is_err() {
            return None;
        }
    }

    let mut buf = vec![0u8; 2048];
    let read_timeout = t.min(Duration::from_secs(2));
    match timeout(read_timeout, stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => {
            buf.truncate(n);
            let text = String::from_utf8_lossy(&buf);
            let lower = text.to_lowercase();
            if lower.contains("server:") {
                Some(
                    text.lines()
                        .find(|l| l.to_lowercase().starts_with("server:"))
                        .unwrap_or("")
                        .trim_end_matches('\r')
                        .to_string(),
                )
            } else {
                Some(text.lines().next().unwrap_or("").to_string())
            }
        }
        _ => None,
    }
}

/// Extract a version string from the banner (SSH / HTTP Server / FTP / SMTP).
fn extract_version(banner: &str, service: &str) -> Option<String> {
    let banner_lower = banner.to_lowercase();
    match service {
        "ssh" => {
            let re = regex::Regex::new(r"ssh-2\.0-([^\s]+)").ok()?;
            re.captures(&banner_lower)?.get(1).map(|m| m.as_str().to_string())
        }
        "http" | "https" | "http-proxy" | "http-alt" => {
            let re = regex::Regex::new(r"server:\s*([^\s\r\n]+)").ok()?;
            re.captures(&banner_lower)?.get(1).map(|m| m.as_str().to_string())
        }
        "ftp" => {
            let re = regex::Regex::new(r"220\s+([^\s\r\n]+)").ok()?;
            re.captures(&banner_lower)?.get(1).map(|m| m.as_str().to_string())
        }
        "smtp" | "submission" => {
            let re = regex::Regex::new(r"220\s+[^\s]+\s+([^\s\r\n]+)").ok()?;
            re.captures(&banner_lower)?.get(1).map(|m| m.as_str().to_string())
        }
        _ => None,
    }
}

// ─────────────────────────────────────────────────────────────
// Fingerprinting & vulnerability matching
// ─────────────────────────────────────────────────────────────

/// Infer a device type from the open services + banners.
fn fingerprint_device(open_ports: &[NetPort]) -> Option<String> {
    let services: Vec<&str> = open_ports
        .iter()
        .filter_map(|p| p.service.as_deref())
        .collect();
    let banners = open_ports
        .iter()
        .filter_map(|p| p.banner.clone())
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();

    // Routers / gateways often announce themselves in the HTTP banner.
    const ROUTER_KEYS: [&str; 9] = [
        "tp-link", "tenda", "dd-wrt", "mikrotik", "asus", "huawei", "netgear", "linksys", "openwrt",
    ];
    if ROUTER_KEYS.iter().any(|k| banners.contains(k)) {
        return Some("Router".to_string());
    }

    if services.contains(&"jetdirect") || services.contains(&"ipp") || banners.contains("jetdirect") {
        return Some("Printer".to_string());
    }

    if open_ports.iter().any(|p| p.port == 62078) {
        return Some("Apple".to_string());
    }

    if services.contains(&"smb")
        || services.contains(&"netbios")
        || services.contains(&"msrpc")
        || services.contains(&"mssql")
        || services.contains(&"rdp")
    {
        if !banners.contains("samba") {
            return Some("Windows".to_string());
        }
    }

    if services.contains(&"ssh")
        || services.contains(&"smtp")
        || banners.contains("samba")
        || banners.contains("debian")
        || banners.contains("ubuntu")
        || banners.contains("raspbian")
    {
        return Some("Linux/Unix".to_string());
    }

    if banners.contains("rtsp") || banners.contains("hikvision") {
        return Some("IP camera".to_string());
    }

    None
}

/// Match a service's version/banner against the embedded signature DB.
fn match_vulns(service: &str, version: &str, banner: &str) -> Vec<NetVuln> {
    let version_lower = version.to_lowercase();
    let banner_lower = banner.to_lowercase();

    VULN_DB
        .iter()
        .filter_map(|(svc, fp, title, cve, sev)| {
            if *svc != service {
                return None;
            }
            let matches = if fp.is_empty() {
                true
            } else {
                version_lower.contains(&fp.to_lowercase())
                    || banner_lower.contains(&fp.to_lowercase())
            };
            if matches {
                Some(NetVuln {
                    service: service.to_string(),
                    version: version.to_string(),
                    title: title.to_string(),
                    cve: cve.to_string(),
                    severity: sev.to_string(),
                })
            } else {
                None
            }
        })
        .collect()
}

// ─────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────

/// The device's own interface IP (via a throwaway UDP socket to a public
/// resolver — no packets actually sent beyond the local route lookup).
fn local_ip() -> Option<IpAddr> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("8.8.8.8:53").ok()?;
    socket.local_addr().ok().map(|a| a.ip())
}

/// Read `/proc/net/arp` (best-effort), via direct read or root fallback.
fn read_arp_cache() -> Vec<ArpEntry> {
    read_arp_entries()
        .into_iter()
        .map(|(ip, mac, _)| {
            let vendor = vendor_from_mac(&mac);
            ArpEntry {
                ip,
                mac: Some(mac),
                vendor,
            }
        })
        .collect()
}

/// Read the neighbour (ARP) table: `(ip, mac, reachable)` per entry.
/// Reachable (flags `0x2`) means a real peer with a resolved MAC; `0x0` is an
/// incomplete resolution (no device behind it). Returns empty when the file is
/// unreadable, which is the norm on non-rooted Android 11+ (SELinux).
fn read_arp_entries() -> Vec<(String, String, bool)> {
    let content = match read_proc_file("/proc/net/arp") {
        Some(c) => c,
        None => return Vec::new(),
    };

    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let mut it = line.split_whitespace();
        let ip = it.next().unwrap_or("");
        let _hw_type = it.next();
        let flags = it.next().unwrap_or("");
        let mac = it.next().unwrap_or("");
        if ip.is_empty() || mac.is_empty() || !mac.contains(':') {
            continue;
        }
        let reachable = flags.trim_start_matches("0x") == "2";
        out.push((ip.to_string(), mac.to_string(), reachable));
    }
    out
}

/// Best-effort file read; on direct failure (permission denied — Android 11+
/// SELinux isolates the app's view of `/proc/net/arp`) falls back to `su -c
/// cat <path>`, which works on a rooted device (Magisk). No-op otherwise.
fn read_proc_file(path: &str) -> Option<String> {
    if let Ok(content) = std::fs::read_to_string(path) {
        return Some(content);
    }
    let cmd = format!("cat {}", path);
    let output = std::process::Command::new("su")
        .args(["-c", &cmd])
        .output()
        .ok()?;
    if output.status.success() && !output.stdout.is_empty() {
        Some(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        None
    }
}

/// Resolve a MAC address to a vendor name via the embedded OUI table.
fn vendor_from_mac(mac: &str) -> Option<String> {
    let normalized = mac.to_lowercase();
    let prefix: String = normalized
        .split(':')
        .take(3)
        .collect::<Vec<_>>()
        .join(":");
    VENDOR_OUI
        .iter()
        .find(|(oui, _)| *oui == prefix)
        .map(|(_, vendor)| vendor.to_string())
}

/// Reverse-DNS best-effort. Uses the public fallback resolvers.
async fn reverse_lookup(ip: IpAddr) -> Option<String> {
    let resolver = match create_resolver(&[]) {
        Ok(r) => r,
        Err(_) => return None,
    };
    let lookup = timeout(Duration::from_secs(2), resolver.reverse_lookup(ip))
        .await
        .ok()?
        .ok()?;
    lookup
        .answers()
        .iter()
        .find_map(|record| match &record.data {
            RData::PTR(name) => Some(name.0.to_string()),
            _ => None,
        })
}

// ─────────────────────────────────────────────────────────────
// UniFFI exports
// ─────────────────────────────────────────────────────────────

/// Scan a CIDR range (e.g. "192.168.1.0/24"). `timeout_ms` per connection,
/// `max_hosts` caps the number of addresses probed (0 = unlimited).
#[uniffi::export(async_runtime = "tokio")]
pub async fn run_lan_scan_uniffi(cidr: String, timeout_ms: i32, max_hosts: i32) -> Result<NetResult> {
    let t = timeout_ms.max(0) as u64;
    let m = max_hosts.max(0) as u32;
    run_lan_scan(&cidr, t, m).await
}

/// Serialize a `NetResult` to JSON (faithful serde snapshot).
#[uniffi::export]
pub fn net_result_to_json(result: &NetResult) -> String {
    serde_json::to_string(result).unwrap_or_default()
}

/// Compact CSV with flat tables: hosts, open ports, vulnerabilities.
#[uniffi::export]
pub fn net_result_to_csv(result: &NetResult) -> String {
    use crate::recon::csv_escape;

    let mut out = String::new();

    out.push_str("# Hosts\n");
    out.push_str("ip,mac,vendor,hostname,device_type,open_ports\n");
    for h in &result.hosts {
        out.push_str(&format!(
            "{},{},{},{},{},{}\n",
            csv_escape(&h.ip),
            csv_escape(h.mac.as_deref().unwrap_or("")),
            csv_escape(h.vendor.as_deref().unwrap_or("")),
            csv_escape(h.hostname.as_deref().unwrap_or("")),
            csv_escape(h.device_type.as_deref().unwrap_or("")),
            h.open_ports.len()
        ));
    }
    out.push('\n');

    out.push_str("# Open Ports\n");
    out.push_str("host,port,service,version\n");
    for h in &result.hosts {
        for p in &h.open_ports {
            out.push_str(&format!(
                "{},{},{},{}\n",
                csv_escape(&h.ip),
                p.port,
                csv_escape(p.service.as_deref().unwrap_or("")),
                csv_escape(p.version.as_deref().unwrap_or(""))
            ));
        }
    }
    out.push('\n');

    out.push_str("# Vulnerabilities\n");
    out.push_str("host,port,service,cve,severity,title\n");
    for h in &result.hosts {
        for p in &h.open_ports {
            for v in &p.vulnerabilities {
                out.push_str(&format!(
                    "{},{},{},{},{},{}\n",
                    csv_escape(&h.ip),
                    p.port,
                    csv_escape(&v.service),
                    csv_escape(&v.cve),
                    csv_escape(&v.severity),
                    csv_escape(&v.title)
                ));
            }
        }
    }

    out
}

/// Snapshot of the device's ARP cache: neighbours already seen on the current
/// network (instant, no active scan).
#[uniffi::export]
pub fn arp_cache_entries_uniffi() -> Vec<ArpEntry> {
    read_arp_cache()
}
