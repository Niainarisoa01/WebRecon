use crate::models::*;
use std::net::{SocketAddr, ToSocketAddrs};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::time::timeout;
use futures::stream::{self, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::debug;

const COMMON_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587, 631, 993, 995,
    1025, 1026, 1433, 1521, 1723, 2049, 2082, 2083, 2086, 2087, 2095, 2096,
    2375, 2376, 3000, 3128, 3306, 3389, 4443, 4567, 4848, 5000, 5432, 5601,
    5900, 5984, 6379, 7001, 7002, 8000, 8008, 8080, 8081, 8088, 8090, 8161,
    8443, 8888, 9000, 9080, 9090, 9200, 9443, 9990, 10000, 27017, 27018, 27019,
];

const SERVICE_MAP: &[(u16, &str)] = &[
    (21, "ftp"), (22, "ssh"), (23, "telnet"), (25, "smtp"), (53, "dns"),
    (80, "http"), (110, "pop3"), (111, "rpcbind"), (135, "msrpc"), (139, "netbios"),
    (143, "imap"), (443, "https"), (445, "smb"), (465, "smtps"), (587, "submission"),
    (631, "ipp"), (993, "imaps"), (995, "pop3s"), (1433, "mssql"), (1521, "oracle"),
    (1723, "pptp"), (2049, "nfs"), (2082, "cpanel"), (2083, "cpanel-ssl"),
    (3000, "dev"), (3128, "squid"), (3306, "mysql"), (3389, "rdp"),
    (4443, "https-alt"), (5000, "dev"), (5432, "postgresql"), (5601, "kibana"),
    (5900, "vnc"), (5984, "couchdb"), (6379, "redis"), (7001, "weblogic"),
    (8000, "dev"), (8008, "http-alt"), (8080, "http-proxy"), (8081, "http-alt"),
    (8443, "https-alt"), (8888, "dev"), (9000, "dev"), (9080, "websphere"),
    (9090, "dev"), (9200, "elasticsearch"), (9443, "https-alt"),
    (9990, "jboss"), (10000, "webmin"), (27017, "mongodb"),
];

pub async fn scan_common(hostname: &str, _custom_ports: Option<&[u16]>) -> Result<Option<PortResult>> {
    let start = Instant::now();
    let mut errors = Vec::new();

    let addrs: Vec<SocketAddr> = match format!("{}:80", hostname).to_socket_addrs() {
        Ok(iter) => iter.collect(),
        Err(e) => {
            errors.push(format!("Failed to resolve hostname: {}", e));
            return Ok(Some(PortResult {
                target: hostname.to_string(),
                open_ports: Vec::new(),
                errors,
                scan_duration_ms: start.elapsed().as_millis() as i64,
            }));
        }
    };

    let target_addr = match addrs.first() {
        Some(addr) => *addr,
        None => {
            errors.push("No IP resolved".to_string());
            return Ok(Some(PortResult {
                target: hostname.to_string(),
                open_ports: Vec::new(),
                errors,
                scan_duration_ms: start.elapsed().as_millis() as i64,
            }));
        }
    };
    let ip = target_addr.ip();

    let ports_to_scan: Vec<u16> = COMMON_PORTS.to_vec();
    let concurrency = 100;

    let scan_tasks = stream::iter(ports_to_scan.iter().cloned())
        .map(|port| {
            let ip = ip;
            async move {
                scan_port(ip, port).await
            }
        })
        .buffer_unordered(concurrency)
        .collect::<Vec<_>>()
        .await;

    let mut open_ports: Vec<PortBanner> = scan_tasks.into_iter().flatten().collect();
    open_ports.sort_by_key(|p| p.port);

    debug!("Port scan took {}ms, found {} open", start.elapsed().as_millis(), open_ports.len());

    Ok(Some(PortResult {
        target: hostname.to_string(),
        open_ports,
        errors,
        scan_duration_ms: start.elapsed().as_millis() as i64,
    }))
}

async fn scan_port(ip: std::net::IpAddr, port: u16) -> Option<PortBanner> {
    let addr = SocketAddr::new(ip, port);
    let connect_fut = TcpStream::connect(addr);

    match timeout(Duration::from_secs(3), connect_fut).await {
        Ok(Ok(mut stream)) => {
            let banner = grab_banner(&mut stream, port).await;
            let service = SERVICE_MAP.iter()
                .find(|(p, _)| *p == port)
                .map(|(_, s)| s.to_string())
                .unwrap_or_else(|| "unknown".to_string());

            let version = extract_version_from_banner(&banner.clone().unwrap_or_default(), &service);

            Some(PortBanner {
                port: port as i32,
                protocol: "TCP".to_string(),
                banner,
                service: Some(service),
                version,
            })
        }
        _ => None,
    }
}

async fn grab_banner(stream: &mut TcpStream, port: u16) -> Option<String> {
    let probe = match port {
        21 => Some(b"QUIT\r\n".to_vec()),
        22 => None,  // SSH sends banner immediately
        25 | 587 | 465 => Some(b"EHLO recon\r\n".to_vec()),
        80 | 8080 | 8000 | 8081 => Some(b"GET / HTTP/1.0\r\n\r\n".to_vec()),
        110 => Some(b"QUIT\r\n".to_vec()),
        143 => Some(b"A001 LOGOUT\r\n".to_vec()),
        443 => None,  // TLS, need different handling
        3306 => None, // MySQL has own protocol
        5432 => None, // PostgreSQL has own protocol
        6379 => Some(b"PING\r\n".to_vec()),
        _ => None,
    };

    if let Some(probe_data) = probe {
        if stream.write_all(&probe_data).await.is_err() {
            return None;
        }
    } else if port == 22 {
        // For SSH, just read the banner
    } else {
        // For other ports, try a generic request
        if stream.write_all(b"\r\n").await.is_err() {
            return None;
        }
    }

    let mut buf = vec![0u8; 2048];
    match timeout(Duration::from_secs(2), stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => {
            buf.truncate(n);
            String::from_utf8(buf).ok().map(|s| {
                s.lines().next().unwrap_or("").to_string()
            })
        }
        _ => None,
    }
}

fn extract_version_from_banner(banner: &str, service: &str) -> Option<String> {
    let banner_lower = banner.to_lowercase();

    match service {
        "ssh" => {
            // SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1
            let re = regex::Regex::new(r"ssh-2\.0-([^\s]+)").ok()?;
            re.captures(&banner_lower)?.get(1).map(|m| m.as_str().to_string())
        }
        "http" | "https" | "http-proxy" | "http-alt" => {
            // Server: nginx/1.18.0
            let re = regex::Regex::new(r"server:\s*([^\s\r\n]+)").ok()?;
            re.captures(&banner_lower)?.get(1).map(|m| m.as_str().to_string())
        }
        "ftp" => {
            // 220 ProFTPD 1.3.5
            let re = regex::Regex::new(r"220\s+([^\s\r\n]+)").ok()?;
            re.captures(&banner_lower)?.get(1).map(|m| m.as_str().to_string())
        }
        "smtp" | "submission" | "smtps" => {
            // 220 mail.example.com ESMTP Postfix
            let re = regex::Regex::new(r"220\s+[^\s]+\s+([^\s\r\n]+)").ok()?;
            re.captures(&banner_lower)?.get(1).map(|m| m.as_str().to_string())
        }
        _ => None,
    }
}