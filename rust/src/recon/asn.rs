//! IP/ASN enrichment.
//!
//! Resolves the target's A/AAAA addresses, then for each unique IP queries a
//! free, token-less WHOIS/ASN provider (ipwho.is, with an ipinfo.io fallback)
//! to surface the ASN, hosting provider and geography. Soft per-IP failures
//! are collected into `AsnResult.errors` so the rest of the scan is unaffected.

use crate::models::*;
use crate::recon::dns::create_resolver;
use futures::stream::{self, StreamExt};
use std::collections::HashSet;
use std::time::{Duration, Instant};
use tracing::{debug, warn};

const PROVIDER_TIMEOUT: Duration = Duration::from_secs(5);
const CONCURRENCY: usize = 6;

// -- Response shapes (only the fields we need) ------------------------------

#[derive(serde::Deserialize)]
struct IpwhoIsResponse {
    #[serde(default)]
    success: bool,
    #[serde(default)]
    country: String,
    #[serde(default)]
    city: String,
    #[serde(default)]
    connection: IpwhoIsConnection,
}

#[derive(Default, serde::Deserialize)]
struct IpwhoIsConnection {
    #[serde(default)]
    asn: Option<i64>,
    #[serde(default)]
    org: String,
}

#[derive(serde::Deserialize)]
struct IpInfoResponse {
    #[serde(default)]
    org: String,
    #[serde(default)]
    country: String,
    #[serde(default)]
    city: String,
}

/// Resolve the hostname and enrich each unique address with ASN/hosting data.
pub async fn enumerate(
    hostname: &str,
    nameservers: Vec<String>,
) -> Result<Option<AsnResult>> {
    let start = Instant::now();
    let mut errors = Vec::new();

    // 1. Resolve the target's addresses (deduplicated).
    let resolver = match create_resolver(&nameservers) {
        Ok(r) => r,
        Err(e) => {
            errors.push(format!("Resolver creation failed: {}", e));
            return Ok(Some(AsnResult {
                target: hostname.to_string(),
                infos: Vec::new(),
                errors,
                scan_duration_ms: start.elapsed().as_millis() as i64,
            }));
        }
    };

    let ips: Vec<String> = match resolver.lookup_ip(hostname).await {
        Ok(lookup) => {
            let mut seen = HashSet::new();
            lookup
                .iter()
                .map(|ip| ip.to_string())
                .filter(|s| seen.insert(s.clone()))
                .collect()
        }
        Err(e) => {
            errors.push(format!("IP resolution failed: {}", e));
            return Ok(Some(AsnResult {
                target: hostname.to_string(),
                infos: Vec::new(),
                errors,
                scan_duration_ms: start.elapsed().as_millis() as i64,
            }));
        }
    };

    if ips.is_empty() {
        return Ok(Some(AsnResult {
            target: hostname.to_string(),
            infos: Vec::new(),
            errors,
            scan_duration_ms: start.elapsed().as_millis() as i64,
        }));
    }

    // 2. Enrich each IP concurrently.
    let client = match reqwest::Client::builder()
        .timeout(PROVIDER_TIMEOUT)
        .danger_accept_invalid_certs(true)
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            errors.push(format!("HTTP client creation failed: {}", e));
            return Ok(Some(AsnResult {
                target: hostname.to_string(),
                infos: Vec::new(),
                errors,
                scan_duration_ms: start.elapsed().as_millis() as i64,
            }));
        }
    };

    let tasks = stream::iter(ips)
        .map(|ip| {
            let client = client.clone();
            async move { (ip.clone(), lookup_asn(&client, &ip).await) }
        })
        .buffer_unordered(CONCURRENCY)
        .collect::<Vec<_>>()
        .await;

    let mut infos = Vec::new();
    for (ip, result) in tasks {
        match result {
            Some(info) => infos.push(info),
            None => errors.push(format!("ASN lookup failed for {}", ip)),
        }
    }

    infos.sort_by(|a, b| a.ip.cmp(&b.ip));

    debug!("ASN enrichment took {}ms ({} IPs)", start.elapsed().as_millis(), infos.len());

    Ok(Some(AsnResult {
        target: hostname.to_string(),
        infos,
        errors,
        scan_duration_ms: start.elapsed().as_millis() as i64,
    }))
}

/// Query ipwho.is first, fall back to ipinfo.io. Returns `None` if both fail.
async fn lookup_asn(client: &reqwest::Client, ip: &str) -> Option<AsnInfo> {
    if let Some(info) = lookup_ipwho_is(client, ip).await {
        return Some(info);
    }
    lookup_ipinfo_io(client, ip).await
}

async fn lookup_ipwho_is(client: &reqwest::Client, ip: &str) -> Option<AsnInfo> {
    let url = format!("https://ipwho.is/{}", ip);
    match client.get(&url).send().await {
        Ok(resp) => {
            let parsed: IpwhoIsResponse = resp.json().await.ok()?;
            if !parsed.success {
                warn!("ipwho.is: unsuccessful response for {}", ip);
                return None;
            }
            let org = parsed.connection.org;
            let org = if org.is_empty() { "N/A".to_string() } else { org };
            Some(AsnInfo {
                ip: ip.to_string(),
                asn: parsed
                    .connection
                    .asn
                    .map(|a| format!("AS{}", a))
                    .unwrap_or_else(|| "N/A".to_string()),
                provider: org.clone(),
                country: if parsed.country.is_empty() {
                    "N/A".to_string()
                } else {
                    parsed.country
                },
                city: if parsed.city.is_empty() {
                    "N/A".to_string()
                } else {
                    parsed.city
                },
                org,
            })
        }
        Err(e) => {
            warn!("ipwho.is request failed for {}: {}", ip, e);
            None
        }
    }
}

async fn lookup_ipinfo_io(client: &reqwest::Client, ip: &str) -> Option<AsnInfo> {
    let url = format!("https://ipinfo.io/{}/json", ip);
    match client.get(&url).send().await {
        Ok(resp) => {
            let parsed: IpInfoResponse = resp.json().await.ok()?;
            // ipinfo's `org` is "AS13335 Cloudflare, Inc." — split ASN off the front.
            let (asn, org) = match parsed.org.split_once(' ') {
                Some((asn, rest)) if asn.starts_with("AS") => (asn.to_string(), rest.to_string()),
                _ => ("N/A".to_string(), parsed.org),
            };
            Some(AsnInfo {
                ip: ip.to_string(),
                asn,
                provider: if org.is_empty() { "N/A".to_string() } else { org.clone() },
                country: if parsed.country.is_empty() { "N/A".to_string() } else { parsed.country },
                city: if parsed.city.is_empty() { "N/A".to_string() } else { parsed.city },
                org: if org.is_empty() { "N/A".to_string() } else { org },
            })
        }
        Err(e) => {
            warn!("ipinfo.io request failed for {}: {}", ip, e);
            None
        }
    }
}
