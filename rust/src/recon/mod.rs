pub mod asn;
pub mod dns;
pub mod http;
pub mod net;
pub mod ports;
pub mod ssl;
pub mod subdomains;
pub mod tech;

use crate::models::*;
use std::time::Instant;
use tracing::info;

/// Run full reconnaissance on a target domain.
///
/// `nameservers` are the DNS resolvers to use (usually the device's own,
/// read on the Kotlin side via `ConnectivityManager`). Passing them explicitly
/// avoids hickory's Android system-config path which panics on `ndk_context`.
pub async fn run_full_recon(
    target: String,
    user_agent: Option<String>,
    timeout_sec: i32,
    nameservers: Vec<String>,
) -> ReconResult {
    let start = Instant::now();
    let mut errors = Vec::new();

    // Parse target URL
    let parsed_url = match parse_target(&target) {
        Ok(u) => u,
        Err(e) => {
            errors.push(format!("URL parsing failed: {}", e));
            return ReconResult {
                target: target.clone(),
                timestamp: chrono::Utc::now().timestamp_millis(),
                dns: None,
                http: None,
                ports: None,
                ssl: None,
                subdomains: None,
                tech: None,
                asn: None,
                errors,
                total_duration_ms: start.elapsed().as_millis() as i64,
            };
        }
    };

    let hostname = parsed_url.host_str().unwrap_or("").to_string();
    let port = parsed_url.port_or_known_default().unwrap_or(443);
    let is_https = parsed_url.scheme() == "https";

    info!("Starting recon for: {} (port: {}, https: {})", hostname, port, is_https);

    // Run all checks concurrently
    let dns_fut = dns::enumerate_all(&hostname, nameservers.clone());
    let http_fut = http::analyze(&parsed_url, &hostname, port, is_https, user_agent.clone(), timeout_sec);
    let ports_fut = ports::scan_common(&hostname, None);
    let ssl_fut = ssl::analyze(&hostname, port);
    let subdomains_fut = subdomains::enumerate(&hostname, None, nameservers.clone());
    let tech_fut = tech::detect(&parsed_url, &hostname, port, is_https, user_agent.clone());
    let asn_fut = asn::enumerate(&hostname, nameservers.clone());

    let (dns_res, http_res, ports_res, ssl_res, subdomains_res, tech_res, asn_res) =
        tokio::join!(dns_fut, http_fut, ports_fut, ssl_fut, subdomains_fut, tech_fut, asn_fut);

    // Collect errors first
    if let Err(e) = &dns_res { errors.push(format!("DNS: {}", e)); }
    if let Err(e) = &http_res { errors.push(format!("HTTP: {}", e)); }
    if let Err(e) = &ports_res { errors.push(format!("Ports: {}", e)); }
    if let Err(e) = &ssl_res { errors.push(format!("SSL: {}", e)); }
    if let Err(e) = &subdomains_res { errors.push(format!("Subdomains: {}", e)); }
    if let Err(e) = &tech_res { errors.push(format!("Tech: {}", e)); }
    if let Err(e) = &asn_res { errors.push(format!("ASN: {}", e)); }

    let result = ReconResult {
        target: target.clone(),
        timestamp: chrono::Utc::now().timestamp_millis(),
        dns: dns_res.ok().flatten(),
        http: http_res.ok().flatten(),
        ports: ports_res.ok().flatten(),
        ssl: ssl_res.ok().flatten(),
        subdomains: subdomains_res.ok().flatten(),
        tech: tech_res.ok().flatten(),
        asn: asn_res.ok().flatten(),
        errors,
        total_duration_ms: start.elapsed().as_millis() as i64,
    };

    info!("Recon completed in {}ms", start.elapsed().as_millis());
    result
}

fn parse_target(input: &str) -> std::result::Result<url::Url, ReconError> {
    let mut url = input.to_string();
    if !url.starts_with("http://") && !url.starts_with("https://") {
        url = format!("https://{}", url);
    }
    url::Url::parse(&url).map_err(|e| ReconError::InvalidUrl(e.to_string()))
}

/// Helper module-level function for convenience
pub async fn run_full_recon_simple(target: String) -> ReconResult {
    run_full_recon(target, None, 30, Vec::new()).await
}

// Export the async function for UniFFI
#[uniffi::export(async_runtime = "tokio")]
pub async fn run_full_recon_uniffi(
    target: String,
    user_agent: Option<String>,
    timeout_sec: i32,
    nameservers: Vec<String>,
) -> ReconResult {
    run_full_recon(target, user_agent, timeout_sec, nameservers).await
}

// ─────────────────────────────────────────────────────────────
// Serialization helpers (JSON/CSV export, history persistence)
// ─────────────────────────────────────────────────────────────

/// Serialize a full `ReconResult` to JSON. All records derive serde, so this
/// is a faithful snapshot of every section (DNS, HTTP, ports, SSL, …).
#[uniffi::export]
pub fn recon_result_to_json(result: &ReconResult) -> String {
    serde_json::to_string(result).unwrap_or_default()
}

/// Build a compact CSV with the flat tables (DNS records, subdomains, open
/// ports), one section per type. Useful for spreadsheets and reports.
#[uniffi::export]
pub fn recon_result_to_csv(result: &ReconResult) -> String {
    let mut out = String::new();

    if let Some(dns) = &result.dns {
        out.push_str("# DNS Records\n");
        out.push_str("record_type,name,value,ttl\n");
        for r in &dns.records {
            out.push_str(&format!(
                "{},{},{},{}\n",
                csv_escape(&r.record_type),
                csv_escape(&r.name),
                csv_escape(&r.value),
                r.ttl
            ));
        }
        out.push('\n');
    }

    if let Some(sub) = &result.subdomains {
        out.push_str("# Subdomains\n");
        out.push_str("subdomain\n");
        for s in &sub.subdomains {
            out.push_str(&format!("{}\n", csv_escape(s)));
        }
        out.push('\n');
    }

    if let Some(ports) = &result.ports {
        out.push_str("# Open Ports\n");
        out.push_str("port,protocol,service,version\n");
        for p in &ports.open_ports {
            out.push_str(&format!(
                "{},{},{},{}\n",
                p.port,
                csv_escape(&p.protocol),
                csv_escape(p.service.as_deref().unwrap_or("")),
                csv_escape(p.version.as_deref().unwrap_or(""))
            ));
        }
        out.push('\n');
    }

    out
}

/// Rebuild a `ReconResult` from the JSON produced by `recon_result_to_json`.
/// Used to reload persisted scans (Room stores the JSON blob) without
/// re-running the scan.
#[uniffi::export]
pub fn recon_result_from_json(json: String) -> Result<ReconResult> {
    serde_json::from_str(&json).map_err(|e| ReconError::Internal(e.to_string()))
}

/// Minimal RFC-4180-style field escaping: wrap in quotes if the value contains
/// a comma, quote or newline.
pub(crate) fn csv_escape(field: &str) -> String {
    if field.contains(',') || field.contains('"') || field.contains('\n') {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}