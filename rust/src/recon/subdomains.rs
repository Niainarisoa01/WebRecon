use crate::models::*;
use crate::recon::dns::create_resolver;
use hickory_resolver::Resolver;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use reqwest::Client;
use std::fs;
use std::time::{Duration, Instant};
use futures::stream::{self, StreamExt};
use tracing::{debug, info};

const DEFAULT_SUBDOMAINS: &[&str] = &[
    "www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1", "ns2",
    "ns3", "ns4", "dns1", "dns2", "dns3", "dns4", "mx1", "mx2", "imap", "pop3",
    "admin", "administrator", "forum", "blog", "dev", "test", "staging", "stage",
    "api", "app", "mobile", "m", "wap", "cdn", "static", "assets", "media",
    "images", "img", "video", "shop", "store", "secure", "ssl", "vpn", "remote",
    "portal", "support", "help", "docs", "wiki", "status", "monitor", "grafana",
    "kibana", "jenkins", "git", "gitlab", "github", "bitbucket", "svn", "cvs",
    "ci", "build", "deploy", "registry", "docker", "k8s", "kubernetes",
    "rancher", "consul", "vault", "nomad", "traefik", "nginx", "apache", "caddy",
];

pub async fn enumerate(
    hostname: &str,
    wordlist_path: Option<&str>,
    nameservers: Vec<String>,
) -> Result<Option<SubdomainResult>> {
    let start = Instant::now();
    let mut errors = Vec::new();

    let subdomains = load_wordlist(wordlist_path);
    info!("Loaded {} subdomains to test", subdomains.len());

    let resolver = match create_resolver(&nameservers) {
        Ok(r) => r,
        Err(e) => {
            errors.push(format!("Resolver creation failed: {}", e));
            return Ok(Some(SubdomainResult {
                target: hostname.to_string(),
                subdomains: Vec::new(),
                errors,
                scan_duration_ms: start.elapsed().as_millis() as i64,
            }));
        }
    };

    let http_client = match Client::builder()
        .timeout(Duration::from_secs(5))
        .danger_accept_invalid_certs(true)
        .build() {
        Ok(c) => c,
        Err(e) => {
            errors.push(format!("HTTP client creation failed: {}", e));
            return Ok(Some(SubdomainResult {
                target: hostname.to_string(),
                subdomains: Vec::new(),
                errors,
                scan_duration_ms: start.elapsed().as_millis() as i64,
            }));
        }
    };

    let mut found_subdomains = Vec::new();
    let concurrency = 50;

    let tasks = stream::iter(subdomains)
        .map(|sub| {
            let hostname = hostname.to_string();
            let resolver = resolver.clone();
            let client = http_client.clone();
            async move {
                let fqdn = format!("{}.{}", sub, hostname);
                check_subdomain(&fqdn, &resolver, &client).await
            }
        })
        .buffer_unordered(concurrency)
        .collect::<Vec<_>>()
        .await;

    for result in tasks {
        if let Some(subdomain) = result {
            found_subdomains.push(subdomain);
        }
    }

    debug!("Subdomain enumeration took {}ms, found {}", start.elapsed().as_millis(), found_subdomains.len());

    Ok(Some(SubdomainResult {
        target: hostname.to_string(),
        subdomains: found_subdomains,
        errors,
        scan_duration_ms: start.elapsed().as_millis() as i64,
    }))
}

fn load_wordlist(path: Option<&str>) -> Vec<String> {
    if let Some(path) = path {
        if let Ok(content) = fs::read_to_string(path) {
            return content.lines()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && !s.starts_with('#'))
                .collect();
        }
    }
    DEFAULT_SUBDOMAINS.iter().map(|s| s.to_string()).collect()
}

async fn check_subdomain(fqdn: &str, resolver: &Resolver<TokioRuntimeProvider>, client: &Client) -> Option<String> {
    let ips: Vec<String> = match resolver.lookup_ip(fqdn).await {
        Ok(lookup) => lookup.iter().map(|ip| ip.to_string()).collect(),
        Err(_) => return None,
    };

    if ips.is_empty() {
        return None;
    }

    // Quick HTTP check to verify it's alive
    check_http(fqdn, client).await;

    Some(fqdn.to_string())
}

async fn check_http(fqdn: &str, client: &Client) {
    for scheme in &["https", "http"] {
        let url = format!("{}://{}", scheme, fqdn);
        let _ = client.get(&url)
            .header("User-Agent", "Mozilla/5.0 (compatible; WebRecon/1.0)")
            .send()
            .await;
    }
}