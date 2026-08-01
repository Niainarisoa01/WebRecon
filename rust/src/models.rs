use serde::{Deserialize, Serialize};
use uniffi::Record;

/// DNS Record
#[derive(Record, Debug, Clone, Serialize, Deserialize)]
pub struct DnsRecord {
    pub record_type: String,
    pub name: String,
    pub value: String,
    pub ttl: i32,
}

/// DNS Result
#[derive(Record, Debug, Clone, Serialize, Deserialize)]
pub struct DnsResult {
    pub target: String,
    pub records: Vec<DnsRecord>,
    pub errors: Vec<String>,
}

/// HTTP Header
#[derive(Record, Debug, Clone, Serialize, Deserialize)]
pub struct HttpHeader {
    pub name: String,
    pub value: String,
}

/// Cookie
#[derive(Record, Debug, Clone, Serialize, Deserialize)]
pub struct Cookie {
    pub name: String,
    pub value: String,
    pub domain: Option<String>,
    pub path: Option<String>,
    pub secure: bool,
    pub http_only: bool,
    pub session: bool,
    pub expires: Option<i64>,
}

/// Technology (for HTTP results)
#[derive(Record, Debug, Clone, Serialize, Deserialize)]
pub struct Technology {
    pub name: String,
    pub version: Option<String>,
    pub category: String,
    pub confidence: f32,
    pub evidence: Vec<String>,
}

/// HTTP Result
#[derive(Record, Debug, Clone, Serialize, Deserialize)]
pub struct HttpResult {
    pub url: String,
    pub status_code: i32,
    pub status_text: String,
    pub headers: Vec<HttpHeader>,
    pub cookies: Vec<Cookie>,
    pub response_time_ms: i64,
    pub content_length: i64,
    pub content_type: Option<String>,
    pub server: Option<String>,
    pub technologies: Vec<Technology>,
    pub security_headers: Vec<String>,
    pub errors: Vec<String>,
}

/// Port Banner
#[derive(Record, Debug, Clone, Serialize, Deserialize)]
pub struct PortBanner {
    pub port: i32,
    pub protocol: String,
    pub banner: Option<String>,
    pub service: Option<String>,
    pub version: Option<String>,
}

/// Port Result
#[derive(Record, Debug, Clone, Serialize, Deserialize)]
pub struct PortResult {
    pub target: String,
    pub open_ports: Vec<PortBanner>,
    pub errors: Vec<String>,
    pub scan_duration_ms: i64,
}

/// Certificate Info
#[derive(Record, Debug, Clone, Serialize, Deserialize)]
pub struct CertificateInfo {
    pub subject: String,
    pub issuer: String,
    pub serial_number: String,
    pub not_before: String,
    pub not_after: String,
    pub subject_alt_names: Vec<String>,
    pub signature_algorithm: String,
    pub public_key_algorithm: String,
    pub key_size: i32,
    pub version: i32,
    pub is_ca: bool,
    pub key_usage: Vec<String>,
    pub extended_key_usage: Vec<String>,
}

/// SSL Result
#[derive(Record, Debug, Clone, Serialize, Deserialize)]
pub struct SslResult {
    pub target: String,
    pub port: i32,
    pub certificate: Option<CertificateInfo>,
    pub certificate_chain: Vec<String>,
    pub tls_version: Option<String>,
    pub cipher_suite: Option<String>,
    pub ocsp_stapling: bool,
    pub certificate_transparency: bool,
    pub errors: Vec<String>,
}

/// Subdomain Result
#[derive(Record, Debug, Clone, Serialize, Deserialize)]
pub struct SubdomainResult {
    pub target: String,
    pub subdomains: Vec<String>,
    pub errors: Vec<String>,
    pub scan_duration_ms: i64,
}

/// Technology Detail (detailed tech detection)
#[derive(Record, Debug, Clone, Serialize, Deserialize)]
pub struct TechnologyDetail {
    pub name: String,
    pub category: String,
    pub evidence: Vec<String>,
    pub confidence: f32,
    pub version: Option<String>,
}

/// Tech Result
#[derive(Record, Debug, Clone, Serialize, Deserialize)]
pub struct TechResult {
    pub target: String,
    pub technologies: Vec<TechnologyDetail>,
    pub errors: Vec<String>,
}

/// IP / ASN / hosting info for a single resolved address
#[derive(Record, Debug, Clone, Serialize, Deserialize)]
pub struct AsnInfo {
    pub ip: String,
    pub asn: String,
    pub provider: String,
    pub country: String,
    pub city: String,
    pub org: String,
}

/// IP/ASN enrichment result
#[derive(Record, Debug, Clone, Serialize, Deserialize)]
pub struct AsnResult {
    pub target: String,
    pub infos: Vec<AsnInfo>,
    pub errors: Vec<String>,
    pub scan_duration_ms: i64,
}

/// A single entry from the device's ARP cache (recent network neighbours).
#[derive(Record, Debug, Clone, Serialize, Deserialize)]
pub struct ArpEntry {
    pub ip: String,
    pub mac: Option<String>,
    pub vendor: Option<String>,
}

/// Known vulnerability matched against a detected service banner/version.
#[derive(Record, Debug, Clone, Serialize, Deserialize)]
pub struct NetVuln {
    pub service: String,
    pub version: String,
    pub title: String,
    pub cve: String,
    /// "high" | "medium" | "low"
    pub severity: String,
}

/// A single open port + service info + matched vulnerabilities.
#[derive(Record, Debug, Clone, Serialize, Deserialize)]
pub struct NetPort {
    pub port: i32,
    pub protocol: String,
    pub service: Option<String>,
    pub version: Option<String>,
    pub banner: Option<String>,
    pub vulnerabilities: Vec<NetVuln>,
}

/// A live host discovered on the scanned network.
#[derive(Record, Debug, Clone, Serialize, Deserialize)]
pub struct NetHost {
    pub ip: String,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub hostname: Option<String>,
    /// Fingerprinted device type: "Windows", "Linux/Unix", "Router",
    /// "Printer", "Apple", "IP camera", …
    pub device_type: Option<String>,
    pub is_alive: bool,
    pub open_ports: Vec<NetPort>,
}

/// Result of a LAN / network range scan.
#[derive(Record, Debug, Clone, Serialize, Deserialize)]
pub struct NetResult {
    pub target_cidr: String,
    pub hosts: Vec<NetHost>,
    pub total_ips: i32,
    pub live_hosts: i32,
    pub errors: Vec<String>,
    pub scan_duration_ms: i64,
}

/// Main Recon Result
#[derive(Record, Debug, Clone, Serialize, Deserialize)]
pub struct ReconResult {
    pub target: String,
    pub timestamp: i64,
    pub dns: Option<DnsResult>,
    pub http: Option<HttpResult>,
    pub ports: Option<PortResult>,
    pub ssl: Option<SslResult>,
    pub subdomains: Option<SubdomainResult>,
    pub tech: Option<TechResult>,
    pub asn: Option<AsnResult>,
    pub errors: Vec<String>,
    pub total_duration_ms: i64,
}

/// Recon Error
#[derive(Debug, Clone, thiserror::Error, uniffi::Error)]
pub enum ReconError {
    #[error("Invalid URL: {0}")]
    InvalidUrl(String),
    #[error("DNS resolution failed: {0}")]
    DnsFailed(String),
    #[error("HTTP request failed: {0}")]
    HttpFailed(String),
    #[error("Port scan failed: {0}")]
    PortScanFailed(String),
    #[error("SSL analysis failed: {0}")]
    SslFailed(String),
    #[error("Subdomain enumeration failed: {0}")]
    SubdomainFailed(String),
    #[error("Tech detection failed: {0}")]
    TechFailed(String),
    #[error("Network scan failed: {0}")]
    NetScanFailed(String),
    #[error("Internal error: {0}")]
    Internal(String),
}

pub type Result<T> = std::result::Result<T, ReconError>;