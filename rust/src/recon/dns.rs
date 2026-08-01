use crate::models::*;
use hickory_proto::rr::{RecordType, RData};
use hickory_resolver::config::{NameServerConfig, ResolverConfig};
use hickory_resolver::net::NetError;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::Resolver;
use std::net::IpAddr;
use std::time::Instant;
use tracing::debug;

/// A missing record type (CNAME, MX, …) is a normal DNS answer, not a failure.
/// hickory reports it as `NoRecordsFound`; only surface genuine errors (timeouts,
/// network failures, NXDomain for the whole name, …) to the user.
fn is_no_records(e: &NetError) -> bool {
    e.is_no_records_found()
}

/// Push `msg: err` to `errors` unless the lookup legitimately found no records.
fn push_lookup_error(errors: &mut Vec<String>, msg: &str, e: &NetError) {
    if !is_no_records(e) {
        errors.push(format!("{}: {}", msg, e));
    }
}

/// Default public resolvers used when the device exposes no DNS servers.
const FALLBACK_NAMESERVERS: [&str; 3] = ["1.1.1.1", "8.8.8.8", "9.9.9.9"];

/// Build a resolver against an explicit set of nameservers.
///
/// On Android we must NOT use `Resolver::builder_tokio()`: it reads the system
/// DNS configuration, which requires an initialized JNI `ndk_context` that a
/// plain UniFFI/JNA app never sets up (it panics with "android context was not
/// initialized"). Passing the device's DNS servers explicitly (read on the
/// Kotlin side via `ConnectivityManager`) avoids that path entirely.
pub(crate) fn create_resolver(
    nameservers: &[String],
) -> std::result::Result<Resolver<TokioRuntimeProvider>, ReconError> {
    let mut ips: Vec<IpAddr> = nameservers
        .iter()
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .collect();

    if ips.is_empty() {
        ips = FALLBACK_NAMESERVERS
            .iter()
            .filter_map(|s| s.parse::<IpAddr>().ok())
            .collect();
    }

    let name_servers: Vec<NameServerConfig> = ips
        .iter()
        .map(|&ip| NameServerConfig::udp_and_tcp(ip))
        .collect();
    let config = ResolverConfig::from_parts(None, vec![], name_servers);

    Resolver::builder_with_config(config, TokioRuntimeProvider::default())
        .build()
        .map_err(|e| ReconError::DnsFailed(e.to_string()))
}

pub async fn enumerate_all(
    hostname: &str,
    nameservers: Vec<String>,
) -> Result<Option<DnsResult>> {
    let start = Instant::now();
    let resolver = create_resolver(&nameservers)?;

    let mut records = Vec::new();
    let mut errors = Vec::new();

    // A/AAAA records. `LookupIp::iter()` only yields `IpAddr` (no TTL), so walk
    // the underlying answer records instead.
    match resolver.lookup_ip(hostname).await {
        Ok(lookup) => {
            for record in lookup.as_lookup().answers() {
                match &record.data {
                    RData::A(v4) => records.push(DnsRecord {
                        record_type: "A".to_string(),
                        name: hostname.to_string(),
                        value: v4.to_string(),
                        ttl: record.ttl as i32,
                    }),
                    RData::AAAA(v6) => records.push(DnsRecord {
                        record_type: "AAAA".to_string(),
                        name: hostname.to_string(),
                        value: v6.to_string(),
                        ttl: record.ttl as i32,
                    }),
                    _ => {}
                }
            }
        }
        Err(e) => push_lookup_error(&mut errors, "A/AAAA lookup failed", &e),
    }

    // CNAME (uses Lookup which has answers())
    match resolver.lookup(hostname, RecordType::CNAME).await {
        Ok(lookup) => {
            for record in lookup.answers() {
                if let RData::CNAME(cname) = &record.data {
                    records.push(DnsRecord {
                        record_type: "CNAME".to_string(),
                        name: hostname.to_string(),
                        value: cname.0.to_string(),
                        ttl: record.ttl as i32,
                    });
                }
            }
        }
        Err(e) => push_lookup_error(&mut errors, "CNAME lookup failed", &e),
    }

    // MX
    match resolver.lookup(hostname, RecordType::MX).await {
        Ok(lookup) => {
            for record in lookup.answers() {
                if let RData::MX(mx) = &record.data {
                    records.push(DnsRecord {
                        record_type: "MX".to_string(),
                        name: hostname.to_string(),
                        value: format!("{} {}", mx.preference, mx.exchange),
                        ttl: record.ttl as i32,
                    });
                }
            }
        }
        Err(e) => push_lookup_error(&mut errors, "MX lookup failed", &e),
    }

    // NS
    match resolver.lookup(hostname, RecordType::NS).await {
        Ok(lookup) => {
            for record in lookup.answers() {
                if let RData::NS(ns) = &record.data {
                    records.push(DnsRecord {
                        record_type: "NS".to_string(),
                        name: hostname.to_string(),
                        value: ns.0.to_string(),
                        ttl: record.ttl as i32,
                    });
                }
            }
        }
        Err(e) => push_lookup_error(&mut errors, "NS lookup failed", &e),
    }

    // TXT
    match resolver.lookup(hostname, RecordType::TXT).await {
        Ok(lookup) => {
            for record in lookup.answers() {
                if let RData::TXT(txt) = &record.data {
                    for t in &txt.txt_data {
                        records.push(DnsRecord {
                            record_type: "TXT".to_string(),
                            name: hostname.to_string(),
                            value: String::from_utf8_lossy(t).to_string(),
                            ttl: record.ttl as i32,
                        });
                    }
                }
            }
        }
        Err(e) => push_lookup_error(&mut errors, "TXT lookup failed", &e),
    }

    // SOA
    match resolver.lookup(hostname, RecordType::SOA).await {
        Ok(lookup) => {
            for record in lookup.answers() {
                if let RData::SOA(soa) = &record.data {
                    records.push(DnsRecord {
                        record_type: "SOA".to_string(),
                        name: hostname.to_string(),
                        value: format!("{} {}", soa.mname, soa.rname),
                        ttl: record.ttl as i32,
                    });
                }
            }
        }
        Err(e) => push_lookup_error(&mut errors, "SOA lookup failed", &e),
    }

    debug!("DNS resolution took {}ms", start.elapsed().as_millis());

    Ok(Some(DnsResult {
        target: hostname.to_string(),
        records,
        errors,
    }))
}