use crate::models::*;
use base64::Engine;
use rustls::ClientConfig;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use x509_parser::prelude::*;
use tracing::debug;

pub async fn analyze(hostname: &str, port: u16) -> Result<Option<SslResult>> {
    let start = Instant::now();
    let mut errors = Vec::new();

    let addr = format!("{}:{}", hostname, port);
    let tcp_stream = match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&addr)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            errors.push(format!("Connection failed: {}", e));
            return Ok(Some(SslResult {
                target: hostname.to_string(),
                port: port as i32,
                certificate: None,
                certificate_chain: Vec::new(),
                tls_version: None,
                cipher_suite: None,
                ocsp_stapling: false,
                certificate_transparency: false,
                errors,
            }));
        }
        Err(_) => {
            errors.push("Connection timeout".to_string());
            return Ok(Some(SslResult {
                target: hostname.to_string(),
                port: port as i32,
                certificate: None,
                certificate_chain: Vec::new(),
                tls_version: None,
                cipher_suite: None,
                ocsp_stapling: false,
                certificate_transparency: false,
                errors,
            }));
        }
    };

    let config = ClientConfig::builder()
        .with_root_certificates(webpki_roots_certs())
        .with_no_client_auth();

    let connector = TlsConnector::from(Arc::new(config));
    let domain = match rustls::pki_types::ServerName::try_from(hostname) {
        Ok(d) => d.to_owned(),
        Err(e) => {
            errors.push(format!("Invalid domain: {}", e));
            return Ok(Some(SslResult {
                target: hostname.to_string(),
                port: port as i32,
                certificate: None,
                certificate_chain: Vec::new(),
                tls_version: None,
                cipher_suite: None,
                ocsp_stapling: false,
                certificate_transparency: false,
                errors,
            }));
        }
    };

    let tls_stream = match connector.connect(domain, tcp_stream).await {
        Ok(stream) => stream,
        Err(e) => {
            errors.push(format!("TLS handshake failed: {}", e));
            return Ok(Some(SslResult {
                target: hostname.to_string(),
                port: port as i32,
                certificate: None,
                certificate_chain: Vec::new(),
                tls_version: None,
                cipher_suite: None,
                ocsp_stapling: false,
                certificate_transparency: false,
                errors,
            }));
        }
    };

    let (_, session) = tls_stream.get_ref();
    let certs_chain = session.peer_certificates();

    let certs_chain = match certs_chain {
        Some(certs) if !certs.is_empty() => certs,
        _ => {
            errors.push("No certificates received".to_string());
            return Ok(Some(SslResult {
                target: hostname.to_string(),
                port: port as i32,
                certificate: None,
                certificate_chain: Vec::new(),
                tls_version: None,
                cipher_suite: None,
                ocsp_stapling: false,
                certificate_transparency: false,
                errors,
            }));
        }
    };

    // Parse leaf certificate
    let leaf_cert = &certs_chain[0];
    let parsed = match parse_x509_certificate(leaf_cert.as_ref()) {
        Ok(p) => p,
        Err(e) => {
            errors.push(format!("Parse error: {:?}", e));
            return Ok(Some(SslResult {
                target: hostname.to_string(),
                port: port as i32,
                certificate: None,
                certificate_chain: Vec::new(),
                tls_version: None,
                cipher_suite: None,
                ocsp_stapling: false,
                certificate_transparency: false,
                errors,
            }));
        }
    };

    let tbs = parsed.1.tbs_certificate;

    let not_before = tbs.validity.not_before.timestamp() as u64;
    let not_after = tbs.validity.not_after.timestamp() as u64;

    // Extract SANs
    let mut sans = Vec::new();
    for ext in tbs.extensions() {
        if ext.oid == x509_parser::oid_registry::OID_X509_EXT_SUBJECT_ALT_NAME {
            if let x509_parser::extensions::ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
                for name in &san.general_names {
                    match name {
                        x509_parser::extensions::GeneralName::DNSName(dns) => sans.push(dns.to_string()),
                        x509_parser::extensions::GeneralName::IPAddress(ip) => {
                            sans.push(format_ip_address(ip));
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    // Extract key usage
    let mut key_usage = Vec::new();
    let mut extended_key_usage = Vec::new();
    for ext in tbs.extensions() {
        if ext.oid == x509_parser::oid_registry::OID_X509_EXT_KEY_USAGE {
            if let x509_parser::extensions::ParsedExtension::KeyUsage(ku) = ext.parsed_extension() {
                if ku.digital_signature() { key_usage.push("Digital Signature".to_string()); }
                if ku.key_encipherment() { key_usage.push("Key Encipherment".to_string()); }
                if ku.key_agreement() { key_usage.push("Key Agreement".to_string()); }
                if ku.key_cert_sign() { key_usage.push("Certificate Sign".to_string()); }
                if ku.crl_sign() { key_usage.push("CRL Sign".to_string()); }
            }
        }
        if ext.oid == x509_parser::oid_registry::OID_X509_EXT_EXTENDED_KEY_USAGE {
            if let x509_parser::extensions::ParsedExtension::ExtendedKeyUsage(eku) = ext.parsed_extension() {
                for oid in eku.other.iter() {
                    extended_key_usage.push(format!("{:?}", oid));
                }
            }
        }
    }

    let is_ca = tbs.extensions().iter().any(|ext| {
        ext.oid == x509_parser::oid_registry::OID_X509_EXT_BASIC_CONSTRAINTS
    });

    // Check for Certificate Transparency extension (OID 1.3.6.1.4.1.11129.2.4.2)
    let certificate_transparency = tbs.extensions().iter().any(|ext| {
        ext.oid.to_string() == "1.3.6.1.4.1.11129.2.4.2"
    });

    // Get TLS version and cipher suite
    let tls_version = match session.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => Some("TLS 1.3".to_string()),
        Some(rustls::ProtocolVersion::TLSv1_2) => Some("TLS 1.2".to_string()),
        Some(rustls::ProtocolVersion::TLSv1_1) => Some("TLS 1.1".to_string()),
        _ => None,
    };

    let cipher_suite = session.negotiated_cipher_suite().map(|cs| format!("{:?}", cs.suite()));

    // Build certificate chain
    let mut certificate_chain = Vec::new();
    for cert in certs_chain {
        certificate_chain.push(base64::engine::general_purpose::STANDARD.encode(cert.as_ref()));
    }

    let cert_info = CertificateInfo {
        subject: tbs.subject.to_string(),
        issuer: tbs.issuer.to_string(),
        serial_number: tbs.serial.to_string(),
        not_before: chrono::DateTime::from_timestamp(not_before as i64, 0).unwrap().to_rfc3339(),
        not_after: chrono::DateTime::from_timestamp(not_after as i64, 0).unwrap().to_rfc3339(),
        subject_alt_names: sans,
        signature_algorithm: format!("{:?}", tbs.signature.algorithm),
        public_key_algorithm: format!("{:?}", tbs.subject_pki.algorithm.oid()),
        key_size: estimate_key_size(&tbs.subject_pki),
        version: tbs.version.0 as i32 + 1,
        is_ca,
        key_usage,
        extended_key_usage,
    };

    debug!("SSL analysis took {}ms", start.elapsed().as_millis());

    Ok(Some(SslResult {
        target: hostname.to_string(),
        port: port as i32,
        certificate: Some(cert_info),
        certificate_chain,
        tls_version,
        cipher_suite,
        ocsp_stapling: false,
        certificate_transparency,
        errors,
    }))
}

fn webpki_roots_certs() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

fn estimate_key_size(pki: &SubjectPublicKeyInfo) -> i32 {
    let oid_str = pki.algorithm.oid().to_string();
    if oid_str == "1.2.840.113549.1.1.1" { // RSA
        2048
    } else if oid_str == "1.2.840.10045.2.1" { // EC
        256
    } else {
        0
    }
}

fn format_ip_address(ip: &[u8]) -> String {
    if ip.len() == 4 {
        format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
    } else if ip.len() == 16 {
        // IPv6 - simplified formatting
        let mut parts = Vec::new();
        for chunk in ip.chunks(2) {
            if chunk.len() == 2 {
                parts.push(format!("{:02x}{:02x}", chunk[0], chunk[1]));
            }
        }
        parts.join(":")
    } else {
        "unknown".to_string()
    }
}