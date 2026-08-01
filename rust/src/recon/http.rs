use crate::models::*;
use reqwest::{Client, redirect::Policy};
use select::document::Document;
use select::predicate::Name;
use std::time::Instant;
use tracing::{debug, warn};

pub async fn analyze(
    parsed_url: &url::Url,
    _hostname: &str,
    _port: u16,
    _is_https: bool,
    user_agent: Option<String>,
    timeout_sec: i32,
) -> Result<Option<HttpResult>> {
    let start = Instant::now();

    let ua = user_agent.unwrap_or_else(|| "Mozilla/5.0 (compatible; WebRecon/1.0)".to_string());
    let timeout = std::time::Duration::from_secs(timeout_sec as u64);

    let client = Client::builder()
        .redirect(Policy::limited(10))
        .timeout(timeout)
        .danger_accept_invalid_certs(true)
        .build()
        .map_err(|e| ReconError::HttpFailed(e.to_string()))?;

    let mut current_url = parsed_url.clone();
    let mut final_result: Option<HttpResult> = None;

    for _ in 0..10 {
        let response = client.get(current_url.clone())
            .header("User-Agent", &ua)
            .send()
            .await;

        match response {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let status_text = resp.status().canonical_reason().unwrap_or("Unknown").to_string();
                let headers_map = resp.headers().clone();
                let content_length = resp.content_length().unwrap_or(0) as i64;
                let content_type = resp.headers().get("content-type").and_then(|v| v.to_str().ok()).map(String::from);
                let headers = extract_headers(&headers_map);
                let cookies = extract_cookies(&headers_map);
                let security_headers = extract_security_headers(&headers_map);
                let technologies = detect_tech_from_headers(&headers);

                let body = resp.text().await.unwrap_or_default();
                let html_techs = detect_tech_from_html(&body).await;
                let server_header = headers.iter().find(|h| h.name.to_lowercase() == "server").map(|h| h.value.clone());

                // Combine and deduplicate technologies
                let mut all_techs = technologies;
                all_techs.extend(html_techs);
                let mut seen = std::collections::HashSet::new();
                let unique_techs: Vec<Technology> = all_techs.into_iter()
                    .filter(|t| seen.insert(t.name.clone()))
                    .collect();

                if status >= 300 && status < 400 {
                    if let Some(location) = headers.iter().find(|h| h.name.to_lowercase() == "location").map(|h| &h.value) {
                        if let Ok(new_url) = url::Url::parse(location) {
                            current_url = new_url;
                            continue;
                        } else if let Ok(new_url) = current_url.join(location) {
                            current_url = new_url;
                            continue;
                        }
                    }
                }

                final_result = Some(HttpResult {
                    url: current_url.to_string(),
                    status_code: status as i32,
                    status_text,
                    headers,
                    cookies,
                    response_time_ms: start.elapsed().as_millis() as i64,
                    content_length,
                    content_type,
                    server: server_header,
                    technologies: unique_techs,
                    security_headers,
                    errors: Vec::new(),
                });
                break;
            }
            Err(e) => {
                warn!("HTTP request failed: {}", e);
                return Err(ReconError::HttpFailed(e.to_string()));
            }
        }
    }

    debug!("HTTP analysis took {}ms", start.elapsed().as_millis());
    Ok(final_result)
}

fn extract_headers(headers: &reqwest::header::HeaderMap) -> Vec<HttpHeader> {
    let mut vec = Vec::new();
    for (key, value) in headers.iter() {
        if let Ok(v) = value.to_str() {
            vec.push(HttpHeader {
                name: key.to_string().to_lowercase(),
                value: v.to_string(),
            });
        }
    }
    vec
}

fn extract_cookies(headers: &reqwest::header::HeaderMap) -> Vec<Cookie> {
    let mut cookies = Vec::new();
    for cookie_header in headers.get_all("set-cookie") {
        if let Ok(cookie_str) = cookie_header.to_str() {
            cookies.extend(parse_cookie(cookie_str));
        }
    }
    cookies
}

fn parse_cookie(cookie_str: &str) -> Vec<Cookie> {
    let mut cookies = Vec::new();
    for part in cookie_str.split(',') {
        let part = part.trim();
        if part.is_empty() || !part.contains('=') {
            continue;
        }
        let (name, rest) = part.split_once('=').unwrap_or(("", ""));
        let mut cookie = Cookie {
            name: name.trim().to_string(),
            value: rest.trim().to_string(),
            domain: None,
            path: None,
            secure: false,
            http_only: false,
            session: true,
            expires: None,
        };

        let lower = cookie_str.to_lowercase();
        cookie.secure = lower.contains("secure");
        cookie.http_only = lower.contains("httponly");
        cookie.session = !lower.contains("expires=") && !lower.contains("max-age=");

        // Try to extract domain
        if let Some(domain_idx) = lower.find("domain=") {
            let domain_val = &cookie_str[domain_idx + 7..];
            if let Some(end) = domain_val.find(';') {
                cookie.domain = Some(domain_val[..end].trim().to_string());
            } else {
                cookie.domain = Some(domain_val.trim().to_string());
            }
        }

        // Try to extract path
        if let Some(path_idx) = lower.find("path=") {
            let path_val = &cookie_str[path_idx + 5..];
            if let Some(end) = path_val.find(';') {
                cookie.path = Some(path_val[..end].trim().to_string());
            } else {
                cookie.path = Some(path_val.trim().to_string());
            }
        }

        cookies.push(cookie);
    }
    cookies
}

fn extract_security_headers(headers: &reqwest::header::HeaderMap) -> Vec<String> {
    let mut vec = Vec::new();
    let security_header_names = [
        "strict-transport-security",
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
        "x-xss-protection",
        "cross-origin-opener-policy",
        "cross-origin-embedder-policy",
        "cross-origin-resource-policy",
    ];

    for name in &security_header_names {
        if let Some(value) = headers.get(*name).and_then(|v| v.to_str().ok()) {
            vec.push(format!("{}: {}", name, value));
        }
    }
    vec
}

fn detect_tech_from_headers(headers: &[HttpHeader]) -> Vec<Technology> {
    let mut technologies = Vec::new();

    for header in headers {
        let name = header.name.to_lowercase();
        let value = header.value.to_lowercase();

        // Server detection
        if name == "server" {
            technologies.push(Technology {
                name: detect_server(&value),
                version: extract_version(&value),
                category: "Server".to_string(),
                confidence: 90.0,
                evidence: vec!["Server header".to_string()],
            });
        }

        // X-Powered-By
        if name == "x-powered-by" {
            technologies.push(Technology {
                name: detect_powered_by(&value),
                version: extract_version(&value),
                category: "Framework".to_string(),
                confidence: 90.0,
                evidence: vec!["X-Powered-By header".to_string()],
            });
        }

        // Via, X-AspNet-Version, etc.
        if name == "via" && value.contains("cloudflare") {
            technologies.push(Technology {
                name: "Cloudflare".to_string(),
                version: None,
                category: "CDN".to_string(),
                confidence: 95.0,
                evidence: vec!["Via header".to_string()],
            });
        }
    }

    technologies
}

fn detect_server(value: &str) -> String {
    let lower = value.to_lowercase();
    if lower.contains("nginx") { "Nginx".to_string() }
    else if lower.contains("apache") { "Apache".to_string() }
    else if lower.contains("cloudflare") { "Cloudflare".to_string() }
    else if lower.contains("iis") { "Microsoft IIS".to_string() }
    else if lower.contains("litespeed") { "LiteSpeed".to_string() }
    else if lower.contains("openresty") { "OpenResty".to_string() }
    else if lower.contains("caddy") { "Caddy".to_string() }
    else { value.to_string() }
}

fn detect_powered_by(value: &str) -> String {
    let lower = value.to_lowercase();
    if lower.contains("php") { "PHP".to_string() }
    else if lower.contains("asp.net") { "ASP.NET".to_string() }
    else if lower.contains("express") { "Express".to_string() }
    else if lower.contains("next.js") { "Next.js".to_string() }
    else if lower.contains("nuxt") { "Nuxt.js".to_string() }
    else { value.to_string() }
}

pub async fn detect_tech_from_html(html: &str) -> Vec<Technology> {
    let mut technologies = Vec::new();
    let doc = Document::from(html);

    // Meta generator
    for meta in doc.find(Name("meta")).filter(|n| n.attr("name").map_or(false, |v| v == "generator")) {
        if let Some(content) = meta.attr("content") {
            technologies.push(Technology {
                name: "CMS/Generator".to_string(),
                version: extract_version(content),
                category: "CMS".to_string(),
                confidence: 90.0,
                evidence: vec!["Meta generator tag".to_string()],
            });
        }
    }

    // WordPress
    if html.contains("wp-content") || html.contains("wp-includes") {
        technologies.push(Technology {
            name: "WordPress".to_string(),
            version: extract_wp_version(html),
            category: "CMS".to_string(),
            confidence: 95.0,
            evidence: vec!["wp-content/wp-includes paths".to_string()],
        });
    }

    // React
    if html.contains("react") || html.contains("__REACT_DEVTOOLS_GLOBAL_HOOK__") || html.contains("data-reactroot") {
        technologies.push(Technology {
            name: "React".to_string(),
            version: extract_react_version(html),
            category: "Framework".to_string(),
            confidence: 85.0,
            evidence: vec!["React markers in HTML".to_string()],
        });
    }

    // Vue.js
    if html.contains("vue.js") || html.contains("__VUE__") || html.contains("data-v-") {
        technologies.push(Technology {
            name: "Vue.js".to_string(),
            version: extract_vue_version(html),
            category: "Framework".to_string(),
            confidence: 85.0,
            evidence: vec!["Vue.js markers in HTML".to_string()],
        });
    }

    // jQuery
    if html.contains("jquery") {
        technologies.push(Technology {
            name: "jQuery".to_string(),
            version: extract_jquery_version(html),
            category: "Library".to_string(),
            confidence: 80.0,
            evidence: vec!["jQuery reference in HTML".to_string()],
        });
    }

    // Angular
    if html.contains("ng-app") || html.contains("ng-controller") || html.contains("angular") {
        technologies.push(Technology {
            name: "Angular".to_string(),
            version: extract_angular_version(html),
            category: "Framework".to_string(),
            confidence: 80.0,
            evidence: vec!["Angular markers in HTML".to_string()],
        });
    }

    // Bootstrap
    if html.contains("bootstrap") {
        technologies.push(Technology {
            name: "Bootstrap".to_string(),
            version: extract_bootstrap_version(html),
            category: "CSS Framework".to_string(),
            confidence: 80.0,
            evidence: vec!["Bootstrap reference in HTML".to_string()],
        });
    }

    technologies
}

fn extract_version(content: &str) -> Option<String> {
    let re = regex::Regex::new(r"(\d+\.\d+\.\d+)").ok()?;
    re.captures(content)?.get(1).map(|m| m.as_str().to_string())
}

fn extract_wp_version(html: &str) -> Option<String> {
    let re = regex::Regex::new(r#"WordPress\s+(\d+\.\d+(\.\d+)?)"#).ok()?;
    re.captures(html)?.get(1).map(|m| m.as_str().to_string())
}

fn extract_jquery_version(html: &str) -> Option<String> {
    let re = regex::Regex::new(r#"jquery[.-](\d+\.\d+(\.\d+)?)"#).ok()?;
    re.captures(html)?.get(1).map(|m| m.as_str().to_string())
}

fn extract_react_version(html: &str) -> Option<String> {
    let re = regex::Regex::new(r#"react["\s:]+(\d+\.\d+(\.\d+)?)"#).ok()?;
    re.captures(html)?.get(1).map(|m| m.as_str().to_string())
}

fn extract_vue_version(html: &str) -> Option<String> {
    let re = regex::Regex::new(r#"vue[.-](\d+\.\d+(\.\d+)?)"#).ok()?;
    re.captures(html)?.get(1).map(|m| m.as_str().to_string())
}

fn extract_angular_version(html: &str) -> Option<String> {
    let re = regex::Regex::new(r#"angular[.-](\d+\.\d+(\.\d+)?)"#).ok()?;
    re.captures(html)?.get(1).map(|m| m.as_str().to_string())
}

fn extract_bootstrap_version(html: &str) -> Option<String> {
    let re = regex::Regex::new(r#"bootstrap[.-](\d+\.\d+(\.\d+)?)"#).ok()?;
    re.captures(html)?.get(1).map(|m| m.as_str().to_string())
}