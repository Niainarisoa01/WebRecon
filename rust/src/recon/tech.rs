use crate::models::*;
use reqwest::Client;
use std::time::Instant;
use tracing::debug;

pub async fn detect(
    parsed_url: &url::Url,
    hostname: &str,
    _port: u16,
    _is_https: bool,
    user_agent: Option<String>,
) -> Result<Option<TechResult>> {
    let start = Instant::now();
    let mut errors = Vec::new();
    let mut technologies = Vec::new();

    let ua = user_agent.unwrap_or_else(|| "Mozilla/5.0 (compatible; WebRecon/1.0)".to_string());

    let client = match Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .danger_accept_invalid_certs(true)
        .build() {
        Ok(c) => c,
        Err(e) => {
            errors.push(format!("Client creation failed: {}", e));
            return Ok(Some(TechResult {
                target: hostname.to_string(),
                technologies: Vec::new(),
                errors,
            }));
        }
    };

    let url_str = parsed_url.to_string();
    let response = match client.get(&url_str)
        .header("User-Agent", &ua)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            errors.push(format!("Request failed: {}", e));
            return Ok(Some(TechResult {
                target: hostname.to_string(),
                technologies: Vec::new(),
                errors,
            }));
        }
    };

    let headers = response.headers().clone();
    let html = response.text().await.unwrap_or_default();

    // Detect from headers
    technologies.extend(detect_from_headers(&headers));

    // Detect from HTML
    technologies.extend(detect_tech_from_html(&html));

    // Deduplicate
    let mut seen = std::collections::HashSet::new();
    let unique_techs: Vec<TechnologyDetail> = technologies.into_iter()
        .filter(|t| seen.insert(t.name.clone()))
        .collect();

    debug!("Tech detection took {}ms", start.elapsed().as_millis());

    Ok(Some(TechResult {
        target: hostname.to_string(),
        technologies: unique_techs,
        errors,
    }))
}

fn detect_from_headers(headers: &reqwest::header::HeaderMap) -> Vec<TechnologyDetail> {
    let mut technologies = Vec::new();
    let mut header_map = std::collections::HashMap::new();

    for (k, v) in headers.iter() {
        if let Ok(val) = v.to_str() {
            header_map.insert(k.as_str().to_lowercase(), val.to_string());
        }
    }

    // Server detection
    if let Some(server) = header_map.get("server") {
        technologies.push(TechnologyDetail {
            name: identify_server(server).to_string(),
            category: "Server".to_string(),
            evidence: vec![format!("Server header: {}", server)],
            confidence: 90.0,
            version: extract_server_version(server),
        });
    }

    // X-Powered-By
    if let Some(powered) = header_map.get("x-powered-by") {
        technologies.push(TechnologyDetail {
            name: identify_language(powered).to_string(),
            category: "Language/Framework".to_string(),
            evidence: vec![format!("X-Powered-By: {}", powered)],
            confidence: 85.0,
            version: extract_version_general(powered),
        });
    }

    // CDN detection
    if header_map.contains_key("cf-ray") || header_map.contains_key("cf-cache-status") {
        technologies.push(TechnologyDetail {
            name: "Cloudflare".to_string(),
            category: "CDN".to_string(),
            evidence: vec!["Cloudflare headers detected".to_string()],
            confidence: 95.0,
            version: None,
        });
    }
    if header_map.contains_key("x-amz-cf-id") || header_map.get("via").map_or(false, |v| v.contains("cloudfront")) {
        technologies.push(TechnologyDetail {
            name: "Amazon CloudFront".to_string(),
            category: "CDN".to_string(),
            evidence: vec!["CloudFront headers detected".to_string()],
            confidence: 95.0,
            version: None,
        });
    }
    if header_map.contains_key("x-fastly-request-id") {
        technologies.push(TechnologyDetail {
            name: "Fastly".to_string(),
            category: "CDN".to_string(),
            evidence: vec!["Fastly headers detected".to_string()],
            confidence: 95.0,
            version: None,
        });
    }

    // WAF detection
    let waf_signatures = [
        ("cloudflare", "Cloudflare WAF"),
        ("sucuri", "Sucuri WAF"),
        ("incapsula", "Incapsula WAF"),
        ("akamai", "Akamai WAF"),
        ("f5", "F5 BIG-IP ASM"),
        ("barracuda", "Barracuda WAF"),
        ("mod_security", "ModSecurity"),
        ("webknight", "WebKnight"),
        ("safedog", "SafeDog"),
    ];

    for (sig, name) in waf_signatures {
        for (key, value) in &header_map {
            if key.contains(sig) || value.to_lowercase().contains(sig) {
                technologies.push(TechnologyDetail {
                    name: name.to_string(),
                    category: "WAF".to_string(),
                    evidence: vec![format!("Header {}: {}", key, value)],
                    confidence: 80.0,
                    version: None,
                });
                break;
            }
        }
    }

    // Framework/CMS detection from headers
    if header_map.contains_key("x-drupal-cache") || header_map.get("x-generator").map_or(false, |v| v.contains("Drupal")) {
        technologies.push(TechnologyDetail {
            name: "Drupal".to_string(),
            category: "CMS".to_string(),
            evidence: vec!["Drupal headers detected".to_string()],
            confidence: 90.0,
            version: None,
        });
    }
    if header_map.contains_key("x-wordpress") || header_map.get("x-powered-by").map_or(false, |v| v.contains("WordPress")) {
        technologies.push(TechnologyDetail {
            name: "WordPress".to_string(),
            category: "CMS".to_string(),
            evidence: vec!["WordPress headers detected".to_string()],
            confidence: 90.0,
            version: None,
        });
    }
    if header_map.contains_key("laravel-session") || header_map.get("x-powered-by").map_or(false, |v| v.contains("Laravel")) {
        technologies.push(TechnologyDetail {
            name: "Laravel".to_string(),
            category: "Framework".to_string(),
            evidence: vec!["Laravel headers detected".to_string()],
            confidence: 90.0,
            version: None,
        });
    }
    if header_map.contains_key("x-symfony-cache") || header_map.get("x-powered-by").map_or(false, |v| v.contains("Symfony")) {
        technologies.push(TechnologyDetail {
            name: "Symfony".to_string(),
            category: "Framework".to_string(),
            evidence: vec!["Symfony headers detected".to_string()],
            confidence: 90.0,
            version: None,
        });
    }
    if header_map.get("x-powered-by").map_or(false, |v| v.contains("Express")) {
        technologies.push(TechnologyDetail {
            name: "Express.js".to_string(),
            category: "Framework".to_string(),
            evidence: vec!["Express header detected".to_string()],
            confidence: 90.0,
            version: None,
        });
    }
    if header_map.get("x-powered-by").map_or(false, |v| v.contains("Next.js")) {
        technologies.push(TechnologyDetail {
            name: "Next.js".to_string(),
            category: "Framework".to_string(),
            evidence: vec!["Next.js header detected".to_string()],
            confidence: 90.0,
            version: None,
        });
    }

    technologies
}

pub fn detect_tech_from_html(html: &str) -> Vec<TechnologyDetail> {
    let mut technologies = Vec::new();
    let doc = select::document::Document::from(html);

    // Meta generator
    for meta in doc.find(select::predicate::Name("meta")).filter(|n| n.attr("name").map_or(false, |v| v == "generator")) {
        if let Some(content) = meta.attr("content") {
            technologies.push(TechnologyDetail {
                name: "Generator/CMS".to_string(),
                category: "CMS".to_string(),
                evidence: vec![format!("Meta generator: {}", content)],
                confidence: 90.0,
                version: extract_version(content),
            });
        }
    }

    // WordPress
    if html.contains("wp-content") || html.contains("wp-includes") {
        technologies.push(TechnologyDetail {
            name: "WordPress".to_string(),
            category: "CMS".to_string(),
            evidence: vec!["wp-content/wp-includes paths found".to_string()],
            confidence: 95.0,
            version: extract_wp_version(html),
        });
    }

    // React
    if html.contains("react") || html.contains("__REACT_DEVTOOLS_GLOBAL_HOOK__") || html.contains("data-reactroot") {
        technologies.push(TechnologyDetail {
            name: "React".to_string(),
            category: "Framework".to_string(),
            evidence: vec!["React signatures found".to_string()],
            confidence: 85.0,
            version: extract_react_version(html),
        });
    }

    // Vue.js
    if html.contains("vue.js") || html.contains("__VUE__") || html.contains("data-v-") {
        technologies.push(TechnologyDetail {
            name: "Vue.js".to_string(),
            category: "Framework".to_string(),
            evidence: vec!["Vue signatures found".to_string()],
            confidence: 85.0,
            version: extract_vue_version(html),
        });
    }

    // jQuery
    if html.contains("jquery") {
        technologies.push(TechnologyDetail {
            name: "jQuery".to_string(),
            category: "Library".to_string(),
            evidence: vec!["jQuery reference found".to_string()],
            confidence: 80.0,
            version: extract_jquery_version(html),
        });
    }

    // Angular
    if html.contains("ng-app") || html.contains("ng-controller") || html.contains("angular") {
        technologies.push(TechnologyDetail {
            name: "Angular".to_string(),
            category: "Framework".to_string(),
            evidence: vec!["Angular signatures found".to_string()],
            confidence: 80.0,
            version: extract_angular_version(html),
        });
    }

    // Bootstrap
    if html.contains("bootstrap") {
        technologies.push(TechnologyDetail {
            name: "Bootstrap".to_string(),
            category: "CSS Framework".to_string(),
            evidence: vec!["Bootstrap reference found".to_string()],
            confidence: 80.0,
            version: extract_bootstrap_version(html),
        });
    }

    // Svelte
    if html.contains("svelte") || html.contains("__SVELTE__") {
        technologies.push(TechnologyDetail {
            name: "Svelte".to_string(),
            category: "Framework".to_string(),
            evidence: vec!["Svelte signatures found".to_string()],
            confidence: 85.0,
            version: extract_svelte_version(html),
        });
    }

    // Drupal
    if html.contains("Drupal.settings") || html.contains("drupal") {
        technologies.push(TechnologyDetail {
            name: "Drupal".to_string(),
            category: "CMS".to_string(),
            evidence: vec!["Drupal signatures found".to_string()],
            confidence: 85.0,
            version: extract_drupal_version(html),
        });
    }

    // Shopify
    if html.contains("Shopify") || html.contains("shopify") {
        technologies.push(TechnologyDetail {
            name: "Shopify".to_string(),
            category: "E-commerce".to_string(),
            evidence: vec!["Shopify signatures found".to_string()],
            confidence: 90.0,
            version: extract_shopify_version(html),
        });
    }

    technologies
}

fn identify_server(server: &str) -> &str {
    let lower = server.to_lowercase();
    if lower.contains("nginx") { "Nginx" }
    else if lower.contains("apache") { "Apache" }
    else if lower.contains("cloudflare") { "Cloudflare" }
    else if lower.contains("iis") { "Microsoft IIS" }
    else if lower.contains("litespeed") { "LiteSpeed" }
    else if lower.contains("caddy") { "Caddy" }
    else if lower.contains("openresty") { "OpenResty" }
    else { server }
}

fn extract_server_version(server: &str) -> Option<String> {
    let re = regex::Regex::new(r"(\d+\.\d+\.\d+)").ok()?;
    re.captures(server)?.get(1).map(|m| m.as_str().to_string())
}

fn identify_language(powered: &str) -> &str {
    let lower = powered.to_lowercase();
    if lower.contains("php") { "PHP" }
    else if lower.contains("express") { "Express.js" }
    else if lower.contains("asp.net") { "ASP.NET" }
    else if lower.contains("python") { "Python" }
    else if lower.contains("django") { "Django" }
    else if lower.contains("flask") { "Flask" }
    else if lower.contains("node") { "Node.js" }
    else if lower.contains("java") { "Java" }
    else if lower.contains("go") || lower.contains("golang") { "Go" }
    else { powered }
}

fn extract_version_general(s: &str) -> Option<String> {
    let re = regex::Regex::new(r"(\d+\.\d+\.\d+)").ok()?;
    re.captures(s)?.get(1).map(|m| m.as_str().to_string())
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

fn extract_svelte_version(html: &str) -> Option<String> {
    let re = regex::Regex::new(r#"svelte[.-](\d+\.\d+(\.\d+)?)"#).ok()?;
    re.captures(html)?.get(1).map(|m| m.as_str().to_string())
}

fn extract_drupal_version(html: &str) -> Option<String> {
    let re = regex::Regex::new(r#"Drupal\s+(\d+\.\d+)"#).ok()?;
    re.captures(html)?.get(1).map(|m| m.as_str().to_string())
}

fn extract_shopify_version(html: &str) -> Option<String> {
    let re = regex::Regex::new(r#"Shopify[.\s]+(\d+\.\d+)"#).ok()?;
    re.captures(html)?.get(1).map(|m| m.as_str().to_string())
}