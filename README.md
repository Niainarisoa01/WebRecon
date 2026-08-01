# WebRecon - Android Web Reconnaissance Tool

A powerful web reconnaissance application for Android built with Rust core and Kotlin/Compose UI.

## Features

- **DNS Enumeration** - A, AAAA, CNAME, MX, NS, TXT, SOA records + DNSSEC check
- **HTTP Analysis** - Headers, cookies, security headers (HSTS, CSP, etc.), redirect chain, server detection
- **Port Scanning** - 100+ common ports with banner grabbing and service identification
- **SSL/TLS Analysis** - Full certificate details: issuer, subject, SANs, validity, key size, CT logs
- **Subdomain Discovery** - 80+ built-in subdomains + custom wordlist support
- **Technology Detection** - CMS (WordPress, Drupal), Frameworks (React, Vue, Laravel, etc.), Servers, CDN, WAF

## Architecture

```
┌─────────────────────────────────────┐
│         Kotlin / Jetpack Compose    │
│            (Android UI)             │
└───────────────┬─────────────────────┘
                │ JNI / UniFFI
                ▼
┌─────────────────────────────────────┐
│           Rust Core (cdylib)        │
│  • Async tokio runtime              │
│  • reqwest HTTP client              │
│  • hickory-dns resolver             │
│  • rustls TLS                       │
│  • x509-parser                      │
└─────────────────────────────────────┘
```

## Requirements

- Rust 1.78+
- Android NDK r26c
- Android SDK 34
- JDK 17
- Gradle 8.3+

## Building

### Local Development

```bash
# 1. Install Rust targets
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android

# 2. Install build tools
cargo install cargo-ndk
cargo install cargo-uniffi

# 3. Generate UniFFI bindings
cd rust
cargo uniffi build --target aarch64-linux-android

# 4. Build Android app
cd ..
./gradlew assembleDebug
```

### CI/CD (GitHub Actions)

Push a tag to trigger automatic build:
```bash
git tag v1.0.0
git push origin v1.0.0
```

Artifacts (APK + AAB) will be attached to the GitHub Release.

## Installation on Device

```bash
# Install debug APK
adb install app/build/outputs/apk/debug/app-debug.apk

# Or install release APK (after building release)
adb install app/build/outputs/apk/release/app-release.apk
```

## Usage

1. Open WebRecon on your Android device
2. Enter target URL (e.g., `example.com` or `https://example.com`)
3. Configure options:
   - **Subdomains** - Enable subdomain enumeration
   - **Port Scan** - Enable port scanning (100+ common ports)
   - **Tech Detection** - Enable technology fingerprinting
   - **Custom Ports** - Comma-separated list (optional)
   - **Wordlist** - Path to custom subdomain wordlist (optional)
4. Tap **Start Recon**
5. View results in tabs: DNS, HTTP, Ports, SSL/TLS, Subdomains, Tech, Errors

## Project Structure

```
WebRecon/
├── rust/                          # Rust core library
│   ├── Cargo.toml
│   ├── uniffi.toml
│   ├── build.rs
│   └── src/
│       ├── lib.rs                 # UniFFI entry point
│       ├── models.rs              # Data models (UniFFI Records)
│       └── recon/
│           ├── mod.rs             # Main recon orchestrator
│           ├── dns.rs             # DNS resolution
│           ├── http.rs            # HTTP analysis
│           ├── ports.rs           # Port scanning
│           ├── ssl.rs             # SSL/TLS certificate analysis
│           ├── subdomains.rs      # Subdomain enumeration
│           └── tech.rs            # Technology detection
├── app/                           # Android app module
│   ├── build.gradle.kts
│   └── src/main/
│       ├── AndroidManifest.xml
│       ├── java/com/webrecon/
│       │   ├── WebReconApplication.kt
│       │   ├── MainActivity.kt
│       │   ├── model/ReconViewModel.kt
│       │   └── ui/
│       │       ├── MainScreen.kt
│       │       ├── components/
│       │       │   ├── ReconForm.kt
│       │       │   └── ResultsDisplay.kt
│       │       └── theme/Theme.kt
│       └── res/values/strings.xml
├── gradle/libs.versions.toml
├── build.gradle.kts
├── settings.gradle.kts
├── gradle.properties
└── .github/workflows/build.yml
```

## Security Notes

- This tool is for authorized security testing only
- Only scan targets you own or have explicit permission to test
- Respect rate limits and terms of service
- The app uses self-signed certificate acceptance for reconnaissance purposes

## License

MIT License - see LICENSE file for details.