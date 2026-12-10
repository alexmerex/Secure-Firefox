<div align="center">

# 🔐 Secure Firefox Pro

**One-click desktop & CLI launcher for hardened, zero-persistence Mozilla Firefox sessions**  
*Strict DNS-over-HTTPS (TRR Mode 3) · Encrypted Client Hello (TLS 1.3 + HTTP/3) · Fail-Closed Cloudflare WARP*

[![CI](https://github.com/alexmerex/Secure-Firefox/actions/workflows/ci.yml/badge.svg)](https://github.com/alexmerex/Secure-Firefox/actions/workflows/ci.yml)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![PyQt6](https://img.shields.io/badge/GUI-PyQt6-41CD52?logo=qt&logoColor=white)](requirements.txt)
[![Firefox Hardening](https://img.shields.io/badge/Firefox-TRR%20Mode%203%20%2B%20ECH-FF7139?logo=firefox-browser&logoColor=white)](#hardened-preference-reference)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

<br />

<img src="assets/ui-preview.png" alt="Secure Firefox Pro Desktop Launcher" width="540" />

</div>

---

## Overview

**Secure Firefox Pro** launches Mozilla Firefox inside an isolated, disposable profile pre-configured with verified network and privacy hardening policies. Your daily Firefox profile, extensions, bookmarks, and cookies remain untouched, and every temporary session directory is automatically wiped the moment its Firefox window closes.

### Key Capabilities

- **Strict DNS-over-HTTPS (`network.trr.mode = 3`)** — Forces encrypted DNS resolution with zero plaintext fallback to your local ISP resolver. Built-in presets (**Cloudflare**, **Quad9**, **Mullvad**, **AdGuard**, **Google**) pair each DoH endpoint with its matching `bootstrapAddress` so TLS certificate validation and bootstrap routing work out of the box without system DNS leaks.
- **Encrypted Client Hello (TLS 1.3 & HTTP/3 QUIC)** — Enables ECH across both TCP/TLS (`network.dns.echconfig.enabled`) and QUIC (`network.dns.http3_echconfig.enabled`), waits for `HTTPS` DNS records before initiating handshakes, and blocks active cleartext SNI downgrade attacks (`fallback_to_origin_when_all_failed = false`).
- **Fail-Closed Cloudflare WARP Integration** — Verifies `warp-cli` registration and tunnel connection state in a background worker before spawning Firefox. If the WARP tunnel fails to connect, launch is blocked by default instead of silently exposing your real IP address.
- **WebRTC & Cross-Site Leak Mitigation** — Disables `media.peerconnection.enabled` and host ICE candidates (`media.peerconnection.ice.no_host`), enforces **HTTPS-Only Mode**, enables **Total Cookie Protection** (`cookieBehavior = 5`), disables speculative preconnects/DNS prefetch/beacons, and turns off disk/memory caches.
- **Injection-Safe `user.js` & Contained Cleanup** — Validates custom `https://` DoH endpoints and bootstrap IPs, serializes every preference via JSON-escaped literals, stores profiles under a dedicated temp directory (`SecureFirefoxProfiles/SecureFF_*`), and verifies symlink-resolved path containment plus an ownership marker before deletion.
- **Desktop GUI + Headless CLI** — Use the PyQt6 launcher for one-click sessions, or run `--check`, `--print-userjs`, and `--headless-launch` directly from scripts and terminals.

---

## Session Architecture

```mermaid
flowchart LR
    UI["PyQt6 GUI / CLI"] --> VAL["Validate DoH URI & Bootstrap IP"]
    VAL --> WARP{"Mode?"}
    WARP -- "Normal Mode" --> PROF["Create Ephemeral Profile<br/>(user.js + ownership marker)"]
    WARP -- "WARP Mode" --> TUN["Verify & Connect warp-cli"]
    TUN -- "Connected" --> PROF
    TUN -- "Failed (Fail-Closed)" --> BLOCK["Abort Launch / Ask Explicit Consent"]
    PROF --> FF["Spawn Isolated Firefox<br/>(-no-remote -new-instance -private-window)"]
    FF --> MON["Monitor Process Exit"]
    MON --> WIPE["Verify Marker & Wipe Temp Profile"]
```

---

## Quick Start

### Prerequisites

- **Python 3.9+**
- **Mozilla Firefox** (auto-detected on Windows, macOS, and Linux, or set via `SECURE_FIREFOX_BIN`)
- *(Optional)* **[Cloudflare WARP](https://one.one.one.one/)** (`warp-cli`) for WARP tunnel mode

### 1. Install

```bash
git clone https://github.com/alexmerex/Secure-Firefox.git
cd Secure-Firefox
pip install -r requirements.txt
```

*(Or install as an editable package with CLI entry point and dev test dependencies:)*

```bash
pip install -e ".[dev]"
```

### 2. Launch the Desktop App

```bash
python secure_firefox.py
```

1. Select a **DNS over HTTPS** resolver preset (or choose **Custom** to enter your own `https://` DoH endpoint and optional bootstrap IP).
2. Review the **Session Hardening Controls** (WebRTC disable, Strict ECH anti-downgrade, and HTTPS-Only Mode are enabled by default).
3. Click **`🔐 Normal Secure Mode (DoH + ECH)`** or **`🔥 Launch via Cloudflare WARP`**.

### 3. Command-Line Usage

```bash
# Inspect auto-discovered Firefox & warp-cli paths and live WARP status (JSON)
python secure_firefox.py --check

# Preview the generated hardened user.js for Quad9 without opening a GUI
python secure_firefox.py --print-userjs --provider quad9

# Launch an ephemeral hardened Firefox session from the terminal and wipe on exit
python secure_firefox.py --headless-launch normal --provider mullvad

# Launch via Cloudflare WARP with a custom DoH endpoint
python secure_firefox.py --headless-launch warp --custom-doh https://dns.quad9.net/dns-query --bootstrap-ip 9.9.9.9
```

---

## Hardened Preference Reference

Every temporary profile writes a fresh `user.js` using verified Mozilla `StaticPrefList` keys:

| Category | Preference | Value | Purpose |
| :--- | :--- | :--- | :--- |
| **Strict DoH** | `network.trr.mode` | `3` | TRR-only mode; never fall back to plaintext OS/ISP DNS |
| **Strict DoH** | `network.trr.uri` | *Selected URI* | Encrypted HTTPS DNS endpoint |
| **Strict DoH** | `network.trr.bootstrapAddress` | *Matched IP* | Resolves the DoH host directly without native DNS |
| **Strict DoH** | `network.trr.wait-for-A-and-AAAA` | `true` | Waits for both IPv4 & IPv6 DoH answers reliably |
| **ECH & HTTP/3** | `network.dns.echconfig.enabled` | `true` | Enables Encrypted Client Hello over TLS 1.3 |
| **ECH & HTTP/3** | `network.dns.http3_echconfig.enabled` | `true` | Enables Encrypted Client Hello over HTTP/3 (QUIC) |
| **ECH & HTTP/3** | `network.dns.force_waiting_https_rr` | `true` | Prevents TLS handshake from racing ahead of `HTTPS` DNS RR |
| **ECH & HTTP/3** | `network.dns.echconfig.fallback_to_origin_when_all_failed` | `false` *(configurable)* | Blocks active MITM reset attacks from forcing cleartext SNI |
| **ECH & HTTP/3** | `network.http.http3.enable` | `true` | Enables HTTP/3 transport |
| **HTTPS & Isolation** | `dom.security.https_only_mode` | `true` *(configurable)* | Upgrades all connections to HTTPS across windows |
| **HTTPS & Isolation** | `network.cookie.cookieBehavior` | `5` | Enforces Total Cookie Protection (dynamic first-party isolation) |
| **HTTPS & Isolation** | `privacy.trackingprotection.enabled` | `true` | Blocks known cross-site tracking scripts & resources |
| **HTTPS & Isolation** | `network.http.referer.XOriginPolicy` | `2` | Restricts cross-origin `Referer` headers to same base domain |
| **WebRTC Leaks** | `media.peerconnection.enabled` | `false` *(configurable)* | Disables WebRTC peer connections |
| **WebRTC Leaks** | `media.peerconnection.ice.no_host` | `true` *(when disabled)* | Strips local LAN/VPN interface IPs from ICE candidates |
| **WebRTC Leaks** | `media.peerconnection.ice.default_address_only` | `true` | Restricts ICE gathering to the default route interface |
| **Zero Persistence** | `browser.privatebrowsing.autostart` | `true` | Runs every window in Private Browsing mode |
| **Zero Persistence** | `browser.cache.disk.enable` / `memory.enable` | `false` | Disables disk and memory HTTP caching |
| **Zero Persistence** | `places.history.enabled` / `browser.formfill.enable` | `false` | Disables browsing history and form autofill storage |
| **Anti-Prefetch** | `network.dns.disablePrefetch` / `network.predictor.enabled` | `true` / `false` | Stops speculative background DNS and TCP pre-connections |

---

## Verifying Your Hardened Session

Once Firefox opens, you can independently confirm every protection layer inside the browser:

1. **Verify ECH & WARP Tunnel**: Visit `https://cloudflare.com/cdn-cgi/trace`
   - Look for `sni=encrypted` (confirms **Encrypted Client Hello** is active).
   - Look for `warp=on` or `warp=plus` when launched via **Cloudflare WARP**.
2. **Verify Strict DoH (`TRR=true`)**: Open `about:networking#dns` in the Firefox address bar and confirm the `TRR` column shows `true` for resolved domains.
3. **Verify Zero WebRTC Leaks**: Visit `https://browserleaks.com/webrtc` and confirm `RTCPeerConnection` is disabled with no local or public IP candidates exposed.

---

## Environment Variables & Testing

| Variable | Description |
| :--- | :--- |
| `SECURE_FIREFOX_BIN` | Override path to `firefox.exe` / `firefox` binary |
| `SECURE_FIREFOX_WARP_CLI` | Override path to `warp-cli.exe` / `warp-cli` binary |

Run the automated test suite (43 unit, security-injection, WARP state-machine, and offscreen Qt GUI tests):

```bash
pytest -v
```

---

## Threat Model & Scope

Secure Firefox Pro hardens transport confidentiality (DoH + ECH + HTTPS-Only), optional IP masking (Cloudflare WARP), WebRTC leak surfaces, and local disk persistence. It is **not** an anonymity network: websites you visit still observe a consistent browser fingerprint within a session, and Cloudflare WARP is a single-hop privacy tunnel rather than a multi-hop mixnet. For high-risk anonymity against global network adversaries, use [Tor Browser](https://www.torproject.org/).

---

## License

Released under the [MIT License](LICENSE).
