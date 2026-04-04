🛠️ Step-by-Step Installation

## Requirements
- Windows PC
- Firefox installed (default path: `C:\Program Files\Mozilla Firefox\firefox.exe`)
- Python 3.8+ with PyQt6
- (Optional) Cloudflare WARP client for WARP mode (`warp-cli`)

## Step 1: Install Python Dependencies
`pip install PyQt6`

## Step 2: Run It
`python secure_firefox.py`

## Step 3: Pick Your Mode
- Normal mode = Click `🔐 Normal mode (DoH + ECH)`
- WARP mode = Install & register WARP first, then click `🔥 Launch via WARP`
- Disable WARP = Click `⛔ Disable WARP`

## What the app configures
- DNS over HTTPS (DoH): Cloudflare / Quad9 / Google / Custom URL
- ECH-related Firefox preferences (network-dependent support)
- Optional WebRTC disable (maximum protection)
- Private browsing + reduced cache/history persistence
- Fresh temporary Firefox profile on each launch

## Notes
- WARP mode requires Cloudflare WARP installed and registered.
- If WARP is not registered, the app can prompt to register automatically.
- Firefox launch path and WARP CLI path are hardcoded in script; adjust if needed:
  - `FIREFOX_PATH`
  - `WARP_CLI`

## (Optional) Install Cloudflare WARP
Download from: https://1.1.1.1/
