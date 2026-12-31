# SwiftTunnel VPN Studio

<p align="center">
  <img src="assets/swifttunnel.png" width="128" alt="SwiftTunnel VPN Studio Icon" />
</p>

**SwiftTunnel VPN Studio v1.0.0** is an all-in-one, 100% legitimate, open-protocol free Windows desktop VPN platform built with PyQt6 + WebEngine.

> **Open Protocols & Privacy First**: Uses only standard, transparent open-source protocols and official public infrastructure (VPNGate, Cloudflare WARP, WireGuard, OpenVPN). Zero telemetry, zero hardcoded paths, and automatic firewall Kill Switch cleanup on exit.

---

## Key Features (v1.0.0)

1. **Global Country VPN (VPNGate Official Public Relays)**:
   - Real-time relay discovery from University of Tsukuba's official VPNGate API with instant local cache boot loading.
   - Live parallel TCP RTT benchmarking from your PC, speed/latency/stability scoring, interactive world map pins, Quick Connect with 3-server auto-failover, and automatic OpenVPN 2.6/2.7 `data-ciphers` + `block-outside-dns` compatibility patching.
   - Includes a zero-install **Windows Native L2TP/IPsec** fallback mode.
2. **Unlimited Speed Tunnel (Cloudflare 1.1.1.1 WARP)**:
   - One-click integration with the official Cloudflare WARP client for uncapped WireGuard encryption.
3. **Personal High-Speed Profiles Hub (`.conf` / `.ovpn`)**:
   - Drag-and-drop, file import, or direct text paste for standard WireGuard (`.conf`) and OpenVPN (`.ovpn`) configs (personal VPS, Oracle Cloud Always Free, or official free-tier configs).
4. **Oracle Cloud Always Free (10TB/month) 1-Click WireGuard Server Builder**:
   - Built-in interactive generator creating a complete BBR-accelerated Ubuntu WireGuard installation script (`setup_swifttunnel_wg.sh`) with 4-step VCN firewall guidance and mobile QR code output.
5. **Security Diagnostics & Engine Center**:
   - Real-time download/upload traffic chart, IP masking & DNS leak self-audit, optional Windows Firewall Kill Switch (100% auto-restored on exit), dark/light native Windows DWM titlebar, system tray support, 1-click UAC elevation, and 1-click `winget` official engine installer (`OpenVPN`, `WireGuard`, `Cloudflare WARP`).

---

## Download & Installation (Windows 10/11 x64)

Download from the **[Releases](../../releases/latest)** page:

1. **Installer (Recommended)**: `SwiftTunnelVPN_Setup_v1.0.0_x64.exe`
   - Standard Windows x64 installer (Korean / English), desktop shortcut option, clean uninstaller. No Python required.
2. **Portable ZIP**: `SwiftTunnelVPN_Portable_v1.0.0_x64.zip`
   - Extract anywhere and run `SwiftTunnelVPN.exe` (stores user data locally inside `data/`).

### Quick Start
1. Launch **SwiftTunnel VPN Studio**.
2. Open **보안 진단 · 엔진 (Security & Engines)** and click **1클릭 공식 설치** for `OpenVPN`, `WireGuard`, or `Cloudflare WARP` as needed.
3. For OpenVPN / WireGuard / Kill Switch routing, click **관리자 승격 (Run as Admin)** in the bottom-left bar.
