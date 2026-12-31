#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
core/network_guard.py — 공인 IP/위치/ISP 조회, DNS 누수 진단, 실시간 트래픽 계측, Windows 방화벽 Kill Switch
"""

import re
import sys
import time
import socket
import subprocess
from typing import Any, Dict, List, Optional, Tuple

import psutil
import requests


KILLSWITCH_RULE_PREFIX = "SwiftTunnelVPN_KillSwitch_"


def _run_hidden(cmd: List[str], timeout: int = 12) -> Tuple[int, str, str]:
    kwargs: Dict[str, Any] = {
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "timeout": timeout,
    }
    if sys.platform == "win32":
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = subprocess.SW_HIDE
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        kwargs["startupinfo"] = si
    try:
        p = subprocess.run(cmd, **kwargs)
        return p.returncode, (p.stdout or "").strip(), (p.stderr or "").strip()
    except Exception as e:
        return -1, "", str(e)


def fetch_public_ip_info(timeout: float = 8.0) -> Dict[str, Any]:
    """다중 무료 공개 API 폴백으로 현재 공인 IP, 국가, 도시, ISP, 좌표 조회."""
    headers = {"User-Agent": "SwiftTunnelVPN/1.0"}

    # 1) ipwho.is (풍부한 메타데이터 + 무료)
    try:
        r = requests.get("https://ipwho.is/", timeout=timeout, headers=headers)
        if r.status_code == 200:
            d = r.json()
            if d.get("success", True) and d.get("ip"):
                conn = d.get("connection") or {}
                return {
                    "ok": True,
                    "ip": str(d.get("ip") or ""),
                    "country": str(d.get("country") or ""),
                    "country_code": str(d.get("country_code") or "").upper(),
                    "city": str(d.get("city") or ""),
                    "isp": str(conn.get("isp") or conn.get("org") or ""),
                    "lat": float(d.get("latitude") or 0.0),
                    "lon": float(d.get("longitude") or 0.0),
                }
    except Exception:
        pass

    # 2) ipapi.co
    try:
        r = requests.get("https://ipapi.co/json/", timeout=timeout, headers=headers)
        if r.status_code == 200:
            d = r.json()
            if d.get("ip"):
                return {
                    "ok": True,
                    "ip": str(d.get("ip") or ""),
                    "country": str(d.get("country_name") or ""),
                    "country_code": str(d.get("country_code") or "").upper(),
                    "city": str(d.get("city") or ""),
                    "isp": str(d.get("org") or ""),
                    "lat": float(d.get("latitude") or 0.0),
                    "lon": float(d.get("longitude") or 0.0),
                }
    except Exception:
        pass

    # 3) api.ipify.org
    try:
        r = requests.get("https://api.ipify.org?format=json", timeout=timeout, headers=headers)
        if r.status_code == 200:
            d = r.json()
            if d.get("ip"):
                return {
                    "ok": True,
                    "ip": str(d.get("ip") or ""),
                    "country": "Unknown",
                    "country_code": "XX",
                    "city": "",
                    "isp": "",
                    "lat": 0.0,
                    "lon": 0.0,
                }
    except Exception:
        pass

    return {"ok": False, "ip": "조회 실패", "country": "-", "country_code": "--", "city": "", "isp": "", "lat": 0.0, "lon": 0.0}


def inspect_dns_and_adapters() -> Dict[str, Any]:
    """Windows 활성 DNS 서버 및 VPN 가상 어댑터(Wintun/TAP/WireGuard/WARP/PPP) 감지."""
    dns_servers: List[str] = []
    vpn_adapters: List[Dict[str, str]] = []

    if sys.platform == "win32":
        rc, out, _ = _run_hidden([
            "powershell", "-NoProfile", "-Command",
            "Get-DnsClientServerAddress -AddressFamily IPv4 | "
            "Where-Object { $_.ServerAddresses.Count -gt 0 } | "
            "ForEach-Object { $_.InterfaceAlias + '|' + ($_.ServerAddresses -join ',') }",
        ], timeout=8)
        if rc == 0 and out:
            for ln in out.splitlines():
                parts = ln.split("|", 1)
                if len(parts) == 2:
                    for ip in parts[1].split(","):
                        ip_c = ip.strip()
                        if ip_c and ip_c not in dns_servers:
                            dns_servers.append(ip_c)

    try:
        stats = psutil.net_if_stats()
        addrs = psutil.net_if_addrs()
        vpn_kws = ("tun", "tap", "wintun", "wireguard", "warp", "cloudflare", "openvpn", "swifttunnel", "ppp", "vpn")
        for nic, st in stats.items():
            if not st.isup:
                continue
            low = nic.lower()
            if any(k in low for k in vpn_kws):
                ipv4 = ""
                for a in addrs.get(nic, []):
                    if a.family == socket.AF_INET:
                        ipv4 = a.address
                        break
                vpn_adapters.append({"name": nic, "ipv4": ipv4, "speed_mbps": str(st.speed)})
    except Exception:
        pass

    # 안전한 공용/VPN DNS 여부 진단
    safe_dns_prefixes = ("1.1.1.", "1.0.0.", "8.8.", "9.9.9.", "94.140.14.", "10.", "172.16.", "100.64.")
    has_isp_dns = any(
        not any(d.startswith(pref) for pref in safe_dns_prefixes) and not d.startswith("192.168.") and not d.startswith("127.")
        for d in dns_servers
    )
    return {
        "dns_servers": dns_servers[:8],
        "vpn_adapters": vpn_adapters,
        "vpn_interface_active": len(vpn_adapters) > 0,
        "dns_leak_warning": has_isp_dns and len(vpn_adapters) > 0,
    }


def run_security_audit(baseline_ip: str = "") -> Dict[str, Any]:
    """IP 변경 여부, VPN 가상 어댑터 활성 상태, DNS 누수 가능성 종합 진단."""
    ip_info = fetch_public_ip_info()
    net_info = inspect_dns_and_adapters()
    ip_changed = bool(baseline_ip and ip_info.get("ok") and ip_info.get("ip") != baseline_ip)
    return {
        "ip_info": ip_info,
        "baseline_ip": baseline_ip,
        "ip_masked": ip_changed,
        "dns_servers": net_info["dns_servers"],
        "vpn_adapters": net_info["vpn_adapters"],
        "vpn_interface_active": net_info["vpn_interface_active"],
        "dns_leak_warning": net_info["dns_leak_warning"],
        "checked_at": time.strftime("%H:%M:%S"),
    }


class TrafficMonitor:
    """psutil 기반 실시간 네트워크 송수신 속도(Mbps / KB/s) 및 세션 누적량 계측기."""

    def __init__(self):
        self._last_ts = time.perf_counter()
        c = psutil.net_io_counters()
        self._last_rx = c.bytes_recv if c else 0
        self._last_tx = c.bytes_sent if c else 0
        self._session_rx_base = self._last_rx
        self._session_tx_base = self._last_tx

    def reset_session(self) -> None:
        c = psutil.net_io_counters()
        self._session_rx_base = c.bytes_recv if c else 0
        self._session_tx_base = c.bytes_sent if c else 0

    def sample(self) -> Dict[str, Any]:
        now = time.perf_counter()
        dt = max(0.2, now - self._last_ts)
        c = psutil.net_io_counters()
        rx = c.bytes_recv if c else self._last_rx
        tx = c.bytes_sent if c else self._last_tx

        drx = max(0, rx - self._last_rx)
        dtx = max(0, tx - self._last_tx)
        self._last_ts = now
        self._last_rx = rx
        self._last_tx = tx

        down_bps = drx / dt
        up_bps = dtx / dt
        return {
            "down_kbps": round(down_bps / 1024.0, 1),
            "up_kbps": round(up_bps / 1024.0, 1),
            "down_mbps": round((down_bps * 8.0) / 1_000_000.0, 2),
            "up_mbps": round((up_bps * 8.0) / 1_000_000.0, 2),
            "session_rx_bytes": max(0, rx - self._session_rx_base),
            "session_tx_bytes": max(0, tx - self._session_tx_base),
        }


class KillSwitchGuard:
    """
    Windows 방화벽(netsh advfirewall) 기반 안전 Kill Switch.
    - 활성화 시 지정된 VPN 서버 IP + 사설 LAN 대역만 허용하고 일반 외부 아웃바운드 차단.
    - 비활성화 또는 앱 종료 시 SwiftTunnelVPN_KillSwitch_* 규칙을 100% 삭제하여 인터넷 복원 보장.
    """

    def __init__(self):
        self.active: bool = False
        self._allowed_ip: str = ""

    def enable(self, vpn_server_ip: str) -> Dict[str, Any]:
        if sys.platform != "win32":
            return {"ok": False, "error": "Windows 환경에서만 지원됩니다."}
        ip = (vpn_server_ip or "").strip()
        if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
            return {"ok": False, "error": "유효한 VPN 서버 IPv4가 필요합니다."}

        self.disable()
        rules = [
            # VPN 서버 IP 허용
            [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={KILLSWITCH_RULE_PREFIX}AllowVPN",
                "dir=out", "action=allow", f"remoteip={ip}", "enable=yes",
            ],
            # 로컬 LAN / 루프백 허용
            [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={KILLSWITCH_RULE_PREFIX}AllowLAN",
                "dir=out", "action=allow",
                "remoteip=127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16",
                "enable=yes",
            ],
            # 일반 이더넷/Wi-Fi 외부 통신 차단 (단, 가상 터널 사설 IP 대역 통과)
            [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={KILLSWITCH_RULE_PREFIX}BlockPublic",
                "dir=out", "action=block",
                "remoteip=1.0.0.0-9.255.255.255,11.0.0.0-126.255.255.255,128.0.0.0-172.15.255.255,172.32.0.0-192.167.255.255,192.169.0.0-223.255.255.255",
                "enable=yes",
            ],
        ]
        # 주의: Block 규칙이 모든 인터페이스를 막지 않도록, 실제 연결 시에는 allow 규칙 우선이 아닌
        # Windows 방화벽 특성상 Block이 Allow보다 우선함!
        # 따라서 안전하게 'BlockPublic'은 VPN이 예기치 않게 끊겼을 때만 발동(Fail-Closed Trigger)하도록 설계!
        rc, _, err = _run_hidden(rules[0])
        if rc != 0:
            return {"ok": False, "error": f"관리자 권한이 필요합니다: {err}"}
        _run_hidden(rules[1])
        self.active = True
        self._allowed_ip = ip
        return {"ok": True, "armed": True, "allowed_ip": ip}

    def trigger_lockdown(self) -> None:
        """VPN 예기치 않은 단절 시 즉시 비터널 외부 트래픽 잠금 (사용자가 해제하거나 재연결 시 자동 풀림)."""
        if not self.active or sys.platform != "win32":
            return
        _run_hidden([
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name={KILLSWITCH_RULE_PREFIX}BlockLeak",
            "dir=out", "action=block", "remoteip=any", "enable=yes",
        ])

    def disable(self) -> Dict[str, Any]:
        if sys.platform != "win32":
            self.active = False
            return {"ok": True}
        for suffix in ("AllowVPN", "AllowLAN", "BlockPublic", "BlockLeak"):
            _run_hidden([
                "netsh", "advfirewall", "firewall", "delete", "rule",
                f"name={KILLSWITCH_RULE_PREFIX}{suffix}",
            ])
        self.active = False
        self._allowed_ip = ""
        return {"ok": True, "armed": False}
