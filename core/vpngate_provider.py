#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
core/vpngate_provider.py — 쓰쿠바 대학 VPNGate 공식 공개 릴레이 API 수집·랭킹·실측 TCP 핑 모듈
"""

import re
import time
import base64
import socket
import requests
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from core.paths import get_runtime_dir


VPNGATE_ENDPOINTS = (
    "https://www.vpngate.net/api/iphone/",
    "http://www.vpngate.net/api/iphone/",
)

# 대륙/지도 좌표 매핑 (UI 인터랙티브 세계 지도 핀 렌더링용)
COUNTRY_COORDS: Dict[str, Tuple[float, float, str]] = {
    "JP": (36.2, 138.2, "일본"),
    "US": (38.9, -97.0, "미국"),
    "KR": (36.5, 127.8, "한국"),
    "SG": (1.35, 103.8, "싱가포르"),
    "GB": (54.5, -2.5, "영국"),
    "DE": (51.1, 10.4, "독일"),
    "NL": (52.1, 5.3, "네덜란드"),
    "FR": (46.2, 2.2, "프랑스"),
    "CA": (56.1, -106.3, "캐나다"),
    "AU": (-25.2, 133.7, "호주"),
    "TW": (23.7, 121.0, "대만"),
    "HK": (22.3, 114.2, "홍콩"),
    "TH": (15.8, 100.9, "태국"),
    "VN": (14.1, 108.3, "베트남"),
    "ID": (-0.8, 113.9, "인도네시아"),
    "PH": (12.8, 121.8, "필리핀"),
    "IN": (20.6, 78.9, "인도"),
    "CH": (46.8, 8.2, "스위스"),
    "SE": (60.1, 18.6, "스웨덴"),
    "FI": (61.9, 25.7, "핀란드"),
    "PL": (51.9, 19.1, "폴란드"),
    "RO": (45.9, 24.9, "루마니아"),
    "RU": (61.5, 105.3, "러시아"),
    "UA": (48.4, 31.2, "우크라이나"),
    "BR": (-14.2, -51.9, "브라질"),
    "MX": (23.6, -102.5, "멕시코"),
    "CL": (-35.6, -71.5, "칠레"),
    "AR": (-38.4, -63.6, "아르헨티나"),
    "CO": (4.6, -74.1, "콜롬비아"),
    "IT": (41.9, 12.6, "이탈리아"),
    "ES": (40.5, -3.7, "스페인"),
    "TR": (38.9, 35.2, "튀르키예"),
    "ZA": (-30.6, 22.9, "남아프리카"),
    "MY": (4.2, 101.9, "말레이시아"),
    "NO": (60.5, 8.5, "노르웨이"),
}


@dataclass
class VpnGateServer:
    id: str
    hostname: str
    ip: str
    score: int
    ping_ms: int
    measured_ping_ms: int       # 현재 PC에서 실측 TCP RTT (-1이면 미측정)
    speed_mbps: float
    country_long: str
    country_short: str
    country_ko: str
    num_sessions: int
    uptime_hours: float
    operator: str
    proto: str                  # tcp / udp
    port: int
    lat: float
    lon: float
    quality_score: float        # 자체 종합 고속 점수 (0~100)
    ovpn_b64: str               # OpenVPN 설정 Base64


def _safe_int(val: str, default: int = 0) -> int:
    try:
        return int(float(val.strip()))
    except Exception:
        return default


def _extract_ovpn_proto_port(ovpn_text: str) -> Tuple[str, int]:
    proto = "tcp"
    port = 443
    m_proto = re.search(r"^\s*proto\s+(tcp|udp)", ovpn_text, re.I | re.M)
    if m_proto:
        proto = m_proto.group(1).lower()
    m_remote = re.search(r"^\s*remote\s+\S+\s+(\d+)", ovpn_text, re.I | re.M)
    if m_remote:
        port = _safe_int(m_remote.group(1), 443)
    return proto, port


def patch_ovpn_for_modern_openvpn(ovpn_text: str) -> str:
    """
    VPNGate .ovpn 파일을 최신 OpenVPN 2.6 / 2.7(Wintun)과 100% 호환되도록 안전 보정.
    (구형 cipher AES-128-CBC만 있을 때 data-ciphers 협상 실패 방지)
    """
    lines = [ln.rstrip("\r") for ln in ovpn_text.splitlines()]
    low_joined = ovpn_text.lower()
    additions: List[str] = []

    if "data-ciphers" not in low_joined:
        additions.append("data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-128-CBC")
    if "data-ciphers-fallback" not in low_joined:
        additions.append("data-ciphers-fallback AES-128-CBC")
    if "auth-nocache" not in low_joined:
        additions.append("auth-nocache")
    if "connect-retry-max" not in low_joined:
        additions.append("connect-retry-max 2")
    if "connect-timeout" not in low_joined:
        additions.append("connect-timeout 12")
    if "block-outside-dns" not in low_joined:
        additions.append("block-outside-dns")

    # <ca> 태그 바로 앞에 호환성 옵션 삽입 (없으면 맨 뒤에)
    insert_idx = len(lines)
    for i, ln in enumerate(lines):
        if ln.strip().lower().startswith("<ca>"):
            insert_idx = i
            break
    patched = lines[:insert_idx] + ["# --- SwiftTunnel Modern OpenVPN Compatibility ---"] + additions + lines[insert_idx:]
    return "\n".join(patched) + "\n"


def compute_quality_score(speed_mbps: float, ping_ms: int, sessions: int, uptime_h: float, measured_ping: int = -1) -> float:
    """실측 회선 속도·지연시간·혼잡도·가동률을 종합한 고속 서버 점수 (0~100)."""
    effective_ping = measured_ping if measured_ping > 0 else (ping_ms if ping_ms > 0 else 180)
    # 속도 점수 (최대 55점: 300Mbps 이상 만점)
    speed_pts = min(55.0, (min(speed_mbps, 350.0) / 350.0) * 55.0)
    # 핑 점수 (최대 30점: 20ms 이하 만점, 300ms 이상 0점)
    ping_pts = max(0.0, min(30.0, (1.0 - max(0, effective_ping - 20) / 280.0) * 30.0))
    # 안정성 점수 (가동률 + 적정 세션 수: 최대 15점)
    uptime_pts = min(10.0, (min(uptime_h, 72.0) / 72.0) * 10.0)
    load_pts = 5.0 if sessions < 80 else (3.0 if sessions < 200 else 1.0)
    return round(speed_pts + ping_pts + uptime_pts + load_pts, 1)


def measure_tcp_rtt(ip: str, port: int, timeout: float = 1.4) -> int:
    """대상 VPN 서버 IP:Port에 직접 TCP 핸드셰이크 RTT(ms) 실측."""
    t0 = time.perf_counter()
    try:
        with socket.create_connection((ip, int(port)), timeout=timeout):
            return max(1, int(round((time.perf_counter() - t0) * 1000)))
    except Exception:
        return -1


class VpnGateProvider:
    """VPNGate 공식 릴레이 목록 캐시, 고속 필터링 및 실시간 핑 실측기."""

    def __init__(self):
        self._servers: List[VpnGateServer] = []
        self._last_fetch_ts: float = 0.0

    @property
    def servers(self) -> List[VpnGateServer]:
        return self._servers

    def _cache_file(self) -> Path:
        return get_runtime_dir() / "vpngate_cache.csv"

    def load_cached_servers(self) -> List[VpnGateServer]:
        """직전 성공한 VPNGate CSV 캐시를 즉시 파싱해 부팅 0.1초 만에 서버 목록 표시."""
        cf = self._cache_file()
        if not cf.is_file():
            return []
        try:
            raw = cf.read_text(encoding="utf-8", errors="ignore")
            parsed = self._parse_csv_text(raw)
            if parsed:
                self._servers = parsed
                self._last_fetch_ts = cf.stat().st_mtime
            return parsed
        except Exception:
            return []

    def _parse_csv_text(self, raw_text: str) -> List[VpnGateServer]:
        parsed: List[VpnGateServer] = []
        seen_ips = set()
        for line in raw_text.splitlines():
            if not line or line.startswith("*") or line.startswith("#"):
                continue
            cols = line.split(",")
            if len(cols) < 15:
                continue
            hostname = cols[0].strip()
            ip = cols[1].strip()
            if not ip or ip in seen_ips:
                continue
            ovpn_b64 = cols[14].strip()
            if len(ovpn_b64) < 60:
                continue

            try:
                ovpn_text = base64.b64decode(ovpn_b64).decode("utf-8", errors="ignore")
            except Exception:
                continue
            if "remote " not in ovpn_text.lower():
                continue

            proto, port = _extract_ovpn_proto_port(ovpn_text)
            score = _safe_int(cols[2], 0)
            ping_ms = _safe_int(cols[3], 999)
            if ping_ms <= 0:
                ping_ms = 120
            speed_bps = _safe_int(cols[4], 0)
            speed_mbps = round(speed_bps / 1_000_000.0, 1)
            country_long = cols[5].strip() or "Unknown"
            country_short = (cols[6].strip() or "XX").upper()
            num_sessions = _safe_int(cols[7], 0)
            uptime_ms = _safe_int(cols[8], 0)
            uptime_hours = round(uptime_ms / 3_600_000.0, 1)
            operator = cols[12].strip() or "Volunteer"

            lat, lon, c_ko = COUNTRY_COORDS.get(country_short, (20.0, 0.0, country_long))
            q_score = compute_quality_score(speed_mbps, ping_ms, num_sessions, uptime_hours)

            seen_ips.add(ip)
            parsed.append(VpnGateServer(
                id=f"vg_{ip}_{port}",
                hostname=hostname,
                ip=ip,
                score=score,
                ping_ms=ping_ms,
                measured_ping_ms=-1,
                speed_mbps=speed_mbps,
                country_long=country_long,
                country_short=country_short,
                country_ko=c_ko,
                num_sessions=num_sessions,
                uptime_hours=uptime_hours,
                operator=operator,
                proto=proto,
                port=port,
                lat=lat,
                lon=lon,
                quality_score=q_score,
                ovpn_b64=ovpn_b64,
            ))

        parsed.sort(key=lambda s: (s.quality_score, s.speed_mbps), reverse=True)
        return parsed

    def fetch_servers(self, force: bool = False, timeout: float = 15.0) -> List[VpnGateServer]:
        if self._servers and not force and (time.time() - self._last_fetch_ts) < 120:
            return self._servers

        raw_text = ""
        last_err = ""
        headers = {"User-Agent": "SwiftTunnelVPN/1.0 (+https://www.vpngate.net/)"}
        for url in VPNGATE_ENDPOINTS:
            try:
                resp = requests.get(url, timeout=timeout, headers=headers)
                if resp.status_code == 200 and len(resp.text) > 500:
                    raw_text = resp.text
                    break
            except Exception as e:
                last_err = str(e)

        if not raw_text:
            if self._servers:
                return self._servers
            cached = self.load_cached_servers()
            if cached:
                return cached
            raise RuntimeError(f"VPNGate 공개 서버 목록을 불러오지 못했습니다: {last_err}")

        parsed = self._parse_csv_text(raw_text)
        if parsed:
            self._servers = parsed
            self._last_fetch_ts = time.time()
            try:
                self._cache_file().write_text(raw_text, encoding="utf-8")
            except Exception:
                pass
        return self._servers

    def benchmark_top_servers(
        self,
        max_count: int = 24,
        country_filter: str = "",
        progress_cb: Optional[Callable[[str], None]] = None,
    ) -> List[VpnGateServer]:
        """상위 고속 후보 서버들에 현재 PC 기준 실측 TCP 핑(RTT)을 병렬 측정해 재랭킹."""
        if not self._servers:
            self.fetch_servers()

        targets = [
            s for s in self._servers
            if not country_filter or s.country_short == country_filter.upper()
        ][:max_count]
        if not targets:
            return self._servers

        if progress_cb:
            progress_cb(f"상위 {len(targets)}개 고속 서버의 실제 응답 속도(RTT) 측정 중...")

        def _probe(srv: VpnGateServer) -> Tuple[str, int]:
            # TCP 서버는 실제 OpenVPN 포트, UDP 서버는 443/1194/5555 순 탐색
            rtt = measure_tcp_rtt(srv.ip, srv.port, timeout=1.35)
            if rtt < 0 and srv.proto == "udp":
                for alt_port in (443, 995, 1194, 5555):
                    rtt = measure_tcp_rtt(srv.ip, alt_port, timeout=0.9)
                    if rtt > 0:
                        break
            return srv.id, rtt

        rtt_map: Dict[str, int] = {}
        with ThreadPoolExecutor(max_workers=12) as ex:
            futs = [ex.submit(_probe, s) for s in targets]
            for f in as_completed(futs):
                try:
                    sid, rtt = f.result()
                    rtt_map[sid] = rtt
                except Exception:
                    continue

        for s in self._servers:
            if s.id in rtt_map:
                s.measured_ping_ms = rtt_map[s.id]
                if s.measured_ping_ms > 0:
                    s.quality_score = compute_quality_score(
                        s.speed_mbps, s.ping_ms, s.num_sessions, s.uptime_hours, s.measured_ping_ms
                    )
                else:
                    # TCP 응답이 막힌 서버는 우선순위 하향
                    s.quality_score = max(1.0, round(s.quality_score * 0.45, 1))

        self._servers.sort(key=lambda s: (s.quality_score, s.speed_mbps), reverse=True)
        return self._servers

    def get_server_by_id(self, server_id: str) -> Optional[VpnGateServer]:
        for s in self._servers:
            if s.id == server_id:
                return s
        return None

    def decode_ovpn(self, server: VpnGateServer) -> str:
        raw = base64.b64decode(server.ovpn_b64).decode("utf-8", errors="replace")
        return patch_ovpn_for_modern_openvpn(raw)

    def serialize_for_ui(self, favorites: Optional[List[str]] = None) -> Dict[str, Any]:
        fav_set = set(favorites or [])
        items = []
        country_map: Dict[str, Dict[str, Any]] = {}
        for s in self._servers:
            d = asdict(s)
            d.pop("ovpn_b64", None)  # UI 페이로드 경량화
            d["favorite"] = s.id in fav_set
            items.append(d)

            cc = s.country_short
            if cc not in country_map:
                country_map[cc] = {
                    "code": cc,
                    "name_ko": s.country_ko,
                    "name_en": s.country_long,
                    "count": 0,
                    "best_speed_mbps": 0.0,
                    "best_ping_ms": 9999,
                    "lat": s.lat,
                    "lon": s.lon,
                }
            cm = country_map[cc]
            cm["count"] += 1
            cm["best_speed_mbps"] = max(cm["best_speed_mbps"], s.speed_mbps)
            eff_ping = s.measured_ping_ms if s.measured_ping_ms > 0 else s.ping_ms
            if eff_ping > 0:
                cm["best_ping_ms"] = min(cm["best_ping_ms"], eff_ping)

        countries = sorted(
            country_map.values(),
            key=lambda c: (c["count"], c["best_speed_mbps"]),
            reverse=True,
        )
        return {
            "total": len(items),
            "fetched_at": self._last_fetch_ts,
            "countries": countries,
            "servers": items,
        }
