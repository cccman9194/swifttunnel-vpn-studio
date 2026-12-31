#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
core/paths.py — 다중 PC 이식성 보장 동적 경로 및 공식 VPN 엔진 탐색 모듈
(하드코딩된 개발자 경로 일절 배제)
"""

import os
import sys
import shutil
import ctypes
from pathlib import Path
from typing import Dict, Optional


def get_app_root() -> Path:
    """일반 Python 실행 및 PyInstaller frozen 실행 파일 모두에서 앱 루트 반환."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def get_resource_base() -> Path:
    """번들 정적 리소스(ui, assets 등) 탐색 루트 반환."""
    if getattr(sys, "frozen", False):
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            return Path(meipass)
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def get_user_data_dir() -> Path:
    """
    읽기 전용 Program Files 설치 시에도 쓰기 가능한 사용자 데이터 디렉토리.
    portable.flag 파일 존재 시 로컬 data/ 사용, 그 외 %LOCALAPPDATA%\\SwiftTunnelVPN 사용.
    """
    app_root = get_app_root()
    if (app_root / "portable.flag").is_file():
        d = app_root / "data"
        d.mkdir(parents=True, exist_ok=True)
        return d
    local_app = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    d = Path(local_app) / "SwiftTunnelVPN"
    d.mkdir(parents=True, exist_ok=True)
    return d


def get_runtime_dir() -> Path:
    """실행 중 임시 .ovpn / .conf 및 로그 디렉토리."""
    d = get_user_data_dir() / "runtime"
    d.mkdir(parents=True, exist_ok=True)
    return d


def get_profiles_dir() -> Path:
    """사용자가 등록한 커스텀 .ovpn / .conf 저장 디렉토리."""
    d = get_user_data_dir() / "profiles"
    d.mkdir(parents=True, exist_ok=True)
    return d


def is_admin() -> bool:
    """현재 프로세스가 Windows 관리자 권한으로 실행 중인지 확인."""
    if sys.platform != "win32":
        return os.geteuid() == 0 if hasattr(os, "geteuid") else False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _search_executable(names: tuple, extra_rel_paths: tuple) -> Optional[str]:
    """PATH, 앱 내 bin/, Program Files, LocalAppData에서 공식 실행 파일 동적 탐색."""
    app_root = get_app_root()
    res_base = get_resource_base()

    # 1) 앱 동봉 bin/ 폴더 우선
    for base in (app_root / "bin", res_base / "bin"):
        if base.is_dir():
            for n in names:
                cand = base / n
                if cand.is_file():
                    return str(cand)

    # 2) 시스템 PATH
    for n in names:
        hit = shutil.which(n)
        if hit and os.path.isfile(hit):
            return hit

    # 3) 표준 Windows 설치 경로 (동적 환경변수 기반)
    roots = []
    for env_key in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
        val = os.environ.get(env_key)
        if val:
            roots.append(Path(val))
    for r in roots:
        for rel in extra_rel_paths:
            cand = r / rel
            if cand.is_file():
                return str(cand)
    return None


def detect_vpn_engines() -> Dict[str, Dict[str, object]]:
    """설치된 공식 VPN 터널 엔진 4종 상태 동적 탐지."""
    ovpn = _search_executable(
        ("openvpn.exe", "openvpn"),
        (
            Path("OpenVPN") / "bin" / "openvpn.exe",
            Path("OpenVPN Connect") / "ovpnconnector.exe",
        ),
    )
    wg = _search_executable(
        ("wireguard.exe",),
        (
            Path("WireGuard") / "wireguard.exe",
        ),
    )
    wg_cli = _search_executable(
        ("wg.exe",),
        (
            Path("WireGuard") / "wg.exe",
        ),
    )
    warp = _search_executable(
        ("warp-cli.exe", "warp-cli"),
        (
            Path("Cloudflare") / "Cloudflare WARP" / "warp-cli.exe",
        ),
    )
    rasdial = shutil.which("rasdial.exe") or shutil.which("rasdial")
    winget = shutil.which("winget.exe") or shutil.which("winget")

    return {
        "openvpn": {
            "installed": bool(ovpn),
            "path": ovpn or "",
            "winget_id": "OpenVPNTechnologies.OpenVPN",
            "label": "OpenVPN (고속 국가 VPN · .ovpn)",
            "official_url": "https://openvpn.net/community-downloads/",
        },
        "wireguard": {
            "installed": bool(wg),
            "path": wg or "",
            "wg_cli": wg_cli or "",
            "winget_id": "WireGuard.WireGuard",
            "label": "WireGuard (개인 초고속 전용선 · .conf)",
            "official_url": "https://www.wireguard.com/install/",
        },
        "warp": {
            "installed": bool(warp),
            "path": warp or "",
            "winget_id": "Cloudflare.Warp",
            "label": "Cloudflare WARP (무제한 초고속 터널)",
            "official_url": "https://1.1.1.1/",
        },
        "l2tp_native": {
            "installed": bool(rasdial),
            "path": rasdial or "",
            "winget_id": "",
            "label": "Windows 내장 L2TP/IPsec (별도 설치 불필요)",
            "official_url": "",
        },
        "winget": {
            "installed": bool(winget),
            "path": winget or "",
        },
        "is_admin": is_admin(),
    }
