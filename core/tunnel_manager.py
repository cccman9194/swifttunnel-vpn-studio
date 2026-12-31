#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
core/tunnel_manager.py — 4중 합법적 VPN 터널 통합 엔진 제어기
  1) OpenVPN (.ovpn) — VPNGate 고속 국가 VPN & 커스텀 .ovpn
  2) Windows Native L2TP/IPsec — 별도 엔진 미설치 PC용 VPNGate 즉시 폴백
  3) Cloudflare WARP (warp-cli) — 무료·무제한 대역폭 초고속 터널
  4) WireGuard (wireguard.exe) — 개인 초고속 전용선(.conf / Oracle Free 10TB 등)
  + winget 공식 엔진 원클릭 설치기 + 안전한 종료 정리
"""

import os
import re
import sys
import time
import shutil
import threading
import subprocess
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from core.paths import detect_vpn_engines, get_runtime_dir, is_admin
from core.network_guard import KillSwitchGuard, _run_hidden
from core.vpngate_provider import patch_ovpn_for_modern_openvpn


L2TP_CONN_NAME = "SwiftTunnel_VPNGate"


class TunnelManager:
    """Thread-safe 4-mode VPN Tunnel Controller with live log streaming."""

    def __init__(
        self,
        on_state_change: Optional[Callable[[Dict[str, Any]], None]] = None,
        on_log: Optional[Callable[[str], None]] = None,
    ):
        self._lock = threading.RLock()
        self._on_state_change = on_state_change or (lambda _s: None)
        self._on_log = on_log or (lambda _m: None)
        self.kill_switch = KillSwitchGuard()

        self._state: str = "disconnected"  # disconnected | connecting | connected | error
        self._mode: str = ""               # openvpn | l2tp | warp | wireguard
        self._target_name: str = ""
        self._target_ip: str = ""
        self._target_country: str = ""
        self._target_proto: str = ""
        self._connected_at: float = 0.0
        self._last_error: str = ""

        self._ovpn_proc: Optional[subprocess.Popen] = None
        self._ovpn_monitor_thread: Optional[threading.Thread] = None
        self._wg_tunnel_name: str = ""
        self._stop_requested: bool = False
        self._log_buffer: List[str] = []

    def _log(self, msg: str) -> None:
        ts = time.strftime("%H:%M:%S")
        line = f"[{ts}] {msg}"
        with self._lock:
            self._log_buffer.append(line)
            if len(self._log_buffer) > 300:
                self._log_buffer = self._log_buffer[-250:]
        try:
            self._on_log(line)
        except Exception:
            pass

    def get_logs(self) -> List[str]:
        with self._lock:
            return list(self._log_buffer)

    def status(self) -> Dict[str, Any]:
        with self._lock:
            elapsed = int(time.time() - self._connected_at) if (self._state == "connected" and self._connected_at > 0) else 0
            return {
                "state": self._state,
                "mode": self._mode,
                "target_name": self._target_name,
                "target_ip": self._target_ip,
                "target_country": self._target_country,
                "target_proto": self._target_proto,
                "connected_at": self._connected_at,
                "elapsed_sec": elapsed,
                "last_error": self._last_error,
                "kill_switch_armed": self.kill_switch.active,
                "is_admin": is_admin(),
            }

    def _emit_state(self) -> None:
        try:
            self._on_state_change(self.status())
        except Exception:
            pass

    def _set_state(
        self,
        state: str,
        mode: Optional[str] = None,
        target_name: Optional[str] = None,
        target_ip: Optional[str] = None,
        target_country: Optional[str] = None,
        target_proto: Optional[str] = None,
        error: str = "",
    ) -> None:
        with self._lock:
            self._state = state
            if mode is not None:
                self._mode = mode
            if target_name is not None:
                self._target_name = target_name
            if target_ip is not None:
                self._target_ip = target_ip
            if target_country is not None:
                self._target_country = target_country
            if target_proto is not None:
                self._target_proto = target_proto
            self._last_error = error
            if state == "connected":
                self._connected_at = time.time()
            elif state in ("disconnected", "error"):
                self._connected_at = 0.0
        self._emit_state()

    # ------------------------------------------------------------------
    # 1) OpenVPN (.ovpn) 연결 (VPNGate 및 커스텀 .ovpn)
    # ------------------------------------------------------------------
    def connect_openvpn(
        self,
        ovpn_content: str,
        display_name: str,
        server_ip: str = "",
        country: str = "",
        proto: str = "OpenVPN",
        use_kill_switch: bool = False,
        timeout_sec: float = 28.0,
    ) -> Dict[str, Any]:
        engines = detect_vpn_engines()
        ovpn_bin = str(engines["openvpn"]["path"] or "")
        if not ovpn_bin or not os.path.isfile(ovpn_bin):
            return {
                "ok": False,
                "need_engine": "openvpn",
                "error": "OpenVPN 공식 엔진이 설치되어 있지 않습니다. '엔진 센터'에서 1클릭 설치하거나 'Windows 내장 L2TP' 모드를 선택해 주세요.",
            }
        if not is_admin():
            return {
                "ok": False,
                "need_admin": True,
                "error": "OpenVPN 가상 네트워크 어댑터(Wintun/TAP) 라우팅을 적용하려면 관리자 권한이 필요합니다. 상단의 '관리자 권한 재시작'을 클릭해 주세요.",
            }

        self.disconnect(quiet=True)
        self._stop_requested = False
        self._set_state("connecting", "openvpn", display_name, server_ip, country, proto)
        self._log(f"OpenVPN 터널 연결 시작: {display_name} ({server_ip})")

        patched = patch_ovpn_for_modern_openvpn(ovpn_content)
        conf_path = get_runtime_dir() / "active_session.ovpn"
        conf_path.write_text(patched, encoding="utf-8")

        creation_flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
        si = None
        if sys.platform == "win32":
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            si.wShowWindow = subprocess.SW_HIDE

        try:
            proc = subprocess.Popen(
                [ovpn_bin, "--config", str(conf_path), "--verb", "3"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=creation_flags,
                startupinfo=si,
            )
        except Exception as e:
            self._set_state("error", error=f"OpenVPN 실행 오류: {e}")
            return {"ok": False, "error": str(e)}

        with self._lock:
            self._ovpn_proc = proc

        connected_ev = threading.Event()
        failed_ev = threading.Event()
        fail_reason = [""]

        def _reader():
            try:
                assert proc.stdout is not None
                for raw_line in proc.stdout:
                    ln = raw_line.strip()
                    if not ln:
                        continue
                    self._log(f"[OpenVPN] {ln}")
                    low = ln.lower()
                    if "initialization sequence completed" in low:
                        connected_ev.set()
                        if use_kill_switch and server_ip:
                            self.kill_switch.enable(server_ip)
                        self._set_state("connected", "openvpn", display_name, server_ip, country, proto)
                    elif any(
                        err_kw in low
                        for err_kw in (
                            "auth_failed",
                            "exiting due to fatal error",
                            "cannot open tun/tap",
                            "windows-driver",
                            "all tap-windows adapters on this system are currently in use",
                            "options error:",
                        )
                    ):
                        fail_reason[0] = ln
                        failed_ev.set()
            except Exception as e:
                fail_reason[0] = str(e)
                failed_ev.set()
            finally:
                rc = proc.poll()
                if not connected_ev.is_set():
                    failed_ev.set()
                else:
                    # 연결 유지 중 예기치 않게 종료된 경우
                    if not self._stop_requested:
                        self._log(f"OpenVPN 프로세스가 예기치 않게 종료됨 (code={rc})")
                        if self.kill_switch.active:
                            self._log("Kill Switch 작동: 비터널 트래픽 누수 차단 활성화")
                            self.kill_switch.trigger_lockdown()
                        self._set_state("disconnected", error="VPN 연결이 예기치 않게 끊겼습니다.")

        t = threading.Thread(target=_reader, daemon=True)
        self._ovpn_monitor_thread = t
        t.start()

        deadline = time.time() + timeout_sec
        while time.time() < deadline:
            if connected_ev.is_set():
                return {"ok": True, "status": self.status()}
            if failed_ev.is_set() or proc.poll() is not None:
                break
            time.sleep(0.25)

        if connected_ev.is_set():
            return {"ok": True, "status": self.status()}

        # 타임아웃 또는 실패 정리
        err_msg = fail_reason[0] or "OpenVPN 서버 응답 시간 초과 (다른 고속 서버를 선택하거나 자동 전환을 시도해 주세요.)"
        self._log(f"OpenVPN 연결 실패: {err_msg}")
        self.disconnect(quiet=True)
        self._set_state("error", error=err_msg)
        return {"ok": False, "error": err_msg}

    # ------------------------------------------------------------------
    # 2) Windows 내장 L2TP/IPsec 연결 (별도 엔진 미설치 PC 즉시 지원)
    # ------------------------------------------------------------------
    def connect_vpngate_l2tp(
        self,
        server_ip: str,
        display_name: str,
        country: str = "",
    ) -> Dict[str, Any]:
        if sys.platform != "win32":
            return {"ok": False, "error": "Windows 환경에서만 지원됩니다."}

        self.disconnect(quiet=True)
        self._stop_requested = False
        self._set_state("connecting", "l2tp", display_name, server_ip, country, "L2TP/IPsec (내장)")
        self._log(f"Windows 내장 L2TP/IPsec 연결 구성: {display_name} ({server_ip})")

        # 기존 프로필 제거 후 최신 서버 IP로 재생성 (VPNGate 공식 공개 PSK='vpn', ID='vpn', PW='vpn')
        ps_setup = (
            f"Remove-VpnConnection -Name '{L2TP_CONN_NAME}' -Force -ErrorAction SilentlyContinue; "
            f"Add-VpnConnection -Name '{L2TP_CONN_NAME}' -ServerAddress '{server_ip}' "
            f"-TunnelType L2tp -L2tpPsk 'vpn' -AuthenticationMethod Pap,Chap,MSChapv2 "
            f"-EncryptionLevel Optional -RememberCredential $false -Force"
        )
        rc, out, err = _run_hidden(["powershell", "-NoProfile", "-Command", ps_setup], timeout=15)
        if rc != 0:
            msg = err or out or "Windows VPN 프로필 생성 실패"
            self._log(f"[L2TP] 프로필 구성 실패: {msg}")
            self._set_state("error", error=msg)
            return {"ok": False, "error": msg}

        self._log(f"[L2TP] 다이얼링 시도: {server_ip} ...")
        rc2, out2, err2 = _run_hidden(["rasdial", L2TP_CONN_NAME, "vpn", "vpn"], timeout=26)
        if rc2 == 0:
            self._log(f"[L2TP] 연결 성공: {display_name} ({server_ip})")
            self._set_state("connected", "l2tp", display_name, server_ip, country, "L2TP/IPsec (내장)")
            return {"ok": True, "status": self.status()}

        msg2 = (err2 or out2 or f"L2TP 연결 실패 (코드 {rc2})").strip()
        self._log(f"[L2TP] 연결 실패: {msg2}")
        self._set_state("error", error=f"L2TP 연결 실패 (서버가 L2TP를 닫았거나 NAT 방화벽 제한): OpenVPN 설치 후 연결을 권장합니다.\n상세: {msg2[:160]}")
        return {"ok": False, "error": self._last_error}

    # ------------------------------------------------------------------
    # 3) Cloudflare WARP 공식 무제한 초고속 터널 (warp-cli)
    # ------------------------------------------------------------------
    def connect_warp(self) -> Dict[str, Any]:
        engines = detect_vpn_engines()
        warp_bin = str(engines["warp"]["path"] or "")
        if not warp_bin or not os.path.isfile(warp_bin):
            return {
                "ok": False,
                "need_engine": "warp",
                "error": "Cloudflare WARP 공식 클라이언트가 설치되어 있지 않습니다. '엔진 센터'에서 1클릭으로 설치해 주세요.",
            }

        self.disconnect(quiet=True)
        self._stop_requested = False
        self._set_state("connecting", "warp", "Cloudflare 1.1.1.1 WARP", "Edge Auto", "Global Edge", "WireGuard (WARP)")
        self._log("Cloudflare WARP 무제한 초고속 터널 연결 중...")

        # 미등록 상태면 자동 무료 등록
        rc_reg, out_reg, _ = _run_hidden([warp_bin, "registration", "show"], timeout=10)
        if rc_reg != 0 or "missing" in out_reg.lower() or "error" in out_reg.lower():
            self._log("[WARP] 최초 무료 디바이스 등록 진행 중...")
            _run_hidden([warp_bin, "--accept-tos", "registration", "new"], timeout=15)

        _run_hidden([warp_bin, "mode", "warp"], timeout=10)
        rc, out, err = _run_hidden([warp_bin, "connect"], timeout=15)
        self._log(f"[WARP] connect => {out or err}")

        # Connected 상태 확인 (최대 14초 폴링)
        deadline = time.time() + 14.0
        last_st = ""
        while time.time() < deadline:
            _, st_out, _ = _run_hidden([warp_bin, "status"], timeout=6)
            last_st = st_out
            if "status update: connected" in st_out.lower() or re.search(r"\bconnected\b", st_out, re.I) and "disconnected" not in st_out.lower() and "connecting" not in st_out.lower():
                self._log("[WARP] 무제한 초고속 암호화 터널 연결 완료!")
                self._set_state("connected", "warp", "Cloudflare 1.1.1.1 WARP", "Cloudflare Edge", "Global Edge", "WireGuard (WARP)")
                return {"ok": True, "status": self.status()}
            time.sleep(0.7)

        msg = f"Cloudflare WARP 연결 시간 초과 ({last_st[:120]})"
        self._log(f"[WARP] {msg}")
        self._set_state("error", error=msg)
        return {"ok": False, "error": msg}

    # ------------------------------------------------------------------
    # 4) WireGuard (.conf) 개인 고속 전용선 연결
    # ------------------------------------------------------------------
    def connect_wireguard(
        self,
        conf_path: str,
        display_name: str,
        endpoint: str = "",
        use_kill_switch: bool = False,
    ) -> Dict[str, Any]:
        engines = detect_vpn_engines()
        wg_bin = str(engines["wireguard"]["path"] or "")
        if not wg_bin or not os.path.isfile(wg_bin):
            return {
                "ok": False,
                "need_engine": "wireguard",
                "error": "WireGuard 공식 엔진이 설치되어 있지 않습니다. '엔진 센터'에서 1클릭으로 설치해 주세요.",
            }
        if not is_admin():
            return {
                "ok": False,
                "need_admin": True,
                "error": "WireGuard 커널 터널 서비스를 등록하려면 관리자 권한이 필요합니다. 상단의 '관리자 권한 재시작'을 클릭해 주세요.",
            }
        src = Path(conf_path)
        if not src.is_file():
            return {"ok": False, "error": f"WireGuard 설정 파일을 찾을 수 없습니다: {conf_path}"}

        self.disconnect(quiet=True)
        self._stop_requested = False
        ep_ip = endpoint.split(":")[0].strip() if endpoint else ""
        self._set_state("connecting", "wireguard", display_name, ep_ip or endpoint, "Personal WireGuard", "WireGuard")
        self._log(f"WireGuard 터널 서비스 시작: {display_name} ({src.name})")

        # 안전한 파일명으로 runtime 복사 (서비스 이름 = 파일 stem)
        safe_stem = re.sub(r"[^A-Za-z0-9_\-]+", "_", src.stem)[:28] or "swifttunnel_wg"
        rt_conf = get_runtime_dir() / f"{safe_stem}.conf"
        rt_conf.write_text(src.read_text(encoding="utf-8", errors="replace"), encoding="utf-8")

        # 기존 잔여 서비스가 있다면 먼저 정리
        _run_hidden([wg_bin, "/uninstalltunnelservice", safe_stem], timeout=10)
        time.sleep(0.3)

        rc, out, err = _run_hidden([wg_bin, "/installtunnelservice", str(rt_conf)], timeout=18)
        if rc != 0:
            msg = err or out or f"WireGuard 터널 설치 실패 (code={rc})"
            self._log(f"[WireGuard] {msg}")
            self._set_state("error", error=msg)
            return {"ok": False, "error": msg}

        self._wg_tunnel_name = safe_stem
        # 서비스 기동 및 핸드셰이크 대기
        time.sleep(1.8)
        if use_kill_switch and ep_ip:
            self.kill_switch.enable(ep_ip)
        self._log(f"[WireGuard] 터널 활성화 완료: {safe_stem}")
        self._set_state("connected", "wireguard", display_name, ep_ip or endpoint, "Personal WireGuard", "WireGuard")
        return {"ok": True, "status": self.status()}

    # ------------------------------------------------------------------
    # 통합 연결 해제 및 종료 시 완전 정리 (인터넷 먹통 방지)
    # ------------------------------------------------------------------
    def disconnect(self, quiet: bool = False) -> Dict[str, Any]:
        with self._lock:
            self._stop_requested = True
            prev_mode = self._mode
            ovpn_proc = self._ovpn_proc
            self._ovpn_proc = None
            wg_name = self._wg_tunnel_name
            self._wg_tunnel_name = ""

        # Kill Switch 규칙 최우선 원복 (인터넷 복구 보장)
        if self.kill_switch.active:
            self.kill_switch.disable()
            if not quiet:
                self._log("Kill Switch 방화벽 규칙 해제 완료")

        if ovpn_proc is not None:
            try:
                if ovpn_proc.poll() is None:
                    ovpn_proc.terminate()
                    try:
                        ovpn_proc.wait(timeout=4)
                    except subprocess.TimeoutExpired:
                        ovpn_proc.kill()
            except Exception:
                pass
            if not quiet:
                self._log("OpenVPN 터널 종료 완료")

        if prev_mode == "l2tp":
            _run_hidden(["rasdial", L2TP_CONN_NAME, "/disconnect"], timeout=10)
            if not quiet:
                self._log("Windows 내장 L2TP 연결 해제 완료")

        if prev_mode == "warp":
            engines = detect_vpn_engines()
            warp_bin = str(engines["warp"]["path"] or "")
            if warp_bin and os.path.isfile(warp_bin):
                _run_hidden([warp_bin, "disconnect"], timeout=10)
            if not quiet:
                self._log("Cloudflare WARP 연결 해제 완료")

        if wg_name:
            engines = detect_vpn_engines()
            wg_bin = str(engines["wireguard"]["path"] or "")
            if wg_bin and os.path.isfile(wg_bin):
                _run_hidden([wg_bin, "/uninstalltunnelservice", wg_name], timeout=12)
            if not quiet:
                self._log(f"WireGuard 터널 서비스({wg_name}) 제거 완료")

        self._set_state("disconnected", "", "", "", "", "", "")
        return {"ok": True, "status": self.status()}

    def shutdown_cleanup(self) -> None:
        """앱 종료 시 모든 터널·Kill Switch 규칙을 안전하게 원복."""
        try:
            self.kill_switch.disable()
            if self._state in ("connecting", "connected") or self._ovpn_proc or self._wg_tunnel_name:
                self.disconnect(quiet=True)
        except Exception:
            pass

    # ------------------------------------------------------------------
    # 공식 오픈소스/벤더 엔진 원클릭 설치 (winget)
    # ------------------------------------------------------------------
    def install_official_engine(
        self,
        engine_key: str,
        progress_cb: Optional[Callable[[str], None]] = None,
    ) -> Dict[str, Any]:
        emit = progress_cb or (lambda _m: None)
        engines = detect_vpn_engines()
        if engine_key not in ("openvpn", "wireguard", "warp"):
            return {"ok": False, "error": f"지원하지 않는 엔진 키: {engine_key}"}

        winget_bin = str(engines["winget"]["path"] or "")
        if not winget_bin:
            return {
                "ok": False,
                "error": "이 PC에서 winget을 찾을 수 없습니다. 공식 다운로드 링크에서 직접 설치해 주세요.",
            }

        pkg_id = str(engines[engine_key]["winget_id"])
        label = str(engines[engine_key]["label"])
        emit(f"{label} 공식 패키지 설치 중... (Windows 권한 확인 창이 뜨면 '예'를 눌러주세요)")
        self._log(f"[Installer] winget install --id {pkg_id} 시작")

        cmd = [
            winget_bin, "install", "--exact", "--id", pkg_id,
            "--accept-package-agreements", "--accept-source-agreements",
            "--disable-interactivity",
        ]
        rc, out, err = _run_hidden(cmd, timeout=300)
        new_engines = detect_vpn_engines()
        installed_now = bool(new_engines[engine_key]["installed"])
        if installed_now or rc == 0:
            self._log(f"[Installer] {pkg_id} 설치 완료!")
            return {"ok": True, "engine_key": engine_key, "engines": new_engines, "output": (out or err)[-400:]}

        self._log(f"[Installer] {pkg_id} 설치 실패 (rc={rc}): {(err or out)[-250:]}")
        return {
            "ok": False,
            "engine_key": engine_key,
            "engines": new_engines,
            "error": (err or out or f"설치 실패 (exit={rc})")[-300:],
        }
