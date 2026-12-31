#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
=============================================================================
SwiftTunnel VPN Studio v1.0.0 — All-in-One Free & High-Speed Windows VPN
(swift_vpn_studio.py)
=============================================================================
100% 합법적·표준 오픈소스 프로토콜 기반 올인원 Windows VPN 데스크톱 플랫폼:
  1. 고속 국가 선택 VPN (VPNGate 공식 공개 릴레이 + 병렬 TCP 핑 실측 + 자동 Failover)
  2. 초고속 무제한 대역폭 터널 (Cloudflare 1.1.1.1 WARP 공식 엔진 연동)
  3. 개인 고속 전용선 허브 (표준 WireGuard .conf / OpenVPN .ovpn 드래그&드롭 관리)
  4. Oracle Cloud Always Free (평생 무료 · 월 10TB) WireGuard 1클릭 구축 스크립트 생성기
  5. IP/DNS 누수 자가 진단, 실시간 트래픽 그래프, Windows 방화벽 Kill Switch, 시스템 트레이
=============================================================================
"""

import os
import sys
import json
import time
import ctypes
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

if sys.platform == "win32":
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        if hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

if getattr(sys, "frozen", False):
    APP_ROOT = Path(sys.executable).resolve().parent
    RES_BASE = Path(getattr(sys, "_MEIPASS", str(APP_ROOT)))
else:
    APP_ROOT = Path(__file__).resolve().parent
    RES_BASE = APP_ROOT

if str(APP_ROOT) not in sys.path:
    sys.path.insert(0, str(APP_ROOT))

APP_VERSION = "1.0.0"

from PyQt6.QtCore import QObject, QThread, QTimer, QUrl, pyqtSignal, pyqtSlot
from PyQt6.QtGui import QAction, QColor, QDesktopServices, QIcon
from PyQt6.QtWidgets import QApplication, QFileDialog, QMainWindow, QMenu, QSystemTrayIcon
from PyQt6.QtWebChannel import QWebChannel
from PyQt6.QtWebEngineCore import QWebEngineSettings
from PyQt6.QtWebEngineWidgets import QWebEngineView

from core.paths import detect_vpn_engines, get_user_data_dir, is_admin
from core.profile_store import ProfileStore
from core.vpngate_provider import VpnGateProvider
from core.network_guard import TrafficMonitor, fetch_public_ip_info, run_security_audit
from core.tunnel_manager import TunnelManager
from core.selfhost_generator import generate_wireguard_server_script


def _is_windows_dark_mode() -> bool:
    if sys.platform != "win32":
        return True
    try:
        import winreg
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
        ) as key:
            val, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
            return int(val) == 0
    except Exception:
        return True


def _resolve_theme(pref: str) -> str:
    t = (pref or "dark").strip().lower()
    if t in ("dark", "light"):
        return t
    return "dark" if _is_windows_dark_mode() else "light"


def _apply_dwm_titlebar(hwnd: int, is_dark: bool) -> None:
    if sys.platform != "win32" or not hwnd:
        return
    try:
        val = ctypes.c_int(1 if is_dark else 0)
        dwm = ctypes.windll.dwmapi
        for attr in (20, 19):
            dwm.DwmSetWindowAttribute(
                ctypes.c_void_p(int(hwnd)),
                ctypes.c_uint(attr),
                ctypes.byref(val),
                ctypes.sizeof(val),
            )
    except Exception:
        pass


class FunctionWorker(QThread):
    finished_ok = pyqtSignal(object)
    failed = pyqtSignal(str)
    progress = pyqtSignal(str)

    def __init__(self, fn: Callable[..., Any], *args: Any, pass_progress: bool = False, **kwargs: Any):
        super().__init__()
        self._fn = fn
        self._args = args
        self._kwargs = kwargs
        self._pass_progress = pass_progress

    def run(self) -> None:
        try:
            if self._pass_progress:
                self._kwargs["progress_cb"] = self.progress.emit
            res = self._fn(*self._args, **self._kwargs)
            self.finished_ok.emit(res)
        except Exception as e:
            self.failed.emit(str(e))


class DropAwareWebView(QWebEngineView):
    files_dropped = pyqtSignal(list)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setAcceptDrops(True)

    def dragEnterEvent(self, event) -> None:
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
        super().dragEnterEvent(event)

    def dropEvent(self, event) -> None:
        if event.mimeData().hasUrls():
            paths = [
                u.toLocalFile() for u in event.mimeData().urls()
                if u.isLocalFile() and os.path.isfile(u.toLocalFile())
                and Path(u.toLocalFile()).suffix.lower() in (".conf", ".ovpn")
            ]
            if paths:
                self.files_dropped.emit(paths)
                event.acceptProposedAction()
                return
        super().dropEvent(event)


class VpnBackendBridge(QObject):
    bootstrapReady = pyqtSignal(str)
    serversUpdated = pyqtSignal(str)
    tunnelStateChanged = pyqtSignal(str)
    ipInfoUpdated = pyqtSignal(str)
    trafficUpdated = pyqtSignal(str)
    auditResultReady = pyqtSignal(str)
    profilesUpdated = pyqtSignal(str)
    enginesUpdated = pyqtSignal(str)
    logAppended = pyqtSignal(str)
    busyMessage = pyqtSignal(str)
    toastMessage = pyqtSignal(str)

    def __init__(self, window: QMainWindow):
        super().__init__(window)
        self._win = window
        self.store = ProfileStore()
        self.vpngate = VpnGateProvider()
        self.traffic = TrafficMonitor()
        self.tunnel = TunnelManager(
            on_state_change=self._on_tunnel_state_from_thread,
            on_log=lambda ln: self.logAppended.emit(ln),
        )
        self._workers: List[QThread] = []
        self._baseline_ip: str = ""
        self._active_log_id: int = 0
        self._last_rx_bytes: int = 0
        self._last_tx_bytes: int = 0

        self._traffic_timer = QTimer(self)
        self._traffic_timer.setInterval(1000)
        self._traffic_timer.timeout.connect(self._tick_traffic)
        self._traffic_timer.start()

    def _on_tunnel_state_from_thread(self, st: Dict[str, Any]) -> None:
        # Qt 시그널은 스레드 안전하게 메인 루프로 큐잉됨
        self.tunnelStateChanged.emit(json.dumps(st, ensure_ascii=False))
        if st.get("state") == "connected":
            self.traffic.reset_session()
            self._refresh_ip_bg()
        elif st.get("state") == "disconnected":
            if self._active_log_id:
                try:
                    self.store.finish_connection_log(self._active_log_id, self._last_rx_bytes, self._last_tx_bytes)
                except Exception:
                    pass
                self._active_log_id = 0
            self._refresh_ip_bg()

    def _run_bg(self, fn, on_ok=None, on_err=None, on_progress=None, pass_progress=False, *args, **kwargs):
        w = FunctionWorker(fn, *args, pass_progress=pass_progress, **kwargs)
        self._workers.append(w)

        def _cleanup():
            if w in self._workers:
                self._workers.remove(w)
            w.deleteLater()

        if on_ok:
            w.finished_ok.connect(on_ok)
        if on_err:
            w.failed.connect(on_err)
        else:
            w.failed.connect(lambda err: self.toastMessage.emit(f"오류: {err}"))
        if on_progress:
            w.progress.connect(on_progress)
        w.finished.connect(_cleanup)
        w.start()
        return w

    def _tick_traffic(self) -> None:
        sample = self.traffic.sample()
        self._last_rx_bytes = sample["session_rx_bytes"]
        self._last_tx_bytes = sample["session_tx_bytes"]
        st = self.tunnel.status()
        sample["elapsed_sec"] = st["elapsed_sec"]
        sample["connected"] = st["state"] == "connected"
        self.trafficUpdated.emit(json.dumps(sample, ensure_ascii=False))

    def _refresh_ip_bg(self) -> None:
        def _ok(info):
            if info.get("ok") and not self._baseline_ip and self.tunnel.status()["state"] == "disconnected":
                self._baseline_ip = info.get("ip", "")
            info["baseline_ip"] = self._baseline_ip
            info["ip_masked"] = bool(self._baseline_ip and info.get("ok") and info.get("ip") != self._baseline_ip)
            self.ipInfoUpdated.emit(json.dumps(info, ensure_ascii=False))

        self._run_bg(fetch_public_ip_info, on_ok=_ok, on_err=lambda _e: None)

    def stop_all_workers(self) -> None:
        self._traffic_timer.stop()
        self.tunnel.shutdown_cleanup()
        for w in list(self._workers):
            if w.isRunning():
                w.quit()
                w.wait(1200)

    # ------------------------------------------------------------------
    # 앱 초기화 & 부트스트랩
    # ------------------------------------------------------------------
    @pyqtSlot()
    def initApp(self) -> None:
        theme_pref = str(self.store.get_pref("theme", "dark") or "dark")
        prefs = {
            "theme": theme_pref,
            "effective_theme": _resolve_theme(theme_pref),
            "kill_switch": bool(self.store.get_pref("kill_switch", False)),
            "preferred_vpngate_proto": str(self.store.get_pref("preferred_vpngate_proto", "auto") or "auto"),
            "minimize_to_tray": bool(self.store.get_pref("minimize_to_tray", True)),
        }
        payload = {
            "version": APP_VERSION,
            "prefs": prefs,
            "engines": detect_vpn_engines(),
            "tunnel": self.tunnel.status(),
            "profiles": self.store.list_profiles(),
            "recent_logs": self.store.list_recent_logs(15),
            "console_logs": self.tunnel.get_logs(),
            "selfhost_default": generate_wireguard_server_script(),
        }
        self.bootstrapReady.emit(json.dumps(payload, ensure_ascii=False))
        if self.vpngate.load_cached_servers():
            self.serversUpdated.emit(json.dumps(self.vpngate.serialize_for_ui(favorites=self.store.list_favorites()), ensure_ascii=False))
        self._refresh_ip_bg()
        self.refreshVpnGateServers(False)

    # ------------------------------------------------------------------
    # 1) VPNGate 고속 국가 서버 수집·벤치마크·연결
    # ------------------------------------------------------------------
    @pyqtSlot(bool)
    def refreshVpnGateServers(self, force: bool = True) -> None:
        self.busyMessage.emit("VPNGate 고속 공개 서버 목록을 불러오는 중...")

        def _do():
            self.vpngate.fetch_servers(force=force)
            return self.vpngate.serialize_for_ui(favorites=self.store.list_favorites())

        def _ok(data):
            self.busyMessage.emit("")
            self.serversUpdated.emit(json.dumps(data, ensure_ascii=False))
            if force:
                self.toastMessage.emit(f"전 세계 고속 공개 서버 {data['total']}개 갱신 완료")

        def _err(e):
            self.busyMessage.emit("")
            self.toastMessage.emit(f"서버 목록 조회 실패: {e}")

        self._run_bg(_do, _ok, _err)

    @pyqtSlot(str)
    def benchmarkVpnGate(self, country_code: str = "") -> None:
        self.busyMessage.emit("현재 PC에서 상위 고속 서버의 실제 핑(RTT)을 측정 중...")

        def _do(progress_cb=None):
            self.vpngate.benchmark_top_servers(max_count=24, country_filter=country_code, progress_cb=progress_cb)
            return self.vpngate.serialize_for_ui(favorites=self.store.list_favorites())

        def _ok(data):
            self.busyMessage.emit("")
            self.serversUpdated.emit(json.dumps(data, ensure_ascii=False))
            self.toastMessage.emit("실측 핑(RTT) 기준 고속 서버 재정렬 완료")

        def _err(e):
            self.busyMessage.emit("")
            self.toastMessage.emit(f"속도 측정 오류: {e}")

        self._run_bg(_do, _ok, _err, on_progress=self.busyMessage.emit, pass_progress=True)

    @pyqtSlot(str)
    def toggleFavoriteServer(self, server_id: str) -> None:
        srv = self.vpngate.get_server_by_id(server_id)
        if not srv:
            return
        added = self.store.toggle_favorite({
            "id": srv.id, "hostname": srv.hostname, "ip": srv.ip,
            "country_short": srv.country_short, "country_long": srv.country_long,
        })
        data = self.vpngate.serialize_for_ui(favorites=self.store.list_favorites())
        self.serversUpdated.emit(json.dumps(data, ensure_ascii=False))
        self.toastMessage.emit("즐겨찾기에 추가했습니다" if added else "즐겨찾기에서 해제했습니다")

    @pyqtSlot(str, str)
    def connectVpnGateServer(self, server_id: str, proto_choice: str = "auto") -> None:
        srv = self.vpngate.get_server_by_id(server_id)
        if not srv:
            self.toastMessage.emit("선택한 서버 정보를 찾을 수 없습니다")
            return

        use_ks = bool(self.store.get_pref("kill_switch", False))
        engines = detect_vpn_engines()
        use_l2tp = (proto_choice == "l2tp") or (proto_choice == "auto" and not engines["openvpn"]["installed"])

        def _do():
            if use_l2tp:
                return self.tunnel.connect_vpngate_l2tp(
                    server_ip=srv.ip,
                    display_name=f"{srv.country_ko} ({srv.hostname})",
                    country=srv.country_short,
                )
            ovpn_text = self.vpngate.decode_ovpn(srv)
            return self.tunnel.connect_openvpn(
                ovpn_content=ovpn_text,
                display_name=f"{srv.country_ko} ({srv.hostname})",
                server_ip=srv.ip,
                country=srv.country_short,
                proto=f"OpenVPN {srv.proto.upper()}/{srv.port}",
                use_kill_switch=use_ks,
            )

        def _ok(res):
            if res.get("ok"):
                self._active_log_id = self.store.add_connection_log(
                    "l2tp" if use_l2tp else "openvpn", srv.hostname, srv.country_short, srv.ip
                )
                self.toastMessage.emit(f"{srv.country_ko} 고속 서버 연결 완료!")
            else:
                self.toastMessage.emit(res.get("error") or "VPN 연결 실패")

        self._run_bg(_do, _ok)

    @pyqtSlot(str, str)
    def quickConnect(self, country_code: str = "", proto_choice: str = "auto") -> None:
        """최적 고속 서버 자동 선별 + 최대 3개 후보 자동 Failover 연결."""
        use_ks = bool(self.store.get_pref("kill_switch", False))
        engines = detect_vpn_engines()
        use_l2tp = (proto_choice == "l2tp") or (proto_choice == "auto" and not engines["openvpn"]["installed"])

        def _do(progress_cb=None):
            if not self.vpngate.servers:
                if progress_cb:
                    progress_cb("최신 고속 서버 목록 불러오는 중...")
                self.vpngate.fetch_servers(force=True)
            if progress_cb:
                progress_cb("최적의 고속 서버 응답 속도 측정 중...")
            self.vpngate.benchmark_top_servers(max_count=12, country_filter=country_code)

            candidates = [
                s for s in self.vpngate.servers
                if not country_code or s.country_short == country_code.upper()
            ][:3]
            if not candidates:
                return {"ok": False, "error": "조건에 맞는 공개 서버를 찾지 못했습니다."}

            last_res: Dict[str, Any] = {"ok": False, "error": "연결 실패"}
            for idx, srv in enumerate(candidates, 1):
                if progress_cb:
                    progress_cb(f"[{idx}/{len(candidates)}] {srv.country_ko} ({srv.speed_mbps} Mbps) 자동 연결 시도 중...")
                if use_l2tp:
                    res = self.tunnel.connect_vpngate_l2tp(srv.ip, f"{srv.country_ko} ({srv.hostname})", srv.country_short)
                else:
                    res = self.tunnel.connect_openvpn(
                        self.vpngate.decode_ovpn(srv),
                        f"{srv.country_ko} ({srv.hostname})",
                        srv.ip, srv.country_short, f"OpenVPN {srv.proto.upper()}/{srv.port}",
                        use_kill_switch=use_ks,
                        timeout_sec=20.0,
                    )
                last_res = res
                if res.get("ok"):
                    res["server"] = {"hostname": srv.hostname, "country_ko": srv.country_ko, "country_short": srv.country_short, "ip": srv.ip}
                    return res
                if res.get("need_admin") or res.get("need_engine"):
                    return res
            return last_res

        def _ok(res):
            self.busyMessage.emit("")
            self.serversUpdated.emit(json.dumps(self.vpngate.serialize_for_ui(favorites=self.store.list_favorites()), ensure_ascii=False))
            if res.get("ok"):
                s = res.get("server") or {}
                self._active_log_id = self.store.add_connection_log(
                    "l2tp" if use_l2tp else "openvpn", s.get("hostname", "QuickConnect"), s.get("country_short", ""), s.get("ip", "")
                )
                self.toastMessage.emit(f"빠른 연결 성공: {s.get('country_ko', '최적 서버')}")
            else:
                self.toastMessage.emit(res.get("error") or "자동 연결 실패")

        self._run_bg(_do, _ok, on_progress=self.busyMessage.emit, pass_progress=True)

    # ------------------------------------------------------------------
    # 2) Cloudflare WARP 무제한 초고속 연결
    # ------------------------------------------------------------------
    @pyqtSlot()
    def connectWarp(self) -> None:
        self.busyMessage.emit("Cloudflare 1.1.1.1 WARP 무제한 초고속 터널 연결 중...")

        def _ok(res):
            self.busyMessage.emit("")
            if res.get("ok"):
                self._active_log_id = self.store.add_connection_log("warp", "Cloudflare WARP", "EDGE", "1.1.1.1")
                self.toastMessage.emit("Cloudflare WARP 무제한 초고속 터널 연결 완료!")
            else:
                self.toastMessage.emit(res.get("error") or "WARP 연결 실패")

        self._run_bg(self.tunnel.connect_warp, _ok)

    # ------------------------------------------------------------------
    # 3) 개인 고속 전용선 (WireGuard .conf / OpenVPN .ovpn) 허브
    # ------------------------------------------------------------------
    @pyqtSlot()
    def pickAndImportProfile(self) -> None:
        files, _ = QFileDialog.getOpenFileNames(
            self._win,
            "WireGuard(.conf) 또는 OpenVPN(.ovpn) 설정 파일 가져오기",
            str(Path.home()),
            "VPN 설정 파일 (*.conf *.ovpn);;모든 파일 (*.*)",
        )
        if not files:
            return
        self.importProfilePaths(files)

    def importProfilePaths(self, paths: List[str]) -> None:
        added = 0
        for p in paths:
            try:
                self.store.import_profile_file(p)
                added += 1
            except Exception as e:
                self.toastMessage.emit(f"가져오기 실패 ({Path(p).name}): {e}")
        if added:
            self.profilesUpdated.emit(json.dumps(self.store.list_profiles(), ensure_ascii=False))
            self.toastMessage.emit(f"개인 VPN 프로파일 {added}건을 등록했습니다")

    @pyqtSlot(str, str, str, str)
    def importProfileText(self, name: str, kind: str, content: str, notes: str = "") -> None:
        if not (content or "").strip():
            self.toastMessage.emit("설정 내용이 비어 있습니다")
            return
        try:
            self.store.import_profile_text(name or "개인 고속 VPN", kind, content, notes)
            self.profilesUpdated.emit(json.dumps(self.store.list_profiles(), ensure_ascii=False))
            self.toastMessage.emit(f"'{name or '개인 VPN'}' 프로파일이 등록되었습니다")
        except Exception as e:
            self.toastMessage.emit(f"등록 오류: {e}")

    @pyqtSlot(str)
    def deleteCustomProfile(self, profile_id: str) -> None:
        if self.store.delete_profile(profile_id):
            self.profilesUpdated.emit(json.dumps(self.store.list_profiles(), ensure_ascii=False))
            self.toastMessage.emit("프로파일을 삭제했습니다")

    @pyqtSlot(str)
    def connectCustomProfile(self, profile_id: str) -> None:
        prof = self.store.get_profile(profile_id)
        if not prof or not os.path.isfile(prof["file_path"]):
            self.toastMessage.emit("프로파일 파일을 찾을 수 없습니다")
            return
        use_ks = bool(self.store.get_pref("kill_switch", False))

        def _do():
            if prof["kind"] == "wireguard":
                return self.tunnel.connect_wireguard(
                    prof["file_path"], prof["name"], prof.get("endpoint", ""), use_kill_switch=use_ks
                )
            content = Path(prof["file_path"]).read_text(encoding="utf-8", errors="replace")
            ep_ip = (prof.get("endpoint") or "").split(":")[0]
            return self.tunnel.connect_openvpn(
                content, prof["name"], ep_ip, "Custom", "OpenVPN (개인)", use_kill_switch=use_ks
            )

        def _ok(res):
            if res.get("ok"):
                self.store.touch_profile(profile_id)
                self._active_log_id = self.store.add_connection_log(prof["kind"], prof["name"], "CUSTOM", prof.get("endpoint", ""))
                self.profilesUpdated.emit(json.dumps(self.store.list_profiles(), ensure_ascii=False))
                self.toastMessage.emit(f"'{prof['name']}' 개인 고속 터널 연결 완료!")
            else:
                self.toastMessage.emit(res.get("error") or "개인 프로파일 연결 실패")

        self._run_bg(_do, _ok)

    # ------------------------------------------------------------------
    # 통합 연결 해제
    # ------------------------------------------------------------------
    @pyqtSlot()
    def disconnectVpn(self) -> None:
        def _ok(_res):
            self.toastMessage.emit("VPN 연결을 안전하게 해제했습니다")

        self._run_bg(self.tunnel.disconnect, _ok)

    # ------------------------------------------------------------------
    # 4) Oracle Cloud Always Free (10TB) 자체 서버 스크립트 생성/저장
    # ------------------------------------------------------------------
    @pyqtSlot(int, str, str, bool, result=str)
    def buildSelfHostScript(self, port: int, dns: str, client_name: str, enable_bbr: bool) -> str:
        res = generate_wireguard_server_script(
            port=port, dns_servers=dns, client_name=client_name, enable_bbr=enable_bbr
        )
        return json.dumps(res, ensure_ascii=False)

    @pyqtSlot(str)
    def saveSelfHostScript(self, script_content: str) -> None:
        out, _ = QFileDialog.getSaveFileName(
            self._win,
            "WireGuard 자동 구축 스크립트 저장",
            str(Path.home() / "Desktop" / "setup_swifttunnel_wg.sh"),
            "Shell Script (*.sh);;모든 파일 (*.*)",
        )
        if out:
            # Linux 서버에서 바로 실행되도록 LF 줄바꿈 강제
            Path(out).write_bytes(script_content.replace("\r\n", "\n").encode("utf-8"))
            self.toastMessage.emit("setup_swifttunnel_wg.sh 파일을 저장했습니다 (LF 형식)")

    # ------------------------------------------------------------------
    # 5) 보안 진단 · 엔진 설치 센터 · 관리자 승격 · 테마/설정
    # ------------------------------------------------------------------
    @pyqtSlot()
    def runSecurityAudit(self) -> None:
        self.busyMessage.emit("공인 IP 변경 여부·VPN 인터페이스·DNS 누수 진단 중...")

        def _ok(res):
            self.busyMessage.emit("")
            self.auditResultReady.emit(json.dumps(res, ensure_ascii=False))
            self.toastMessage.emit("네트워크 보안 자가 진단 완료")

        self._run_bg(lambda: run_security_audit(self._baseline_ip), _ok)

    @pyqtSlot()
    def refreshEngines(self) -> None:
        self.enginesUpdated.emit(json.dumps(detect_vpn_engines(), ensure_ascii=False))

    @pyqtSlot(str)
    def installOfficialEngine(self, engine_key: str) -> None:
        def _ok(res):
            self.busyMessage.emit("")
            self.enginesUpdated.emit(json.dumps(res.get("engines") or detect_vpn_engines(), ensure_ascii=False))
            if res.get("ok"):
                self.toastMessage.emit(f"{engine_key.upper()} 공식 엔진 설치가 완료되었습니다!")
            else:
                self.toastMessage.emit(f"설치 실패: {res.get('error', '')[:90]}")

        self._run_bg(
            self.tunnel.install_official_engine,
            _ok,
            on_progress=self.busyMessage.emit,
            pass_progress=True,
            engine_key=engine_key,
        )

    @pyqtSlot(str)
    def openExternalUrl(self, url: str) -> None:
        if url.startswith(("https://", "http://")):
            QDesktopServices.openUrl(QUrl(url))

    @pyqtSlot()
    def openDataDir(self) -> None:
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(get_user_data_dir())))

    @pyqtSlot(str)
    def copyText(self, text: str) -> None:
        QApplication.clipboard().setText(text)
        self.toastMessage.emit("클립보드에 복사했습니다")

    @pyqtSlot(str)
    def setTheme(self, theme: str) -> None:
        t = theme if theme in ("dark", "light", "system") else "dark"
        self.store.set_pref("theme", t)
        eff = _resolve_theme(t)
        if hasattr(self._win, "apply_window_theme"):
            self._win.apply_window_theme(eff == "dark")

    @pyqtSlot(str)
    def savePrefs(self, payload_json: str) -> None:
        d = json.loads(payload_json)
        for k in ("theme", "kill_switch", "preferred_vpngate_proto", "minimize_to_tray"):
            if k in d:
                self.store.set_pref(k, d[k])
        if "theme" in d:
            eff = _resolve_theme(str(d["theme"]))
            if hasattr(self._win, "apply_window_theme"):
                self._win.apply_window_theme(eff == "dark")
        self.toastMessage.emit("설정을 저장했습니다")

    @pyqtSlot()
    def restartAsAdmin(self) -> None:
        if sys.platform != "win32":
            return
        if is_admin():
            self.toastMessage.emit("이미 관리자 권한으로 실행 중입니다")
            return
        try:
            self.tunnel.shutdown_cleanup()
            if getattr(sys, "frozen", False):
                exe = sys.executable
                params = " ".join(f'"{a}"' for a in sys.argv[1:])
            else:
                exe = sys.executable
                script = str(Path(__file__).resolve())
                params = f'"{script}"'
            rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, str(APP_ROOT), 1)
            if rc > 32:
                QApplication.quit()
            else:
                self.toastMessage.emit("관리자 권한 승격이 취소되었습니다")
        except Exception as e:
            self.toastMessage.emit(f"권한 승격 실패: {e}")


class SwiftTunnelWindow(QMainWindow):
    def __init__(self, smoke_mode: bool = False):
        super().__init__()
        self._smoke_mode = smoke_mode
        self._force_quit = False
        self.setWindowTitle(f"SwiftTunnel VPN Studio v{APP_VERSION}")
        self.resize(1280, 820)
        self.setMinimumSize(980, 650)

        self._icon = QIcon()
        for cand in (
            RES_BASE / "assets" / "swifttunnel.ico",
            APP_ROOT / "assets" / "swifttunnel.ico",
            RES_BASE / "assets" / "swifttunnel.png",
        ):
            if cand.is_file():
                self._icon = QIcon(str(cand))
                self.setWindowIcon(self._icon)
                break

        self.web = DropAwareWebView(self)
        ws = self.web.settings()
        ws.setAttribute(QWebEngineSettings.WebAttribute.LocalStorageEnabled, True)
        ws.setAttribute(QWebEngineSettings.WebAttribute.LocalContentCanAccessFileUrls, True)
        self.setCentralWidget(self.web)

        self.channel = QWebChannel(self.web.page())
        self.backend = VpnBackendBridge(self)
        self.channel.registerObject("vpn", self.backend)
        self.web.page().setWebChannel(self.channel)
        self.web.files_dropped.connect(self.backend.importProfilePaths)

        init_theme = _resolve_theme(str(self.backend.store.get_pref("theme", "dark") or "dark"))
        self.apply_window_theme(init_theme == "dark")

        ui_path = None
        for cand in (RES_BASE / "ui" / "index.html", APP_ROOT / "ui" / "index.html"):
            if cand.is_file():
                ui_path = cand
                break
        if ui_path is None:
            raise FileNotFoundError("ui/index.html 리소스를 찾을 수 없습니다.")
        self.web.setUrl(QUrl.fromLocalFile(str(ui_path)))

        if not smoke_mode:
            self._init_tray()

    def _init_tray(self) -> None:
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        self.tray = QSystemTrayIcon(self._icon, self)
        self.tray.setToolTip("SwiftTunnel VPN Studio")
        menu = QMenu()
        act_show = QAction("SwiftTunnel 창 열기", self)
        act_show.triggered.connect(self._restore_from_tray)
        act_quick = QAction("빠른 고속 연결 (Quick Connect)", self)
        act_quick.triggered.connect(lambda: self.backend.quickConnect("", "auto"))
        act_disc = QAction("VPN 연결 해제", self)
        act_disc.triggered.connect(self.backend.disconnectVpn)
        act_quit = QAction("완전 종료 (VPN 정리)", self)
        act_quit.triggered.connect(self.quit_completely)
        menu.addAction(act_show)
        menu.addSeparator()
        menu.addAction(act_quick)
        menu.addAction(act_disc)
        menu.addSeparator()
        menu.addAction(act_quit)
        self.tray.setContextMenu(menu)
        self.tray.activated.connect(lambda r: self._restore_from_tray() if r == QSystemTrayIcon.ActivationReason.DoubleClick else None)
        self.tray.show()

    def _restore_from_tray(self) -> None:
        self.showNormal()
        self.activateWindow()
        self.raise_()

    def quit_completely(self) -> None:
        self._force_quit = True
        self.close()

    def apply_window_theme(self, is_dark: bool) -> None:
        bg = "#0B0F17" if is_dark else "#F6F8FB"
        self.web.page().setBackgroundColor(QColor(bg))
        self.setStyleSheet(f"QMainWindow {{ background-color: {bg}; }}")
        try:
            _apply_dwm_titlebar(int(self.winId()), is_dark)
        except Exception:
            pass

    def showEvent(self, event) -> None:
        super().showEvent(event)
        cur = _resolve_theme(str(self.backend.store.get_pref("theme", "dark") or "dark"))
        self.apply_window_theme(cur == "dark")

    def closeEvent(self, event) -> None:
        min_to_tray = bool(self.backend.store.get_pref("minimize_to_tray", True))
        if not self._smoke_mode and not self._force_quit and min_to_tray and hasattr(self, "tray") and self.tray.isVisible():
            event.ignore()
            self.hide()
            self.tray.showMessage(
                "SwiftTunnel VPN Studio",
                "트레이에서 백그라운드로 계속 보호 중입니다. 완전 종료는 트레이 아이콘 우클릭 메뉴를 이용해 주세요.",
                QSystemTrayIcon.MessageIcon.Information,
                2200,
            )
            return
        if hasattr(self, "tray"):
            self.tray.hide()
        self.backend.stop_all_workers()
        super().closeEvent(event)


def main() -> int:
    if sys.platform == "win32":
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("SwiftTunnel.VPN.Studio.1.0.0")
        except Exception:
            pass

    app = QApplication(sys.argv)
    app.setApplicationName("SwiftTunnel VPN Studio")

    smoke = "--smoke-test" in sys.argv
    win = SwiftTunnelWindow(smoke_mode=smoke)
    win.show()

    if smoke:
        idx = sys.argv.index("--smoke-test")
        shot_path = sys.argv[idx + 1] if idx + 1 < len(sys.argv) else ""

        def _cap():
            if shot_path:
                Path(shot_path).parent.mkdir(parents=True, exist_ok=True)
                win.grab().save(shot_path)
            print(json.dumps({
                "smoke_ok": True,
                "version": APP_VERSION,
                "servers_loaded": len(win.backend.vpngate.servers),
                "engines": {k: v.get("installed") for k, v in detect_vpn_engines().items() if isinstance(v, dict)},
                "shot": shot_path,
            }, ensure_ascii=False))
            win.quit_completely()
            app.quit()

        QTimer.singleShot(4500, _cap)

    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
