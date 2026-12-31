#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
core/profile_store.py — SQLite 기반 설정·즐겨찾기·커스텀 WireGuard/OpenVPN 프로파일·연결 이력 저장소
"""

import os
import re
import json
import time
import uuid
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from core.paths import get_profiles_dir, get_user_data_dir


class ProfileStore:
    def __init__(self, db_path: Optional[Path] = None):
        self.db_path = Path(db_path or (get_user_data_dir() / "swifttunnel.db"))
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS kv_prefs (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS favorites (
                    server_id TEXT PRIMARY KEY,
                    hostname TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    country_short TEXT NOT NULL,
                    country_long TEXT NOT NULL,
                    added_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS custom_profiles (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    kind TEXT NOT NULL,          -- 'wireguard' or 'openvpn'
                    file_path TEXT NOT NULL,
                    endpoint TEXT DEFAULT '',
                    notes TEXT DEFAULT '',
                    created_at REAL NOT NULL,
                    last_used_at REAL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS connection_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    mode TEXT NOT NULL,
                    target TEXT NOT NULL,
                    country TEXT DEFAULT '',
                    ip TEXT DEFAULT '',
                    started_at REAL NOT NULL,
                    ended_at REAL DEFAULT 0,
                    bytes_rx INTEGER DEFAULT 0,
                    bytes_tx INTEGER DEFAULT 0
                );
                """
            )

    # ------------------------------------------------------------------
    # 환경설정 KV
    # ------------------------------------------------------------------
    def get_pref(self, key: str, default: Any = None) -> Any:
        with self._connect() as conn:
            row = conn.execute("SELECT value FROM kv_prefs WHERE key=?", (key,)).fetchone()
            if not row:
                return default
            try:
                return json.loads(row["value"])
            except Exception:
                return row["value"]

    def set_pref(self, key: str, value: Any) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO kv_prefs(key, value, updated_at) VALUES (?, ?, ?)",
                (key, json.dumps(value, ensure_ascii=False), time.time()),
            )

    # ------------------------------------------------------------------
    # 즐겨찾기 서버
    # ------------------------------------------------------------------
    def list_favorites(self) -> List[str]:
        with self._connect() as conn:
            rows = conn.execute("SELECT server_id FROM favorites ORDER BY added_at DESC").fetchall()
            return [str(r["server_id"]) for r in rows]

    def toggle_favorite(self, server: Dict[str, Any]) -> bool:
        sid = str(server.get("id") or server.get("ip") or "")
        if not sid:
            return False
        with self._connect() as conn:
            exists = conn.execute("SELECT 1 FROM favorites WHERE server_id=?", (sid,)).fetchone()
            if exists:
                conn.execute("DELETE FROM favorites WHERE server_id=?", (sid,))
                return False
            conn.execute(
                "INSERT OR REPLACE INTO favorites(server_id, hostname, ip, country_short, country_long, added_at) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    sid,
                    str(server.get("hostname") or ""),
                    str(server.get("ip") or ""),
                    str(server.get("country_short") or ""),
                    str(server.get("country_long") or ""),
                    time.time(),
                ),
            )
            return True

    # ------------------------------------------------------------------
    # 커스텀 WireGuard(.conf) / OpenVPN(.ovpn) 프로파일
    # ------------------------------------------------------------------
    @staticmethod
    def _parse_endpoint(kind: str, content: str) -> str:
        if kind == "wireguard":
            m = re.search(r"^\s*Endpoint\s*=\s*([^\s#;]+)", content, re.I | re.M)
            return m.group(1).strip() if m else ""
        m = re.search(r"^\s*remote\s+([^\s#;]+)(?:\s+(\d+))?", content, re.I | re.M)
        if m:
            return f"{m.group(1)}:{m.group(2)}" if m.group(2) else m.group(1)
        return ""

    def import_profile_file(self, src_path: str, custom_name: str = "", notes: str = "") -> Dict[str, Any]:
        src = Path(src_path)
        if not src.is_file():
            raise FileNotFoundError(f"프로파일 파일을 찾을 수 없습니다: {src_path}")
        ext = src.suffix.lower()
        content = src.read_text(encoding="utf-8", errors="replace")

        if ext == ".conf" or ("[Interface]" in content and "[Peer]" in content):
            kind = "wireguard"
            ext_out = ".conf"
        elif ext == ".ovpn" or "remote " in content.lower():
            kind = "openvpn"
            ext_out = ".ovpn"
        else:
            raise ValueError("지원하지 않는 설정 파일입니다. 표준 WireGuard(.conf) 또는 OpenVPN(.ovpn) 파일을 선택해 주세요.")

        pid = f"{kind[:2]}_{uuid.uuid4().hex[:8]}"
        display_name = (custom_name or src.stem).strip()[:50] or pid
        # WireGuard 터널 서비스 이름은 영숫자/하이픈/언더스코어 제한 (최대 32자)
        safe_slug = re.sub(r"[^A-Za-z0-9_\-]+", "_", display_name).strip("_")[:20] or "tunnel"
        dest_name = f"st_{safe_slug}_{pid[-4:]}{ext_out}"
        dest = get_profiles_dir() / dest_name
        dest.write_text(content, encoding="utf-8")

        endpoint = self._parse_endpoint(kind, content)
        now = time.time()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO custom_profiles(id, name, kind, file_path, endpoint, notes, created_at, last_used_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (pid, display_name, kind, str(dest), endpoint, notes.strip(), now),
            )
        return self.get_profile(pid) or {}

    def import_profile_text(self, name: str, kind: str, content: str, notes: str = "") -> Dict[str, Any]:
        kind_clean = "wireguard" if kind.lower().startswith("w") else "openvpn"
        ext_out = ".conf" if kind_clean == "wireguard" else ".ovpn"
        pid = f"{kind_clean[:2]}_{uuid.uuid4().hex[:8]}"
        display_name = (name or pid).strip()[:50]
        safe_slug = re.sub(r"[^A-Za-z0-9_\-]+", "_", display_name).strip("_")[:20] or "tunnel"
        dest = get_profiles_dir() / f"st_{safe_slug}_{pid[-4:]}{ext_out}"
        dest.write_text(content.strip() + "\n", encoding="utf-8")
        endpoint = self._parse_endpoint(kind_clean, content)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO custom_profiles(id, name, kind, file_path, endpoint, notes, created_at, last_used_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (pid, display_name, kind_clean, str(dest), endpoint, notes.strip(), time.time()),
            )
        return self.get_profile(pid) or {}

    def get_profile(self, pid: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM custom_profiles WHERE id=?", (pid,)).fetchone()
            return dict(row) if row else None

    def list_profiles(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM custom_profiles ORDER BY last_used_at DESC, created_at DESC"
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["exists"] = os.path.isfile(d["file_path"])
            out.append(d)
        return out

    def touch_profile(self, pid: str) -> None:
        with self._connect() as conn:
            conn.execute("UPDATE custom_profiles SET last_used_at=? WHERE id=?", (time.time(), pid))

    def delete_profile(self, pid: str) -> bool:
        prof = self.get_profile(pid)
        if not prof:
            return False
        try:
            p = Path(prof["file_path"])
            if p.is_file():
                p.unlink()
        except Exception:
            pass
        with self._connect() as conn:
            conn.execute("DELETE FROM custom_profiles WHERE id=?", (pid,))
        return True

    # ------------------------------------------------------------------
    # 연결 이력
    # ------------------------------------------------------------------
    def add_connection_log(self, mode: str, target: str, country: str = "", ip: str = "") -> int:
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO connection_logs(mode, target, country, ip, started_at) VALUES (?, ?, ?, ?, ?)",
                (mode, target, country, ip, time.time()),
            )
            return int(cur.lastrowid)

    def finish_connection_log(self, log_id: int, bytes_rx: int, bytes_tx: int) -> None:
        if not log_id:
            return
        with self._connect() as conn:
            conn.execute(
                "UPDATE connection_logs SET ended_at=?, bytes_rx=?, bytes_tx=? WHERE id=?",
                (time.time(), int(bytes_rx), int(bytes_tx), int(log_id)),
            )

    def list_recent_logs(self, limit: int = 20) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM connection_logs ORDER BY id DESC LIMIT ?", (int(limit),)
            ).fetchall()
        return [dict(r) for r in rows]
