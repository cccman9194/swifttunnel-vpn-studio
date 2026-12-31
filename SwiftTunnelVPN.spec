# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for SwiftTunnel VPN Studio — Windows x64 Standalone Distribution."""

from pathlib import Path

block_cipher = None
ROOT = Path(SPECPATH).resolve()

datas = [
    (str(ROOT / "assets" / "swifttunnel.ico"), "assets"),
    (str(ROOT / "assets" / "swifttunnel.png"), "assets"),
    (str(ROOT / "ui" / "index.html"), "ui"),
]

hiddenimports = [
    "PyQt6.QtWebEngineWidgets",
    "PyQt6.QtWebEngineCore",
    "PyQt6.QtWebChannel",
    "PyQt6.QtPrintSupport",
    "psutil",
    "requests",
    "sqlite3",
    "core",
    "core.paths",
    "core.profile_store",
    "core.vpngate_provider",
    "core.network_guard",
    "core.tunnel_manager",
    "core.selfhost_generator",
]

excludes = [
    "torch", "torchvision", "torchaudio", "tensorflow", "keras",
    "scipy", "numpy", "pandas", "matplotlib", "cv2", "sklearn",
    "transformers", "chromadb", "lancedb", "onnxruntime",
    "PySide6", "tkinter", "customtkinter", "wx", "pygame",
    "IPython", "jupyter", "notebook", "pytest", "ruff",
]

a = Analysis(
    [str(ROOT / "swift_vpn_studio.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="SwiftTunnelVPN",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(ROOT / "assets" / "swifttunnel.ico"),
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="SwiftTunnelVPN",
)
