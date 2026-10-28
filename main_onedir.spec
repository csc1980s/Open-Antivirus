# -*- mode: python ; coding: utf-8 -*-
# SecurE Antivirus - One-Directory Distribution Specification (--onedir)
# Prevents %TEMP%\_MEIxxxxxx extraction heuristics by placing binaries in an application folder.

import sys
import os
from pathlib import Path

pywin32_dlls = []
if sys.platform == 'win32':
    try:
        import win32api
        win32_path = Path(win32api.__file__).parent
        for dll_name in ['pythoncom310.dll', 'pywintypes310.dll']:
            dll_path = win32_path / dll_name
            if dll_path.exists():
                pywin32_dlls.append((str(dll_path), '.'))
    except:
        pass

a = Analysis(
    ['main.py'],
    pathex=[],
    binaries=pywin32_dlls,
    datas=[('rules', 'rules'), ('allowlists', 'allowlists')],
    hiddenimports=[
        'win32crypt', 'win32api', 'win32con', 'win32file', 'pywintypes',
        'psutil', 'bloom_filter', 'authenticode', 'imphash_intelligence', 'hash_allowlist'
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='SecurE_Antivirus',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='SecurE_Antivirus',
)
