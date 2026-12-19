# PyInstaller spec — τοπικό εκτελέσιμο για υπολογιστή ερευνητή.
# Build:  pyinstaller osint-investigator.spec
# Παράγει dist/OSINT-Investigator(.exe) — ένα αρχείο, χωρίς εγκατάσταση Python.
# Σημείωση: το εκτελέσιμο ΔΕΝ είναι υπογεγραμμένο (code signing). Σε Windows
# το SmartScreen θα εμφανίσει προειδοποίηση μέχρι να υπάρξει πιστοποιητικό.
# Τα δεδομένα ΔΕΝ μπαίνουν στο εκτελέσιμο: μένουν στον φάκελο χρήστη
# (βλ. app/paths.py local_data_dir).
import sys
from pathlib import Path

ROOT = Path(SPECPATH)

datas = [
    (str(ROOT / "static"), "static"),
    (str(ROOT / "assets"), "assets"),
]

hiddenimports = [
    "uvicorn.logging",
    "uvicorn.loops.auto",
    "uvicorn.protocols.http.auto",
    "uvicorn.protocols.websockets.auto",
    "uvicorn.lifespan.on",
    "dns.asyncresolver",
    "dns.resolver",
    "cryptography.fernet",
]

a = Analysis(
    [str(ROOT / "run_local.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="OSINT-Investigator",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,  # κονσόλα με οδηγίες/διεύθυνση και Ctrl+C
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,  # χωρίς υπογραφή — βλ. README (SmartScreen)
    entitlements_file=None,
)
