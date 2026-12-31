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
sys.path.insert(0, str(ROOT))
from app.paths import VERSION  # noqa: E402  (shown in macOS «Get Info»)

datas = [
    (str(ROOT / "static"), "static"),
    (str(ROOT / "assets"), "assets"),
    # The extended username catalogue and the notice for its source.
    (str(ROOT / "app" / "platforms.json"), "app"),
    (str(ROOT / "app" / "disposable_domains.txt"), "app"),
    (str(ROOT / "THIRD_PARTY_NOTICES.md"), "."),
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
    "PIL.Image",
    "reportlab.pdfbase.ttfonts",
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

# macOS: also produce a .app bundle (unsigned — Gatekeeper warning on first
# launch; see BUILD.md). On Windows/Linux this block is skipped.
if sys.platform == "darwin":
    app = BUNDLE(
        exe,
        name="OSINT-Investigator.app",
        icon=None,
        bundle_identifier="org.osint-investigator.app",
        info_plist={
            "CFBundleName": "OSINT Investigator",
            "CFBundleDisplayName": "OSINT Investigator",
            "CFBundleShortVersionString": VERSION,
            "CFBundleVersion": VERSION,
            "NSHighResolutionCapable": True,
        },
    )
