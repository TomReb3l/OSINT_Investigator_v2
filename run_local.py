#!/usr/bin/env python3
"""Τοπική εκκίνηση του OSINT Investigator στον υπολογιστή του ερευνητή.

- Δένει ΜΟΝΟ στο 127.0.0.1 (δεν εκτίθεται στο δίκτυο).
- Βρίσκει ελεύθερη θύρα από την 3000 και ανοίγει τον browser.
- Τα δεδομένα μένουν σε φάκελο χρήστη εκτός φακέλου εγκατάστασης
  (Windows: %LOCALAPPDATA%\\OSINT Investigator,
   macOS: ~/Library/Application Support/OSINT Investigator,
   Linux: ~/.local/share/osint-investigator),
  εκτός αν οριστεί ρητά DATA_DIR.
- Προϋπόθεση για τις έρευνες είναι η σύνδεση στο διαδίκτυο· οι υποθέσεις,
  οι σημειώσεις, οι αναφορές και το αποθηκευμένο υλικό δουλεύουν και offline.
- Στην πρώτη εκκίνηση η εφαρμογή ζητά δημιουργία διαχειριστή (login) —
  σημαντικό σε κοινόχρηστο υπολογιστή υπηρεσίας.

Χρήση:  python run_local.py [--port 3000] [--no-browser] [--lang el|en]
Γλώσσα κονσόλας: --lang ή μεταβλητή OSINT_LANG (προεπιλογή el).
"""
from __future__ import annotations

import argparse
import os
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path

# Allow running as a plain script from any working directory, and as a
# PyInstaller-frozen executable (where app/ is bundled).
sys.path.insert(0, str(Path(__file__).resolve().parent))

from app.paths import VERSION, find_free_port, local_data_dir  # noqa: E402


def _force_utf8_stdio() -> None:
    """Greek console output must never crash startup on Windows.

    A legacy Windows codepage (e.g. cp1252 in Git Bash / CI runners)
    cannot encode Greek, so printing the banner raised
    UnicodeEncodeError and the .exe died before serving. Force UTF-8
    with replacement on stdout/stderr regardless of console codepage.
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


_force_utf8_stdio()


MESSAGES = {
    "el": {
        "desc": "OSINT Investigator — τοπική λειτουργία (127.0.0.1)",
        "port_help": "Πρώτη θύρα προς δοκιμή (προεπιλογή 3000)",
        "nobrowser_help": "Να μην ανοίξει αυτόματα ο browser",
        "lang_help": "Γλώσσα κονσόλας: el ή en (προεπιλογή el / OSINT_LANG)",
        "error": "Σφάλμα",
        "title": "τοπική λειτουργία",
        "address": "Διεύθυνση",
        "data_dir": "Φάκελος δεδομένων",
        "local_only": "Η εφαρμογή ακούει μόνο τοπικά (127.0.0.1), όχι στο δίκτυο.",
        "internet1": "Οι έρευνες απαιτούν σύνδεση στο διαδίκτυο· οι υποθέσεις και",
        "internet2": "το αποθηκευμένο υλικό είναι διαθέσιμα και χωρίς σύνδεση.",
        "stop": "Για τερματισμό: Ctrl+C σε αυτό το παράθυρο.",
        "shutdown": "Τερματισμός. Τα δεδομένα σου είναι στον φάκελο:",
    },
    "en": {
        "desc": "OSINT Investigator — local mode (127.0.0.1)",
        "port_help": "First port to try (default 3000)",
        "nobrowser_help": "Do not open the browser automatically",
        "lang_help": "Console language: el or en (default el / OSINT_LANG)",
        "error": "Error",
        "title": "local mode",
        "address": "Address",
        "data_dir": "Data folder",
        "local_only": "The app listens locally only (127.0.0.1), not on the network.",
        "internet1": "Investigations require an internet connection; cases and",
        "internet2": "stored evidence remain available offline.",
        "stop": "To stop: Ctrl+C in this window.",
        "shutdown": "Shutting down. Your data is in the folder:",
    },
}


def _console_lang(argv: list[str] | None) -> str:
    """--lang wins, then OSINT_LANG, then Greek (existing behaviour)."""
    argv = list(sys.argv[1:] if argv is None else argv)
    for i, arg in enumerate(argv):
        if arg == "--lang" and i + 1 < len(argv):
            return argv[i + 1] if argv[i + 1] in MESSAGES else "el"
        if arg.startswith("--lang="):
            value = arg.split("=", 1)[1]
            return value if value in MESSAGES else "el"
    env = os.environ.get("OSINT_LANG", "").strip().lower()
    return env if env in MESSAGES else "el"


def _open_when_ready(url: str, timeout: float = 30.0) -> bool:
    """Open the browser only after /api/health answers (BUILD-005).

    Bounded readiness poll instead of a fixed sleep: fast machines open
    immediately, slow first starts (antivirus scan, cold disk) no longer
    show a connection-refused tab. Returns False on timeout without
    opening anything; the console banner still shows the address.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url + "/api/health",
                                        timeout=2) as resp:
                if resp.status == 200:
                    webbrowser.open(url)
                    return True
        except OSError:
            pass
        time.sleep(0.25)
    return False


# Local (non-Docker) start-up: picks the data folder and opens the browser.
def main(argv: list[str] | None = None) -> int:
    lang = _console_lang(argv)
    m = MESSAGES[lang]
    parser = argparse.ArgumentParser(description=m["desc"])
    parser.add_argument("--port", type=int, default=3000, help=m["port_help"])
    parser.add_argument("--no-browser", action="store_true",
                        help=m["nobrowser_help"])
    parser.add_argument("--lang", choices=("el", "en"), default=lang,
                        help=m["lang_help"])
    args = parser.parse_args(argv)

    data_dir = local_data_dir()
    data_dir.mkdir(parents=True, exist_ok=True)
    # The app reads DATA_DIR; set it before importing app.main so the local
    # per-user folder is used even though the code may live elsewhere.
    os.environ["DATA_DIR"] = str(data_dir)
    os.environ.setdefault("AUTH_ENABLED", "true")

    try:
        port = find_free_port(args.port, host="127.0.0.1")
    except OSError as e:
        print(f"{m['error']}: {e}")
        return 1
    url = f"http://127.0.0.1:{port}"

    print("=" * 64)
    print(f"  OSINT Investigator v{VERSION} — {m['title']}")
    print("=" * 64)
    print(f"  {m['address']}:      {url}")
    print(f"  {m['data_dir']}: {data_dir}")
    print(f"  {m['local_only']}")
    print(f"  {m['internet1']}")
    print(f"  {m['internet2']}")
    print(f"  {m['stop']}")
    print("=" * 64)

    if not args.no_browser:
        threading.Thread(target=_open_when_ready, args=(url,),
                         daemon=True).start()

    import uvicorn

    from app.main import app

    try:
        uvicorn.run(app, host="127.0.0.1", port=port, log_level="info")
    except KeyboardInterrupt:
        print(f"\n{m['shutdown']}")
        print(f"  {data_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
