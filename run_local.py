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

Χρήση:  python run_local.py [--port 3000] [--no-browser]
"""
from __future__ import annotations

import argparse
import os
import sys
import threading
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="OSINT Investigator — τοπική λειτουργία (127.0.0.1)")
    parser.add_argument("--port", type=int, default=3000,
                        help="Πρώτη θύρα προς δοκιμή (προεπιλογή 3000)")
    parser.add_argument("--no-browser", action="store_true",
                        help="Να μην ανοίξει αυτόματα ο browser")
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
        print(f"Σφάλμα: {e}")
        return 1
    url = f"http://127.0.0.1:{port}"

    print("=" * 64)
    print(f"  OSINT Investigator v{VERSION} — τοπική λειτουργία")
    print("=" * 64)
    print(f"  Διεύθυνση:      {url}")
    print(f"  Φάκελος δεδομένων: {data_dir}")
    print("  Η εφαρμογή ακούει μόνο τοπικά (127.0.0.1), όχι στο δίκτυο.")
    print("  Οι έρευνες απαιτούν σύνδεση στο διαδίκτυο· οι υποθέσεις και")
    print("  το αποθηκευμένο υλικό είναι διαθέσιμα και χωρίς σύνδεση.")
    print("  Για τερματισμό: Ctrl+C σε αυτό το παράθυρο.")
    print("=" * 64)

    if not args.no_browser:
        threading.Timer(1.2, webbrowser.open, args=(url,)).start()

    import uvicorn

    from app.main import app

    try:
        uvicorn.run(app, host="127.0.0.1", port=port, log_level="info")
    except KeyboardInterrupt:
        print("\nΤερματισμός. Τα δεδομένα σου είναι στον φάκελο:")
        print(f"  {data_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
