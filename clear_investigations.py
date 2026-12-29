#!/usr/bin/env python3
"""Clear ALL investigations (fresh start), admin CLI equivalent of
Settings -> System -> «Καθαρισμός όλων των ερευνών» (v2.21.0).

Users, settings, API keys and 2FA are preserved. An encrypted backup
is created first unless --skip-backup is given explicitly. The backup
passphrase is read from a file or environment variable, never argv.

Examples (on the server, inside the app folder / container):
  python clear_investigations.py --dry-run
  OSINT_CLEAR_PASSPHRASE='...' python clear_investigations.py \
      --keep-cases --confirm ΚΑΘΑΡΙΣΜΟΣ
  python clear_investigations.py --delete-cases --skip-backup \
      --confirm ΚΑΘΑΡΙΣΜΟΣ
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

for _stream in (sys.stdout, sys.stderr, sys.stdin):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

sys.path.insert(0, str(Path(__file__).resolve().parent))

from app import backup as backup_mod, db, privacy  # noqa: E402


# Command-line cleanup of all investigations. Use --dry-run first.
def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true",
                        help="only print counts, delete nothing")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--keep-cases", action="store_true",
                       help="keep cases, emptied (default)")
    group.add_argument("--delete-cases", action="store_true",
                       help="delete cases too")
    parser.add_argument("--skip-backup", action="store_true",
                        help="explicitly skip the encrypted backup")
    parser.add_argument("--backup-passphrase-file", default="",
                        help="file containing the backup passphrase")
    parser.add_argument("--confirm", default="",
                        help="must be exactly ΚΑΘΑΡΙΣΜΟΣ")
    parser.add_argument("--actor", default="cli-admin")
    args = parser.parse_args()

    db.init_db()
    preview = privacy.clear_preview()
    print(json.dumps(preview, ensure_ascii=False, indent=2))
    if args.dry_run:
        print("Dry run: τίποτα δεν διαγράφηκε.")
        return 0
    confirm = args.confirm.strip()
    if not confirm and sys.stdin.isatty():
        confirm = input("Γράψε ΚΑΘΑΡΙΣΜΟΣ για επιβεβαίωση: ").strip()
    if confirm != "ΚΑΘΑΡΙΣΜΟΣ":
        print("Ακυρώθηκε: απαιτείται επιβεβαίωση ΚΑΘΑΡΙΣΜΟΣ.",
              file=sys.stderr)
        return 2
    if not args.skip_backup:
        passphrase = os.environ.get("OSINT_CLEAR_PASSPHRASE", "")
        if args.backup_passphrase_file:
            passphrase = Path(args.backup_passphrase_file).read_text(
                encoding="utf-8").strip()
        if len(passphrase) < 10:
            print("Απαιτείται φράση backup ≥10 χαρακτήρων "
                  "(OSINT_CLEAR_PASSPHRASE ή --backup-passphrase-file) "
                  "ή ρητό --skip-backup.", file=sys.stderr)
            return 2
        meta = backup_mod.create_backup(
            passphrase=passphrase, actor=args.actor, kind="pre-clear")
        print(f"Encrypted backup: {meta['filename']}")
    result = privacy.clear_all(args.actor,
                               keep_cases=not args.delete_cases)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
