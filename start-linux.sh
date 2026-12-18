#!/usr/bin/env bash
# OSINT Investigator — τοπική εκκίνηση σε Linux.
# Δημιουργεί venv μία φορά, εγκαθιστά core requirements και τρέχει τοπικά.
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v python3 >/dev/null 2>&1; then
  echo "Δεν βρέθηκε python3. Εγκατάστησε Python 3.11+ (π.χ. sudo apt install python3 python3-venv) και ξαναδοκίμασε."
  exit 1
fi

if [ ! -x ".venv/bin/python" ]; then
  echo "Πρώτη εκκίνηση: δημιουργία περιβάλλοντος Python..."
  python3 -m venv .venv
fi

echo "Έλεγχος/εγκατάσταση βιβλιοθηκών (core, χωρίς Docker/Chromium)..."
.venv/bin/python -m pip install --quiet --upgrade pip
.venv/bin/python -m pip install --quiet -r requirements.txt

if ! .venv/bin/python -c "import playwright" >/dev/null 2>&1; then
  echo "Σημείωση: χωρίς Playwright οι καταγραφές web γίνονται χωρίς screenshot."
  echo "Για screenshots (χρησιμοποιείται ο εγκατεστημένος Chrome/Chromium αν υπάρχει):"
  echo "  .venv/bin/python -m pip install -r requirements-capture.txt"
fi

echo "Εκκίνηση OSINT Investigator τοπικά..."
exec .venv/bin/python run_local.py "$@"
