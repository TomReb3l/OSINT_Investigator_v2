#!/usr/bin/env bash
# OSINT Investigator — τοπική εκκίνηση σε macOS (διπλό κλικ).
# Δημιουργεί venv μία φορά, εγκαθιστά core requirements και τρέχει τοπικά.
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v python3 >/dev/null 2>&1; then
  echo "Δεν βρέθηκε python3. Εγκατάστησε Python 3.11+ από https://www.python.org/downloads/ και ξαναδοκίμασε."
  read -r -p "Πάτα Enter για κλείσιμο..."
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
  echo "Για screenshots (χρησιμοποιείται ο εγκατεστημένος Chrome/Edge αν υπάρχει):"
  echo "  .venv/bin/python -m pip install -r requirements-capture.txt"
fi

echo "Εκκίνηση OSINT Investigator τοπικά... (Ctrl+C για τερματισμό)"
exec .venv/bin/python run_local.py "$@"
