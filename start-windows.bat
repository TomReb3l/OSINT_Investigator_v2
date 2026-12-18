@echo off
rem OSINT Investigator - τοπική εκκίνηση σε Windows
rem Δημιουργεί venv μία φορά, εγκαθιστά core requirements και τρέχει τοπικά.
chcp 65001 >nul
setlocal
cd /d "%~dp0"
title OSINT Investigator (τοπικά)

where py >nul 2>nul
if %errorlevel%==0 (
  set "PYTHON=py -3"
) else (
  where python >nul 2>nul
  if %errorlevel%==0 (
    set "PYTHON=python"
  ) else (
    echo Δεν βρέθηκε Python. Εγκατάστησε Python 3.11+ από https://www.python.org/downloads/
    echo και τσέκαρε το "Add python.exe to PATH", μετά ξανατρέξε αυτό το αρχείο.
    pause
    exit /b 1
  )
)

if not exist ".venv\Scripts\python.exe" (
  echo Πρώτη εκκίνηση: δημιουργία περιβάλλοντος Python...
  %PYTHON% -m venv .venv
  if errorlevel 1 (
    echo Αποτυχία δημιουργίας venv.
    pause
    exit /b 1
  )
)

echo Έλεγχος/εγκατάσταση βιβλιοθηκών (core, χωρίς Docker/Chromium)...
".venv\Scripts\python.exe" -m pip install --quiet --upgrade pip
".venv\Scripts\python.exe" -m pip install --quiet -r requirements.txt
if errorlevel 1 (
  echo Η εγκατάσταση απέτυχε. Έλεγξε τη σύνδεση στο διαδίκτυο και ξαναδοκίμασε.
  pause
  exit /b 1
)

rem Προαιρετικά screenshots: αν υπάρχει Playwright, θα χρησιμοποιηθεί ο
rem εγκατεστημένος Chrome/Edge. Δεν κατεβαίνει Chromium αυτόματα.
".venv\Scripts\python.exe" -c "import playwright" >nul 2>nul
if errorlevel 1 (
  echo Σημείωση: χωρίς Playwright οι καταγραφές web γίνονται χωρίς screenshot.
  echo Για screenshots: .venv\Scripts\python.exe -m pip install -r requirements-capture.txt
)

echo Εκκίνηση OSINT Investigator τοπικά...
".venv\Scripts\python.exe" run_local.py
echo.
echo Η εφαρμογή τερματίστηκε.
pause
endlocal
