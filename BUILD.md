# Building OSINT Investigator (Windows / macOS / Linux)

One unified build for all three operating systems. PyInstaller cannot
cross-compile, so each binary is built on its own OS — either locally with
`build.py` or in CI with the GitHub Actions workflow, which builds all three.

## Local build (same command everywhere)

Requirements: Python 3.11+.

```bash
python build.py
```

This installs dependencies (`requirements-capture.txt` + PyInstaller), runs
the unit tests, builds with `osint-investigator.spec` and packages:

| Build host | Output in `dist/` |
|---|---|
| Windows | `OSINT-Investigator-v<version>-windows.zip` (`.exe`) |
| macOS | `OSINT-Investigator-v<version>-macos.zip` (`.app` + binary) |
| Linux | `OSINT-Investigator-v<version>-linux.tar.gz` (binary) |

plus `dist/SHA256SUMS` with the archive's SHA-256. Options:
`python build.py --no-deps` (skip pip install), `--skip-tests`.

Smoke-test the result before distributing:

```bash
# Windows:  dist\OSINT-Investigator.exe --port 3210 --no-browser
# macOS/Linux:  ./dist/OSINT-Investigator --port 3210 --no-browser
curl http://127.0.0.1:3210/api/health
# expect: {"ok":true,"version":"2.31.10","auth_enabled":true}
```

## CI build (GitHub Actions)

`.github/workflows/build-local.yml`:

- **Manual:** repository → Actions → *Build local executables* → Run workflow.
  Produces three artifacts (Windows zip, macOS zip, Linux tar.gz), each
  smoke-tested against `/api/health` on its runner.
- **Release:** push a tag `v*` (e.g. `v2.26.0`). The same three builds run,
  then a release job publishes a GitHub Release with the three archives and
  a combined `SHA256SUMS`.

The matrix is `windows-latest` / `macos-latest` / `ubuntu-latest` with
Python 3.12 and pip caching. Note the macOS runner architecture (currently
Apple Silicon on `macos-latest`); an Intel build would need a `macos-13`
runner added to the matrix.

## Unsigned binaries — SmartScreen / Gatekeeper

The executables are **not code-signed** yet:

- **Windows:** SmartScreen shows "Windows protected your PC" →
  *More info* → *Run anyway*.
- **macOS:** Gatekeeper blocks the first launch → right-click the app →
  *Open*, or System Settings → Privacy & Security → *Open Anyway*.
  If the app was downloaded via a browser, the quarantine flag can also be
  removed with `xattr -dr com.apple.quarantine OSINT-Investigator.app`.
- **Linux:** `chmod +x OSINT-Investigator` if the executable bit was lost.

Always verify downloads against `SHA256SUMS`
(`sha256sum -c SHA256SUMS` / `shasum -a 256 -c SHA256SUMS` /
`Get-FileHash` on Windows). Code signing (Windows Authenticode certificate,
Apple Developer ID + notarisation) is the recommended next step before wide
distribution.

## What is inside the executable

- `run_local.py` entry point; binds `127.0.0.1` only, first free port from
  3000, opens the browser unless `--no-browser`.
- Bundled data: `static/` (UI, PWA icons) and `assets/` (DejaVu fonts for
  Greek PDF reports). Case data is **not** in the executable; it lives in the
  per-user data directory (see README) and survives upgrades.
- Playwright package is included without a Chromium download: web-evidence
  screenshots use an installed Chrome/Edge when present, otherwise run
  `playwright install chromium` once. Without it, captures honestly report
  "screenshot unavailable" and everything else works.

## Docker (server) build

```bash
docker compose up -d --build
```

The Dockerfile pins `python:3.12-slim-bookworm` (required for Playwright
system dependencies). See DEPLOY.md for reverse proxy/HTTPS.
