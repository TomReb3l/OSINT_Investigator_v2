"""Filesystem locations for local-first (per-investigator) operation.

- ``resource_base()``: where bundled read-only resources (``static/``,
  ``assets/``) live. Works from a source checkout, inside Docker and when
  frozen with PyInstaller (``sys._MEIPASS``).
- ``local_data_dir()``: per-user data directory outside the install dir, so
  case data survives upgrades/reinstalls and backup is a folder copy.
- ``find_free_port()``: first free localhost port at/after a start port.
"""
from __future__ import annotations

import os
import socket
import sys
from pathlib import Path
from urllib.parse import urlparse

VERSION = "2.31.19"
APP_NAME = "OSINT Investigator"


def resource_base() -> Path:
    """Root containing static/ and assets/ (source, Docker or frozen)."""
    meipass = getattr(sys, "_MEIPASS", None)
    if getattr(sys, "frozen", False) and meipass:
        return Path(meipass)
    return Path(__file__).resolve().parent.parent


def local_data_dir(platform: str | None = None, env: dict | None = None,
                   home: Path | None = None) -> Path:
    """Per-user data dir. An explicit DATA_DIR env var always wins.

    Windows: %LOCALAPPDATA%\\OSINT Investigator
    macOS:   ~/Library/Application Support/OSINT Investigator
    Linux:   $XDG_DATA_HOME/osint-investigator or ~/.local/share/osint-investigator
    """
    env = os.environ if env is None else env
    explicit = (env.get("DATA_DIR") or "").strip()
    if explicit:
        return Path(explicit).expanduser()
    platform = platform or sys.platform
    home = Path.home() if home is None else home
    if platform.startswith("win"):
        base = (env.get("LOCALAPPDATA") or "").strip()
        root = Path(base) if base else home / "AppData" / "Local"
        return root / APP_NAME
    if platform == "darwin":
        return home / "Library" / "Application Support" / APP_NAME
    xdg = (env.get("XDG_DATA_HOME") or "").strip()
    root = Path(xdg) if xdg else home / ".local" / "share"
    return root / "osint-investigator"


def proxy_from_env(env: dict | None = None) -> str | None:
    """Egress proxy for research-source requests, if configured.

    Service networks often require a proxy, so honour the standard
    HTTPS_PROXY/HTTP_PROXY variables — but parse them ourselves and ignore
    NO_PROXY, whose values (e.g. ``[::1]``) can crash httpx client
    construction. Capture traffic is separate: it only uses the explicit
    CAPTURE_PROXY_URL (SSRF policy, see capture.py).
    """
    env = os.environ if env is None else env
    for key in ("OSINT_PROXY_URL", "HTTPS_PROXY", "https_proxy",
                "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        value = (env.get(key) or "").strip()
        if not value:
            continue
        try:
            parsed = urlparse(value if "://" in value else f"http://{value}")
            _ = parsed.port  # raises on malformed port
        except ValueError:
            continue
        if parsed.hostname:
            return value if "://" in value else f"http://{value}"
    return None


def http_client_kwargs(env: dict | None = None) -> dict:
    """httpx kwargs: explicit proxy + optional operator CA bundle.

    trust_env=False keeps ambient variables from silently rerouting or
    breaking requests; proxy/CA are applied explicitly instead.
    """
    env = os.environ if env is None else env
    kwargs: dict = {"trust_env": False}
    proxy = proxy_from_env(env)
    if proxy:
        kwargs["proxy"] = proxy
    ca_file = (env.get("SSL_CERT_FILE") or "").strip()
    if ca_file and Path(ca_file).exists():
        import ssl
        kwargs["verify"] = ssl.create_default_context(cafile=ca_file)
    return kwargs


def find_free_port(start: int = 3000, host: str = "127.0.0.1",
                   attempts: int = 100) -> int:
    """First bindable TCP port at/after ``start`` on ``host``."""
    for port in range(start, start + attempts):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            try:
                sock.bind((host, port))
            except OSError:
                continue
            return port
    raise OSError(f"Δεν βρέθηκε ελεύθερη θύρα από {start} έως {start + attempts - 1}.")
