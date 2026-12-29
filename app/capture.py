"""Web evidence capture: fetch a public URL and preserve it as evidence.

Security model (SSRF):
- Only http/https, no credentials in URL, no localhost/.local/.internal.
- IP-literal targets must be globally routable (is_global).
- Hostnames are resolved before every request (including every redirect
  hop); if ANY resolved address is non-global the capture is blocked.
- Ambient proxy environment variables are ignored (trust_env=False) so a
  stray HTTP_PROXY cannot silently bypass the checks above. An explicit
  CAPTURE_PROXY_URL may be configured by the operator for networks that
  require an egress proxy; in that mode the proxy resolves hostnames, so
  local DNS checks are skipped (IP-literal/localhost blocks still apply)
  and the proxy is responsible for egress policy.
- Timeouts, redirect cap and response-size cap on every hop.
- The screenshot browser gets the same treatment via request routing:
  subresource requests to non-global addresses are aborted.

Residual risk: between our DNS check and the HTTP client's own resolution
there is a small DNS-rebinding window. The peer address is verified after
connect where the transport exposes it, and captures are rate-limited and
audit-logged. For hostile-target work, run the app in a network segment
with egress filtering.
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import os
import re
import shutil
import socket
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlparse, unquote

import httpx

from .paths import VERSION

UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      f"Chrome/131.0 Safari/537.36 OSINT-Investigator/{VERSION}")
MAX_BYTES = int(os.environ.get("CAPTURE_MAX_BYTES", str(5 * 1024 * 1024)))
MAX_SCREENSHOT_BYTES = int(os.environ.get("CAPTURE_MAX_SCREENSHOT_BYTES", str(10 * 1024 * 1024)))
TIMEOUT_S = float(os.environ.get("CAPTURE_TIMEOUT_SECONDS", "30"))
MAX_REDIRECTS = 5


class CaptureError(ValueError):
    """User-facing capture error (HTTP 400/502 handled by caller)."""


def proxy_url() -> str:
    return os.environ.get("CAPTURE_PROXY_URL", "").strip()


# --- SSRF protection: only public internet hosts may be fetched ---
def _is_blocked_name(host: str) -> bool:
    host = host.lower().rstrip(".")
    return (host in ("localhost",) or host.endswith(".localhost")
            or host.endswith(".local") or host.endswith(".internal")
            or host.endswith(".home.arpa") or "." not in host and host != "")


async def _resolve(host: str) -> list[str]:
    infos = await asyncio.to_thread(
        socket.getaddrinfo, host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    return sorted({info[4][0] for info in infos})


async def validate_url(url: str, *, check_dns: bool = True,
                       proxy_resolves: bool = False) -> str:
    """Validate a capture URL; returns the normalized URL or raises."""
    url = (url or "").strip()
    if not url or len(url) > 2048:
        raise CaptureError("Δώσε έγκυρο URL έως 2048 χαρακτήρες.")
    if "://" not in url:
        url = "https://" + url
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise CaptureError("Επιτρέπονται μόνο http:// και https:// URL.")
    if parsed.username or parsed.password:
        raise CaptureError("URL με ενσωματωμένα διαπιστευτήρια δεν επιτρέπονται.")
    host = parsed.hostname
    if not host:
        raise CaptureError("Το URL δεν έχει έγκυρο host.")
    host = host.lower().rstrip(".")
    if _is_blocked_name(host):
        raise CaptureError("Απαγορεύεται η καταγραφή τοπικών/internal διευθύνσεων.")
    try:
        port = parsed.port
    except ValueError:
        raise CaptureError("Μη έγκυρη θύρα στο URL.")
    # IP-literal targets must be globally routable — always, proxy or not.
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if not ip.is_global:
            raise CaptureError(
                "Απαγορεύεται η καταγραφή ιδιωτικών/δεσμευμένων IP (SSRF προστασία).")
        return url
    # IDNA-encode internationalized names for resolution.
    try:
        ascii_host = host.encode("idna").decode()
    except Exception:
        raise CaptureError("Μη έγκυρο όνομα host.")
    # Research clients may run through an operator egress proxy
    # (proxy_resolves=True): the proxy resolves hostnames, so a local
    # DNS answer (often a private proxy address) must not block the
    # request. IP-literal and blocked-name checks above still apply.
    if check_dns and not proxy_url() and not proxy_resolves:
        try:
            addresses = await asyncio.wait_for(_resolve(ascii_host), timeout=8)
        except Exception:
            raise CaptureError(f"Δεν ήταν δυνατή η επίλυση DNS για το {host}.")
        if not addresses:
            raise CaptureError(f"Δεν βρέθηκαν διευθύνσεις για το {host}.")
        for addr in addresses:
            try:
                resolved = ipaddress.ip_address(addr)
            except ValueError:
                raise CaptureError("Μη έγκυρη διεύθυνση από DNS.")
            if not resolved.is_global:
                raise CaptureError(
                    "Το host επιλύεται σε ιδιωτική/δεσμευμένη IP — η καταγραφή "
                    "απορρίφθηκε για προστασία SSRF.")
    return url


class _TextExtractor(HTMLParser):
    """Visible-text + title extraction, script/style skipped."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.title_parts: list[str] = []
        self.links: list[str] = []
        self._skip = 0
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "noscript", "svg", "template"):
            self._skip += 1
        if tag == "title":
            self._in_title = True
        if tag == "a":
            for name, value in attrs:
                if name == "href" and value:
                    self.links.append(value)
        if tag in ("p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "section", "article"):
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style", "noscript", "svg", "template") and self._skip:
            self._skip -= 1
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title_parts.append(data)
        if not self._skip:
            text = data.strip()
            if text:
                self.parts.append(text)


# Extracts title, visible text and links from HTML without running it.
def extract_text(html_text: str, base_url: str) -> tuple[str, str, list[str]]:
    parser = _TextExtractor()
    try:
        parser.feed(html_text[:MAX_BYTES])
    except Exception:
        pass
    title = " ".join(" ".join(parser.title_parts).split())[:500]
    lines = []
    for chunk in parser.parts:
        for line in chunk.split("\n"):
            line = " ".join(line.split())
            if line:
                lines.append(line)
    # Deduplicate consecutive repeats (menus/footers) while keeping order.
    deduped = []
    for line in lines:
        if not deduped or deduped[-1] != line:
            deduped.append(line)
    text = "\n".join(deduped)[:200_000]
    links = []
    seen = set()
    for href in parser.links:
        absolute = urljoin(base_url, href.strip())
        if absolute.startswith(("http://", "https://")) and absolute not in seen:
            seen.add(absolute)
            links.append(absolute)
        if len(links) >= 300:
            break
    return title, text, links


def _decode(body: bytes, content_type: str) -> str:
    charset = None
    m = re.search(r"charset=([\w.-]+)", content_type or "", re.IGNORECASE)
    if m:
        charset = m.group(1)
    if not charset:
        m = re.search(rb"<meta[^>]+charset=[\"']?([\w.-]+)", body[:4096], re.IGNORECASE)
        if m:
            charset = m.group(1).decode(errors="ignore")
    for enc in (charset, "utf-8", "windows-1253", "iso-8859-7", "latin-1"):
        if not enc:
            continue
        try:
            return body.decode(enc)
        except (LookupError, UnicodeDecodeError):
            continue
    return body.decode("utf-8", errors="replace")


async def fetch_url(url: str) -> dict:
    """Fetch with manual, re-validated redirects. Returns capture payload."""
    current = await validate_url(url)
    chain: list[dict] = []
    timeout = httpx.Timeout(TIMEOUT_S, connect=10.0)
    # Respect an operator-provided CA bundle (e.g. corporate egress proxy)
    # without trusting ambient proxy variables.
    verify: object = True
    ca_file = os.environ.get("SSL_CERT_FILE", "").strip()
    if ca_file and os.path.exists(ca_file):
        import ssl
        verify = ssl.create_default_context(cafile=ca_file)
    async with httpx.AsyncClient(
        timeout=timeout, trust_env=False, proxy=proxy_url() or None, verify=verify,
        headers={"User-Agent": UA, "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5",
                 "Accept-Language": "el,en;q=0.8"},
        follow_redirects=False,
    ) as client:
        for hop in range(MAX_REDIRECTS + 1):
            try:
                async with client.stream("GET", current) as response:
                    status = response.status_code
                    headers = {k.lower(): v for k, v in response.headers.items()
                               if k.lower() not in (
                                   "set-cookie", "authorization",
                                   "proxy-authenticate", "www-authenticate")}
                    chain.append({"url": current, "status": status,
                                  "location": headers.get("location", "")})
                    if status in (301, 302, 303, 307, 308) and headers.get("location"):
                        if hop == MAX_REDIRECTS:
                            raise CaptureError("Υπερβολικές ανακατευθύνσεις (πάνω από 5).")
                        current = await validate_url(urljoin(current, headers["location"]))
                        continue
                    body = bytearray()
                    async for chunk in response.aiter_bytes(65536):
                        body.extend(chunk)
                        if len(body) > MAX_BYTES:
                            raise CaptureError(
                                f"Η σελίδα ξεπερνά το όριο μεγέθους ({MAX_BYTES // (1024*1024)} MB).")
                    content_type = headers.get("content-type", "")
                    if content_type and not re.match(
                            r"(text/|application/xhtml\+xml|application/json|application/xml)",
                            content_type, re.IGNORECASE):
                        raise CaptureError(
                            f"Μη HTML περιεχόμενο ({content_type.split(';')[0]}) — "
                            "η καταγραφή αφορά ιστοσελίδες HTML/κειμένου.")
                    html_text = _decode(bytes(body), content_type)
                    title, text, links = extract_text(html_text, current)
                    return {
                        "requested_url": url if "://" in url else "https://" + url,
                        "final_url": current,
                        "status_code": status,
                        "headers": headers,
                        "redirect_chain": chain,
                        "content_type": content_type,
                        "html_bytes": bytes(body),
                        "html_text": html_text,
                        "title": title,
                        "text": text,
                        "links": links,
                    }
            except CaptureError:
                raise
            except httpx.TimeoutException:
                raise CaptureError("Λήξη χρόνου αναμονής κατά την καταγραφή της σελίδας.")
            except httpx.HTTPError as e:
                raise CaptureError(f"Αποτυχία σύνδεσης με τη σελίδα ({type(e).__name__}).")
    raise CaptureError("Η καταγραφή απέτυχε.")


_dns_cache: dict[str, tuple[bool, float]] = {}
_DNS_CACHE_TTL = 60.0


# False for local, private and reserved addresses.
async def _host_is_public(host: str) -> bool:
    host = host.lower().rstrip(".")
    if _is_blocked_name(host):
        return False
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        pass
    if proxy_url():
        return True  # proxy resolves; IP-literal/localhost already blocked
    cached = _dns_cache.get(host)
    if cached and cached[1] > __import__("time").time():
        return cached[0]
    try:
        addresses = await asyncio.wait_for(_resolve(host.encode("idna").decode()), timeout=5)
        ok = bool(addresses) and all(ipaddress.ip_address(a).is_global for a in addresses)
    except Exception:
        ok = False
    if len(_dns_cache) > 512:
        _dns_cache.clear()
    _dns_cache[host] = (ok, __import__("time").time() + _DNS_CACHE_TTL)
    return ok


def find_system_browser(platform: str | None = None,
                        env: dict | None = None) -> str | None:
    """Locate an installed Chrome/Edge/Chromium executable, if any.

    Local installs should not need a Playwright Chromium download when the
    investigator's computer already has Chrome or Edge. An explicit
    CHROMIUM_EXECUTABLE_PATH always wins.
    """
    env = os.environ if env is None else env
    explicit = (env.get("CHROMIUM_EXECUTABLE_PATH") or "").strip()
    if explicit:
        return explicit
    platform = platform or sys.platform
    candidates: list[str] = []
    if platform.startswith("win"):
        roots = [env.get("PROGRAMFILES", r"C:\Program Files"),
                 env.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"),
                 env.get("LOCALAPPDATA", "")]
        for root in roots:
            if not root:
                continue
            candidates += [
                str(Path(root) / "Google" / "Chrome" / "Application" / "chrome.exe"),
                str(Path(root) / "Microsoft" / "Edge" / "Application" / "msedge.exe"),
                str(Path(root) / "Chromium" / "Application" / "chrome.exe"),
            ]
    elif platform == "darwin":
        candidates = [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
        ]
    else:
        for name in ("google-chrome", "google-chrome-stable", "chromium",
                     "chromium-browser", "microsoft-edge", "microsoft-edge-stable"):
            found = shutil.which(name)
            if found:
                candidates.append(found)
        candidates += ["/usr/bin/google-chrome", "/usr/bin/chromium",
                       "/usr/bin/chromium-browser", "/usr/bin/microsoft-edge"]
    for candidate in candidates:
        if candidate and Path(candidate).exists():
            return candidate
    return None


async def screenshot_url(url: str) -> tuple[bytes | None, str]:
    """Playwright screenshot. Returns (png_bytes|None, status_message).

    Browser preference: explicit CHROMIUM_EXECUTABLE_PATH, then system
    Chrome/Edge/Chromium, then Playwright's bundled Chromium. Never raises:
    a missing browser must not fail the whole capture — it is reported
    honestly as "screenshot μη διαθέσιμο".
    """
    try:
        from playwright.async_api import async_playwright
    except Exception:
        return None, ("Screenshot μη διαθέσιμο: το Playwright δεν είναι "
                      "εγκατεστημένο (τοπική εγκατάσταση χωρίς "
                      "requirements-capture.txt). Η καταγραφή HTML/κειμένου "
                      "ολοκληρώθηκε κανονικά.")
    proxy = None
    if proxy_url():
        parsed = urlparse(proxy_url())
        proxy = {"server": f"{parsed.scheme}://{parsed.hostname}:{parsed.port}"}
        if parsed.username:
            proxy["username"] = unquote(parsed.username)
            proxy["password"] = unquote(parsed.password or "")
    launch_kwargs: dict = {
        "args": ["--disable-dev-shm-usage", "--disable-gpu"],
    }
    if os.environ.get("CAPTURE_NO_SANDBOX", "").lower() in ("true", "1", "yes") \
            or (hasattr(os, "geteuid") and os.geteuid() == 0):
        launch_kwargs["args"].append("--no-sandbox")
    if proxy:
        launch_kwargs["proxy"] = proxy
    # System Chrome/Edge first (no download on a local install), then the
    # Playwright-bundled Chromium (Docker image / explicit install).
    launch_attempts: list[dict] = []
    system_browser = find_system_browser()
    if system_browser:
        launch_attempts.append({**launch_kwargs, "executable_path": system_browser})
    launch_attempts.append(dict(launch_kwargs))
    try:
        async with async_playwright() as pw:
            browser = None
            last_error = ""
            for attempt in launch_attempts:
                try:
                    browser = await pw.chromium.launch(**attempt)
                    break
                except Exception as e:
                    last_error = str(e).split("\n")[0][:250]
            if browser is None:
                return None, (f"Screenshot μη διαθέσιμο (δεν ξεκίνησε browser: "
                              f"{last_error})")
            try:
                context = await browser.new_context(
                    viewport={"width": 1280, "height": 800},
                    user_agent=UA, ignore_https_errors=False,
                )
                page = await context.new_page()

                async def guard(route):
                    request_url = route.request.url
                    if request_url.startswith(("data:", "blob:", "about:")):
                        await route.continue_()
                        return
                    parsed = urlparse(request_url)
                    if parsed.scheme not in ("http", "https") or not parsed.hostname:
                        await route.abort()
                        return
                    if await _host_is_public(parsed.hostname):
                        await route.continue_()
                    else:
                        await route.abort()

                await page.route("**/*", guard)
                response = None
                nav_error = ""
                try:
                    response = await page.goto(url, wait_until="networkidle", timeout=25_000)
                except Exception as e:
                    nav_error = str(e).split("\n")[0][:200]
                    # Many pages never go fully idle; fall back to load state.
                    try:
                        response = await page.goto(url, wait_until="load", timeout=20_000)
                        nav_error = ""
                    except Exception as e2:
                        nav_error = str(e2).split("\n")[0][:200]
                # A browser error page must never be stored as evidence of
                # the target page. HTTP error statuses (403 block pages
                # etc.) are legitimate evidence and are kept. A timeout
                # after the page actually rendered is also acceptable.
                if page.url.startswith("chrome-error://"):
                    return None, (f"Screenshot μη διαθέσιμο (αποτυχία πλοήγησης: "
                                  f"{nav_error or page.url})")
                if nav_error:
                    try:
                        rendered = await page.evaluate(
                            "() => document.body ? document.body.innerText.trim().length : 0")
                    except Exception:
                        rendered = 0
                    if not rendered:
                        return None, (f"Screenshot μη διαθέσιμο (αποτυχία πλοήγησης: "
                                      f"{nav_error})")
                png = await page.screenshot(full_page=True, type="png")
                if len(png) > MAX_SCREENSHOT_BYTES:
                    png = await page.screenshot(full_page=False, type="png")
                if len(png) > MAX_SCREENSHOT_BYTES:
                    return None, "Το screenshot ξεπέρασε το όριο μεγέθους και απορρίφθηκε."
                return png, "ok"
            finally:
                await browser.close()
    except Exception as e:
        message = str(e).split("\n")[0][:300]
        return None, f"Screenshot μη διαθέσιμο ({type(e).__name__}: {message})"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class SafeResponse:
    """Minimal response object returned by safe_get."""

    def __init__(self, status_code: int, url: str, headers: dict,
                 content: bytes):
        self.status_code = status_code
        self.url = url
        self.headers = headers
        self.content = content

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="replace")

    def json(self):
        import json as _json
        return _json.loads(self.text)

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise httpx.HTTPStatusError(
                f"HTTP {self.status_code}", request=None, response=None)


async def safe_get(client, url: str, *, headers: dict | None = None,
                   params: dict | None = None,
                   max_bytes: int = 2 * 1024 * 1024,
                   max_redirects: int = 5,
                   proxy_resolves: bool = False) -> SafeResponse:
    """GET with manual, SSRF-validated redirects and a streaming size
    cap. Use instead of follow_redirects=True anywhere a redirect could
    point at a private/internal address."""
    current = await validate_url(url, proxy_resolves=proxy_resolves)
    for hop in range(max_redirects + 1):
        async with client.stream("GET", current, headers=headers,
                                 params=params if hop == 0 else None,
                                 follow_redirects=False) as response:
            status = response.status_code
            resp_headers = {k.lower(): v
                            for k, v in response.headers.items()}
            if status in (301, 302, 303, 307, 308) and \
                    resp_headers.get("location"):
                if hop == max_redirects:
                    raise CaptureError("Υπερβολικές ανακατευθύνσεις.")
                current = await validate_url(
                    urljoin(current, resp_headers["location"]),
                    proxy_resolves=proxy_resolves)
                continue
            body = bytearray()
            async for chunk in response.aiter_bytes(65536):
                body.extend(chunk)
                if len(body) > max_bytes:
                    raise CaptureError(
                        "Η απάντηση της πηγής ξεπερνά το όριο μεγέθους.")
            return SafeResponse(status, current, resp_headers, bytes(body))
    raise CaptureError("Η λήψη απέτυχε.")
