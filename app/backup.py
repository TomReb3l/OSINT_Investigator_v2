"""Sprint 14 (v2.14.0): encrypted backup / restore + integrity check.

Backup format (.osintbak):
    magic b"OSINTBAK1\\n" + JSON header line + payload
    header: {version, created_at, encrypted, kdf, salt, manifest:[...]}
    payload: zip bytes, optionally encrypted with a user passphrase
             (PBKDF2-HMAC-SHA256, 600k iterations -> Fernet when
             ``cryptography`` is present, else stdlib encrypt-then-MAC).

The zip contains the SQLite database (consistent snapshot via the
SQLite backup API), evidence/, uploads/ and — only inside the
encrypted payload — .settings_secret, so API keys / TOTP secrets stay
decryptable after restore. An unencrypted backup never contains
.settings_secret and says so in its manifest/header.

Restore verifies the manifest SHA-256 of every file before touching
anything, takes an automatic pre-restore backup first, and refuses
path-traversal entries. Scheduled backups are local files under
DATA_DIR/backups with retention pruning.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import os
import secrets
import shutil
import sqlite3
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import db, modules
from .paths import VERSION

MAGIC = b"OSINTBAK1\n"
PBKDF2_ITERATIONS = 600_000
MAX_BACKUP_BYTES = 2 * 1024 * 1024 * 1024

DEFAULT_SETTINGS = {
    "enabled": False,
    "interval_hours": 24,
    "keep": 7,
    # Scheduled backups need a passphrase stored encrypted with the
    # settings secret; empty = scheduled backups are unencrypted and
    # therefore exclude .settings_secret (documented in the UI).
    "passphrase_set": False,
}


def backups_dir() -> Path:
    d = db.data_dir() / "backups"
    d.mkdir(parents=True, exist_ok=True)
    return d


def get_settings() -> dict:
    raw = modules.get_setting("backup_settings", {}) or {}
    out = dict(DEFAULT_SETTINGS)
    if isinstance(raw, dict):
        out["enabled"] = bool(raw.get("enabled", False))
        try:
            out["interval_hours"] = max(
                1, min(720, int(raw.get("interval_hours", 24))))
        except Exception:
            pass
        try:
            out["keep"] = max(1, min(100, int(raw.get("keep", 7))))
        except Exception:
            pass
    out["passphrase_set"] = bool(
        modules.get_setting("backup_passphrase_enc", ""))
    out["last_scheduled_at"] = modules.get_setting(
        "backup_last_scheduled_at", "") or ""
    return out


def set_settings(values: dict, actor: str) -> dict:
    settings = get_settings()
    settings["enabled"] = bool(values.get("enabled", settings["enabled"]))
    if "interval_hours" in values:
        settings["interval_hours"] = max(
            1, min(720, int(values["interval_hours"])))
    if "keep" in values:
        settings["keep"] = max(1, min(100, int(values["keep"])))
    passphrase = values.get("passphrase")
    if passphrase is not None:
        if passphrase:
            if len(passphrase) < 10:
                raise ValueError(
                    "Η φράση κρυπτογράφησης backup θέλει ≥10 χαρακτήρες.")
            modules.set_setting("backup_passphrase_enc",
                                modules.encrypt_secret(passphrase), actor)
        else:
            modules.set_setting("backup_passphrase_enc", "", actor)
    modules.set_setting("backup_settings", {
        "enabled": settings["enabled"],
        "interval_hours": settings["interval_hours"],
        "keep": settings["keep"]}, actor)
    db.audit(actor, "backup_settings_set",
             details=(f"enabled={settings['enabled']} "
                      f"interval_h={settings['interval_hours']} "
                      f"keep={settings['keep']}"))
    return get_settings()


def _scheduled_passphrase() -> str:
    enc = modules.get_setting("backup_passphrase_enc", "") or ""
    return modules.decrypt_secret(enc) or "" if enc else ""


# ------------------------------------------------------------ crypto helpers
def _derive_key(passphrase: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"),
                               salt, PBKDF2_ITERATIONS, dklen=32)


# Backups are encrypted with a key derived from the passphrase (PBKDF2).
def _encrypt_payload(data: bytes, passphrase: str) -> tuple[bytes, dict]:
    salt = secrets.token_bytes(16)
    key = _derive_key(passphrase, salt)
    try:
        from cryptography.fernet import Fernet
        token = Fernet(base64.urlsafe_b64encode(key)).encrypt(data)
        return token, {"kdf": "pbkdf2-sha256", "iterations":
                       PBKDF2_ITERATIONS, "salt": base64.b64encode(
                           salt).decode(), "cipher": "fernet-aes128cbc-hmac"}
    except Exception:
        enc_key = hmac.new(key, b"osint-bak-enc", hashlib.sha256).digest()
        mac_key = hmac.new(key, b"osint-bak-mac", hashlib.sha256).digest()
        nonce = secrets.token_bytes(16)
        stream = b""
        counter = 0
        while len(stream) < len(data):
            stream += hmac.new(enc_key, nonce + counter.to_bytes(4, "big"),
                               hashlib.sha256).digest()
            counter += 1
        cipher = bytes(a ^ b for a, b in zip(data, stream))
        tag = hmac.new(mac_key, nonce + cipher, hashlib.sha256).digest()
        return nonce + tag + cipher, {
            "kdf": "pbkdf2-sha256", "iterations": PBKDF2_ITERATIONS,
            "salt": base64.b64encode(salt).decode(),
            "cipher": "stdlib-hmac-stream"}


def _decrypt_payload(data: bytes, passphrase: str, header: dict) -> bytes:
    if not passphrase:
        raise ValueError("Απαιτείται φράση κρυπτογράφησης για αυτό το backup.")
    salt = base64.b64decode(header.get("salt", ""))
    key = _derive_key(passphrase, salt)
    if header.get("cipher", "").startswith("fernet"):
        try:
            from cryptography.fernet import Fernet, InvalidToken
        except Exception:
            raise ValueError("Λείπει η βιβλιοθήκη cryptography για "
                             "αποκρυπτογράφηση αυτού του backup.")
        try:
            return Fernet(base64.urlsafe_b64encode(key)).decrypt(data)
        except InvalidToken:
            raise ValueError("Λάθος φράση κρυπτογράφησης ή κατεστραμμένο backup.")
    nonce, tag, cipher = data[:16], data[16:48], data[48:]
    mac_key = hmac.new(key, b"osint-bak-mac", hashlib.sha256).digest()
    expected = hmac.new(mac_key, nonce + cipher, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("Λάθος φράση κρυπτογράφησης ή κατεστραμμένο backup.")
    enc_key = hmac.new(key, b"osint-bak-enc", hashlib.sha256).digest()
    stream = b""
    counter = 0
    while len(stream) < len(cipher):
        stream += hmac.new(enc_key, nonce + counter.to_bytes(4, "big"),
                           hashlib.sha256).digest()
        counter += 1
    return bytes(a ^ b for a, b in zip(cipher, stream))


# ------------------------------------------------------------------- create
def _collect_files(include_secret: bool) -> list[tuple[str, Path]]:
    base = db.data_dir()
    files: list[tuple[str, Path]] = []
    for sub in ("evidence", "uploads"):
        root = base / sub
        if root.exists():
            for path in sorted(root.rglob("*")):
                if path.is_file() and not path.is_symlink():
                    files.append((f"{sub}/{path.relative_to(root).as_posix()}",
                                  path))
    if include_secret:
        secret = base / ".settings_secret"
        if secret.exists():
            files.append((".settings_secret", secret))
    return files


def build_backup_bytes(passphrase: str = "",
                       actor: str = "system") -> tuple[bytes, dict]:
    """Return (file_bytes, header). DB snapshot is consistent (SQLite
    backup API) even while the app is running."""
    encrypted = bool(passphrase)
    if encrypted and len(passphrase) < 10:
        raise ValueError("Η φράση κρυπτογράφησης backup θέλει ≥10 χαρακτήρες.")
    manifest = []
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        # Consistent DB snapshot to a temp file, then into the zip.
        tmp = backups_dir() / f".snapshot-{secrets.token_hex(6)}.db"
        try:
            src = sqlite3.connect(db.db_path())
            dst = sqlite3.connect(tmp)
            try:
                with dst:
                    src.backup(dst)
            finally:
                dst.close()
                src.close()
            data = tmp.read_bytes()
        finally:
            tmp.unlink(missing_ok=True)
        zf.writestr("osint.db", data)
        manifest.append({"path": "osint.db", "size": len(data),
                         "sha256": hashlib.sha256(data).hexdigest()})
        for arcname, path in _collect_files(include_secret=encrypted):
            data = path.read_bytes()
            zf.writestr(arcname, data)
            manifest.append({"path": arcname, "size": len(data),
                             "sha256": hashlib.sha256(data).hexdigest()})
    payload = buf.getvalue()
    header = {
        "format": "osintbak", "format_version": 1,
        "app_version": VERSION, "created_at": db.utcnow(),
        "created_by": actor, "encrypted": encrypted,
        "includes_settings_secret": encrypted,
        "manifest": manifest,
        "warning": "" if encrypted else
        "Unencrypted backup: .settings_secret is NOT included; stored "
        "API keys/TOTP secrets will not decrypt after restore without it.",
    }
    if encrypted:
        payload, crypto = _encrypt_payload(payload, passphrase)
        header.update(crypto)
    file_bytes = MAGIC + json.dumps(header).encode() + b"\n" + payload
    return file_bytes, header


def create_backup(passphrase: str = "", actor: str = "system",
                  kind: str = "manual") -> dict:
    file_bytes, header = build_backup_bytes(passphrase, actor)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    filename = f"osint-backup-{kind}-{stamp}-{secrets.token_hex(3)}.osintbak"
    path = backups_dir() / filename
    path.write_bytes(file_bytes)
    try:
        os.chmod(path, 0o600)
    except Exception:
        pass
    meta = {"filename": filename, "kind": kind,
            "created_at": header["created_at"], "created_by": actor,
            "encrypted": header["encrypted"],
            "includes_settings_secret": header["includes_settings_secret"],
            "size": len(file_bytes),
            "sha256": hashlib.sha256(file_bytes).hexdigest(),
            "files": len(header["manifest"])}
    (backups_dir() / f"{filename}.json").write_text(
        json.dumps(meta), encoding="utf-8")
    db.audit(actor, "backup_created",
             details=(f"kind={kind} encrypted={header['encrypted']} "
                      f"files={len(header['manifest'])} "
                      f"size={len(file_bytes)}"))
    return meta


def list_backups() -> list[dict]:
    out = []
    for path in sorted(backups_dir().glob("*.osintbak"),
                       key=lambda p: p.stat().st_mtime, reverse=True):
        meta_path = backups_dir() / f"{path.name}.json"
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except Exception:
            meta = {"filename": path.name, "kind": "unknown",
                    "created_at": "", "size": path.stat().st_size,
                    "encrypted": None}
        meta["size"] = path.stat().st_size
        out.append(meta)
    return out


# Accepts a bare file name only, which prevents path traversal.
def _backup_path(filename: str) -> Path:
    name = Path(filename or "").name
    if not name.endswith(".osintbak") or name != filename:
        raise ValueError("Μη έγκυρο όνομα backup.")
    path = backups_dir() / name
    if not path.exists():
        raise LookupError("Το backup δεν βρέθηκε.")
    return path


def delete_backup(filename: str, actor: str) -> dict:
    path = _backup_path(filename)
    path.unlink()
    (backups_dir() / f"{path.name}.json").unlink(missing_ok=True)
    db.audit(actor, "backup_deleted", details=f"file={path.name}")
    return {"ok": True}


def prune_backups(keep: int) -> int:
    backups = list_backups()
    removed = 0
    for meta in backups[keep:]:
        try:
            path = _backup_path(meta["filename"])
            path.unlink()
            (backups_dir() / f"{path.name}.json").unlink(missing_ok=True)
            removed += 1
        except Exception:
            pass
    return removed


def maybe_scheduled_backup() -> dict | None:
    """Called by the scheduler loop; honours settings + interval."""
    settings = get_settings()
    if not settings["enabled"]:
        return None
    last = settings.get("last_scheduled_at") or ""
    if last:
        try:
            last_dt = datetime.strptime(
                last, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            if datetime.now(timezone.utc) < last_dt + timedelta(
                    hours=settings["interval_hours"]):
                return None
        except Exception:
            pass
    meta = create_backup(passphrase=_scheduled_passphrase(),
                         actor="system", kind="scheduled")
    modules.set_setting("backup_last_scheduled_at", db.utcnow(), "system")
    prune_backups(settings["keep"])
    return meta


# ------------------------------------------------------------------ restore
def parse_backup(file_bytes: bytes, passphrase: str = "") -> tuple[dict, bytes]:
    """Verify container + decrypt; return (header, zip_bytes)."""
    if len(file_bytes) > MAX_BACKUP_BYTES:
        raise ValueError("Το backup ξεπερνά το όριο μεγέθους.")
    if not file_bytes.startswith(MAGIC):
        raise ValueError("Δεν είναι έγκυρο αρχείο backup (.osintbak).")
    rest = file_bytes[len(MAGIC):]
    header_line, _, payload = rest.partition(b"\n")
    try:
        header = json.loads(header_line.decode("utf-8"))
    except Exception:
        raise ValueError("Κατεστραμμένη κεφαλίδα backup.")
    if header.get("encrypted"):
        payload = _decrypt_payload(payload, passphrase, header)
    return header, payload


def verify_zip(header: dict, zip_bytes: bytes) -> dict:
    """Check every manifest entry exists with matching SHA-256, and
    reject unsafe paths / unexpected entries."""
    manifest = {m["path"]: m for m in header.get("manifest", [])}
    if "osint.db" not in manifest:
        raise ValueError("Το backup δεν περιέχει βάση δεδομένων.")
    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes))
    except zipfile.BadZipFile:
        raise ValueError("Κατεστραμμένο αρχείο backup (zip).")
    with zf:
        names = zf.namelist()
        if len(names) != len(set(names)):
            raise ValueError("Duplicate backup archive entries.")
        if sum(item.file_size for item in zf.infolist()) > MAX_BACKUP_BYTES:
            raise ValueError("Backup exceeds uncompressed size limit.")
        for name in names:
            parts_safe = name.split("/")
            if ("\\" in name or ":" in name or
                    any(part in ("", ".", "..") for part in parts_safe) or
                    not (name in ("osint.db", ".settings_secret") or
                         (len(parts_safe) > 1 and parts_safe[0] in ("evidence", "uploads")))):
                raise ValueError("Unsafe backup archive entry.")
            parts = Path(name).parts
            if name.startswith(("/", "\\")) or ".." in parts or \
                    ":" in parts[0]:
                raise ValueError(f"Μη ασφαλής διαδρομή στο backup: {name}")
            if name not in manifest:
                raise ValueError(f"Απρόσμενο αρχείο στο backup: {name}")
        total = 0
        for path, entry in manifest.items():
            try:
                data = zf.read(path)
            except KeyError:
                raise ValueError(f"Λείπει αρχείο από το backup: {path}")
            total += len(data)
            if total > MAX_BACKUP_BYTES:
                raise ValueError("Το backup ξεπερνά το όριο μεγέθους.")
            if hashlib.sha256(data).hexdigest() != entry.get("sha256"):
                raise ValueError(
                    f"Ασυμφωνία hash στο backup: {path} — δεν έγινε restore.")
    return {"files": len(manifest), "total_bytes": total,
            "app_version": header.get("app_version", ""),
            "created_at": header.get("created_at", ""),
            "created_by": header.get("created_by", ""),
            "encrypted": bool(header.get("encrypted")),
            "includes_settings_secret":
                bool(header.get("includes_settings_secret")),
            "manifest_ok": True}


def preview_restore(file_bytes: bytes, passphrase: str = "") -> dict:
    header, zip_bytes = parse_backup(file_bytes, passphrase)
    return verify_zip(header, zip_bytes)


# Verifies the archive and takes an automatic "pre-restore" backup before
# replacing any data.
def restore_backup(file_bytes: bytes, passphrase: str, actor: str) -> dict:
    header, zip_bytes = parse_backup(file_bytes, passphrase)
    info = verify_zip(header, zip_bytes)
    # Automatic pre-restore backup (encrypted with the same passphrase
    # when given, so the safety copy is at least as protected).
    pre = create_backup(passphrase=passphrase, actor=actor,
                        kind="pre-restore")
    base = db.data_dir()
    staging = base / f".restore-{secrets.token_hex(6)}"
    staging.mkdir(parents=True)
    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
            for name in zf.namelist():
                target = staging / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(zf.read(name))
        # Swap database + evidence/uploads (+ secret when present).
        for suffix in ("", "-wal", "-shm"):
            Path(str(db.db_path()) + suffix).unlink(missing_ok=True)
        shutil.move(str(staging / "osint.db"), str(db.db_path()))
        for sub in ("evidence", "uploads"):
            current = base / sub
            if current.exists():
                shutil.rmtree(current)
            if (staging / sub).exists():
                shutil.move(str(staging / sub), str(current))
            else:
                current.mkdir(parents=True, exist_ok=True)
        secret = staging / ".settings_secret"
        if secret.exists():
            shutil.move(str(secret), str(base / ".settings_secret"))
            try:
                os.chmod(base / ".settings_secret", 0o600)
            except Exception:
                pass
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    db.init_db()
    db.audit(actor, "backup_restored",
             details=(f"from_version={info['app_version']} "
                      f"files={info['files']} "
                      f"pre_restore={pre['filename']}"))
    info["pre_restore_backup"] = pre["filename"]
    info["ok"] = True
    return info


# ---------------------------------------------------------------- integrity
def system_integrity() -> dict:
    """Admin system integrity report: DB, hashes, files, permissions."""
    base = db.data_dir()
    checks: list[dict] = []

    def add(name_el, name_en, ok, detail=""):
        checks.append({"name_el": name_el, "name_en": name_en,
                       "ok": bool(ok), "detail": str(detail)[:300]})

    try:
        with db.connect() as conn:
            integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
            fk = conn.execute("PRAGMA foreign_key_check").fetchall()
            counts = {}
            for table in ("users", "cases", "investigations", "sessions",
                          "audit_log", "web_evidence"):
                try:
                    counts[table] = conn.execute(
                        f"SELECT COUNT(*) c FROM {table}").fetchone()["c"]
                except Exception:
                    counts[table] = -1
        add("Ακεραιότητα βάσης (SQLite)", "Database integrity (SQLite)",
            integrity == "ok", integrity)
        add("Ξένα κλειδιά", "Foreign keys", len(fk) == 0,
            f"{len(fk)} violations")
    except Exception as exc:
        counts = {}
        add("Ακεραιότητα βάσης (SQLite)", "Database integrity (SQLite)",
            False, type(exc).__name__)

    # Investigation payload hashes (chain of custody), sampled fully —
    # hashing is cheap relative to investigation counts in practice.
    bad_hashes = 0
    checked = 0
    try:
        with db.connect() as conn:
            rows = conn.execute(
                "SELECT result_json, sha256 FROM investigations").fetchall()
        for row in rows:
            checked += 1
            payload = json.loads(row["result_json"])
            if db.canonical_hash(payload) != row["sha256"]:
                bad_hashes += 1
    except Exception:
        bad_hashes = -1
    add("Hashes ερευνών (SHA-256)", "Investigation hashes (SHA-256)",
        bad_hashes == 0, f"checked={checked} mismatched={bad_hashes}")

    secret = base / ".settings_secret"
    if secret.exists():
        mode = oct(secret.stat().st_mode & 0o777)
        add("Δικαιώματα .settings_secret", ".settings_secret permissions",
            (secret.stat().st_mode & 0o077) == 0, mode)
    else:
        add("Δικαιώματα .settings_secret", ".settings_secret permissions",
            bool(os.environ.get("SETTINGS_SECRET")),
            "from SETTINGS_SECRET env" if os.environ.get("SETTINGS_SECRET")
            else "missing — will be generated on first use")

    try:
        usage = shutil.disk_usage(base)
        free_gb = usage.free / (1024 ** 3)
        add("Ελεύθερος χώρος δίσκου", "Free disk space", free_gb > 0.5,
            f"{free_gb:.1f} GB free")
    except Exception:
        usage = None

    def dir_size(path: Path) -> int:
        total = 0
        if path.exists():
            for p in path.rglob("*"):
                if p.is_file():
                    total += p.stat().st_size
        return total

    return {
        "version": VERSION,
        "checked_at": db.utcnow(),
        "ok": all(c["ok"] for c in checks),
        "checks": checks,
        "counts": counts,
        "storage": {
            "db_bytes": db.db_path().stat().st_size
            if db.db_path().exists() else 0,
            "evidence_bytes": dir_size(base / "evidence"),
            "uploads_bytes": dir_size(base / "uploads"),
            "backups_bytes": dir_size(backups_dir()),
            "backups": len(list_backups()),
        },
        "encryption_backend": modules.encryption_backend(),
        "auth_enabled": True,
    }
