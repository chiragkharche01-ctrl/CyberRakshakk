"""Encrypted database backups.

Pipeline: SQLite online-backup API (consistent snapshot while the app is running) -> gzip -> AES-256-GCM
(key from BACKUP_ENCRYPTION_KEY) -> file in BACKUP_DIR (dir 0700, files 0600, outside the web root).
There is deliberately NO unencrypted fallback: without a key, backups refuse to run.

CLI:
  python backup.py genkey            # print a fresh key (store it in your secret manager, NOT next to the backups)
  python backup.py create            # create a backup + apply retention
  python backup.py list
  python backup.py restore FILE DEST # decrypt+verify, write a database to DEST (refuses to overwrite)
  python backup.py verify [FILE]     # restore newest (or given) backup into a temp dir and check integrity
  python backup.py prune
"""
import os
import io
import sys
import gzip
import time
import base64
import sqlite3
import secrets
import tempfile
import threading
import logging
from datetime import datetime, timezone

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import config as C

log = logging.getLogger("cyberrakshak")
MAGIC = b"CRBK1"
SUFFIX = ".db.gz.enc"


class BackupError(Exception):
    pass


def _key():
    if not C.BACKUP_KEY:
        raise BackupError("BACKUP_ENCRYPTION_KEY is not set; refusing to create/read backups (generate one with: python backup.py genkey)")
    try:
        k = base64.urlsafe_b64decode(C.BACKUP_KEY + "=" * (-len(C.BACKUP_KEY) % 4))
    except Exception:
        raise BackupError("BACKUP_ENCRYPTION_KEY is not valid base64")
    if len(k) != 32:
        raise BackupError("BACKUP_ENCRYPTION_KEY must decode to exactly 32 bytes")
    return k


def genkey():
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()


def _dir():
    os.makedirs(C.BACKUP_DIR, mode=0o700, exist_ok=True)
    os.chmod(C.BACKUP_DIR, 0o700)
    return C.BACKUP_DIR


def create_backup():
    key = _key()
    d = _dir()
    fd, tmp = tempfile.mkstemp(suffix=".db", dir=d)
    os.close(fd)
    try:
        src = sqlite3.connect(C.DB, timeout=30)
        dst = sqlite3.connect(tmp)
        try:
            src.backup(dst)                      # consistent snapshot, safe while the app is writing
        finally:
            dst.close()
            src.close()
        with open(tmp, "rb") as f:
            raw = gzip.compress(f.read(), 6)
    finally:
        os.remove(tmp)
    nonce = secrets.token_bytes(12)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    blob = MAGIC + nonce + AESGCM(key).encrypt(nonce, raw, MAGIC)    # header authenticated as AAD
    path = os.path.join(d, f"cyberrakshak-{ts}{SUFFIX}")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(blob)
    log.info("backup created: %s (%d bytes)", os.path.basename(path), len(blob))
    prune()
    return path


def list_backups():
    d = C.BACKUP_DIR
    if not os.path.isdir(d):
        return []
    return sorted(os.path.join(d, f) for f in os.listdir(d) if f.startswith("cyberrakshak-") and f.endswith(SUFFIX))


def prune():
    """Retention: delete backups older than BACKUP_RETENTION_DAYS, but always keep the newest BACKUP_MIN_KEEP."""
    files = list_backups()
    cutoff = time.time() - C.BACKUP_RETENTION_DAYS * 86400
    removed = []
    for f in files[:-C.BACKUP_MIN_KEEP] if C.BACKUP_MIN_KEEP > 0 else files:
        if os.path.getmtime(f) < cutoff:
            os.remove(f)
            removed.append(f)
    return removed


def _decrypt(path):
    key = _key()
    with open(path, "rb") as f:
        blob = f.read()
    if not blob.startswith(MAGIC) or len(blob) < len(MAGIC) + 12 + 16:
        raise BackupError("Not a CyberRakshak backup file")
    nonce = blob[len(MAGIC):len(MAGIC) + 12]
    try:
        raw = AESGCM(key).decrypt(nonce, blob[len(MAGIC) + 12:], MAGIC)
    except Exception:
        raise BackupError("Decryption failed: wrong key or the backup file is corrupted/tampered")
    return gzip.decompress(raw)


def _integrity(db_path):
    c = sqlite3.connect(db_path)
    try:
        res = c.execute("pragma integrity_check").fetchone()[0]
        fk = c.execute("pragma foreign_key_check").fetchall()
        tables = [r[0] for r in c.execute("select name from sqlite_master where type='table' and name not like 'sqlite_%'")]
        counts = {t: c.execute(f'select count(*) from "{t}"').fetchone()[0] for t in tables}
    finally:
        c.close()
    if res != "ok" or fk:
        raise BackupError(f"Restored database failed integrity checks: {res} / {len(fk)} FK violations")
    return counts


def restore_backup(path, dest, force=False):
    if os.path.exists(dest) and not force:
        raise BackupError(f"{dest} already exists; refusing to overwrite (restore to a new path, or pass --force)")
    data = _decrypt(path)
    tmp = dest + ".restoring"
    with open(tmp, "wb") as f:
        f.write(data)
    try:
        counts = _integrity(tmp)
    except Exception:
        os.remove(tmp)
        raise
    os.replace(tmp, dest)
    return counts


def verify(path=None):
    """Restore into a throw-away directory and run integrity checks. Returns table row counts."""
    path = path or (list_backups() or [None])[-1]
    if not path:
        raise BackupError("No backups found")
    with tempfile.TemporaryDirectory() as t:
        return restore_backup(path, os.path.join(t, "restore-test.db"))


class Scheduler(threading.Thread):
    """Optional in-process scheduler (BACKUP_INTERVAL_HOURS>0). A cron/systemd timer running `backup.py create`
    is the recommended alternative for multi-worker deployments."""

    def __init__(self, interval_seconds):
        super().__init__(daemon=True, name="backup-scheduler")
        self.interval, self.stop_evt = interval_seconds, threading.Event()

    def run(self):
        while not self.stop_evt.wait(self.interval):
            try:
                create_backup()
            except Exception as e:
                log.error("scheduled backup failed: %s", e)

    def stop(self):
        self.stop_evt.set()


if __name__ == "__main__":
    cmd = (sys.argv[1:] or ["help"])[0]
    try:
        if cmd == "genkey":
            print(genkey())
        elif cmd == "create":
            print(create_backup())
        elif cmd == "list":
            print("\n".join(list_backups()) or "(none)")
        elif cmd == "prune":
            print("removed:", prune())
        elif cmd == "restore":
            print("restored; row counts:", restore_backup(sys.argv[2], sys.argv[3], "--force" in sys.argv))
        elif cmd == "verify":
            print("restore verified OK; row counts:", verify(sys.argv[2] if len(sys.argv) > 2 else None))
        else:
            print(__doc__)
    except BackupError as e:
        print("ERROR:", e)
        sys.exit(1)
