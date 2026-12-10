import os, stat, time, threading, subprocess, sys, sqlite3, shutil
import pytest
from conftest import *
import backup as BK

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture(autouse=True)
def fresh_backup_dir():
    shutil.rmtree(C.BACKUP_DIR, ignore_errors=True); yield; shutil.rmtree(C.BACKUP_DIR, ignore_errors=True)


def test_backup_is_encrypted_private_and_not_plaintext():
    register("alice@example.com", name="Zebulon Quux"); p = BK.create_backup()
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600 and stat.S_IMODE(os.stat(C.BACKUP_DIR).st_mode) == 0o700
    raw = open(p, "rb").read()
    assert raw.startswith(b"CRBK1") and b"SQLite format 3" not in raw and b"alice@example.com" not in raw and b"Zebulon" not in raw
    import gzip, zlib
    with pytest.raises(Exception): gzip.decompress(raw)


def test_backup_directory_not_reachable_over_http():
    register("alice@example.com"); p = BK.create_backup(); name = os.path.basename(p)
    s = Sess()
    for u in [f"/backups/{name}", f"/static/backups/{name}", f"/static/../backups/{name}", f"/{name}", f"/static/{name}"]:
        assert s.get(u).status_code == 404, u
    assert not os.path.commonpath([os.path.abspath(C.BACKUP_DIR), os.path.join(ROOT, "static")]) == os.path.join(ROOT, "static")


def test_restore_recovers_exact_data_and_passes_integrity(tmp_path):
    register("alice@example.com"); register("bob@example.com"); make_scan(uid_of("alice@example.com"))
    live = {t: D.q(f"select count(*) n from {t}", one=True)["n"] for t in ("users", "targets", "scans", "checks", "reports", "sessions")}
    p = BK.create_backup(); dest = str(tmp_path / "restored.db")
    counts = BK.restore_backup(p, dest)
    assert {t: counts[t] for t in live} == live
    c = sqlite3.connect(dest); assert sorted(r[0] for r in c.execute("select email from users")) == ["alice@example.com", "bob@example.com"]
    assert c.execute("pragma integrity_check").fetchone()[0] == "ok" and c.execute("pragma foreign_key_check").fetchall() == []
    assert c.execute("select count(*) from sqlite_master where type='trigger'").fetchone()[0] >= 6     # schema (incl. triggers) restored
    assert (c.execute("select max(version) from schema_migrations").fetchone()[0]) == D.MIGRATIONS[-1][0]


def test_restore_refuses_overwrite_wrong_key_tamper_and_missing_key(tmp_path, monkeypatch):
    register("alice@example.com"); p = BK.create_backup(); dest = tmp_path / "x.db"; dest.write_text("precious")
    with pytest.raises(BK.BackupError, match="refusing to overwrite"): BK.restore_backup(p, str(dest))
    assert dest.read_text() == "precious"
    good = C.BACKUP_KEY
    monkeypatch.setattr(C, "BACKUP_KEY", BK.genkey())
    with pytest.raises(BK.BackupError, match="Decryption failed"): BK.restore_backup(p, str(tmp_path / "y.db"))
    monkeypatch.setattr(C, "BACKUP_KEY", good)
    b = bytearray(open(p, "rb").read()); b[-20] ^= 1; open(p, "wb").write(bytes(b))      # flip one bit
    with pytest.raises(BK.BackupError, match="Decryption failed"): BK.restore_backup(p, str(tmp_path / "z.db"))
    assert not (tmp_path / "z.db").exists()
    monkeypatch.setattr(C, "BACKUP_KEY", "")
    with pytest.raises(BK.BackupError, match="not set"): BK.create_backup()                # no silent unencrypted fallback
    assert BK.list_backups() == [p]
    monkeypatch.setattr(C, "BACKUP_KEY", "not-base64-!!"); 
    with pytest.raises(BK.BackupError): BK.create_backup()


def test_retention_deletes_old_but_keeps_minimum(monkeypatch):
    register("alice@example.com"); files = []
    for i in range(6): files.append(BK.create_backup()); time.sleep(0.01)
    old = time.time() - 90 * 86400
    for f in files[:5]: os.utime(f, (old, old))
    removed = BK.prune()
    left = BK.list_backups()
    assert len(left) == max(C.BACKUP_MIN_KEEP, 1) and files[-1] in left and len(removed) == 6 - len(left)
    monkeypatch.setattr(C, "BACKUP_MIN_KEEP", 1); assert len(BK.list_backups()) == 3
    for f in left: os.utime(f, (old, old))
    BK.prune(); assert len(BK.list_backups()) == 1       # newest always survives


def test_backup_consistent_while_database_is_being_written(tmp_path):
    register("alice@example.com"); stop = threading.Event(); n = [0]
    def writer():
        while not stop.is_set():
            D.ex("insert into analytics_events(ts,name) values(?,?)", (D.now(), "w")); n[0] += 1
    t = threading.Thread(target=writer); t.start(); time.sleep(0.2)
    try: p = BK.create_backup()
    finally: stop.set(); t.join()
    counts = BK.restore_backup(p, str(tmp_path / "r.db"))          # integrity_check + FK check run inside restore
    live_after = D.q("select count(*) n from analytics_events", one=True)["n"]          # writer is stopped: authoritative upper bound
    assert 0 < counts["analytics_events"] <= live_after                                 # snapshot is a consistent point-in-time subset


def test_scheduler_creates_backups_automatically():
    register("alice@example.com"); sch = BK.Scheduler(0.4); sch.start(); time.sleep(1.5); sch.stop(); sch.join(2)
    assert len(BK.list_backups()) >= 3
    BK.verify()


def test_cli_create_verify_restore_as_operator_would_run_it(tmp_path):
    register("alice@example.com")
    env = {**os.environ}; run = lambda *a: subprocess.run([sys.executable, "backup.py", *a], capture_output=True, text=True, env=env, cwd=ROOT)
    r = run("create"); assert r.returncode == 0, r.stderr; path = r.stdout.strip().splitlines()[-1]; assert os.path.exists(path)
    r = run("verify"); assert r.returncode == 0 and "restore verified OK" in r.stdout and "'users': 1" in r.stdout
    dest = str(tmp_path / "prod-restore.db"); r = run("restore", path, dest); assert r.returncode == 0 and os.path.exists(dest)
    assert run("restore", path, dest).returncode == 1                                                   # refuses overwrite
    env["BACKUP_ENCRYPTION_KEY"] = ""; r = run("create"); assert r.returncode == 1 and "BACKUP_ENCRYPTION_KEY" in r.stdout
    assert len(BK.genkey()) == 44
