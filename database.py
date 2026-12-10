"""SQLite access helpers + versioned migrations.

Migrations are applied once, in order, inside a transaction, and recorded in `schema_migrations`.
Run automatically at startup, or manually: `python database.py migrate`.
"""
import os
import sqlite3
import contextlib
from datetime import datetime, timezone

import config as C

now = lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")


def db():
    c = sqlite3.connect(C.DB, timeout=15)
    c.row_factory = sqlite3.Row
    c.execute("pragma foreign_keys=on")
    return c


def q(sql, a=(), one=False):
    c = db()
    try:
        r = c.execute(sql, a)
        r = r.fetchone() if one else r.fetchall()
        c.commit()
    finally:
        c.close()
    return (dict(r) if r else None) if one else [dict(x) for x in r]


def ex(sql, a=()):
    """Execute a write; returns lastrowid."""
    c = db()
    try:
        i = c.execute(sql, a).lastrowid
        c.commit()
    finally:
        c.close()
    return i


def exc(sql, a=()):
    """Execute a write; returns rowcount (used for atomic single-use token consumption)."""
    c = db()
    try:
        n = c.execute(sql, a).rowcount
        c.commit()
    finally:
        c.close()
    return n


@contextlib.contextmanager
def tx():
    """Atomic multi-statement transaction (BEGIN IMMEDIATE takes the write lock up-front)."""
    c = db()
    c.isolation_level = None
    try:
        c.execute("begin immediate")
        yield c
        c.execute("commit")
    except BaseException:
        with contextlib.suppress(Exception):
            c.execute("rollback")
        raise
    finally:
        c.close()


# --------------------------------------------------------------------------------------
# Migrations
# --------------------------------------------------------------------------------------
BASELINE = """
create table if not exists users(id integer primary key, email text unique not null, password_hash text not null, full_name text, created_at text, updated_at text, last_login text, is_active integer default 1);
create table if not exists sessions(token text primary key, user_id integer references users(id) on delete cascade, expires real);
create table if not exists targets(id integer primary key, user_id integer references users(id) on delete cascade, domain text, created_at text, unique(user_id,domain));
create table if not exists scans(id integer primary key, target_id integer references targets(id) on delete cascade, user_id integer references users(id) on delete cascade, status text, progress integer default 0, current_check text, started_at text, completed_at text, authorization_confirmed integer, authorization_timestamp text, overall_score integer, risk_level text, total_checks integer, passed_checks integer, warning_checks integer, failed_checks integer, critical_count integer default 0, high_count integer default 0, error_message text, created_at text);
create table if not exists checks(id integer primary key, scan_id integer references scans(id) on delete cascade, category text, name text, status text, severity text, summary text, description text, evidence text, recommendation text, reference_url text, duration_ms integer);
create table if not exists reports(id integer primary key, scan_id integer references scans(id) on delete cascade, user_id integer, file_path text, generated_at text, report_type text);
create table if not exists audit_logs(id integer primary key, user_id integer, action text, ip_address text, user_agent text, created_at text);
"""



def script(c, text):
    """Run several statements inside the caller's transaction (sqlite3's executescript would COMMIT first).
    Splits on ';' and uses sqlite3.complete_statement so trigger bodies containing ';' stay intact."""
    buf = ""
    for piece in text.split(";"):
        buf += piece + ";"
        if sqlite3.complete_statement(buf):
            if buf.strip(" ;\n\t\r"):
                c.execute(buf)
            buf = ""


def m001_baseline(c):
    script(c, BASELINE)


def m002_accounts(c):
    """Normalised unique e-mail, verification state, one-time codes, reset tokens, signup tickets."""
    from security import normalize_email
    cols = {r[1] for r in c.execute("pragma table_info(users)")}
    for name, ddl in (("email_norm", "text"), ("email_verified", "integer not null default 0"), ("email_verified_at", "text"),
                      ("terms_accepted_at", "text"), ("onboarding_done", "integer not null default 0")):
        if name not in cols:
            c.execute(f"alter table users add column {name} {ddl}")
    # Back-fill email_norm for existing accounts. If two legacy accounts collapse to the same normalised form
    # (e.g. a.b@gmail.com and ab@gmail.com) the later one keeps its plain lower-cased address so nothing is lost.
    used = set()
    for r in c.execute("select id,email from users order by id").fetchall():
        try:
            n = normalize_email(r["email"])
        except Exception:
            n = r["email"].strip().lower()
        if n in used:
            n = r["email"].strip().lower()
        used.add(n)
        c.execute("update users set email_norm=? where id=?", (n, r["id"]))
    c.execute("create unique index if not exists ux_users_email_norm on users(email_norm)")
    # SQLite cannot add NOT NULL to an existing column, so enforce it (and immutability of the key) with triggers.
    c.execute("create trigger if not exists users_email_norm_ins before insert on users when new.email_norm is null or new.email_norm='' begin select raise(abort,'email_norm required'); end")
    c.execute("create trigger if not exists users_email_norm_upd before update of email_norm on users when new.email_norm is null or new.email_norm='' begin select raise(abort,'email_norm required'); end")
    sc = {r[1] for r in c.execute("pragma table_info(sessions)")}
    if "created_at" not in sc:
        c.execute("alter table sessions add column created_at real")
    c.execute("create index if not exists ix_sessions_user on sessions(user_id)")
    script(c, """
    create table if not exists email_codes(
        id integer primary key, purpose text not null check(purpose in ('signup','verify_email')),
        email_norm text not null, user_id integer references users(id) on delete cascade,
        code_hash text not null, created_at real not null, expires_at real not null,
        attempts integer not null default 0, used integer not null default 0);
    create index if not exists ix_codes_lookup on email_codes(purpose,email_norm,id);
    create table if not exists signup_tickets(
        token_hash text primary key, email_norm text not null, email text not null,
        expires_at real not null, used integer not null default 0);
    create table if not exists password_resets(
        token_hash text primary key, user_id integer not null references users(id) on delete cascade,
        created_at real not null, expires_at real not null, used integer not null default 0);
    create index if not exists ix_resets_user on password_resets(user_id);
    """)


def m003_platform(c):
    """Rate-limit buckets, notifications, analytics + error events; FK fixes for reports and audit_logs."""
    script(c, """
    create table if not exists rate_buckets(key text primary key, tokens real not null, ts real not null);
    create table if not exists notifications(
        id integer primary key, user_id integer not null references users(id) on delete cascade,
        kind text not null, title text not null, body text, link text,
        is_read integer not null default 0, created_at text not null);
    create index if not exists ix_notif_user on notifications(user_id,is_read,id);
    create table if not exists analytics_events(id integer primary key, ts text not null, name text not null, path text, props text);
    create index if not exists ix_analytics_name on analytics_events(name,ts);
    create table if not exists error_events(
        id integer primary key, ts text not null, source text not null, env text, request_id text,
        method text, path text, status integer, error_type text, message text, stack text);
    create index if not exists ix_errors_ts on error_events(ts);
    """)
    # reports.user_id had no foreign key -> rebuild with ON DELETE CASCADE.
    script(c, """
    create table reports_new(id integer primary key, scan_id integer references scans(id) on delete cascade,
        user_id integer references users(id) on delete cascade, file_path text, generated_at text, report_type text);
    insert into reports_new select id,scan_id,user_id,file_path,generated_at,report_type from reports;
    drop table reports; alter table reports_new rename to reports;
    create index if not exists ix_reports_user on reports(user_id);
    create table audit_new(id integer primary key, user_id integer references users(id) on delete set null,
        action text, ip_address text, user_agent text, created_at text);
    insert into audit_new select id,case when user_id in (select id from users) then user_id end,action,ip_address,user_agent,created_at from audit_logs;
    drop table audit_logs; alter table audit_new rename to audit_logs;
    create index if not exists ix_audit_created on audit_logs(created_at);
    """)


def m004_integrity(c):
    """Defence-in-depth ownership integrity (SQLite has no native RLS): a scan/report row can never carry a
    user_id that differs from the owner of its parent target/scan, even if application code is buggy."""
    script(c, """
    create trigger if not exists scans_owner_ins before insert on scans
      when new.user_id is not (select user_id from targets where id=new.target_id)
      begin select raise(abort,'ownership violation: scan.user_id must equal target.user_id'); end;
    create trigger if not exists scans_owner_upd before update of user_id,target_id on scans
      when new.user_id is not (select user_id from targets where id=new.target_id)
      begin select raise(abort,'ownership violation: scan.user_id must equal target.user_id'); end;
    create trigger if not exists reports_owner_ins before insert on reports
      when new.user_id is not (select user_id from scans where id=new.scan_id)
      begin select raise(abort,'ownership violation: report.user_id must equal scan.user_id'); end;
    create trigger if not exists reports_owner_upd before update of user_id,scan_id on reports
      when new.user_id is not (select user_id from scans where id=new.scan_id)
      begin select raise(abort,'ownership violation: report.user_id must equal scan.user_id'); end;
    """)


def m005_dual_mode_evidence(c):
    """Additive dual-mode target metadata and evidence fields; existing rows remain intact."""
    additions = {
        "targets": (("target_type", "text not null default 'WEBSITE'"),),
        "scans": (("duration_ms", "integer"), ("coverage_percent", "integer"),
                  ("inconclusive_checks", "integer not null default 0"),
                  ("unassessed_checks", "integer not null default 0")),
        "checks": (("finding_id", "text"), ("verification_status", "text"), ("confidence", "text"),
                   ("affected_service", "text"), ("impact", "text"), ("assessed_at", "text")),
    }
    for table, defs in additions.items():
        cols = {r[1] for r in c.execute(f"pragma table_info({table})")}
        for name, ddl in defs:
            if name not in cols:
                c.execute(f"alter table {table} add column {name} {ddl}")
    c.execute("create index if not exists ix_targets_user_type on targets(user_id,target_type)")
    c.execute("update targets set target_type='WEBSITE' where target_type is null or target_type=''")


MIGRATIONS = [(1, "baseline", m001_baseline), (2, "accounts", m002_accounts),
              (3, "platform", m003_platform), (4, "integrity", m004_integrity),
              (5, "dual_mode_evidence", m005_dual_mode_evidence)]


def migrate():
    d = os.path.dirname(os.path.abspath(C.DB))
    os.makedirs(d, exist_ok=True)
    c = db()
    c.isolation_level = None
    try:
        c.execute("pragma journal_mode=wal")
        c.execute("create table if not exists schema_migrations(version integer primary key, name text, applied_at text)")
        done = {r[0] for r in c.execute("select version from schema_migrations")}
        applied = []
        for v, name, fn in MIGRATIONS:
            if v in done:
                continue
            c.execute("begin immediate")
            try:
                fn(c)
                c.execute("insert into schema_migrations values(?,?,?)", (v, name, now()))
                c.execute("commit")
                applied.append(v)
            except BaseException:
                c.execute("rollback")
                raise
        return applied
    finally:
        c.close()


def audit(uid, action):
    ex("insert into audit_logs(user_id,action,created_at) values(?,?,?)", (uid, action, now()))


if __name__ == "__main__":
    import sys
    if sys.argv[1:] == ["migrate"]:
        print("applied:", migrate() or "nothing (up to date)")
    else:
        print("usage: python database.py migrate")
