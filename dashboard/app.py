#!/usr/bin/env python3
"""Zero-trust database dashboard (read-only).

No database password anywhere: the app logs in to Vault with AppRole (identity "monitor") and uses a
temporary database user that can only read the `monitor` schema. PostgreSQL logs come from a volume
mounted read-only. Log content is untrusted input and is always HTML-escaped."""
import csv
import glob
import hmac
import json
import os
import threading
import time
from datetime import datetime

import hvac
import psycopg2
from flask import Flask, Response, render_template_string, request

VAULT_ADDR = os.environ.get("VAULT_ADDR", "http://vault:8200")
PGHOST = os.environ.get("PGHOST", "postgres")
PGDATABASE = os.environ.get("PGDATABASE", "appdb")
CA_FILE = os.environ.get("PGSSLROOTCERT", "/certs/ca.crt")
LOG_DIR = os.environ.get("LOG_DIR", "/var/log/pg")
UI_PASSWORD = os.environ.get("DASHBOARD_PASSWORD", "")
MAX_LINES = 5000       # log lines examined per refresh
SHOW_ROWS = 60         # rows displayed per table
STMT_MAX = 90          # characters of an audited statement shown
RENEW_EVERY = 20 * 60  # renew the periodic Vault token every 20 minutes (period is 1 h)

app = Flask(__name__)


def first_line(err):
    return str(err).strip().splitlines()[0] if str(err).strip() else err.__class__.__name__


def fmt(value):
    if value is None:
        return "-"
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d %H:%M:%S")
    return str(value)


class VaultSession:
    """AppRole login once, periodic token renewal, credential cache for the temporary database user."""

    def __init__(self):
        self.lock = threading.Lock()
        self.client = None
        self.error = None
        self.cred = None
        try:
            self._login()
        except Exception as err:  # keep the app up and show the reason instead of crash-looping
            self.error = "Vault login failed: " + first_line(err)
        threading.Thread(target=self._renew_loop, daemon=True).start()

    def _login(self):
        client = hvac.Client(url=VAULT_ADDR)
        client.auth.approle.login(role_id=os.environ["ROLE_ID"], secret_id=os.environ["SECRET_ID"])
        self.client = client
        self.error = None

    def _renew_loop(self):
        while True:
            time.sleep(RENEW_EVERY)
            if self.client is None:
                continue
            try:
                self.client.auth.token.renew_self()
                self.error = None
            except Exception as err:
                self.error = "Vault token renewal failed: " + first_line(err)

    def _require_client(self):
        if self.client is None:
            raise RuntimeError(self.error or "not logged in to Vault")
        return self.client

    def db_credentials(self):
        """A temporary database user, reused until about 60 s before its lease ends."""
        with self.lock:
            now = time.time()
            if self.cred and self.cred["expires_at"] - now > 60:
                return self.cred
            resp = self._require_client().secrets.database.generate_credentials(
                name="monitor", mount_point="database")
            self.cred = {
                "user": resp["data"]["username"],
                "password": resp["data"]["password"],
                "expires_at": now + resp["lease_duration"],
            }
            return self.cred

    def vault_roles(self):
        db = self._require_client().secrets.database
        out = []
        for name in sorted(db.list_roles(mount_point="database")["data"]["keys"]):
            d = db.read_role(name, mount_point="database")["data"]
            out.append([name, d.get("db_name"), ttl(d.get("default_ttl")), ttl(d.get("max_ttl"))])
        return {"cols": ["vault role", "database", "default TTL", "max TTL"], "rows": out}


vault = VaultSession()


def ttl(value):
    try:
        value = int(value)
    except (TypeError, ValueError):
        return fmt(value)
    if value % 3600 == 0:
        return f"{value // 3600}h"
    if value % 60 == 0:
        return f"{value // 60}m"
    return f"{value}s"


PANELS = {
    "temp_users": "SELECT rolname, rolvaliduntil, expired FROM monitor.temp_users ORDER BY rolvaliduntil DESC LIMIT 30",
    "sessions": "SELECT usename, application_name, client_addr::text, state, backend_start FROM monitor.sessions() ORDER BY backend_start DESC LIMIT 30",
    "members": "SELECT grp, member, admin_option, inherit_option, set_option FROM monitor.group_members ORDER BY 1, 2",
    "privileges": "SELECT object, col, grantee, privilege_type FROM monitor.privileges ORDER BY 1, 2, 3, 4",
}


def db_panels():
    cred = vault.db_credentials()
    conn = psycopg2.connect(host=PGHOST, dbname=PGDATABASE, user=cred["user"], password=cred["password"],
                            sslmode="verify-full", sslrootcert=CA_FILE, connect_timeout=5)
    try:
        conn.autocommit = True
        panels = {}
        with conn.cursor() as cur:
            for name, sql in PANELS.items():
                cur.execute(sql)
                panels[name] = {"cols": [d[0] for d in cur.description],
                                "rows": [[fmt(v) for v in row] for row in cur.fetchall()]}
        return panels
    finally:
        conn.close()


def tail_lines(path, max_bytes=2_000_000):
    size = os.path.getsize(path)
    with open(path, "rb") as fh:
        fh.seek(max(0, size - max_bytes))
        data = fh.read()
    lines = data.decode("utf-8", "replace").splitlines()
    return lines[1:] if size > max_bytes else lines  # the first line may be cut in half


def read_log_records():
    files = sorted(glob.glob(os.path.join(LOG_DIR, "postgresql-*.json")), reverse=True)[:2]
    chunks = [tail_lines(p) for p in reversed(files)]  # oldest file first
    lines = [line for chunk in chunks for line in chunk][-MAX_LINES:]
    for line in lines:
        try:
            yield json.loads(line)
        except ValueError:
            continue


def summarize(show_own):
    audit, events, counts = [], [], {}
    for rec in read_log_records():
        msg = rec.get("message") or ""  # never rec["statement"]: it can carry passwords (docs/02)
        user = rec.get("user") or "-"
        when = (rec.get("timestamp") or "")[:23]
        if msg.startswith("AUDIT: SESSION,"):
            if user.startswith("v-approle-monitor-") and not show_own:
                continue
            try:
                row = next(csv.reader([msg[len("AUDIT: "):]]))
            except Exception:
                continue
            row += [""] * (9 - len(row))
            stmt = " ".join(row[7].split())
            if len(stmt) > STMT_MAX:
                stmt = stmt[:STMT_MAX] + "..."
            audit.append([when, user, row[3], row[4], row[6] or "-", stmt])
            counts["audit events"] = counts.get("audit events", 0) + 1
        elif rec.get("error_severity") in ("ERROR", "FATAL", "PANIC"):
            low = msg.lower()
            if "permission denied" in low or "must be owner" in low:
                kind = "denied"
            elif "password authentication failed" in low:
                kind = "failed login"
            elif "pg_hba.conf rejects" in low:
                kind = "rejected"
            elif "terminating connection due to administrator command" in low:
                kind = "revoked"
            else:
                kind = "error"
            events.append([when, user, kind, rec.get("error_severity"), msg[:200]])
            counts[kind] = counts.get(kind, 0) + 1
    return {"cols": ["time (UTC)", "user", "class", "command", "object", "statement (truncated)"],
            "rows": audit[-SHOW_ROWS:][::-1]}, \
           {"cols": ["time (UTC)", "user", "kind", "severity", "message"],
            "rows": events[-SHOW_ROWS:][::-1]}, counts


@app.before_request
def require_login():
    if request.path == "/healthz":
        return None
    if not UI_PASSWORD:
        return Response("dashboard password not configured", 503)
    auth = request.authorization
    if not (auth and auth.username == "viewer"
            and hmac.compare_digest((auth.password or "").encode(), UI_PASSWORD.encode())):
        return Response("Login required", 401, {"WWW-Authenticate": 'Basic realm="zero-trust dashboard"'})
    return None


@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; "
        "form-action 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'")
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Referrer-Policy"] = "same-origin"
    return resp


@app.route("/healthz")
def healthz():
    return "ok"


TEMPLATE = '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="refresh" content="15"><title>Dashboard · Zero Trust</title><style>:root{color-scheme:light;--bg:#f4f7fb;--panel:#ffffff;--line:#d3dce8;--muted:#526174;--ink:#17263b;--blue:#2457a7}\n*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.6 system-ui,-apple-system,sans-serif}a{color:var(--blue);text-decoration:none}a:hover{text-decoration:underline}button,input,select{font:inherit}button,a,summary,select{outline-offset:5px}a:focus-visible,summary:focus-visible,button:focus-visible,select:focus-visible{outline:2px solid #2457a7}\n.topbar{height:72px;border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;padding:0 32px;background:#ffffff}.brand{display:flex;align-items:center;gap:12px;font-size:16px;font-weight:700;color:var(--ink)}.brandmark{display:grid;place-items:center;width:34px;height:34px;border:1px solid #adc5ed;border-radius:10px;background:#e7efff;color:#2457a7;font-size:12px;letter-spacing:1px}.toplinks{display:flex;gap:24px}.toplinks a{color:var(--muted);font-size:14px}.toplinks a.active{color:var(--ink)}\n.shell{display:grid;grid-template-columns:220px minmax(0,1fr);max-width:1720px;margin:auto;min-height:calc(100vh - 72px)}.sidebar{padding:30px 20px;border-right:1px solid var(--line)}.eyebrow{text-transform:uppercase;letter-spacing:1.8px;font-size:12px;font-weight:700;color:var(--muted);margin:0 0 10px}.sidebar nav{display:grid;gap:5px}.sidebar nav a{color:var(--muted);border-radius:8px;padding:10px 12px;font-size:14px}.sidebar nav a.current{color:#1e4c94;background:#e5eeff}.sidebar .side-note{margin-top:32px;padding:16px 12px;border-top:1px solid var(--line);font-size:12px;color:var(--muted)}\nmain{padding:34px 36px 50px;min-width:0;max-width:1440px;width:100%}.heading{display:flex;align-items:flex-start;justify-content:space-between;gap:20px;margin-bottom:26px}.heading h1{font-size:32px;letter-spacing:-.9px;line-height:1.2;margin:5px 0 10px}.heading p{margin:0;color:var(--muted);max-width:710px}.pill,.tag{display:inline-block;border:1px solid var(--line);border-radius:6px;font-size:12px;padding:3px 8px;color:var(--muted)}.pill{white-space:nowrap;margin-top:9px}.tag.normal{color:#17633c;background:#e9f6ee;border-color:#9bc9ad}.tag.attack{color:#a42d39;background:#fff0f0;border-color:#e5b0b3}.tag.observe{color:#654297;background:#f0ebff;border-color:#c4b2eb}.tag.baseline{color:#795310;background:#fff5df;border-color:#ddc08a}\n.notice{padding:13px 17px;background:#edf4ff;border:1px solid #b8cdee;border-radius:9px;font-size:13px;color:#334f72;margin:16px 0 22px}.notice.error,.err{background:#fff0f0;border:1px solid #e1a6ac;color:#962534;padding:14px 18px;border-radius:9px}.muted{color:var(--muted)}\n.filters{display:flex;align-items:end;flex-wrap:wrap;gap:14px;background:var(--panel);border:1px solid var(--line);padding:18px;border-radius:12px;margin-bottom:26px}.filters label{font-size:12px;color:var(--muted);display:grid;gap:6px;flex:1;min-width:150px}.filters select{width:100%;color:var(--ink);background:#ffffff;border:1px solid #b6c4d6;border-radius:7px;padding:9px 11px;min-height:44px}.filters .reset{padding:10px;font-size:13px}.countline{color:var(--muted);font-size:13px;margin:0 0 16px}\n.type-section{border:1px solid var(--line);border-radius:12px;background:#ffffff;margin:0 0 18px;overflow:hidden}.type-section>summary{cursor:pointer;padding:20px 22px;list-style:none;display:flex;align-items:center;gap:14px}.type-section>summary::-webkit-details-marker{display:none}.type-section>summary:before{content:\'+\';font-size:22px;width:20px;color:#526174}.type-section[open]>summary:before{content:\'−\'}.section-name{font-size:19px;font-weight:650}.section-total{font-size:12px;color:var(--muted);margin-left:auto}.type-body{padding:0 22px 24px}.section-note{color:var(--muted);font-size:13px;border-top:1px solid var(--line);padding-top:15px;margin:0 0 18px}.role-heading{display:flex;align-items:center;gap:12px;margin:24px 0 12px}.role-heading h3{margin:0;font-size:14px}.role-heading span{font-size:12px;color:var(--muted)}\n.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(275px,1fr));gap:14px}.scenario{border:1px solid #d3dce8;border-radius:10px;background:var(--panel);padding:20px;display:flex;flex-direction:column;min-width:0}.scenario h2{font-size:17px;line-height:1.4;margin:12px 0}.scenario .expected{font-size:13px;color:var(--muted);margin:0 0 14px}.scenario .expected strong{font-weight:500;color:#334155}.scenario>.runform{margin-top:auto;padding-top:16px}.scenario .duration{font-size:12px;color:var(--muted);margin:10px 0 0}.info{border-top:1px solid var(--line);padding-top:12px;margin-bottom:2px}.info>summary{font-size:13px;cursor:pointer;color:var(--blue)}.info-content{padding-top:12px;font-size:13px}.info-content h4{font-size:12px;letter-spacing:.8px;text-transform:uppercase;color:var(--muted);margin:15px 0 6px}.info-content p{margin:5px 0 12px}.info-content ol{padding-left:20px;margin:5px 0}.info-content li{margin-bottom:6px}\nbutton,.button{display:inline-block;border:1px solid #2457a7;border-radius:7px;background:#2457a7;padding:9px 14px;color:white;font:inherit;font-size:13px;font-weight:600;cursor:pointer;text-decoration:none}.button:hover{background:#1b478c;text-decoration:none}button:disabled{background:#e8edf3;border-color:#b8c4d4;color:#526174;cursor:not-allowed}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f1f5f9;border:1px solid #d3dce8;border-radius:8px;padding:14px;color:#233b58;font:12px/1.7 ui-monospace,Consolas,monospace}code{font-family:ui-monospace,Consolas,monospace;font-size:12px}\n.panel{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:22px;min-width:0}.panel h2{font-size:17px;margin:0 0 4px}.panel p.subtitle{color:var(--muted);font-size:13px;margin:0 0 18px}.panel-head{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:18px}.panel-head h2{margin:0}.panel-head a{font-size:12px}.table-scroll{overflow:auto;max-height:540px}table{border-collapse:collapse;width:100%;font-size:12px}th,td{text-align:left;padding:11px 12px;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--muted);font-weight:500;background:#edf2f8;position:sticky;top:0;white-space:nowrap}td{overflow-wrap:anywhere;min-width:75px;max-width:410px}td:first-child{white-space:nowrap}.history{margin-top:30px}.history>summary{cursor:pointer;font-size:15px;font-weight:600}.history .table-scroll{margin-top:16px}.empty{padding:30px;color:var(--muted);text-align:center}\n.metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;margin-bottom:25px}.metric{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:18px 20px}.metric span{color:var(--muted);font-size:12px}.metric strong{display:block;font-size:29px;line-height:1.4;font-weight:600;margin:6px 0}.metric small{font-size:12px;color:var(--muted)}.split{display:grid;grid-template-columns:1fr 1fr;gap:20px}.overview-stack{display:grid;gap:22px}.identity-note{display:flex;gap:14px;align-items:start;background:#edf4ff;border-radius:8px;padding:14px;font-size:13px;color:#334f72;margin-bottom:20px}.role-cards{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:22px}.role-card{border:1px solid var(--line);background:var(--panel);border-radius:9px;padding:16px}.role-card h3{font-size:14px;margin:0 0 7px}.role-card p{font-size:12px;color:var(--muted);margin:0}.result-layout{display:grid;grid-template-columns:minmax(0,1.7fr) minmax(270px,1fr);gap:22px}.outcome{font-size:24px;margin:12px 0}.good{color:#17633c}.bad{color:#a42d39}.result-meta{font-size:13px;color:var(--muted)}.spinner{display:inline-block;width:10px;height:10px;border-radius:50%;background:#2457a7;margin-right:8px}\n@media(min-width:1500px){.grid{grid-template-columns:repeat(3,minmax(0,1fr))}}@media(max-width:1100px){.shell{grid-template-columns:180px minmax(0,1fr)}main{padding:28px 24px}.split,.result-layout{grid-template-columns:1fr}.role-cards{grid-template-columns:repeat(2,minmax(0,1fr))}}@media(max-width:760px){.topbar{padding:0 18px}.toplinks{gap:14px}.shell{display:block}.sidebar{border-right:0;border-bottom:1px solid var(--line);padding:14px 18px}.sidebar .eyebrow,.side-note{display:none}.sidebar nav{display:flex;flex-wrap:wrap;gap:3px}.sidebar nav a{font-size:12px;padding:7px 9px}main{padding:24px 18px}.heading{display:block}.heading h1{font-size:28px}.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.grid{grid-template-columns:1fr}.role-cards{grid-template-columns:1fr 1fr}.type-section>summary{padding:16px}.type-body{padding:0 14px 18px}.section-name{font-size:17px}.section-total{font-size:12px}.filters label{min-width:100%}.brand{font-size:14px}.brandmark{display:none}.metric{padding:15px}.result-meta{overflow-wrap:anywhere}}\n\n.sidebar{background:#ffffff}.scenario,.panel,.metric{box-shadow:0 2px 8px #17263b06}\n</style></head><body>\n{% set view = request.args.get(\'view\',\'overview\') %}{% if view not in [\'overview\',\'events\',\'audit\',\'identities\',\'permissions\'] %}{% set view = \'overview\' %}{% endif %}\n{% set titles = {\'overview\':\'Security overview\',\'events\':\'Security events\',\'audit\':\'Audit trail\',\'identities\':\'Identities & sessions\',\'permissions\':\'Roles & permissions\'} %}\n{% set descriptions = {\'overview\':\'A focused view of database activity, security events and temporary identities.\',\'events\':\'Rejected connections, denied operations and other PostgreSQL errors.\',\'audit\':\'Who performed each operation, recorded by pgaudit.\',\'identities\':\'Temporary database users, connected sessions and Vault credential roles.\',\'permissions\':\'Inspect role membership and the table or column privileges granted in the database.\'} %}\n{% macro table(p, limit=none) %}<div class="table-scroll"><table><thead><tr>{% for c in p.cols %}<th>{{ c }}</th>{% endfor %}</tr></thead><tbody>{% for r in (p.rows[:limit] if limit else p.rows) %}<tr>{% for v in r %}<td>{{ v }}</td>{% endfor %}</tr>{% else %}<tr><td colspan="{{ p.cols|length or 1 }}" class="empty">No records in this view.</td></tr>{% endfor %}</tbody></table></div>{% endmacro %}\n<header class="topbar"><a class="brand" href="/"><span class="brandmark">ZT</span>Zero Trust / Database Lab</a><nav class="toplinks"><a class="active" href="/">Dashboard</a><a href="/demo/">Security Demo</a></nav></header>\n<div class="shell"><aside class="sidebar"><p class="eyebrow">Workspace</p><nav aria-label="Dashboard sections">{% for key in [\'overview\',\'events\',\'audit\',\'identities\',\'permissions\'] %}<a href="/?view={{ key }}" class="{{ \'current\' if view == key else \'\' }}">{{ {\'overview\':\'Overview\',\'events\':\'Security events\',\'audit\':\'Audit trail\',\'identities\':\'Identities & sessions\',\'permissions\':\'Permissions\'}[key] }}</a>{% endfor %}</nav><div class="side-note">Read-only dashboard<br>Identity: Vault monitor AppRole<br><br>All times are UTC.<br>Refreshes every 15 seconds.</div></aside>\n<main><div class="heading"><div><p class="eyebrow">Database security</p><h1>{{ titles[view] }}</h1><p>{{ descriptions[view] }}</p></div><a class="button" href="/demo/">Open Security Demo →</a></div>\n{% for e in errors %}<p class="err">{{ e }}</p>{% endfor %}\n{% if view == \'overview\' %}\n{% set security = namespace(total=0) %}{% for key,value in counts.items() %}{% if key != \'audit events\' %}{% set security.total = security.total + value %}{% endif %}{% endfor %}\n<div class="metrics"><div class="metric"><span>Audit events</span><strong>{{ counts.get(\'audit events\',0) }}</strong><small>In the scanned log window</small></div><div class="metric"><span>Security / error events</span><strong>{{ security.total }}</strong><small>Includes denials and failed logins</small></div><div class="metric"><span>Temporary users shown</span><strong>{{ panels.temp_users.rows|length if panels else \'—\' }}</strong><small>Latest {{ 30 }} users, including expired</small></div><div class="metric"><span>Sessions shown</span><strong>{{ panels.sessions.rows|length if panels else \'—\' }}</strong><small>Up to 30 connected sessions</small></div></div>\n<div class="overview-stack"><section class="panel"><div class="panel-head"><h2>Recent security events</h2><a href="/?view=events">View all events →</a></div>{{ table(events,6) }}</section><section class="panel"><div class="panel-head"><h2>Recent audit activity</h2><a href="/?view=audit">View audit trail →</a></div>{{ table(audit,6) }}</section><div class="split"><section class="panel"><h2>Explore identities</h2><p class="subtitle">Inspect temporary users, sessions and credential lifetimes.</p><a href="/?view=identities">Open identities & sessions →</a></section><section class="panel"><h2>Inspect permissions</h2><p class="subtitle">See which groups and privileges each database role receives.</p><a href="/?view=permissions">Open roles & permissions →</a></section></div></div><p class="countline" style="margin-top:20px">Log window: last approximately {{ max_lines }} records across the files examined. Dashboard monitor queries are hidden by default.</p>\n{% elif view == \'events\' %}<section class="panel"><h2>Who tried and failed</h2><p class="subtitle">Latest PostgreSQL security and error records in the scanned log window.</p>{{ table(events) }}</section>\n{% elif view == \'audit\' %}<section class="panel"><div class="panel-head"><h2>Recorded database operations</h2><a href="/?view=audit{{ \'\' if show_own else \'&own=1\' }}">{{ \'Hide\' if show_own else \'Show\' }} dashboard queries</a></div><p class="subtitle">Statements are truncated. The dashboard’s own monitor queries are {{ \'included\' if show_own else \'hidden\' }}.</p>{{ table(audit) }}</section>\n{% elif view == \'identities\' %}<div class="identity-note">The dashboard authenticates through the monitor AppRole. Its database access is restricted to the monitoring schema; temporary usernames belong to the requesting application role.</div><div class="overview-stack">{% if panels %}<section class="panel"><h2>Temporary database users</h2><p class="subtitle">Latest users ordered by credential validity. Expired rows can remain visible until cleanup.</p>{{ table(panels.temp_users) }}</section><section class="panel"><h2>Connected sessions</h2><p class="subtitle">Session identity and connection metadata; no query text.</p>{{ table(panels.sessions) }}</section>{% endif %}{% if vault_roles %}<section class="panel"><h2>Vault credential roles</h2><p class="subtitle">Configured default and maximum lease lifetimes.</p>{{ table(vault_roles) }}</section>{% endif %}</div>\n{% elif view == \'permissions\' %}<p class="countline">Role purposes below describe the lab design. The tables show the actual database grants.</p><div class="role-cards"><article class="role-card"><h3>Application</h3><p>Read, insert and update orders within the application’s grants.</p></article><article class="role-card"><h3>Analyst</h3><p>Read permitted business columns; protected customer columns remain restricted.</p></article><article class="role-card"><h3>Administrator</h3><p>Perform administrative database operations within its grants.</p></article><article class="role-card"><h3>Monitor</h3><p>Read restricted monitoring views and session metadata.</p></article></div>{% if panels %}<div class="overview-stack"><section class="panel"><h2>Group membership</h2><p class="subtitle">Which database roles belong to each group.</p>{{ table(panels.members) }}</section><section class="panel"><h2>Table & column privileges</h2><p class="subtitle">Object, column, grantee and granted operation.</p>{{ table(panels.privileges) }}</section></div>{% endif %}{% endif %}\n</main></div></body></html>\n'


@app.route("/")
def index():
    show_own = request.args.get("own") == "1"
    errors, panels, vault_roles = [], None, None
    audit = events = {"cols": [], "rows": []}
    counts = {}
    try:
        panels = db_panels()
    except Exception as err:
        errors.append("Database panels unavailable: " + first_line(err))
    try:
        vault_roles = vault.vault_roles()
    except Exception as err:
        errors.append("Vault panel unavailable: " + first_line(err))
    try:
        audit, events, counts = summarize(show_own)
    except Exception as err:
        errors.append("Log panels unavailable: " + first_line(err))
    if vault.error:
        errors.append(vault.error)
    return render_template_string(TEMPLATE, errors=errors, panels=panels, vault_roles=vault_roles,
                                  audit=audit, events=events, counts=counts, show_own=show_own,
                                  max_lines=MAX_LINES)


from demo_ui import demo_bp
app.register_blueprint(demo_bp)
