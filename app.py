"""
forescout-lookup -- single/multi-IP Forescout host lookup web app.

No database, no session state -- every request is a live query through
the restricted EM key (see forescout_client.py). Renders whatever the
EM's wrapper returns; never assumes success.
"""
import io
import json
import os
import re
import secrets
import shutil
import signal
import ssl
import subprocess
import sys
import threading
import time
import zipfile
from datetime import datetime, timezone

from flask import Flask, Response, has_request_context, jsonify, redirect, render_template, request, send_file, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from forescout_client import (
    CASE_REF_RE, COMPANY_NAME_RE, LEVEL_RE, ForescoutClientError, admtap_apply, admtap_preview, admtap_restart, admtap_status,
    analyze_admission, analyze_tap, arp_list, db_check, license_usage,
    cleanup_preview, cleanup_run, cleanup_scan,
    build_techsupport_em, build_techsupport_window_appliance, clear_lookup_debug_log, clear_techsupport_log,
    bundle_roaming, collect_techsupport, correlate_bundles, debug_set_appliance, delete_techsupport_bundle, delete_uploaded_bundle,
    collect_techsupport_target, download_plugin_logs_zip, download_techsupport_bundle, get_admin_cidr, hostinfo, last_checked, list_appliances,
    list_databases, list_plugins, list_uploaded_bundles, lookup, matched_rules, policy_history, policy_tree, preview_techsupport,
    preview_techsupport_em, radius_bundle, radius_file, radius_live, raw_fields, roaming, run_show_errors, set_admin_cidr, tail_lookup_debug_log,
    tail_techsupport_log, trace_defaults, trace_list, trace_set, upload_bundle, valid_cidr, valid_ip,
    upload_bundle_part, finish_bundle_parts, abort_bundle_parts,
    valid_target,
    upload_pack, list_packs, pack_info, delete_pack, pack_preview, pack_run, pack_status, pack_kill, pack_runs,
    pack_output, pack_collect,
)

app = Flask(__name__)

# Bump on every build (David's standing instruction) -- match the
# GitHub Release tag exactly (e.g. a "v1.2.4" release -> "1.2.4" here).
# Confirmed live 2026-09-14 this had silently drifted (stuck at "1.1.0"
# through releases v1.2.0-v1.2.3, showing a version that didn't match
# what was actually downloadable) -- check this against the release tag
# on every build going forward, not just when a feature happens to touch
# app.py. Deployed-at is the process start time, not a hand-maintained
# date -- every deploy does a fresh `docker rm -f` + `docker run` (see
# start.sh), so this is always accurate without needing to remember to
# update it separately from the version string. Shown next to the page
# title (David's ask, 2026-09-12) and in the Help tab's own detail table.
APP_VERSION = "1.21.0"
APP_AUTHOR = "David"
DEPLOYED_AT = datetime.now(timezone.utc)

# The policy tree is cached in memory, but no longer for the life of the process: v1.10.1
# kept its first copy for ever, so policies added / edited on the EM after this app started
# never appeared and their matches couldn't be shown (2026-09-28). The EM side keeps its own
# disk cache and only re-parses when nptree.xml / nprules.xml change, so a refetch is cheap.
_tree_cache = {"tree": None, "fetched_at": 0}
TREE_CACHE_TTL = 300

# A pasted "IP,IP,IP..." could in principle fan out into an unbounded
# number of SSH round trips through the EM -- capped as a sanity limit,
# not confirmed with David as the right number.
MAX_LOOKUP_IPS = 10


# ---------------------------------------------------------------------
# Scheduled (future-start) debug -- fstool itself has no native delayed
# start (confirmed live: "fstool tech-support debug" only accepts a
# duration counted from now), so a genuinely future-dated start has to be
# implemented here. A self-rolled JSON-file job queue + a background
# polling thread, rather than pulling in a scheduler library (APScheduler
# + SQLAlchemy) -- fewer moving parts to trust for something that fires
# real config changes against a live NAC system, and no dependency on a
# library's own persistence/pickling behaviour surviving this container
# being redeployed (which happens often in a single work session).
# Persisted under /data (bind-mounted by start.sh) specifically so a
# pending job survives exactly that kind of redeploy.
# ---------------------------------------------------------------------
DATA_DIR = os.environ.get("FORESCOUT_DATA_DIR", "/data")
os.makedirs(DATA_DIR, exist_ok=True)

_DEPLOY_COUNT_PATH = os.path.join(DATA_DIR, "deploy_count.txt")


def _read_deploy_count():
    """Written by Deploy.sh on every real deploy (David's standing rule,
    2026-09-14) -- read fresh each request rather than cached at import
    time, since Deploy.sh writes it to the bind-mounted DATA_DIR from
    outside this process. Missing file (a pre-existing deployment from
    before this was added, or FORESCOUT_DATA_DIR pointed elsewhere) ->
    "?" rather than a crash or a misleading "1"."""
    try:
        with open(_DEPLOY_COUNT_PATH) as f:
            return f.read().strip()
    except OSError:
        return "?"


# ---------------------------------------------------------------------
# Login -- David's ask, 2026-08-26 (Phase D of the EM-hosted package):
# one Admin account, forced change on first login. Password hashed with
# werkzeug's own generate_password_hash/check_password_hash (already a
# Flask dependency -- no new package needed; check_password_hash does a
# timing-safe compare internally) and stored in /data/auth.json, never
# plaintext. Every route requires a session except /login itself and
# static assets -- gated via one before_request hook rather than
# decorating each view individually, so a route added later can't
# accidentally ship unauthenticated by omission.
#
# The initial password is generated fresh on first boot (not a fixed
# string baked into source -- this repo is public) and written once to
# INITIAL_PASSWORD_PATH plus stdout, so whoever deploys can retrieve it
# once; must_change_password then forces it to be replaced immediately.
#
# Generated eagerly at startup (below), not lazily on the first /login
# POST as this originally worked -- David's ask, 2026-09-14: Deploy.sh
# itself now waits for and prints this file so a fresh deploy shows the
# login on the console immediately, which only works if it already
# exists by the time the container reports healthy, not only after
# someone's first login attempt creates it.
# ---------------------------------------------------------------------
AUTH_PATH = os.path.join(DATA_DIR, "auth.json")
INITIAL_PASSWORD_PATH = os.path.join(DATA_DIR, "initial-admin-password.txt")

# Persisted, not regenerated each boot -- a fresh secret key on every
# container restart would silently log everyone out every redeploy,
# same class of annoyance the scheduled-jobs/data persistence above
# was already built to avoid.
_SECRET_KEY_PATH = os.path.join(DATA_DIR, "secret_key")
if os.path.isfile(_SECRET_KEY_PATH):
    with open(_SECRET_KEY_PATH) as f:
        app.secret_key = f.read().strip()
else:
    app.secret_key = secrets.token_hex(32)
    with open(_SECRET_KEY_PATH, "w") as f:
        f.write(app.secret_key)

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
# Only sent back over HTTPS -- this deployment always serves HTTPS once
# FORESCOUT_SSL_CERT is set (see the ssl_context wiring at the bottom
# of this file); a plain-HTTP dev run (FORESCOUT_SSL_CERT unset, e.g.
# the .230 deployment before Phase C) correctly gets a non-Secure
# cookie instead, since marking it Secure there would mean the browser
# silently never sends it back at all.
app.config["SESSION_COOKIE_SECURE"] = bool(os.environ.get("FORESCOUT_SSL_CERT"))


def _ensure_auth_exists():
    """Called once at startup (below), not lazily -- see the comment above
    AUTH_PATH. No-op if auth.json already exists (a redeploy into the same
    data dir must never silently reset the account)."""
    if os.path.isfile(AUTH_PATH):
        return
    initial_password = secrets.token_urlsafe(12)
    auth = {
        "username": "admin",
        "password_hash": generate_password_hash(initial_password),
        "must_change_password": True,
    }
    _save_auth(auth)
    with open(INITIAL_PASSWORD_PATH, "w") as f:
        f.write(initial_password + "\n")
    os.chmod(INITIAL_PASSWORD_PATH, 0o600)
    print(f"[forescout-lookup] Generated initial admin password: {initial_password}", flush=True)


def _load_auth():
    with open(AUTH_PATH) as f:
        return json.load(f)


def _save_auth(auth):
    tmp = AUTH_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(auth, f)
    os.replace(tmp, AUTH_PATH)


_ensure_auth_exists()


def _csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    return session["csrf_token"]


def _check_csrf():
    token = request.form.get("csrf_token", "")
    return bool(token) and secrets.compare_digest(token, session.get("csrf_token", ""))


_PUBLIC_PATHS = {"/login"}


@app.before_request
def _require_login():
    if request.path.startswith("/static/"):
        return
    if request.path in _PUBLIC_PATHS:
        return
    if not session.get("logged_in"):
        return redirect(url_for("login_route"))
    if _load_auth().get("must_change_password") and request.path != "/change-password":
        return redirect(url_for("change_password_route"))


@app.route("/login", methods=["GET", "POST"])
def login_route():
    error = None
    if request.method == "POST":
        auth = _load_auth()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if username == auth["username"] and check_password_hash(auth["password_hash"], password):
            session.clear()
            session["logged_in"] = True
            session["username"] = username
            _log_activity("login", username=username)
            if auth.get("must_change_password"):
                return redirect(url_for("change_password_route"))
            return redirect(url_for("index"))
        error = "Invalid username or password."
        _log_activity("login_failed", username=username)
    return render_template("login.html", error=error, csrf_token=_csrf_token())


@app.route("/logout", methods=["POST"])
def logout_route():
    if not _check_csrf():
        return redirect(url_for("login_route"))
    _log_activity("logout", username=session.get("username"))
    session.clear()
    return redirect(url_for("login_route"))


@app.route("/change-password", methods=["GET", "POST"])
def change_password_route():
    if not session.get("logged_in"):
        return redirect(url_for("login_route"))
    error = None
    if request.method == "POST":
        if not _check_csrf():
            error = "Session expired -- please try again."
        else:
            auth = _load_auth()
            old_password = request.form.get("old_password", "")
            new_password = request.form.get("new_password", "")
            confirm_password = request.form.get("confirm_password", "")
            if not check_password_hash(auth["password_hash"], old_password):
                error = "Current password is incorrect."
            elif len(new_password) < 8:
                error = "New password must be at least 8 characters."
            elif new_password != confirm_password:
                error = "New password and confirmation do not match."
            elif check_password_hash(auth["password_hash"], new_password):
                error = "Choose a password different from your current one."
            else:
                auth["password_hash"] = generate_password_hash(new_password)
                auth["must_change_password"] = False
                _save_auth(auth)
                if os.path.isfile(INITIAL_PASSWORD_PATH):
                    os.remove(INITIAL_PASSWORD_PATH)
                _log_activity("password_changed", username=session.get("username"))
                return redirect(url_for("index"))
    return render_template(
        "change_password.html", error=error, csrf_token=_csrf_token(),
        forced=_load_auth().get("must_change_password", False),
    )


# HTTPS certificate management -- only meaningful on the EM-hosted
# package (Deploy.sh), where /certs is a read-write volume and
# /host-apache-certs is a read-only mount of this EM's own Apache SSL
# dir. On the .230 deployment neither path exists, so this page just
# reports nothing to manage rather than erroring.
CERT_DIR = "/certs"
APACHE_CERT_MOUNT = "/host-apache-certs"


def _cert_info(cert_path):
    if not os.path.isfile(cert_path):
        return None
    try:
        proc = subprocess.run(
            ["openssl", "x509", "-in", cert_path, "-noout", "-subject", "-issuer", "-enddate", "-fingerprint", "-sha256"],
            capture_output=True, text=True, timeout=5,
        )
    except OSError as exc:
        return {"error": str(exc)}
    if proc.returncode != 0:
        return {"error": proc.stderr.strip() or "openssl could not read this file."}
    info = {}
    for line in proc.stdout.splitlines():
        if line.startswith("subject="):
            info["subject"] = line[len("subject="):].strip()
        elif line.startswith("issuer="):
            info["issuer"] = line[len("issuer="):].strip()
        elif line.startswith("notAfter="):
            info["expires"] = line[len("notAfter="):].strip()
        elif line.startswith("sha256 Fingerprint="):
            info["fingerprint"] = line[len("sha256 Fingerprint="):].strip()
    return info


def _key_is_encrypted(key_path):
    try:
        with open(key_path) as f:
            return "ENCRYPTED" in f.read()
    except OSError:
        return False


def _verify_cert_key(cert_path, key_path, password):
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert_path, key_path, password=password or None)
        return True, None
    except (ssl.SSLError, OSError) as exc:
        return False, str(exc)


def _render_certs_page(error=None, message=None):
    apache_cert_path = os.path.join(APACHE_CERT_MOUNT, "cert.pem")
    apache_key_path = os.path.join(APACHE_CERT_MOUNT, "private.key")
    apache = _cert_info(apache_cert_path) if os.path.isfile(apache_cert_path) else None
    return render_template(
        "certs.html",
        current=_cert_info(os.path.join(CERT_DIR, "cert.pem")),
        apache=apache,
        apache_key_encrypted=_key_is_encrypted(apache_key_path) if apache else False,
        certs_dir_available=os.path.isdir(CERT_DIR),
        csrf_token=_csrf_token(),
        error=error,
        message=message,
    )


@app.route("/admin/certs", methods=["GET"])
def certs_route():
    if not session.get("logged_in"):
        return redirect(url_for("login_route"))
    return _render_certs_page()


@app.route("/admin/certs/apply", methods=["POST"])
def certs_apply_route():
    if not session.get("logged_in"):
        return redirect(url_for("login_route"))
    if not _check_csrf():
        return _render_certs_page(error="Session expired -- please try again.")
    if not os.path.isdir(CERT_DIR):
        return _render_certs_page(error="No writable certificate directory on this deployment.")

    source = request.form.get("source")
    password = request.form.get("password", "")
    tmp_cert = os.path.join(CERT_DIR, "cert.pem.new")
    tmp_key = os.path.join(CERT_DIR, "private.key.new")

    try:
        if source == "apache":
            src_cert = os.path.join(APACHE_CERT_MOUNT, "cert.pem")
            src_key = os.path.join(APACHE_CERT_MOUNT, "private.key")
            if not os.path.isfile(src_cert) or not os.path.isfile(src_key):
                raise ValueError("This EM's Apache cert/key could not be found.")
            shutil.copyfile(src_cert, tmp_cert)
            shutil.copyfile(src_key, tmp_key)
        elif source == "upload":
            cert_file = request.files.get("cert_file")
            key_file = request.files.get("key_file")
            if not cert_file or not key_file or not cert_file.filename or not key_file.filename:
                raise ValueError("Both a certificate file and a private key file are required.")
            cert_file.save(tmp_cert)
            key_file.save(tmp_key)
        else:
            raise ValueError("Unknown certificate source.")

        ok, err = _verify_cert_key(tmp_cert, tmp_key, password)
        if not ok:
            raise ValueError(f"That cert/key could not be loaded: {err}")

        os.replace(tmp_cert, os.path.join(CERT_DIR, "cert.pem"))
        os.replace(tmp_key, os.path.join(CERT_DIR, "private.key"))
        os.chmod(os.path.join(CERT_DIR, "private.key"), 0o600)
        pw_path = os.path.join(CERT_DIR, "key_password.txt")
        if password:
            with open(pw_path, "w") as f:
                f.write(password)
            os.chmod(pw_path, 0o600)
        elif os.path.isfile(pw_path):
            os.remove(pw_path)
    except ValueError as exc:
        for p in (tmp_cert, tmp_key):
            if os.path.isfile(p):
                os.remove(p)
        return _render_certs_page(error=str(exc))

    _log_activity("cert_updated", username=session.get("username"), source=source)
    # Werkzeug's dev server can't hot-swap a TLS cert mid-process -- the
    # container's --restart unless-stopped policy (Deploy.sh) is what
    # actually applies this, by bringing the process back up with the
    # new file already in place.
    threading.Timer(1.0, lambda: os._exit(0)).start()
    return _render_certs_page(
        message="New certificate saved. Restarting the service now to apply it -- this page will be unreachable for a few seconds."
    )


def _render_setup_page(error=None, message=None):
    try:
        admin_cidr = get_admin_cidr().get("admin_cidr")
    except ForescoutClientError as exc:
        admin_cidr = None
        error = error or f"Could not read the current setting from the EM: {exc}"
    return render_template(
        "setup.html", admin_cidr=admin_cidr, csrf_token=_csrf_token(), error=error, message=message,
    )


@app.route("/admin/setup", methods=["GET"])
def setup_route():
    if not session.get("logged_in"):
        return redirect(url_for("login_route"))
    return _render_setup_page()


@app.route("/admin/setup/admin_cidr", methods=["POST"])
def setup_admin_cidr_route():
    if not session.get("logged_in"):
        return redirect(url_for("login_route"))
    if not _check_csrf():
        return _render_setup_page(error="Session expired -- please try again.")
    cidr = request.form.get("admin_cidr", "").strip()
    if not valid_cidr(cidr):
        return _render_setup_page(error=f"'{cidr}' is not a valid CIDR (expected e.g. 192.168.1.0/24 or 0.0.0.0/0).")
    try:
        result = set_admin_cidr(cidr)
    except ForescoutClientError as exc:
        return _render_setup_page(error=f"Could not apply this on the EM: {exc}")
    _log_activity("admin_cidr_changed", username=session.get("username"), admin_cidr=cidr)
    if not result.get("firewall_confirmed"):
        return _render_setup_page(
            error=f"Set to {cidr}, but the firewall rule could not be confirmed via iptables on the EM -- check by hand."
        )
    return _render_setup_page(message=f"Access restricted to {cidr}. The firewall rule is confirmed active.")


@app.route("/admin/certs/export-apache", methods=["GET"])
def certs_export_apache_route():
    if not session.get("logged_in"):
        return redirect(url_for("login_route"))
    src_cert = os.path.join(APACHE_CERT_MOUNT, "cert.pem")
    src_key = os.path.join(APACHE_CERT_MOUNT, "private.key")
    if not os.path.isfile(src_cert) or not os.path.isfile(src_key):
        return redirect(url_for("certs_route"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.write(src_cert, "cert.pem")
        zf.write(src_key, "private.key")
    buf.seek(0)
    _log_activity("cert_exported", username=session.get("username"))
    return send_file(buf, mimetype="application/zip", as_attachment=True, download_name="apache-cert.zip")


JOBS_PATH = os.path.join(DATA_DIR, "scheduled_debug_jobs.json")
LOG_PATH = os.path.join(DATA_DIR, "scheduled_debug_log.jsonl")

_jobs_lock = threading.Lock()


def _load_jobs():
    if not os.path.isfile(JOBS_PATH):
        return []
    try:
        with open(JOBS_PATH) as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return []


def _save_jobs(jobs):
    tmp = JOBS_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(jobs, f)
    os.replace(tmp, JOBS_PATH)


def schedule_debug_job(target, spec, start_epoch):
    """Persists a pending future debug start; _scheduler_loop picks it up once start_epoch arrives."""
    with _jobs_lock:
        jobs = _load_jobs()
        job_id = f"{int(time.time() * 1000)}-{os.urandom(3).hex()}"
        jobs.append({
            "id": job_id, "target": target, "spec": spec, "start_epoch": start_epoch, "created_at": int(time.time()),
        })
        _save_jobs(jobs)
    return job_id


def cancel_debug_job(job_id):
    with _jobs_lock:
        jobs = _load_jobs()
        remaining = [j for j in jobs if j["id"] != job_id]
        removed = len(remaining) != len(jobs)
        _save_jobs(remaining)
    return removed


def _spec_display(spec):
    """"sw:4:60,dot1x:4:60" -> "sw@4 (60m), dot1x@4 (60m)" -- human display for the pending-jobs card."""
    parts = []
    for item in spec.split(","):
        plugin, level, minutes = item.split(":")
        parts.append(f"{plugin}@{level} ({minutes}m)")
    return ", ".join(parts)


def get_pending_jobs():
    with _jobs_lock:
        jobs = _load_jobs()
    jobs.sort(key=lambda j: j["start_epoch"])
    # UTC explicitly, not the container's or browser's local time -- avoids
    # a mismatch between whatever timezone this container happens to run
    # in and whatever the browser used to compute the epoch in the first
    # place. Unambiguous either way.
    for j in jobs:
        j["start_display"] = datetime.fromtimestamp(j["start_epoch"], tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        j["spec_display"] = _spec_display(j["spec"])
    return jobs


def _fire_job(job):
    """Runs at (or shortly after) the scheduled start time -- fires the exact same debug_set_appliance() the
    interactive "Start debug" button uses. Outcome is appended to LOG_PATH since nothing is watching a
    background thread's return value; David can check whether it actually fired correctly after the fact."""
    entry = {"fired_at": int(time.time()), "target": job["target"], "spec": job["spec"], "job_id": job["id"]}
    try:
        entry["result"] = debug_set_appliance(job["target"], job["spec"])
        entry["ok"] = True
    except ForescoutClientError as e:
        entry["ok"] = False
        entry["error"] = str(e)
    with open(LOG_PATH, "a") as f:
        f.write(json.dumps(entry) + "\n")


def _scheduler_loop():
    """Background poller, checked every 15s -- not a precision scheduler (a job can fire up to ~15s late), fine
    for a debug window measured in minutes/hours."""
    while True:
        now = int(time.time())
        with _jobs_lock:
            jobs = _load_jobs()
            due = [j for j in jobs if j["start_epoch"] <= now]
            remaining = [j for j in jobs if j["start_epoch"] > now]
            if due:
                _save_jobs(remaining)
        for job in due:
            _fire_job(job)
        time.sleep(15)


threading.Thread(target=_scheduler_loop, daemon=True).start()


# ---------------------------------------------------------------------
# Advanced Trace -- David's ask, 2026-08-26: an "Enhance Trace" feature
# in the Tech Support Bundle Generator, exposing
# /usr/local/forescout/etc/fstrace.properties per box (EM or a specific
# appliance), each category tickable on/off with a level, alongside its
# captured-once default (webapp-query.py's own job -- see tracelist),
# plus a "revert to default" button and a timed auto-revert. Same
# self-rolled JSON-queue + daemon-thread pattern as the scheduled-debug-
# jobs above -- the revert itself re-fetches that target's captured
# defaults at fire time (tracedefaults) rather than carrying its own
# copy, so there is exactly one source of truth for "what counts as
# default," not two that could drift apart.
# ---------------------------------------------------------------------
TRACE_JOBS_PATH = os.path.join(DATA_DIR, "trace_jobs.json")
TRACE_LOG_PATH = os.path.join(DATA_DIR, "trace_revert_log.jsonl")

_trace_jobs_lock = threading.Lock()


def _load_trace_jobs():
    if not os.path.isfile(TRACE_JOBS_PATH):
        return []
    try:
        with open(TRACE_JOBS_PATH) as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return []


def _save_trace_jobs(jobs):
    tmp = TRACE_JOBS_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(jobs, f)
    os.replace(tmp, TRACE_JOBS_PATH)


def schedule_trace_revert(target, revert_epoch):
    """Persists a pending auto-revert; _trace_scheduler_loop fires it once revert_epoch arrives. A target
    already has a pending revert -> replaced, not stacked -- only one "back to default at X" makes sense
    for a given box at a time (applying a new set of changes with its own duration should reset the
    clock, not queue a second, earlier revert behind it)."""
    with _trace_jobs_lock:
        jobs = [j for j in _load_trace_jobs() if j["target"] != target]
        job_id = f"{int(time.time() * 1000)}-{os.urandom(3).hex()}"
        jobs.append({
            "id": job_id, "target": target, "revert_epoch": revert_epoch, "created_at": int(time.time()),
        })
        _save_trace_jobs(jobs)
    return job_id


def cancel_trace_revert(job_id):
    with _trace_jobs_lock:
        jobs = _load_trace_jobs()
        remaining = [j for j in jobs if j["id"] != job_id]
        removed = len(remaining) != len(jobs)
        _save_trace_jobs(remaining)
    return removed


def get_pending_trace_reverts():
    with _trace_jobs_lock:
        jobs = _load_trace_jobs()
    jobs.sort(key=lambda j: j["revert_epoch"])
    for j in jobs:
        j["revert_display"] = datetime.fromtimestamp(j["revert_epoch"], tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return jobs


def _fire_trace_revert(job):
    """Runs at (or shortly after) the scheduled revert time -- re-fetches the target's captured defaults
    fresh (not a copy taken when the job was scheduled) and applies them via the same trace_set() the
    interactive Revert button uses. Outcome appended to TRACE_LOG_PATH, same reasoning as _fire_job's own
    LOG_PATH -- nothing is watching a background thread's return value directly."""
    entry = {"fired_at": int(time.time()), "target": job["target"], "job_id": job["id"]}
    try:
        defaults = trace_defaults(job["target"]).get("defaults", {})
        if defaults:
            changes = {name: (v["enabled"], v["level"]) for name, v in defaults.items()}
            entry["result"] = trace_set(job["target"], changes)
        entry["ok"] = True
    except ForescoutClientError as e:
        entry["ok"] = False
        entry["error"] = str(e)
    with open(TRACE_LOG_PATH, "a") as f:
        f.write(json.dumps(entry) + "\n")


def _trace_scheduler_loop():
    while True:
        now = int(time.time())
        with _trace_jobs_lock:
            jobs = _load_trace_jobs()
            due = [j for j in jobs if j["revert_epoch"] <= now]
            remaining = [j for j in jobs if j["revert_epoch"] > now]
            if due:
                _save_trace_jobs(remaining)
        for job in due:
            _fire_trace_revert(job)
        time.sleep(15)


threading.Thread(target=_trace_scheduler_loop, daemon=True).start()


# ---------------------------------------------------------------------
# Appliance "Run Show Errors" -- fires `fstool tech-support --review
# --show-errors` (confirmed live: a real, several-minutes-long, unscoped
# snapshot, not a quick check) on one or more appliances at once. Each
# run is its own background thread rather than blocking the request that
# started it; the UI polls per-run status. Persisted to /data (same
# volume/pattern as the debug scheduler above) purely so a run in
# progress survives this app being redeployed mid-poll -- unlike the
# debug scheduler, nothing here needs to survive a full process restart
# functionally (a run that was mid-flight when the container restarted
# can't be resumed, its SSH command just dies with it), so this is
# read-back convenience more than correctness-critical persistence.
# ---------------------------------------------------------------------
RUNS_PATH = os.path.join(DATA_DIR, "appliance_runs.json")
_runs_lock = threading.Lock()


def _load_runs():
    if not os.path.isfile(RUNS_PATH):
        return []
    try:
        with open(RUNS_PATH) as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return []


def _save_runs(runs):
    tmp = RUNS_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(runs, f)
    os.replace(tmp, RUNS_PATH)


def _update_run(run_id, **fields):
    with _runs_lock:
        runs = _load_runs()
        for r in runs:
            if r["id"] == run_id:
                r.update(fields)
                break
        _save_runs(runs)


def start_show_errors_run(target, duration):
    """
    Returns None (starts nothing) if a run is already active for this
    target -- checked and the new record inserted under the same lock,
    so two near-simultaneous requests can't both slip past the check and
    start two runs against the same appliance at once. Same reasoning as
    debug/tech-support's existing "still active" refusals, just for this
    verb instead.
    """
    run_id = f"{int(time.time() * 1000)}-{os.urandom(3).hex()}"
    with _runs_lock:
        runs = _load_runs()
        if any(r["target"] == target and r["status"] == "running" for r in runs):
            return None
        runs.append({
            "id": run_id, "target": target, "duration": duration, "status": "running",
            "started_at": int(time.time()), "finished_at": None, "result": None, "error": None,
        })
        _save_runs(runs)

    def _worker():
        try:
            result = run_show_errors(target, duration)
            _update_run(run_id, status="complete", finished_at=int(time.time()), result=result)
        except ForescoutClientError as e:
            _update_run(run_id, status="failed", finished_at=int(time.time()), error=str(e))

    threading.Thread(target=_worker, daemon=True).start()
    return run_id


def get_run(run_id):
    with _runs_lock:
        runs = _load_runs()
    for r in runs:
        if r["id"] == run_id:
            return r
    return None


def get_active_appliance_runs():
    """
    Every currently-running appliance job, straight from disk -- not
    client-side JS memory, so a page reload (or a second browser tab)
    doesn't lose track of a job someone already started, and the "Run
    Show Errors" button can refuse a duplicate start for a target that's
    already going.
    """
    with _runs_lock:
        runs = _load_runs()
    active = [r for r in runs if r["status"] == "running"]
    for r in active:
        r["started_display"] = _fmt_utc(r["started_at"])
    active.sort(key=lambda r: r["started_at"])
    return active


# ---------------------------------------------------------------------
# Live Analyze tab (High Admission Root-Cause Tracing) -- runs
# high-admission-trace.sh's `analyze` mode, either live against a target
# or against a tech-support bundle already built in the Tech Support tab
# (bundle_path set). Same background-thread + JSON-file tracking pattern
# as the appliance "Run Show Errors" runs above -- a real bundle analysis
# measured ~110s against an 867MB real bundle, too long to block a
# request on. "key" is the bundle path when analyzing a bundle, else the
# target -- used for both display and the duplicate-run guard.
# ---------------------------------------------------------------------

# A bundle-mode analyze run never contacts any live target at all (the
# bundle is unpacked and read directly on the EM) -- target is purely a
# display label there. Needs to merely satisfy valid_target's IP-or-
# hostname shape check, not name a real box; a bare word like "EM" has
# no dot and fails that check before the request even reaches the EM
# (confirmed live -- the exact bug this constant fixes).
BUNDLE_ANALYZE_PLACEHOLDER_TARGET = "bundle.local"

ANALYZE_RUNS_PATH = os.path.join(DATA_DIR, "analyze_runs.json")
_analyze_runs_lock = threading.Lock()


def _load_analyze_runs():
    if not os.path.isfile(ANALYZE_RUNS_PATH):
        return []
    try:
        with open(ANALYZE_RUNS_PATH) as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return []


def _save_analyze_runs(runs):
    tmp = ANALYZE_RUNS_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(runs, f)
    os.replace(tmp, ANALYZE_RUNS_PATH)


def _update_analyze_run(run_id, **fields):
    with _analyze_runs_lock:
        runs = _load_analyze_runs()
        for r in runs:
            if r["id"] == run_id:
                r.update(fields)
                break
        _save_analyze_runs(runs)


def start_analyze_run(target, bundle_path, window, switch_filter, top_n, spike_n, stale_days):
    key = bundle_path or target
    run_id = f"{int(time.time() * 1000)}-{os.urandom(3).hex()}"
    with _analyze_runs_lock:
        runs = _load_analyze_runs()
        if any(r["key"] == key and r["status"] == "running" for r in runs):
            return None
        runs.append({
            "id": run_id, "key": key, "target": target, "bundle": bundle_path, "status": "running",
            "started_at": int(time.time()), "finished_at": None, "result": None, "error": None,
        })
        _save_analyze_runs(runs)

    def _worker():
        try:
            result = analyze_admission(
                target, bundle_path=bundle_path, window=window, switch_filter=switch_filter,
                top_n=top_n, spike_n=spike_n, stale_days=stale_days,
            )
            _update_analyze_run(run_id, status="complete", finished_at=int(time.time()), result=result)
        except ForescoutClientError as e:
            _update_analyze_run(run_id, status="failed", finished_at=int(time.time()), error=str(e))

    threading.Thread(target=_worker, daemon=True).start()
    return run_id


# Database check (Appliances tab, David 2026-10-01) -- compares every box's Postgres tables.
# Core tables: present on the EM and every appliance on 9.1.x (checked on the lab, 5 boxes); a box
# without one where its peers have it is a real fault. Any other table missing vs. peers is shown as
# a quiet difference -- plugin tables (e.g. of_device/of_library/of_prop) exist only where that
# plugin is installed. Sizes: an absolute ceiling, or far bigger than the same table on the peers.
DB_CORE_TABLES = {
    "source_log": "roaming history and the identity cross-check in IP Lookup can't be built for hosts on this box",
    "hostinfo": "host properties for hosts on this box",
    "eval_status": "policy evaluation state for hosts on this box",
    "np_action": "policy action history for hosts on this box",
    "np_rules": "the policy rule index used for evaluation",
    "np_outcomes": "policy match results",
    "userinfo": "user / login data",
    "devinfo": "device information",
    "mac_ip": "MAC-to-IP mappings (switch port lookups)",
    "events": "event logging",
    "audit": "the audit trail",
    "conf_params": "configuration parameters",
    "policy_trend_minutes": "policy trend charts",
    "detected_macs": "MAC detection",
    "eval_action_calls": "action call tracking",
}
DB_LARGE_BYTES = 5 * 1024 ** 3         # any table this big is flagged
DB_LARGE_RATIO = 10                    # ...or this many times the peers' median for the same table
DB_RATIO_MIN_BYTES = 500 * 1024 ** 2   # (only for tables at least this big, so tiny tables aren't noise)


def _fmt_bytes(n):
    for unit in ("B", "kB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit in ("B", "kB") else f"{n:.1f} {unit}"
        n /= 1024


def analyze_db_check(data):
    """dbcheck's raw per-box table lists -> alerts + a per-box summary.
    red: a box's database didn't answer; a CORE table its peers have is missing.
    amber: a table over DB_LARGE_BYTES, or (appliances only) >= DB_LARGE_RATIO x the other appliances' median
    for that table (and >= DB_RATIO_MIN_BYTES).
    info: any other table its peers have but this box lacks (often a plugin not installed here).
    Peers: appliances are compared with the other appliances; the EM only with what EVERY appliance has
    (it carries EM-only tables of its own)."""
    boxes = data.get("boxes") or []
    ok = [b for b in boxes if b.get("ok")]
    em = next((b for b in ok if b.get("is_em")), None)
    apps = [b for b in ok if not b.get("is_em")]
    alerts = []
    for b in boxes:
        if not b.get("ok"):
            alerts.append({"level": "red", "box": b["target"], "kind": "Database did not answer",
                           "detail": b.get("error") or "unknown error",
                           "impact": "nothing that reads this box's database (lookups, roaming, policy history) can work"})
    differs = {}
    for b in ok:
        mine = set(b["tables"])
        if b.get("is_em"):
            if not apps:
                continue
            expected = set.intersection(*[set(a["tables"]) for a in apps])
            peers_note = f"on all {len(apps)} appliance(s)"
        else:
            others = [a for a in apps if a is not b]
            if not others:
                # the only appliance: hold it to the core tables the EM has (every box carries those)
                if em is None:
                    continue
                expected = set(em["tables"]) & set(DB_CORE_TABLES)
                peers_note = "on the EM"
                missing = sorted(expected - mine)
                for t in missing:
                    alerts.append({"level": "red", "box": b["target"], "kind": f"Missing table: {t}",
                                   "detail": f"present {peers_note}, not on this box", "impact": DB_CORE_TABLES[t]})
                continue
            counts = {}
            for a in others:
                for t in a["tables"]:
                    counts[t] = counts.get(t, 0) + 1
            expected = {t for t, c in counts.items() if c > len(others) / 2}
            peers_note = f"on most of the other {len(others)} appliance(s)"
        missing = sorted(expected - mine)
        for t in missing:
            if t in DB_CORE_TABLES:
                alerts.append({"level": "red", "box": b["target"], "kind": f"Missing table: {t}",
                               "detail": f"present {peers_note}, not on this box", "impact": DB_CORE_TABLES[t]})
        other = [t for t in missing if t not in DB_CORE_TABLES]
        if other:
            differs[b["target"]] = other
    for b in ok:
        # sizes only against the same role: the EM holds estate-wide data (e.g. policy trends from
        # every appliance -- 57x an appliance's on the lab), so it gets the absolute ceiling only
        peers = [] if b.get("is_em") else [p for p in apps if p is not b]
        for t, size in b["tables"].items():
            peer_sizes = sorted(p["tables"][t] for p in peers if t in p["tables"])
            median = peer_sizes[len(peer_sizes) // 2] if peer_sizes else 0
            if size >= DB_LARGE_BYTES:
                why = f"{_fmt_bytes(size)} (over {_fmt_bytes(DB_LARGE_BYTES)})"
            elif size >= DB_RATIO_MIN_BYTES and median > 0 and size >= DB_LARGE_RATIO * median:
                why = f"{_fmt_bytes(size)}, {size / median:.0f}x the other appliances' median ({_fmt_bytes(median)})"
            else:
                continue
            alerts.append({"level": "amber", "box": b["target"], "kind": f"Large table: {t}", "detail": why,
                           "impact": "slows queries and lookups that read it on this box; check with Forescout support "
                                     "before clearing anything"})
    order = {"red": 0, "amber": 1}
    alerts.sort(key=lambda a: (order[a["level"]], a["box"], a["kind"]))
    summary = []
    for b in boxes:
        tables = b.get("tables") or {}
        top = sorted(tables.items(), key=lambda x: -x[1])[:3]
        summary.append({
            "box": b["target"], "is_em": b.get("is_em", False), "ok": b.get("ok", False),
            "database": b.get("database"), "table_count": len(tables),
            "total": _fmt_bytes(sum(tables.values())) if tables else "-",
            "largest": ", ".join(f"{n} {_fmt_bytes(v)}" for n, v in top) or "-",
            "differs": differs.get(b["target"], []),
        })
    return {"generated": data.get("generated"), "alerts": alerts, "boxes": summary,
            "offline": data.get("offline") or [],
            "thresholds": f"core table missing vs peers = red; table over {_fmt_bytes(DB_LARGE_BYTES)}, or "
                          f"{DB_LARGE_RATIO}x the other appliances' median (appliances, tables over {_fmt_bytes(DB_RATIO_MIN_BYTES)}) = amber"}


# Pre-lookup database check (David 2026-10-01: "a basic check before any IP Lookup"): the same
# Database check, cached so a burst of lookups pays for it once; the Appliances-tab button always
# runs it fresh and refreshes this. Never blocks a lookup -- a failed check is reported, not raised.
DB_CHECK_CACHE_TTL = 15 * 60
DB_CHECK_FAIL_TTL = 60   # a failed check is retried after a minute, not every lookup
_db_check_cache = {"at": 0.0, "report": None}
_db_check_lock = threading.Lock()


def get_db_check(force=False):
    """The Database check report (analyze_db_check) plus checked_at/checked_display/cached, or
    {"error": ...} when the check itself could not run."""
    with _db_check_lock:
        cached = _db_check_cache["report"]
        age = time.time() - _db_check_cache["at"]
        if not force and cached is not None and age < (DB_CHECK_FAIL_TTL if cached.get("error") else DB_CHECK_CACHE_TTL):
            return dict(cached, cached=True)
        try:
            report = analyze_db_check(db_check())
        except ForescoutClientError as e:
            report = {"error": str(e)}
        now = time.time()
        report["checked_at"] = int(now)
        report["checked_display"] = datetime.fromtimestamp(now, tz=timezone.utc).strftime("%H:%M UTC")
        _db_check_cache.update(at=now, report=report)
        return dict(report, cached=False)


LIVE_ANALYZE_ALL = "all"
LIVE_REPORT_LABELS = {"adm": "Admission sources", "tap": "TAP endpoints"}


def _run_live_report(report, target, params):
    """One live high-admission-trace.sh report against one target -- `analyze` (admission
    sources, switch/port/MAC) or `tap` (which endpoints keep it in Admission TAP control)."""
    if report == "tap":
        return analyze_tap(target, window=params["window"], top_n=params["top_n"], history_days=params["history_days"])
    return analyze_admission(
        target, window=params["window"], switch_filter=params["switch_filter"],
        top_n=params["top_n"], spike_n=params["spike_n"], stale_days=params["stale_days"],
    )


def start_live_analyze_run(target, report, params):
    """
    Live Analyze tab's Run button (David, 2026-09-30 -- "add this to the app": the EM running
    the admission reports across its appliances). report "adm" or "tap"; target one EM/appliance
    address or LIVE_ANALYZE_ALL = every ONLINE managed appliance, one report section each, run in
    turn (the same one-at-a-time, per-part-progress shape as the bundle review). An appliance
    that fails is reported in its section and the rest still run; the run only fails if every
    one did. Offline appliances are listed, not attempted. Same analyze_runs.json tracking and
    /api/analyze_run/<id> polling as every other analyze run.
    """
    key = f"live:{report}:{target}"
    run_id = f"{int(time.time() * 1000)}-{os.urandom(3).hex()}"
    label = LIVE_REPORT_LABELS[report]
    multi = target == LIVE_ANALYZE_ALL
    with _analyze_runs_lock:
        runs = _load_analyze_runs()
        if any(r["key"] == key and r["status"] == "running" for r in runs):
            return None
        runs.append({
            "id": run_id, "key": key, "kind": "multi" if multi else report, "report": report,
            "target": "all online appliances" if multi else target, "bundle": None, "targets": [],
            "phase": 0, "status": "running",
            "started_at": int(time.time()), "finished_at": None, "result": None, "error": None,
        })
        _save_analyze_runs(runs)

    def _worker():
        if not multi:
            try:
                result = _run_live_report(report, target, params)
                _update_analyze_run(run_id, status="complete", finished_at=int(time.time()), result=result)
            except ForescoutClientError as e:
                _update_analyze_run(run_id, status="failed", finished_at=int(time.time()), error=str(e))
            return
        try:
            appliances = list_appliances().get("appliances") or []
        except ForescoutClientError as e:
            _update_analyze_run(run_id, status="failed", finished_at=int(time.time()),
                                error=f"Could not list the appliances: {e}")
            return
        targets = [a["address"] for a in appliances if a.get("online") and not a.get("is_em")]
        offline = [a["address"] for a in appliances if not a.get("online") and not a.get("is_em")]
        if not targets:
            _update_analyze_run(run_id, status="failed", finished_at=int(time.time()),
                                error="No online managed appliances to run on."
                                      + (f" Offline: {', '.join(offline)}." if offline else ""))
            return
        _update_analyze_run(run_id, targets=targets)
        rule = "=" * 78
        sections, failures = [], 0
        for i, t in enumerate(targets):
            _update_analyze_run(run_id, phase=i)
            try:
                body = _run_live_report(report, t, params).get("output") or "(no output)"
            except ForescoutClientError as e:
                failures += 1
                body = f"FAILED: {e}"
            sections.append(f"{rule}\n{i + 1}/{len(targets)} -- {label}: {t}\n{rule}\n\n{body}")
        header = (f"{label} -- {len(targets)} online appliance(s): {', '.join(targets)}\n"
                  + (f"Offline, not run: {', '.join(offline)}\n" if offline else "")
                  + (f"{failures} of {len(targets)} FAILED -- see the section(s) marked FAILED below.\n" if failures else "")
                  + "\n")
        output = header + "\n\n".join(sections)
        if failures == len(targets):
            _update_analyze_run(run_id, status="failed", finished_at=int(time.time()),
                                error="Every appliance failed:\n" + output[-3000:])
        else:
            _update_analyze_run(run_id, status="complete", finished_at=int(time.time()), result={"output": output})

    threading.Thread(target=_worker, daemon=True).start()
    return run_id


def start_review_run(paths, gap, context, top_n):
    """
    Upload & Review Bundle tab's one "Review ticked bundles" button (David,
    2026-09-23 -- replaces the separate Correlate and per-row "Analyze
    admissions" buttons, after he ran Analyze admissions on a customer bundle
    and, reasonably, found none of the label findings, which only the
    Correlate report carried). One background run, one report:
      Part 1 -- bundle-correlate.py over every ticked bundle: the ranked
                Findings (all the case detectors, label/host-identity checks
                included), clocks, EM<->appliance timeline, health, sweeps.
      Part 2 -- high-admission-trace.sh's admission analysis, per bundle.
    A part that fails is reported in place and the rest still runs -- the
    run only fails if every part did. "phase" tells the progress UI which
    step is running. Rides the same analyze_runs.json tracking and
    /api/analyze_run/<id> polling as every other analyze; the duplicate-run
    guard keys on the sorted path set.
    """
    key = "review:" + ",".join(sorted(paths))
    run_id = f"{int(time.time() * 1000)}-{os.urandom(3).hex()}"
    names = [os.path.basename(p) for p in paths]
    with _analyze_runs_lock:
        runs = _load_analyze_runs()
        if any(r["key"] == key and r["status"] == "running" for r in runs):
            return None
        runs.append({
            "id": run_id, "key": key, "kind": "review", "target": BUNDLE_ANALYZE_PLACEHOLDER_TARGET,
            "bundle": ", ".join(names), "bundles": names, "phase": 0, "status": "running",
            "started_at": int(time.time()), "finished_at": None, "result": None, "error": None,
        })
        _save_analyze_runs(runs)

    def _worker():
        rule = "=" * 78
        sections = []
        failures = 0
        identity = []
        try:
            corr = correlate_bundles(paths, gap=gap, context=context, top_n=top_n)
            identity = corr.get("bundles") or []
            body = corr.get("output") or "(no output)"
        except ForescoutClientError as e:
            failures += 1
            body = f"FAILED: {e}"
        sections.append(f"{rule}\nPART 1 -- Findings, correlation and host/label checks ({len(paths)} bundle(s))\n{rule}\n\n{body}")
        for i, (path, name) in enumerate(zip(paths, names), start=1):
            _update_analyze_run(run_id, phase=i)
            try:
                adm = analyze_admission(
                    BUNDLE_ANALYZE_PLACEHOLDER_TARGET, bundle_path=path, window="1h", switch_filter=None,
                    top_n=10, spike_n=5, stale_days=7,
                )
                body = adm.get("output") or "(no output)"
            except ForescoutClientError as e:
                failures += 1
                body = f"FAILED: {e}"
            sections.append(f"{rule}\nPART 2.{i} -- Admission analysis: {name}\n{rule}\n\n{body}")
        total = 1 + len(paths)
        header = (f"Bundle review -- {len(paths)} bundle(s): {', '.join(names)}\n"
                  f"Part 1 carries the ranked Findings for every bundle; Part 2 is the admission analysis per bundle."
                  + (f"\n{failures} of {total} part(s) FAILED -- see the part(s) marked FAILED below." if failures else "")
                  + "\n\n")
        result = {"bundles": identity, "output": header + "\n\n".join(sections)}
        if failures == total:
            _update_analyze_run(run_id, status="failed", finished_at=int(time.time()),
                                error="Every part of the review failed:\n" + result["output"][-3000:])
        else:
            _update_analyze_run(run_id, status="complete", finished_at=int(time.time()), result=result)

    threading.Thread(target=_worker, daemon=True).start()
    return run_id


def start_radius_run(source, label, fn):
    """RADIUS log analysis (David, 2026-09-22) -- one background run shape for all three
    inputs (a live target + window, a bundle on the EM, an uploaded/pasted log); fn is the
    forescout_client call that does it. Tracked and polled like every other analyze run
    (kind "radius")."""
    run_key = f"radius:{source}"
    run_id = f"{int(time.time() * 1000)}-{os.urandom(3).hex()}"
    with _analyze_runs_lock:
        runs = _load_analyze_runs()
        if any(r["key"] == run_key and r["status"] == "running" for r in runs):
            return None
        runs.append({
            "id": run_id, "key": run_key, "kind": "radius", "target": label,
            "bundle": label, "status": "running",
            "started_at": int(time.time()), "finished_at": None, "result": None, "error": None,
        })
        _save_analyze_runs(runs)

    def _worker():
        try:
            result = fn()
            _update_analyze_run(run_id, status="complete", finished_at=int(time.time()), result=result)
        except ForescoutClientError as e:
            _update_analyze_run(run_id, status="failed", finished_at=int(time.time()), error=str(e))

    threading.Thread(target=_worker, daemon=True).start()
    return run_id


def start_bundle_roaming_run(path, key):
    """Upload & Review view's Roaming box: where one device was seen connected, from a bundle's logs.
    Same tracking/polling as a correlate run (kind "roaming")."""
    run_key = f"roaming:{path}:{key.lower()}"
    run_id = f"{int(time.time() * 1000)}-{os.urandom(3).hex()}"
    with _analyze_runs_lock:
        runs = _load_analyze_runs()
        if any(r["key"] == run_key and r["status"] == "running" for r in runs):
            return None
        runs.append({
            "id": run_id, "key": run_key, "kind": "roaming", "target": BUNDLE_ANALYZE_PLACEHOLDER_TARGET,
            "bundle": os.path.basename(path), "status": "running",
            "started_at": int(time.time()), "finished_at": None, "result": None, "error": None,
        })
        _save_analyze_runs(runs)

    def _worker():
        try:
            result = bundle_roaming(path, key)
            _update_analyze_run(run_id, status="complete", finished_at=int(time.time()), result=result)
        except ForescoutClientError as e:
            _update_analyze_run(run_id, status="failed", finished_at=int(time.time()), error=str(e))

    threading.Thread(target=_worker, daemon=True).start()
    return run_id


def get_analyze_run(run_id):
    with _analyze_runs_lock:
        runs = _load_analyze_runs()
    for r in runs:
        if r["id"] == run_id:
            return r
    return None


def get_active_analyze_runs():
    with _analyze_runs_lock:
        runs = _load_analyze_runs()
    active = [r for r in runs if r["status"] == "running"]
    for r in active:
        r["started_display"] = _fmt_utc(r["started_at"])
    active.sort(key=lambda r: r["started_at"])
    return active


# ---------------------------------------------------------------------
# Tech-support bundle building -- same background-thread + JSON-file
# tracking pattern as the appliance runs above (a build is a real
# `fstool tech-support --pack`, several minutes per plugin, so this never
# blocks the request that started it). "key" is the host IP for a
# per-host build or the literal string "EM" for the EM's general bundle
# -- used both for the in-progress dedup check and for display, so the
# UI can show "already building for this host/EM" without needing a
# separate id scheme.
# ---------------------------------------------------------------------
TS_RUNS_PATH = os.path.join(DATA_DIR, "techsupport_runs.json")
_ts_runs_lock = threading.Lock()

# Case reference builds get logged here, append-only (same convention as
# LOG_PATH above) -- "keep a record of the cases generated" was David's
# explicit ask. Logged for every completed build, not just case-tagged
# ones, so nothing is silently missing from the audit trail; the UI's
# case-history view just filters to the case-tagged rows.
CASE_LOG_PATH = os.path.join(DATA_DIR, "case_log.jsonl")


def _load_ts_runs():
    if not os.path.isfile(TS_RUNS_PATH):
        return []
    try:
        with open(TS_RUNS_PATH) as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return []


def _save_ts_runs(runs):
    tmp = TS_RUNS_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(runs, f)
    os.replace(tmp, TS_RUNS_PATH)


def _update_ts_run(run_id, **fields):
    with _ts_runs_lock:
        runs = _load_ts_runs()
        for r in runs:
            if r["id"] == run_id:
                r.update(fields)
                break
        _save_ts_runs(runs)


# ---------------------------------------------------------------------
# Runs cut off by a restart (2026-09-28): every background run is a thread in this one
# process (`python app.py`, a single process -- see the Dockerfile), so after a restart
# nothing can still be running. A run left "running" in its JSON store is one the restart
# killed. It used to stay "running" for ever: shown as active, and -- through each store's
# duplicate guard -- refusing a new run for the same host(s) / target. Marked failed at
# start-up instead, with a clear reason, the same state the manual "kill stuck run" sets.
# ---------------------------------------------------------------------
def _run_stores():
    return (
        ("appliance runs", _load_runs, _save_runs, _runs_lock),
        ("bundle analysis runs", _load_analyze_runs, _save_analyze_runs, _analyze_runs_lock),
        ("tech-support runs", _load_ts_runs, _save_ts_runs, _ts_runs_lock),
    )


def _mark_interrupted_runs(now=None):
    """Returns {store label: number of runs marked}; only call before any run can start."""
    now = int(now or time.time())
    marked = {}
    for label, load, save, lock in _run_stores():
        with lock:
            runs = load()
            n = 0
            for r in runs:
                if r.get("status") == "running":
                    phase = f" (phase: {r['phase']})" if r.get("phase") not in (None, "", 0) else ""
                    r.update(status="failed", finished_at=now,
                             error=f"Interrupted: the app restarted at {_fmt_utc(now)} while this was running{phase}. "
                                   "Start it again.")
                    n += 1
            if n:
                save(runs)
                marked[label] = n
    if marked:
        _log_activity("runs_interrupted", **{k.replace(" ", "_").replace("-", "_"): v for k, v in marked.items()})
    return marked


def _log_case_build(kind, key, case_ref, result, error):
    entry = {
        "logged_at": int(time.time()), "kind": kind, "key": key, "case_ref": case_ref,
        "ok": error is None, "error": error,
        "bundles": (result or {}).get("bundles", []),
    }
    with open(CASE_LOG_PATH, "a") as f:
        f.write(json.dumps(entry) + "\n")


def _apply_trace_targets(targets, trace_changes):
    """Enhanced Trace folded into a bundle run (David 2026-10-09): apply the selected trace changes to
    each target box before the collection window. Best-effort per target -- one box failing to apply
    shouldn't abort the whole bundle run (the Trace_cu* attach just comes up empty for that box)."""
    for tgt in dict.fromkeys(targets):   # de-dup, keep order
        try:
            trace_set(tgt, trace_changes)
        except ForescoutClientError:
            pass


def _revert_trace_targets(targets):
    """Restore each target's captured-once trace defaults after the window -- the same revert the
    standalone auto-revert timer uses (trace_defaults -> trace_set)."""
    for tgt in dict.fromkeys(targets):
        try:
            defaults = trace_defaults(tgt).get("defaults", {})
            if defaults:
                trace_set(tgt, {name: (v["enabled"], v["level"]) for name, v in defaults.items()})
        except ForescoutClientError:
            pass


def start_techsupport_run(
    kind, hosts, case_ref, level=None, minutes=None, duration=None, selected_plugins=None, selected_dbtables=None,
    company=None, send=False, estate_targets=None,
    trace_changes=None, trace_scope="all", include_hostinfo_all=False, estate_dbtables=None,
    plugin_levels=None,
):
    # plugin_levels ("host" kind, David 2026-10-14): {(target, plugin): level} per checked plugin row; a row
    # without one uses `level`. Flows into the preview (so the reviewed commands show the real levels), the
    # debugsetappliance spec (what actually gets enabled) and the collect token (kept identical to the preview's).
    # trace_scope (David 2026-10-09, estate): "all" selected boxes, or one selected box IP -- trace (and its
    # Trace_cu* attach) are applied only to those. estate_dbtables = {target: [table,...]} selected DB tables
    # per box (replaces the old blanket include_dbs).
    # Enhanced Trace / estate attach-ins (David 2026-10-09): trace_changes = {category: (enabled, level)}
    # applied to every target BEFORE the window and reverted after collection -- its Trace_cu* archive
    # is attached at collect time (trace_tgz). include_hostinfo_all / include_dbs are estate-only attach
    # toggles (fstool hostinfo all / the box's significant DB tables) threaded into collect_techsupport_target.
    """
    kind: "host" (hosts is a non-empty list of one or more IPs; level +
    minutes required -- the worker enables debug on every relevant
    plugin across all of them, waits out `minutes` itself, THEN collects
    and centralizes) or "em" (hosts ignored, duration required --
    build_techsupport_em, a general bundle; no debug-enable step, there's
    no host to scope plugins from). key is a stable, sorted join of the
    host IPs (or "EM") -- used both for display and the duplicate-run
    guard, so starting a build for the exact same set of checked hosts
    while one's already running is refused, not queued or duplicated
    (same atomic check-and-insert-under-lock pattern as the appliance
    runs). A different/overlapping subset of hosts is treated as a
    different run -- accepted as a simplification, not worth guarding
    against for normal usage.

    selected_plugins ("host" kind only): {target: [plugin, ...]} from
    the checked plugin rows in the UI, or None/empty for the full
    auto-detected set. Passed into BOTH the internal preview_techsupport
    call (so debug is only enabled on what was actually checked) and the
    final collect_techsupport call (so the bundle only covers the same
    set) -- they must agree, or the collected bundle would include
    plugins that were never debug-enabled, or omit ones that were.

    selected_dbtables ("host" kind only): {target: [table, ...]} from
    the checked "Attach DBs" rows -- David's ask, 2026-08-26: fstool's
    own significant tables (`fstool db diskspace`, e.g. source_log,
    hostinfo), attached via --dbtable. Unlike selected_plugins, this has
    no debug-enable step of its own (a table attach doesn't need debug
    turned on), so it only needs to reach the final collect_techsupport
    call, not the preview one.

    send: fstool's own --send flag ("Send support bundle directly to
    Forescout", David's ask, 2026-08-26) -- only reaches the final
    collect/build call (same reasoning as selected_dbtables above: it
    doesn't affect debug-enable, only what the actual collection command
    looks like).

    The wait deliberately happens HERE, as a plain time.sleep() in this
    background thread, rather than inside webapp-query.py's own single
    SSH-invoked script -- a multi-hour blocking SSH call is fragile (one
    network blip loses the whole sequence); a long-lived Python thread in
    this already-running process tolerates that far better. "phase" on
    the tracked run (enabling_debug / waiting / collecting) lets the UI
    show which step a long-running job is actually in, not just a bare
    spinner with no sense of how much longer it might be. Skipped
    entirely if NOTHING across the whole batch actually has a plugin to
    debug (e.g. a build that only attaches DB tables, or a host whose
    own appliance is the only target and nothing was checked for it) --
    David's ask, 2026-08-26: nothing being debugged means there's
    nothing to wait for, so collection proceeds immediately rather than
    an idle delay for no reason. When at least one target DOES have a
    plugin, every OTHER target still waits out the same duration
    regardless of whether it has anything of its own to debug (David's
    own worked example: an appliance collecting only a host's hostinfo,
    with nothing being debugged there itself, still waits for the full
    debug window elsewhere before collecting) -- this already falls out
    of the single shared time.sleep() below applying to the whole batch,
    not a per-target wait.
    """
    key = ("ESTATE: " + ", ".join(sorted(estate_targets))) if kind == "estate" else ("EM" if kind == "em" else ", ".join(sorted(hosts)))
    run_id = f"{int(time.time() * 1000)}-{os.urandom(3).hex()}"
    with _ts_runs_lock:
        runs = _load_ts_runs()
        if any(r["key"] == key and r["status"] == "running" for r in runs):
            return None
        runs.append({
            "id": run_id, "kind": kind, "key": key, "case_ref": case_ref, "status": "running",
            "phase": "collecting" if kind == "em" else "enabling_debug",
            "started_at": int(time.time()), "finished_at": None, "result": None, "error": None,
        })
        _save_ts_runs(runs)

    def _worker():
        result, error = None, None
        try:
            if kind == "host":
                # Re-resolves which plugin(s) matter on which target --
                # same live grouping the preview the user already saw was
                # built from (hostinfo could in principle have shifted
                # slightly since; accepted as a simplification).
                preview = preview_techsupport(
                    hosts, level, minutes, selected_plugins=selected_plugins, plugin_levels=plugin_levels,
                    selected_dbtables=selected_dbtables, company=company, case_ref=case_ref, timeout=45,
                )
                any_debug_enabled = False
                host_targets = []
                lvls = plugin_levels or {}
                for t in preview.get("targets", []):
                    host_targets.append(t["target"])
                    spec = ",".join(f"{p}:{lvls.get((t['target'], p), level)}:{minutes}" for p in t["plugins"])
                    if spec:
                        # "adhoc" fallback (not the bare case_ref, which can
                        # be None when nothing was typed) -- so this run's
                        # debug-enable command still logs to TS_LOG_PATH.
                        # Passing None here would silently produce zero log
                        # lines for a genuine, currently-running build,
                        # caught live 2026-08-26: the popup kept showing an
                        # unrelated earlier run's stale "finished" state.
                        debug_set_appliance(t["target"], spec, case_ref=case_ref or "adhoc")
                        any_debug_enabled = True
                if trace_changes:
                    _apply_trace_targets(host_targets, trace_changes)
                if any_debug_enabled or trace_changes:
                    _update_ts_run(run_id, phase="waiting", waiting_until=int(time.time()) + minutes * 60)
                    time.sleep(minutes * 60)
                # wait_skipped (David 2026-10-16): the card says out loud that there was no debug
                # window, instead of jumping to "collecting" with no explanation.
                _update_ts_run(run_id, phase="collecting", wait_skipped=not (any_debug_enabled or trace_changes))
                # A much longer timeout than collect_techsupport's own
                # 480s default -- that default exists for a caller
                # actually waiting on the HTTP response. Nothing waits
                # synchronously on this background thread, and a host (or
                # several) with many relevant plugins genuinely can take
                # well past 8 minutes total -- confirmed live this was
                # cutting a real multi-plugin build off mid-way.
                result = collect_techsupport(
                    hosts, minutes, selected_plugins=selected_plugins, plugin_levels=plugin_levels,
                    selected_dbtables=selected_dbtables, company=company, send=send, case_ref=case_ref,
                    trace_tgz=bool(trace_changes), timeout=3600,
                )
                if trace_changes:
                    _revert_trace_targets(host_targets)
            elif kind == "estate":
                mins = int(duration[:-1]) * (60 if duration.endswith("h") else 1)
                any_debug = False
                for tgt, plugs in estate_targets.items():
                    spec = ",".join(f"{p['plugin']}:{p['level']}:{mins}" for p in plugs)
                    if spec:
                        debug_set_appliance(tgt, spec, case_ref=case_ref or "adhoc")
                        any_debug = True
                # Enhanced Trace scope (David 2026-10-09): "all" selected boxes, or just one selected box.
                trace_targets = ([t for t in estate_targets] if trace_scope == "all"
                                 else ([trace_scope] if trace_scope in estate_targets else []))
                if trace_changes and trace_targets:
                    _apply_trace_targets(trace_targets, trace_changes)
                if any_debug or (trace_changes and trace_targets):
                    _update_ts_run(run_id, phase="waiting", waiting_until=int(time.time()) + mins * 60)
                    time.sleep(mins * 60)
                # David 2026-10-09: revert Enhanced Trace the instant the window closes -- BEFORE packing --
                # so tracing stops ahead of the (possibly long) collect, matching the previewed order
                # (set -> wait -> reset -> pack -> attach). The Trace_cu* logs already written stay on disk
                # for the tar inside collect_techsupport_target.
                if trace_changes and trace_targets:
                    _revert_trace_targets(trace_targets)
                _update_ts_run(run_id, phase="collecting", wait_skipped=not (any_debug or (trace_changes and trace_targets)))
                bundles, failures = [], 0
                _dbtables = estate_dbtables or {}
                for tgt, plugs in estate_targets.items():
                    try:
                        r = collect_techsupport_target(tgt, [p["plugin"] for p in plugs], duration,
                                                       company=company, send=send, case_ref=case_ref,
                                                       trace_tgz=(bool(trace_changes) and tgt in trace_targets),
                                                       hostinfo_all=include_hostinfo_all,
                                                       dbtables=_dbtables.get(tgt), timeout=3600)
                        bundles.extend(r.get("bundles", []))
                    except ForescoutClientError as e:
                        failures += 1
                        bundles.append({"target": tgt, "ok": False, "plugins": [p["plugin"] for p in plugs],
                                        "output_tail": str(e)[-500:]})
                result = {"bundles": bundles}
                # (Enhanced Trace already reverted above, right after the window closed and before packing.)
                if failures and failures == len(estate_targets):
                    raise ForescoutClientError("Every target failed:\n" + "; ".join(
                        b.get("output_tail", "") for b in bundles)[-1500:])
            else:
                result = build_techsupport_em(duration, company=company, send=send, case_ref=case_ref, timeout=3600)
            _update_ts_run(run_id, status="complete", finished_at=int(time.time()), result=result)
        except ForescoutClientError as e:
            error = str(e)
            _update_ts_run(run_id, status="failed", finished_at=int(time.time()), error=error)
        _log_case_build(kind, key, case_ref, result, error)

    threading.Thread(target=_worker, daemon=True).start()
    return run_id


def get_ts_run(run_id):
    with _ts_runs_lock:
        runs = _load_ts_runs()
    for r in runs:
        if r["id"] == run_id:
            return r
    return None


def get_active_techsupport_runs():
    with _ts_runs_lock:
        runs = _load_ts_runs()
    active = [r for r in runs if r["status"] == "running"]
    for r in active:
        r["started_display"] = _fmt_utc(r["started_at"])
    active.sort(key=lambda r: r["started_at"])
    return active


def get_case_history(limit=20):
    """Most-recent-first, capped -- a quick "what was built for which case" glance, not a full audit export."""
    if not os.path.isfile(CASE_LOG_PATH):
        return []
    try:
        with open(CASE_LOG_PATH) as f:
            lines = f.readlines()
    except OSError:
        return []
    entries = []
    for line in lines[-limit:]:
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    for e in entries:
        e["logged_display"] = _fmt_utc(e["logged_at"])
    entries.reverse()
    return entries


# ---------------------------------------------------------------------
# Activity log -- one line per meaningful action (lookup, debug start/
# stop, tech-support build start, appliance run start), written as soon
# as it's requested, not just once it finishes. Exists specifically to
# tell apart a real browser click from a curl/script-driven test request
# even when both come from the same LAN/IP -- confirmed this session a
# live test call against a real host looked, from inside the app,
# indistinguishable from someone actually clicking the button, which is
# exactly the ambiguity David asked this log to resolve. User-Agent is
# the one field that reliably tells them apart (a real browser's UA vs.
# curl's own).
# ---------------------------------------------------------------------
ACTIVITY_LOG_PATH = os.path.join(DATA_DIR, "activity_log.jsonl")

# Client-side JS diagnostic beacon -- David's ask, 2026-08-28: a Graphic View
# bug (only the root top-level policy box rendering) couldn't be reproduced live, so
# the policy-tree JS beacons its own render-state/exception detail here
# instead of relying on someone manually copying browser console output.
# Never a substitute for real testing -- pulled back via SSH once David
# reproduces it, then this route (and the JS calling it) gets removed again.
CLIENT_DEBUG_LOG_PATH = os.path.join(DATA_DIR, "client_debug_log.jsonl")


@app.route("/api/client_debug_log", methods=["POST"])
def api_client_debug_log():
    # This route's body is JSON, not form-encoded -- _check_csrf() reads
    # request.form, which a JSON POST never populates, so the token is
    # checked directly out of the parsed payload here instead.
    payload = request.get_json(silent=True) or {}
    token = payload.pop("csrf_token", "")
    if not (token and secrets.compare_digest(token, session.get("csrf_token", ""))):
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    try:
        entry = {
            "logged_at": int(time.time()), "username": session.get("username"),
            "remote_addr": request.remote_addr,
            **payload,
        }
        with open(CLIENT_DEBUG_LOG_PATH, "a") as f:
            f.write(json.dumps(entry) + "\n")
    except Exception:
        pass
    return jsonify({"ok": True})


def _log_activity(action, **details):
    """Never lets a logging failure break the action it's describing -- best-effort only."""
    try:
        entry = {
            "logged_at": int(time.time()), "action": action,
            # also callable outside a request (the start-up sweep of interrupted runs)
            "remote_addr": request.remote_addr if has_request_context() else "(app start-up)",
            "user_agent": request.headers.get("User-Agent", "") if has_request_context() else "",
            **details,
        }
        with open(ACTIVITY_LOG_PATH, "a") as f:
            f.write(json.dumps(entry) + "\n")
    except Exception:
        pass


def get_recent_activity(limit=50):
    """Most-recent-first, capped -- a quick "what's actually been triggered, by what" glance."""
    if not os.path.isfile(ACTIVITY_LOG_PATH):
        return []
    try:
        with open(ACTIVITY_LOG_PATH) as f:
            lines = f.readlines()
    except OSError:
        return []
    entries = []
    for line in lines[-limit:]:
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    common = {"logged_at", "action", "remote_addr", "user_agent"}
    for e in entries:
        e["details_display"] = json.dumps({k: v for k, v in e.items() if k not in common})
        e["logged_display"] = _fmt_utc(e["logged_at"])
    entries.reverse()
    return entries


def render(**kwargs):
    """render_template wrapper that always carries the pending-scheduled-jobs list, regardless of which
    action's route is rendering -- it's global state, not tied to any one lookup."""
    kwargs.setdefault("ip", "")
    if "results" not in kwargs:
        kwargs["results"] = ws_results(_ws_id(create=False)) if has_request_context() else []
    kwargs.setdefault("result", None)
    kwargs.setdefault("error", None)
    kwargs.setdefault("action", None)
    kwargs.setdefault("active_ip", None)
    kwargs.setdefault("db_check", None)
    kwargs.setdefault("csrf_token", _csrf_token())
    kwargs["scheduled_jobs"] = get_pending_jobs()
    kwargs["pending_trace_reverts"] = get_pending_trace_reverts()
    kwargs["active_appliance_runs"] = get_active_appliance_runs()
    kwargs["active_techsupport_runs"] = get_active_techsupport_runs()
    kwargs["active_analyze_runs"] = get_active_analyze_runs()
    kwargs["case_history"] = get_case_history()
    kwargs["recent_activity"] = get_recent_activity()
    kwargs["app_version"] = APP_VERSION
    kwargs["app_author"] = APP_AUTHOR
    kwargs["deployed_at_display"] = DEPLOYED_AT.strftime("%Y-%m-%d %H:%M:%S UTC")
    kwargs["deploy_count"] = _read_deploy_count()
    return render_template("index.html", **kwargs)


@app.route("/", methods=["GET"])
def index():
    return render()


# ---------------------------------------------------------------------
# Background IP lookups with a progress bar -- David's ask 2026-09-18
# ("a progress bar on collecting IP data") after a customer lookup took
# 188 s with nothing on screen. The page starts a run, polls it, and the
# bar is driven by the REAL steps webapp-query.py writes to its own
# lookup-debug.log on the EM (read through the existing lookuplogtail
# verb), not a fake timer. Runs live in memory only -- minutes long,
# nothing to persist across a restart.
# ---------------------------------------------------------------------
LOOKUP_RUNS = {}
_lookup_runs_lock = threading.Lock()
LOOKUP_RUN_TTL = 1800
# (marker in a `[ip]`-tagged lookup-debug.log line, percent, what the bar says)
LOOKUP_STEPS = [
    ("=== lookup start", 5, "Resolving the managing appliance"),
    ("get_assigned_to: assigned-to", 12, "Fetching the host record"),
    ("parsed ", 22, "Discovering plugins across the estate"),
    ("detect_plugins: elapsed", 40, "Probing which appliances know this host"),
    ("identity aliases: hostnames to cross-check", 55, "Searching hostname history (identity cross-check)"),
    ("identity aliases: skipped", 60, "Searching hostname history (identity cross-check)"),
    (" row(s), ", 80, "Reading appliance databases"),
    ("get_databases(", 88, "Reading appliance databases"),
    ("=== lookup end", 100, "Done"),
]
_LOG_LINE_RE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) UTC \[([^\]]+)\] (.*)$")
_lookup_log_cache = {"at": 0.0, "text": ""}


# Lookup workspace (David 2026-10-01: "add new lookups without losing the previous ones, refresh
# just one or all"): the open lookups of one login session, in memory -- a new IP adds a tab and
# only that IP is looked up; a tab's Refresh re-runs just that IP. Up to MAX_LOOKUP_IPS hosts,
# kept LOOKUP_WS_TTL after last use. A failed lookup is shown once, not kept. A restart clears it.
LOOKUP_WS_TTL = 8 * 3600
_lookup_ws = {}
_lookup_ws_lock = threading.Lock()


def _ws_id(create=True):
    wid = session.get("lookup_ws")
    if not wid and create:
        wid = secrets.token_hex(8)
        session["lookup_ws"] = wid
    return wid


def _ws_locked(wid):
    """The workspace for wid (created if new); caller holds _lookup_ws_lock. Expires idle ones."""
    now = time.time()
    for k in [k for k, v in _lookup_ws.items() if now - v["touched"] > LOOKUP_WS_TTL]:
        _lookup_ws.pop(k, None)
    ws = _lookup_ws.setdefault(wid, {"order": [], "entries": {}, "touched": now})
    ws["touched"] = now
    return ws


def ws_merge(wid, entries):
    """Adds/replaces the successful lookups in the workspace; returns the failed ones (shown once)."""
    failed = []
    with _lookup_ws_lock:
        ws = _ws_locked(wid)
        for e in entries:
            if not e.get("result"):
                failed.append(e)
                continue
            now = time.time()
            ws["entries"][e["ip"]] = dict(e, looked_up_at=int(now),
                                          looked_up_display=datetime.fromtimestamp(now, tz=timezone.utc).strftime("%H:%M UTC"))
            if e["ip"] not in ws["order"]:
                ws["order"].append(e["ip"])
    return failed


def ws_ips(wid):
    with _lookup_ws_lock:
        ws = _lookup_ws.get(wid) if wid else None
        return list(ws["order"]) if ws else []


def ws_results(wid):
    with _lookup_ws_lock:
        ws = _lookup_ws.get(wid) if wid else None
        if not ws:
            return []
        ws["touched"] = time.time()
        return [ws["entries"][ip] for ip in ws["order"]]


def ws_remove(wid, ip=None):
    """Removes one host, or every host when ip is None."""
    with _lookup_ws_lock:
        ws = _lookup_ws.get(wid) if wid else None
        if not ws:
            return
        for k in ([ip] if ip else list(ws["order"])):
            ws["entries"].pop(k, None)
            if k in ws["order"]:
                ws["order"].remove(k)


def ws_capacity_error(wid, new_ips):
    """None, or why these IPs can't be added (the union would exceed MAX_LOOKUP_IPS)."""
    open_ips = ws_ips(wid)
    total = len(set(open_ips) | set(new_ips))
    if total > MAX_LOOKUP_IPS:
        return (f"{len(open_ips)} lookup(s) are open and this would make {total} -- the limit is {MAX_LOOKUP_IPS}. "
                f"Close a tab (x) or use Clear all first.")
    return None


def _expire_lookup_runs():
    now = time.time()
    for rid in [r for r, run in LOOKUP_RUNS.items() if now - run["started"] > LOOKUP_RUN_TTL]:
        LOOKUP_RUNS.pop(rid, None)


def start_lookup_run(ips, active_ip, wid):
    run_id = secrets.token_hex(8)
    run = {
        "id": run_id, "ips": ips, "active_ip": active_ip, "started": int(time.time()), "finished": None,
        "status": "running", "results": [], "error": None, "ws": wid, "failed": [],
        "per_ip": {ip: {"status": "queued", "pct": 0, "step": "Queued"} for ip in ips},
    }
    with _lookup_runs_lock:
        _expire_lookup_runs()
        LOOKUP_RUNS[run_id] = run

    def worker():
        with _lookup_runs_lock:
            for ip in ips:
                run["per_ip"][ip].update(pct=1, step="Database check (every box)")
        dbc = get_db_check()
        with _lookup_runs_lock:
            run["db_check"] = dbc
        for ip in ips:
            with _lookup_runs_lock:
                run["per_ip"][ip].update(status="running", pct=3, step="Starting")
            try:
                result = lookup(ip)
                entry = {"ip": ip, "result": result, "error": None}
            except ForescoutClientError as e:
                entry = {"ip": ip, "result": None, "error": str(e)}
            failed = ws_merge(wid, [entry])
            with _lookup_runs_lock:
                run["results"].append(entry)
                run["failed"] += failed
                run["per_ip"][ip].update(status="done", pct=100, step="Done" if not entry["error"] else "Failed: " + entry["error"][:120])
        with _lookup_runs_lock:
            run["status"] = "done"
            run["finished"] = int(time.time())

    threading.Thread(target=worker, daemon=True).start()
    return run_id


def _lookup_log_text():
    """The EM-side lookup-debug.log tail, cached for 1.5 s so a burst of polls costs one verb call."""
    now = time.time()
    if now - _lookup_log_cache["at"] < 1.5:
        return _lookup_log_cache["text"]
    try:
        text = tail_lookup_debug_log().get("log", "") or ""
    except ForescoutClientError:
        text = _lookup_log_cache["text"]
    _lookup_log_cache.update(at=now, text=text)
    return text


def lookup_run_progress(run):
    """Fills each running IP's pct/step from the debug log lines written since the run started."""
    running = [ip for ip, p in run["per_ip"].items() if p["status"] == "running"]
    if not running:
        return
    started = datetime.fromtimestamp(run["started"], tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    best = {ip: None for ip in running}
    for line in _lookup_log_text().splitlines():
        m = _LOG_LINE_RE.match(line)
        if not m or m.group(1) < started or m.group(2) not in best:
            continue
        msg = m.group(3)
        for marker, pct, label in LOOKUP_STEPS:
            if marker in msg and (best[m.group(2)] is None or pct > best[m.group(2)][0]):
                best[m.group(2)] = (pct, label)
    with _lookup_runs_lock:
        for ip, hit in best.items():
            if hit and run["per_ip"][ip]["status"] == "running":
                run["per_ip"][ip].update(pct=min(hit[0], 97), step=hit[1])


@app.route("/lookup/start", methods=["POST"])
def lookup_start_route():
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    ip_raw = request.form.get("ip", "").strip()
    active_ip = request.form.get("active_ip", "").strip() or None
    ips = [p.strip() for p in ip_raw.split(",") if p.strip()]
    if not ips:
        return jsonify({"error": "Enter at least one IPv4 address."}), 400
    bad = [p for p in ips if not valid_ip(p)]
    if bad:
        return jsonify({"error": f"Not a valid IPv4 address: {', '.join(bad)}"}), 400
    if len(ips) > MAX_LOOKUP_IPS:
        return jsonify({"error": f"Too many IPs ({len(ips)}) -- limit is {MAX_LOOKUP_IPS} per lookup."}), 400
    wid = _ws_id()
    cap = ws_capacity_error(wid, ips)
    if cap:
        return jsonify({"error": cap}), 400
    _log_activity("lookup", ips=ips)
    return jsonify({"run_id": start_lookup_run(ips, active_ip, wid)})


@app.route("/lookup/close", methods=["POST"])
def lookup_close_route():
    """A tab's x -- removes that host from the open lookups, so a reload doesn't bring it back."""
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    ip = request.form.get("ip", "").strip()
    if not valid_ip(ip):
        return jsonify({"error": "Not a valid IPv4 address."}), 400
    ws_remove(_ws_id(create=False), ip)
    return jsonify({"ok": True, "open": ws_ips(_ws_id(create=False))})


@app.route("/lookup/clear", methods=["POST"])
def lookup_clear_route():
    """Clear all -- every open lookup closed."""
    if _check_csrf():
        ws_remove(_ws_id(create=False))
    return redirect(url_for("index"))


@app.route("/api/lookup_run/<run_id>", methods=["GET"])
def api_lookup_run(run_id):
    run = LOOKUP_RUNS.get(run_id)
    if run is None:
        return jsonify({"error": "unknown run id"}), 404
    lookup_run_progress(run)
    with _lookup_runs_lock:
        return jsonify({
            "status": run["status"], "ips": run["ips"], "active_ip": run["active_ip"],
            "elapsed": int(time.time()) - run["started"], "per_ip": run["per_ip"],
        })


@app.route("/lookup", methods=["GET", "POST"])
def do_lookup():
    """
    Accepts one IP or a comma-separated list. Each is looked up
    independently -- one failing doesn't block the rest -- and the page
    renders one full result section per IP.

    active_ip (optional): which IP's tab should be active on reload --
    set by each IP section's own "Refresh" button, which resubmits the
    *whole* current IP list (so every tab's data comes back current, not
    just one) but should still land back on the tab the player was
    actually looking at, not always the first one.
    """
    # GET (David's report, 2026-09-18): after a batch lookup, Enter in the address bar, Back/Forward or
    # reopening the tab sent `GET /lookup`, which only had a POST rule -- a bare Flask "405 Method Not
    # Allowed" page that read as a crash. A GET with ?ip= now runs the lookup (a result page can be
    # refreshed, bookmarked or shared); without it, back to the front page.
    if request.method == "GET":
        # a finished background run (progress-bar path): render what it collected
        run = LOOKUP_RUNS.get(request.args.get("run", ""))
        if run is not None:
            if run["status"] != "done":
                return redirect(url_for("index"))
            done_ok = [e["ip"] for e in run["results"] if e.get("result")]
            return render(results=list(run["failed"]) + ws_results(run["ws"]), error=None, action="lookup",
                          active_ip=request.args.get("active_ip", "").strip() or run["active_ip"] or (done_ok[-1] if done_ok else None),
                          db_check=run.get("db_check"))
        ip_raw = request.args.get("ip", "").strip()
        active_ip = request.args.get("active_ip", "").strip() or None
        if not ip_raw:
            # an expired run link or a bare /lookup: the open lookups as they are
            return render(results=ws_results(_ws_id(create=False)), action="lookup", active_ip=active_ip)
    else:
        if not _check_csrf():
            return render(error="Session expired -- please try again.", action="lookup")
        ip_raw = request.form.get("ip", "").strip()
        active_ip = request.form.get("active_ip", "").strip() or None
    ips = [p.strip() for p in ip_raw.split(",") if p.strip()]
    _log_activity("lookup", ips=ips)
    wid = _ws_id()
    error = None
    failed = []
    db_check_report = None
    if len(ips) > MAX_LOOKUP_IPS:
        error = f"Too many IPs ({len(ips)}) -- limit is {MAX_LOOKUP_IPS} per lookup."
    elif ws_capacity_error(wid, ips):
        error = ws_capacity_error(wid, ips)
    else:
        db_check_report = get_db_check() if ips else None
        for ip in ips:
            try:
                entry = {"ip": ip, "result": lookup(ip), "error": None}
            except ForescoutClientError as e:
                entry = {"ip": ip, "result": None, "error": str(e)}
            failed += ws_merge(wid, [entry])
        ok_ips = [ip for ip in ips if not any(f["ip"] == ip for f in failed)]
        active_ip = active_ip or (ok_ips[-1] if ok_ips else None)
    return render(results=failed + ws_results(wid), error=error, action="lookup", active_ip=active_ip,
                  db_check=db_check_report)


def _fmt_utc(epoch):
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


@app.route("/scheduled/cancel", methods=["POST"])
def cancel_scheduled():
    if not _check_csrf():
        return redirect(url_for("index"))
    job_id = request.form.get("job_id", "").strip()
    cancel_debug_job(job_id)
    return redirect(url_for("index"))


@app.route("/appliances/kill", methods=["POST"])
def do_appliances_kill():
    """Plain-form-POST + redirect version of /api/appliance_run/<id>/kill, for the static "Run Show Errors in
    progress" table's Kill button -- same reasoning, clears a stuck "running" state rather than a real process
    kill."""
    if not _check_csrf():
        return redirect(url_for("index"))
    run_id = request.form.get("run_id", "").strip()
    run = get_run(run_id)
    if run is not None and run["status"] == "running":
        _update_run(run_id, status="failed", finished_at=int(time.time()), error="Manually killed (was stuck).")
    return redirect(url_for("index"))


@app.route("/analyze/kill", methods=["POST"])
def do_analyze_kill():
    """Plain-form-POST + redirect version of /api/analyze_run/<id>/kill, for the static "Analysis in
    progress" table's Kill button -- same reasoning as /appliances/kill."""
    if not _check_csrf():
        return redirect(url_for("index"))
    run_id = request.form.get("run_id", "").strip()
    run = get_analyze_run(run_id)
    if run is not None and run["status"] == "running":
        _update_analyze_run(run_id, status="failed", finished_at=int(time.time()), error="Manually killed (was stuck).")
    return redirect(url_for("index"))


@app.route("/api/policytree", methods=["GET"])
def api_policy_tree():
    """
    Fetched once by the page's JS and cached client-side -- the tree
    structure changes rarely, unlike the per-IP highlight, which is
    polled separately and cheaply via /api/lastchecked.
    """
    if _tree_cache["tree"] is None or time.time() - _tree_cache["fetched_at"] > TREE_CACHE_TTL:
        try:
            _tree_cache["tree"] = policy_tree()
            _tree_cache["fetched_at"] = time.time()
        except ForescoutClientError as e:
            if _tree_cache["tree"] is None:
                return jsonify({"error": str(e)}), 502
            # a refresh failed: keep serving the last good tree rather than breaking the page
    return jsonify(_tree_cache["tree"])


def _parse_trace_changes_form():
    """{category: (enabled_bool, level_str), ...} from checked change_<category>=<on|off>:<level> fields --
    mirrors _checked_ts_plugins'/_checked_ts_dbtables' own key-parsing convention elsewhere in this file."""
    changes = {}
    for key, v in request.form.items():
        if not key.startswith("change_"):
            continue
        name = key[len("change_"):]
        enabled_s, _, level = v.partition(":")
        changes[name] = (enabled_s == "on", level)
    return changes


def _parse_trace_duration_form():
    """(seconds, error_or_None) from duration_value/duration_unit fields -- empty duration_value means "no
    auto-revert requested", returned as (None, None), not an error."""
    value = request.form.get("duration_value", "").strip()
    if not value:
        return None, None
    unit = request.form.get("duration_unit", "m").strip()
    if not value.isdigit() or not (1 <= int(value) <= 9999) or unit not in ("m", "h"):
        return None, "Invalid auto-revert duration."
    return int(value) * (3600 if unit == "h" else 60), None


@app.route("/api/trace/<target>", methods=["GET"])
def api_trace_list(target):
    """David's ask, 2026-08-26: the popup that opens after picking a box from "Enhance Trace" -- every
    trace category's live state plus its captured-once default, side by side."""
    try:
        data = trace_list(target)
    except ForescoutClientError as e:
        return jsonify({"error": str(e)}), 502
    return jsonify(data)


@app.route("/api/trace/<target>/set", methods=["POST"])
def api_trace_set(target):
    """Applies whichever categories were actually changed (not a full resubmit of all ~250 -- see
    _parse_trace_changes_form), then optionally schedules an auto-revert if a duration was given
    alongside. Returns the resulting live state so the popup can redraw without a second round trip."""
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    changes = _parse_trace_changes_form()
    if not changes:
        return jsonify({"error": "No changes given."}), 400
    try:
        data = trace_set(target, changes)
    except ForescoutClientError as e:
        return jsonify({"error": str(e)}), 502
    _log_activity("trace_set", target=target, categories=list(changes.keys()))

    seconds, err = _parse_trace_duration_form()
    if err:
        data["revert_error"] = err
    elif seconds:
        data["revert_job_id"] = schedule_trace_revert(target, int(time.time()) + seconds)
    return jsonify(data)


@app.route("/api/trace/<target>/revert", methods=["POST"])
def api_trace_revert(target):
    """Immediate revert-to-default -- David's ask: "a button to revert to default." Reads the target's
    captured-once default snapshot fresh and applies it via the same trace_set() everything else uses."""
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    try:
        defaults = trace_defaults(target).get("defaults", {})
        if not defaults:
            return jsonify({"error": "No captured defaults for this target yet -- open Enhance Trace for it first."}), 400
        data = trace_set(target, {name: (v["enabled"], v["level"]) for name, v in defaults.items()})
    except ForescoutClientError as e:
        return jsonify({"error": str(e)}), 502
    _log_activity("trace_revert", target=target)
    return jsonify(data)


@app.route("/trace/cancel_revert", methods=["POST"])
def trace_cancel_revert():
    if not _check_csrf():
        return redirect(url_for("index"))
    job_id = request.form.get("job_id", "").strip()
    cancel_trace_revert(job_id)
    return redirect(url_for("index"))


@app.route("/api/lastchecked/<ip>", methods=["GET"])
def api_last_checked(ip):
    """Just the current last-checked rule_id(s) -- used for the initial tree highlight."""
    try:
        return jsonify(last_checked(ip))
    except ForescoutClientError as e:
        return jsonify({"error": str(e)}), 502


@app.route("/api/rawfields/<ip>", methods=["GET"])
def api_raw_fields(ip):
    """
    Lazy-loaded by the UI (a "Load raw fields" button, not automatic) --
    this is the full property dump, 1000+ fields on a busy host, too
    much to bundle into every normal lookup.
    """
    try:
        return jsonify(raw_fields(ip))
    except ForescoutClientError as e:
        return jsonify({"error": str(e)}), 502


@app.route("/api/roaming/<ip>", methods=["GET"])
def api_roaming(ip):
    """Roaming section on each IP lookup result -- David's ask, 2026-09-18 (?window=1d .. 28d)."""
    window = request.args.get("window", "7d")
    try:
        return jsonify(roaming(ip, window))
    except ForescoutClientError as e:
        return jsonify({"error": str(e)}), 502


@app.route("/api/history/<ip>", methods=["GET"])
def api_history(ip):
    """Drives the Policy match history table's adjustable time period (?window=24h / 3d / 2w)."""
    window = request.args.get("window", "24h")
    try:
        return jsonify(policy_history(ip, window))
    except ForescoutClientError as e:
        return jsonify({"error": str(e)}), 502


@app.route("/api/matched/<ip>", methods=["GET"])
def api_matched(ip):
    """
    Drives the tree's "show only matched & enabled" filter window
    (?window=24h / 3d / 2w). A real time-bounded EM query each time the
    window changes, not a client-side filter over already-truncated data.
    """
    window = request.args.get("window", "24h")
    try:
        return jsonify(matched_rules(ip, window))
    except ForescoutClientError as e:
        return jsonify({"error": str(e)}), 502


@app.route("/api/arplist/<ip>", methods=["GET"])
def api_arp_list(ip):
    """Lightweight ARP/MAC-vendor decode poll -- drives the ARP decode table's auto-refresh."""
    try:
        return jsonify(arp_list(ip))
    except ForescoutClientError as e:
        return jsonify({"error": str(e)}), 502


@app.route("/hostlog/download/<ip>", methods=["GET"])
def hostlog_download_route(ip):
    """
    Collect Host Log -- David's ask: specify a host IP, get back a zip of
    this app's own already-live data about it (raw fields, matched
    rules, policy history, ARP/MAC-IP decode), no debug elevation or
    fstool bundle involved, distinct from the Tech Support Bundle
    Generator. Same inline BytesIO-zip-then-send_file pattern as the
    Apache cert export above -- fast enough (a handful of SSH round
    trips through the EM) to build and stream in one request, no
    background run needed.
    """
    if not valid_ip(ip):
        return "Not a valid IPv4 address.", 400
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("info.txt", f"Host log collected for {ip}\nGenerated: {datetime.now(timezone.utc).isoformat()}\n")
        for name, fn, args in (
            ("lookup.json", lookup, (ip,)),
            ("raw_fields.json", raw_fields, (ip,)),
            ("matched_rules.json", matched_rules, (ip, "24h")),
            ("policy_history.json", policy_history, (ip, "24h")),
            ("arp_list.json", arp_list, (ip,)),
        ):
            # Best-effort per section -- one EM-side hiccup (or a plugin
            # this host has nothing relevant in) shouldn't block getting
            # the rest of the zip back, same reasoning as the Support Log
            # bundle's own per-section try/except above.
            try:
                zf.writestr(name, json.dumps(fn(*args), indent=2))
            except ForescoutClientError as e:
                zf.writestr(name, json.dumps({"error": str(e)}))
    buf.seek(0)
    _log_activity("host_log_collected", username=session.get("username"), ip=ip)
    return send_file(
        buf, mimetype="application/zip", as_attachment=True,
        download_name=f"host-log-{ip.replace('.', '-')}.zip",
    )


@app.route("/hostinfo/download/<ip>", methods=["GET"])
def hostinfo_download_route(ip):
    """Live Analyze "Host info" -- David's ask 2026-09-18: type a host IP, get its raw
    `fstool hostinfo` immediately as a .txt (the CLI output verbatim, two header lines on top).
    Errors come back as JSON so the tab's JS can show them instead of a bare download failing."""
    if not valid_ip(ip):
        return jsonify({"error": "Not a valid IPv4 address."}), 400
    try:
        data = hostinfo(ip)
    except ForescoutClientError as e:
        return jsonify({"error": str(e)}), 502
    header = (f"# fstool hostinfo {ip} -- managing appliance: {data.get('appliance')} -- "
              f"{data.get('field_count')} fields -- generated {data.get('generated')}\n")
    text = data.get("text", "")
    decoded = request.args.get("decoded") == "1"
    suffix = ""
    if decoded:
        # Every appliance node ID (19-digit reg-table node_id, or the EM's own 0 after "@" /
        # "ID: ") -> the address the EM registered it under. Whole-token matches only, so a
        # value that merely contains digits is never touched. Longest IDs first.
        nodes = data.get("nodes") or {}
        used = {}
        for node_id, addr in sorted(nodes.items(), key=lambda kv: -len(kv[0])):
            if node_id == "0":
                pattern = r"(?<=@)0(?=\s|\)|\]|,|$)|(?<=ID: )0(?=\)|,|\s|$)"
            else:
                pattern = rf"(?<![\d.\w-]){re.escape(node_id)}(?![\d.\w-])"
            text, n = re.subn(pattern, addr, text)
            if n:
                used[node_id] = (addr, n)
        header += "# decoded: appliance node IDs replaced by their registered address -- " + (
            ", ".join(f"{k} -> {v[0]} ({v[1]}x)" for k, v in used.items()) if used else "none found") + "\n"
        suffix = "-decoded"
    header += "#\n"
    _log_activity("hostinfo_downloaded", username=session.get("username"), ip=ip, decoded=decoded)
    return send_file(
        io.BytesIO((header + text).encode("utf-8")), mimetype="text/plain",
        as_attachment=True, download_name=f"hostinfo-{ip.replace('.', '-')}{suffix}.txt",
    )


@app.route("/api/db_check", methods=["GET"])
def api_db_check():
    """Appliances tab's Database check -- read-only (catalogue only on every box), so a plain GET."""
    _log_activity("db_check", username=session.get("username"))
    report = get_db_check(force=True)   # always fresh here, and it refreshes the pre-lookup cache
    if report.get("error"):
        return jsonify({"error": report["error"]}), 502
    return jsonify(report)


@app.route("/api/license_usage", methods=["GET"])
def api_license_usage():
    """Live Analyze tab's License Usage -- read-only on the EM, so a plain GET."""
    _log_activity("license_usage", username=session.get("username"))
    try:
        return jsonify(license_usage())
    except ForescoutClientError as e:
        return jsonify({"error": str(e)}), 502


@app.route("/api/appliances", methods=["GET"])
def api_appliances():
    """Every known appliance + live online/offline status -- fetched once by the Appliances panel's JS on load."""
    try:
        return jsonify(list_appliances())
    except ForescoutClientError as e:
        return jsonify({"error": str(e)}), 502


DURATION_UNIT_RE = re.compile(r"^[mh]$")


@app.route("/appliances/run", methods=["POST"])
def do_appliances_run():
    """
    Starts one background "Run Show Errors" job per checked appliance
    (include_appliance_<target>=1 fields) and returns their run ids
    immediately -- each job can take several minutes, so this never
    blocks waiting for one to finish; the panel's JS polls
    /api/appliance_run/<id> per job instead. Any target that already has
    a run in progress is skipped, not queued or duplicated -- reported
    back separately in "skipped" so the UI can say so.
    """
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    unit = request.form.get("duration_unit", "m").strip()
    value = request.form.get("duration_value", "30").strip()
    if not DURATION_UNIT_RE.match(unit) or not value.isdigit() or not (1 <= int(value) <= 9999):
        return jsonify({"error": "Invalid duration."}), 400
    duration = f"{value}{unit}"

    targets = [
        key[len("include_appliance_"):] for key, v in request.form.items()
        if key.startswith("include_appliance_") and v == "1"
    ]
    if not targets:
        return jsonify({"error": "Select at least one appliance."}), 400
    _log_activity("appliances_run", targets=targets, duration=duration)

    started, skipped = [], []
    for t in targets:
        run_id = start_show_errors_run(t, duration)
        if run_id is None:
            skipped.append(t)
        else:
            started.append({"target": t, "run_id": run_id})
    return jsonify({"runs": started, "skipped": skipped})


@app.route("/api/appliance_run/<run_id>", methods=["GET"])
def api_appliance_run(run_id):
    run = get_run(run_id)
    if run is None:
        return jsonify({"error": "unknown run id"}), 404
    return jsonify(run)


@app.route("/api/appliance_run/<run_id>/kill", methods=["POST"])
def api_appliance_run_kill(run_id):
    """
    Doesn't reach into and actually terminate a live background thread --
    there's no way to do that safely from a fresh request in this
    architecture, and in every real case seen so far the underlying
    subprocess was already dead anyway (a container redeploy kills the
    process mid-flight, but the run's "running" record survives in the
    bind-mounted JSON since that's a separate file). This just clears
    the stuck state: marks the run failed so the badge stops showing it
    and a new run against the same target is no longer refused as a
    duplicate. David's ask, after spotting a run that had genuinely been
    "running" for hours.
    """
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    run = get_run(run_id)
    if run is None:
        return jsonify({"error": "unknown run id"}), 404
    if run["status"] != "running":
        return jsonify({"error": "run is not currently running"}), 400
    _update_run(run_id, status="failed", finished_at=int(time.time()), error="Manually killed (was stuck).")
    return jsonify({"ok": True})


# ---------------------------------------------------------------------
# Clean Up tab (David, 2026-09-21) -- free disk space on the EM /
# appliances ahead of an upgrade. Scan (read-only) -> Preview (the exact
# commands, per box) -> go-ahead -> Run. David's rule: "show which
# commands will be run, and get a go ahead" -- enforced here, not just
# in the page: /cleanup/run takes only a preview id (single use, 10 min
# life) plus an explicit confirm, never a list of items, and the EM then
# refuses anything whose commands don't hash to what that preview
# showed. Jobs live in memory (same as lookup runs): a scan result can
# list thousands of files, and a restart mid-run kills the SSH command
# underneath it anyway. Every preview/run lands in the activity log;
# the EM keeps its own cleanup-audit.log of each command + exit code.
# ---------------------------------------------------------------------
CLEANUP_PREVIEW_TTL = 600
CLEANUP_JOB_KEEP = 2 * 3600
_cleanup_lock = threading.Lock()
_cleanup_jobs = {}
_cleanup_previews = {}


def _cleanup_expire_locked():
    now = time.time()
    for jid in [j for j, v in _cleanup_jobs.items() if v["finished_at"] and now - v["finished_at"] > CLEANUP_JOB_KEEP]:
        del _cleanup_jobs[jid]
    for pid in [p for p, v in _cleanup_previews.items() if now - v["created"] > CLEANUP_PREVIEW_TTL]:
        del _cleanup_previews[pid]


def start_cleanup_job(kind, target, fn):
    """One clean-up job (scan or run) per box at a time -- returns None if one is already going there."""
    job_id = f"{int(time.time() * 1000)}-{os.urandom(3).hex()}"
    with _cleanup_lock:
        _cleanup_expire_locked()
        if any(j["target"] == target and j["status"] == "running" for j in _cleanup_jobs.values()):
            return None
        _cleanup_jobs[job_id] = {
            "id": job_id, "kind": kind, "target": target, "status": "running",
            "started_at": int(time.time()), "finished_at": None, "result": None, "error": None,
        }

    def _worker():
        try:
            result, error = fn(), None
        except ForescoutClientError as e:
            result, error = None, str(e)
        with _cleanup_lock:
            _cleanup_jobs[job_id].update(
                status="failed" if error else "complete", finished_at=int(time.time()), result=result, error=error)

    threading.Thread(target=_worker, daemon=True).start()
    return job_id


@app.route("/cleanup/scan", methods=["POST"])
def cleanup_scan_route():
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    targets = [k[len("include_appliance_"):] for k, v in request.form.items()
               if k.startswith("include_appliance_") and v == "1"]
    if not targets or not all(valid_target(t) for t in targets):
        return jsonify({"error": "Select at least one EM / appliance."}), 400
    _log_activity("cleanup_scan", targets=targets)
    started, skipped = [], []
    for t in targets:
        job_id = start_cleanup_job("scan", t, lambda t=t: cleanup_scan(t))
        if job_id:
            started.append({"target": t, "job_id": job_id, "kind": "scan"})
        else:
            skipped.append(t)
    return jsonify({"jobs": started, "skipped": skipped})


@app.route("/api/cleanup_job/<job_id>", methods=["GET"])
def api_cleanup_job(job_id):
    with _cleanup_lock:
        job = _cleanup_jobs.get(job_id)
        if job is None:
            return jsonify({"error": "unknown job id"}), 404
        return jsonify(job)


@app.route("/api/cleanup_jobs/active", methods=["GET"])
def api_cleanup_jobs_active():
    """Jobs still going -- so a page reload picks a running scan/clean up back up instead of losing it."""
    with _cleanup_lock:
        return jsonify({"jobs": [{"target": j["target"], "job_id": j["id"], "kind": j["kind"]}
                                 for j in _cleanup_jobs.values() if j["status"] == "running"]})


@app.route("/cleanup/preview", methods=["POST"])
def cleanup_preview_route():
    """selection = {"<target>": {"items": [...], "files": {"sel_tmp": [...]}}}. Read-only: asks the EM for
    the exact commands each box would run and parks them under a preview id. Nothing is executed."""
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    try:
        selection = json.loads(request.form.get("selection", ""))
    except ValueError:
        selection = None
    if not isinstance(selection, dict) or not selection:
        return jsonify({"error": "Nothing selected to clean up."}), 400
    boxes = []
    try:
        for target, sel in selection.items():
            items, files = sel.get("items") or [], sel.get("files") or {}
            if not items:
                continue
            data = cleanup_preview(target, items, files)
            boxes.append({"target": target, "is_em": data.get("is_em", False), "items": items, "files": files,
                          "steps": data["steps"], "digest": data["digest"]})
    except (ForescoutClientError, AttributeError) as e:
        return jsonify({"error": str(e)}), 400
    if not boxes:
        return jsonify({"error": "Nothing selected to clean up."}), 400
    preview_id = secrets.token_hex(16)
    with _cleanup_lock:
        _cleanup_expire_locked()
        _cleanup_previews[preview_id] = {"created": time.time(), "boxes": boxes}
    _log_activity("cleanup_preview", boxes=[{"target": b["target"], "commands": [s["command"] for s in b["steps"]]}
                                            for b in boxes])
    return jsonify({"preview_id": preview_id, "expires_in": CLEANUP_PREVIEW_TTL,
                    "boxes": [{"target": b["target"], "is_em": b["is_em"], "steps": b["steps"]} for b in boxes]})


@app.route("/cleanup/run", methods=["POST"])
def cleanup_run_route():
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    if request.form.get("confirm") != "yes":
        return jsonify({"error": "Tick the go-ahead box first."}), 400
    with _cleanup_lock:
        _cleanup_expire_locked()
        preview = _cleanup_previews.pop(request.form.get("preview_id", ""), None)
    if preview is None:
        return jsonify({"error": "That preview has expired or was already used -- preview the commands again."}), 400
    busy = {r["target"] for r in get_active_appliance_runs()}
    started, skipped = [], []
    for b in preview["boxes"]:
        job_id = None if b["target"] in busy else start_cleanup_job(
            "run", b["target"], lambda b=b: cleanup_run(b["target"], b["items"], b["files"], b["digest"]))
        if job_id:
            started.append({"target": b["target"], "job_id": job_id, "kind": "run"})
        else:
            skipped.append(b["target"])
    _log_activity("cleanup_run", started=[s["target"] for s in started], skipped=skipped,
                  boxes=[{"target": b["target"], "commands": [s["command"] for s in b["steps"]]}
                         for b in preview["boxes"]])
    return jsonify({"jobs": started, "skipped": skipped})


# ---- Admission Rate tab (David, 2026-09-23): eyeSight's Admission TAP control. Same shape as Clean Up:
# a read-only status, a preview that parks the exact commands under a single-use id, an apply that only
# accepts that id + the go-ahead tick, and -- separately, never bundled -- the service restart the
# change needs to take effect. All ride the clean-up job tracker (one job per box at a time).
@app.route("/admission/status", methods=["POST"])
def admission_status_route():
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    target = (request.form.get("target") or "").strip()
    if not target or not valid_target(target):
        return jsonify({"error": "Select a target."}), 400
    job_id = start_cleanup_job("admtap_status", target, lambda: admtap_status(target))
    if job_id is None:
        return jsonify({"error": f"Something is already running on {target}."}), 409
    return jsonify({"job_id": job_id})


@app.route("/admission/preview", methods=["POST"])
def admission_preview_route():
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    target = (request.form.get("target") or "").strip()
    try:
        values = json.loads(request.form.get("values", ""))
    except ValueError:
        values = None
    if not target or not valid_target(target):
        return jsonify({"error": "Select a target."}), 400
    if not isinstance(values, dict) or not values:
        return jsonify({"error": "Change at least one setting."}), 400
    try:
        data = admtap_preview(target, values)
    except ForescoutClientError as e:
        return jsonify({"error": str(e)}), 400
    preview_id = secrets.token_hex(16)
    with _cleanup_lock:
        _cleanup_expire_locked()
        _cleanup_previews[preview_id] = {"created": time.time(), "admtap": True, "target": target, "values": values,
                                         "steps": data["steps"], "digest": data["digest"]}
    _log_activity("admission_preview", username=session.get("username"), target=target,
                  commands=[s["command"] for s in data["steps"]])
    return jsonify({"preview_id": preview_id, "expires_in": CLEANUP_PREVIEW_TTL, "target": target, "is_em": data.get("is_em"),
                    "steps": data["steps"], "note": data.get("note"), "restart_command": data.get("restart_command")})


@app.route("/admission/apply", methods=["POST"])
def admission_apply_route():
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    if request.form.get("confirm") != "yes":
        return jsonify({"error": "Tick the go-ahead box first."}), 400
    with _cleanup_lock:
        _cleanup_expire_locked()
        preview = _cleanup_previews.get(request.form.get("preview_id", ""))
        if preview is not None and preview.get("admtap") and not preview.get("applied"):
            preview["applied"] = True  # single use for apply; the same preview still authorises the restart below
        else:
            preview = None
    if preview is None:
        return jsonify({"error": "That preview has expired or was already used -- preview the settings again."}), 400
    target = preview["target"]
    job_id = start_cleanup_job("admtap_apply", target,
                               lambda: admtap_apply(target, preview["values"], preview["digest"]))
    if job_id is None:
        return jsonify({"error": f"Something is already running on {target}."}), 409
    _log_activity("admission_apply", username=session.get("username"), target=target,
                  commands=[s["command"] for s in preview["steps"]])
    return jsonify({"job_id": job_id, "target": target})


@app.route("/admission/restart", methods=["POST"])
def admission_restart_route():
    """The disruptive half: `fstool service restart` on the target. Needs the same preview id (already
    applied), its own go-ahead tick, and the target name typed back -- never runs from the apply call."""
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    if request.form.get("confirm") != "yes":
        return jsonify({"error": "Tick the restart go-ahead box first."}), 400
    pid = request.form.get("preview_id", "")
    with _cleanup_lock:
        _cleanup_expire_locked()
        preview = _cleanup_previews.get(pid)
        if preview is None or not preview.get("admtap") or not preview.get("applied"):
            return jsonify({"error": "Apply the settings first (or the preview has expired)."}), 400
        target = preview["target"]
        if (request.form.get("typed_target") or "").strip() != target:
            return jsonify({"error": f"Type the target name exactly ({target}) to confirm the restart."}), 400
        # only now is the preview consumed -- a refused request above leaves it usable
        _cleanup_previews.pop(pid, None)
    job_id = start_cleanup_job("admtap_restart", target, lambda: admtap_restart(target, preview["digest"]))
    if job_id is None:
        return jsonify({"error": f"Something is already running on {target}."}), 409
    _log_activity("admission_restart", username=session.get("username"), target=target)
    return jsonify({"job_id": job_id, "target": target})


@app.route("/api/plugins/<target>", methods=["GET"])
def api_plugins(target):
    """Installed plugins on target alone -- drives the Live Analyze tab's plugin checklist/debug
    controls when a target is picked, independent of any host lookup."""
    try:
        return jsonify(list_plugins(target))
    except ForescoutClientError as e:
        return jsonify({"error": str(e)}), 502


@app.route("/api/databases/<target>", methods=["GET"])
def api_databases(target):
    """Significant DB tables (fstool db diskspace) on target alone -- drives the Estate panel's
    per-box DB-table selector (David 2026-10-09), independent of any host lookup."""
    try:
        return jsonify(list_databases(target))
    except ForescoutClientError as e:
        return jsonify({"error": str(e)}), 502


@app.route("/analyze/debug", methods=["POST"])
def do_analyze_debug():
    """
    Start/Stop Debug for the Live Analyze tab's own compact controls --
    a target-only debug toggle (not driven by a host lookup's own
    per-target/plugin rows, the existing Debug panel's own shape). "Stop"
    reuses debug_set_appliance's existing immediate-disable convention:
    the same checked plugins at level=0/minutes=1. Returns the epoch this
    actually fired at, so the tab's own JS can record the debug window's
    real start/end for the plugin-logs zip download link.
    """
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    target = request.form.get("target", "").strip()
    plugins = [p for p in request.form.get("plugins", "").split(",") if p]
    action = request.form.get("action", "")
    if action not in ("start", "stop"):
        return jsonify({"error": "Invalid action."}), 400
    if not target or not plugins:
        return jsonify({"error": "Select a target and at least one plugin."}), 400
    if action == "start":
        try:
            level = int(request.form.get("level", ""))
            minutes = int(request.form.get("minutes", ""))
        except ValueError:
            return jsonify({"error": "Invalid level or duration."}), 400
        spec = ",".join(f"{p}:{level}:{minutes}" for p in plugins)
    else:
        spec = ",".join(f"{p}:0:1" for p in plugins)
    try:
        debug_set_appliance(target, spec, case_ref="live-analyze")
    except ForescoutClientError as e:
        return jsonify({"error": str(e)}), 502
    _log_activity(
        "analyze_debug", username=session.get("username"), target=target, plugins=plugins, debug_action=action,
    )
    return jsonify({"ok": True, "epoch": int(time.time())})


def _int_form(name, default, lo, hi):
    raw = request.form.get(name, "").strip()
    if not raw:
        return default
    if not raw.isdigit() or not (lo <= int(raw) <= hi):
        raise ValueError(name)
    return int(raw)


@app.route("/analyze/run", methods=["POST"])
def do_analyze_run():
    """
    Starts a background high-admission-trace.sh `analyze` run, live
    against a target or (bundle_path given) against a tech-support bundle
    already built in the Tech Support tab -- the panel's JS polls
    /api/analyze_run/<id>. Never blocks the request that starts it: a
    real bundle analysis can take well past a minute.
    """
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    target = request.form.get("target", "").strip()
    bundle_path = request.form.get("bundle_path", "").strip() or None
    window = request.form.get("window", "1h").strip() or "1h"
    switch_filter = request.form.get("switch_filter", "").strip() or None
    report = request.form.get("report", "adm").strip() or "adm"
    try:
        top_n = _int_form("top_n", 10, 1, 200)
        spike_n = _int_form("spike_n", 5, 0, 50)
        stale_days = _int_form("stale_days", 7, 0, 365)
        history_days = _int_form("history_days", 7, 0, 31)
    except ValueError as e:
        return jsonify({"error": f"Invalid value for {e}."}), 400
    if not target:
        return jsonify({"error": "Select a target to analyze."}), 400
    if report not in LIVE_REPORT_LABELS:
        return jsonify({"error": "Unknown report type."}), 400
    if bundle_path and (report != "adm" or target == LIVE_ANALYZE_ALL):
        return jsonify({"error": "A bundle is analysed on its own -- admission sources, one bundle at a time."}), 400
    _log_activity(
        "analyze_run", username=session.get("username"), target=target, bundle=bundle_path, window=window,
        report=report,
    )
    if bundle_path:
        run_id = start_analyze_run(target, bundle_path, window, switch_filter, top_n, spike_n, stale_days)
    else:
        run_id = start_live_analyze_run(target, report, {
            "window": window, "switch_filter": switch_filter, "top_n": top_n, "spike_n": spike_n,
            "stale_days": stale_days, "history_days": history_days,
        })
    if run_id is None:
        return jsonify({"error": "An analysis is already running for this target/bundle."}), 409
    return jsonify({"run_id": run_id})


@app.route("/api/analyze_run/<run_id>", methods=["GET"])
def api_analyze_run(run_id):
    run = get_analyze_run(run_id)
    if run is None:
        return jsonify({"error": "unknown run id"}), 404
    return jsonify(run)


@app.route("/api/analyze_run/<run_id>/kill", methods=["POST"])
def api_analyze_run_kill(run_id):
    """Same reasoning as /api/appliance_run/<id>/kill -- clears a stuck "running" state rather than
    reaching into a live background thread."""
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    run = get_analyze_run(run_id)
    if run is None:
        return jsonify({"error": "unknown run id"}), 404
    if run["status"] != "running":
        return jsonify({"error": "run is not currently running"}), 400
    _update_analyze_run(run_id, status="failed", finished_at=int(time.time()), error="Manually killed (was stuck).")
    return jsonify({"ok": True})


@app.route("/pluginlogs/download", methods=["GET"])
def pluginlogs_download_route():
    """
    Streams a .zip of the checked plugin(s)' raw log files for the
    debug window just captured on the Live Analyze tab (target/plugins/
    start/end all come from the JS's own record of what it just told
    /debug/set to run, not free text -- re-validated against the EM's
    real installed-plugin set regardless, same defense-in-depth pattern
    as every other verb here).
    """
    target = request.args.get("target", "")
    plugins = [p for p in request.args.get("plugins", "").split(",") if p]
    try:
        start_epoch = int(request.args.get("start", ""))
        end_epoch = int(request.args.get("end", ""))
    except ValueError:
        return "Invalid time window.", 400
    try:
        proc = download_plugin_logs_zip(target, plugins, start_epoch, end_epoch)
    except ForescoutClientError as e:
        return str(e), 400

    def generate():
        try:
            while True:
                chunk = proc.stdout.read(262144)
                if not chunk:
                    break
                yield chunk
        finally:
            proc.stdout.close()
            proc.wait()

    filename = f"{target}-plugin-logs-{start_epoch}-{end_epoch}.zip".replace("/", "_")
    return Response(
        generate(),
        mimetype="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


CASE_REF_ERROR = "Case reference may only contain letters, numbers, '-' and '_' (max 40 chars)."


def _validate_case_ref():
    """Empty -> None (no case reference). Anything else must match CASE_REF_RE -- returns
    (case_ref, error_message_or_None)."""
    case_ref = request.form.get("case_ref", "").strip() or None
    if case_ref and not CASE_REF_RE.match(case_ref):
        return None, CASE_REF_ERROR
    return case_ref, None


COMPANY_ERROR = "Company name may only contain letters, numbers, '.', '-' and '_' (max 60 chars, no spaces)."


def _validate_company():
    """
    Empty -> None (forescout_client/webapp-query.py fall back to
    DEFAULT_COMPANY). Anything else must match
    COMPANY_NAME_RE -- returns (company, error_message_or_None). David's
    ask, 2026-08-26: an editable override for what used to be hardcoded,
    shown in a box at the top of the Tech Support Bundle Generator tab
    (shared by both the Host and EM panels).
    """
    company = request.form.get("ts_company", "").strip() or None
    if company and not COMPANY_NAME_RE.match(company):
        return None, COMPANY_ERROR
    return company, None


def _parse_ts_send():
    """"Send support bundle directly to Forescout" tick box -- David's ask, 2026-08-26, in both the
    Appliance Host and EM panels. Threads fstool's own --send flag (alongside the existing --pack, not
    replacing it -- see _build_combined_bundle's own docstring for why) into the real build. A plain
    checkbox, sent or not sent depending on whether it's ticked -- no separate per-panel field name needed
    since both panels' buildFormData() use the same "ts_send" key."""
    return request.form.get("ts_send") == "1"


def _parse_ts_level_minutes():
    """Shared duration for the host debug-enable step, plus the FALLBACK debug level (ts_level, default 4) for
    any checked plugin row that didn't send its own level. Since 2026-10-14 (David: each listed plugin's level
    is set individually, as on the Estate panel) the UI sends a level per plugin via plugin_level_<target>:<plugin>
    -- see _checked_ts_plugin_levels -- and no longer renders the shared selector. Returns (level, minutes,
    error_message_or_None)."""
    level = request.form.get("ts_level", "4").strip()
    if not LEVEL_RE.match(level):
        return None, None, "Debug level must be 0-12."
    unit = request.form.get("ts_duration_unit", "m").strip()
    value = request.form.get("ts_duration_value", "60").strip()
    if not DURATION_UNIT_RE.match(unit) or not value.isdigit():
        return None, None, "Invalid duration."
    minutes = int(value) * 60 if unit == "h" else int(value)
    if not (1 <= minutes <= 1440):
        return None, None, "Duration must be between 1 minute and 24 hours."
    return level, minutes, None


def _checked_ts_plugins():
    """{target: [plugin, ...]} from checked include_plugin_<target>:<plugin>=1 fields -- Appliance Host panel
    only, populated client-side from the checked hosts' detected plugins, defaulting unchecked (David's
    established preference -- not every case needs every plugin's debug data). An empty dict is a legitimate
    result now (David's ask, 2026-08-26: a host doesn't necessarily need any plugin debugged at all -- a
    plain hostinfo/DB-table-only collection is valid) -- never passed on to preview_techsupport/
    collect_techsupport as-is though, since their "-"/None wire value means "no restriction, use the full
    auto-detected set," the opposite of what an all-unchecked table means here; callers pass this dict
    through unchanged, its emptiness is meaningful and must reach _selected_plugins_token as-is."""
    selected = {}
    for key, v in request.form.items():
        if key.startswith("include_plugin_") and v == "1":
            target, _, plugin = key[len("include_plugin_"):].partition(":")
            if target and plugin:
                selected.setdefault(target, []).append(plugin)
    return selected


def _checked_ts_plugin_levels():
    """({(target, plugin): level_str}, error_or_None) from plugin_level_<target>:<plugin>=<0-12> fields -- the
    Appliance Host panel's per-plugin debug level (David 2026-10-14: "debug level for each listed plugin ...
    settable individually", matching the Estate panel). Only rows that are also checked matter downstream;
    a checked row with no level field falls back to the shared ts_level. A malformed level is a 400, not a
    silent default, so a bad value can never quietly become level 4."""
    levels = {}
    for key, v in request.form.items():
        if key.startswith("plugin_level_"):
            target, _, plugin = key[len("plugin_level_"):].partition(":")
            if not (target and plugin):
                continue
            if not LEVEL_RE.match(v.strip()):
                return None, f"Debug level for {plugin} must be 0-12."
            levels[(target, plugin)] = v.strip()
    return levels, None


def _checked_ts_dbtables():
    """{target: [table, ...]} from checked include_dbtable_<target>:<table>=1 fields -- Appliance Host panel
    only. David's ask, 2026-08-26 ("Attach DBs", after a same-day detour building it around whole separate
    databases first): a tick box per host reveals that target's significant tables (fstool's own `db
    diskspace`, from `databases` in the lookup response -- e.g. source_log, hostinfo), each independently
    checkable, attached via fstool's --dbtable. Defaults unchecked, same convention as plugin selection."""
    selected = {}
    for key, v in request.form.items():
        if key.startswith("include_dbtable_") and v == "1":
            target, _, table = key[len("include_dbtable_"):].partition(":")
            if target and table:
                selected.setdefault(target, []).append(table)
    return selected


def _checked_ts_hosts_and_em():
    """(host_ips, include_em, error_response_or_None) shared by preview and proceed."""
    host_ips = [
        key[len("include_ts_ip_"):] for key, v in request.form.items()
        if key.startswith("include_ts_ip_") and v == "1"
    ]
    include_em = request.form.get("include_ts_em") == "1"
    if not host_ips and not include_em:
        return None, None, (jsonify({"error": "Select at least one host or the EM."}), 400)
    return host_ips, include_em, None


ESTATE_PLUGIN_RE = re.compile(r"^[a-z][a-z0-9_]{1,40}$")


def _parse_estate_form():
    """(estate_targets {target: [{plugin, level}]}, duration 'Nm'/'Nh', error). Targets + per-plugin
    levels come as JSON in 'estate'; duration from estate_duration_value/unit."""
    import json as _json
    raw = request.form.get("estate", "")
    try:
        data = _json.loads(raw) if raw else {}
    except ValueError:
        return None, None, "Could not read the target/plugin selection."
    if not isinstance(data, dict) or not data:
        return None, None, "Select at least one appliance/EM."
    unit = request.form.get("estate_duration_unit", "m").strip()
    value = request.form.get("estate_duration_value", "60").strip()
    if not DURATION_UNIT_RE.match(unit) or not value.isdigit() or not (1 <= int(value) <= 9999):
        return None, None, "Invalid duration."
    duration = f"{value}{unit}"
    estate = {}
    for target, plugs in data.items():
        if not valid_target(target):
            return None, None, f"'{target}' is not a valid target."
        if not isinstance(plugs, list):
            return None, None, "Bad plugin list."
        clean = []
        for p in plugs:
            name = str(p.get("plugin", ""))
            try:
                lvl = int(p.get("level"))
            except (TypeError, ValueError):
                return None, None, f"Bad debug level for {name}."
            if not ESTATE_PLUGIN_RE.match(name) or not (0 <= lvl <= 12):
                return None, None, f"Bad plugin/level: {name}:{p.get('level')}."
            clean.append({"plugin": name, "level": lvl})
        estate[target] = clean
    return estate, duration, None


@app.route("/techsupport/estate/preview", methods=["POST"])
def do_techsupport_estate_preview():
    """Read-only: the exact per-target commands the estate build would run (debug-enable per plugin,
    then one collect per box). Nothing is started."""
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    case_ref, err = _validate_case_ref()
    if err:
        return jsonify({"error": err}), 400
    company, comp_err = _validate_company()
    if comp_err:
        return jsonify({"error": comp_err}), 400
    send = _parse_ts_send()
    estate, duration, perr = _parse_estate_form()
    if perr:
        return jsonify({"error": perr}), 400
    mins = int(duration[:-1]) * (60 if duration.endswith("h") else 1)
    # Enhanced Trace + attachment toggles (David 2026-10-09): surface the WHOLE lifecycle in Review so it
    # matches what the worker actually does -- set trace -> wait -> reset -> pack -> attach -> into bundle.
    # Same parsing as /techsupport/estate/proceed so the preview can't drift from the real run.
    trace_changes = _parse_trace_changes_form() or None
    trace_scope = (request.form.get("trace_scope") or "all").strip()
    if trace_scope != "all" and trace_scope not in estate:
        trace_scope = "all"
    include_hostinfo_all = request.form.get("include_hostinfo_all") == "1"
    estate_dbtables = {}
    try:
        raw = json.loads(request.form.get("estate_dbtables") or "{}")
        if isinstance(raw, dict):
            for t, tbls in raw.items():
                if t in estate and isinstance(tbls, list):
                    sel = [x for x in tbls if isinstance(x, str) and re.match(r"^[a-z_][a-z0-9_]*$", x)]
                    if sel:
                        estate_dbtables[t] = sel
    except (ValueError, TypeError):
        estate_dbtables = {}

    fstrace_path = "/usr/local/forescout/etc/fstrace.properties"
    targets = []
    for tgt, plugs in estate.items():
        trace_on = bool(trace_changes) and (trace_scope == "all" or trace_scope == tgt)
        dbt = estate_dbtables.get(tgt) or []
        cmds = [f"fstool {p['plugin']} debug {p['level']} {mins}m   # on {tgt}" for p in plugs]
        # 1. set trace options
        if trace_on:
            cmds.append(f"# Enhanced Trace -- set categories in {fstrace_path}   # on {tgt}")
            for cat, (en, lvl) in trace_changes.items():
                cmds.append(f"    FSTrace.category.{cat} = {'on' if en else 'off'}, level={lvl}")
        # 2. duration wait
        cmds.append(f"# wait the collection window: {duration}")
        # 3. reset trace options (worker reverts the moment the window closes, before packing)
        if trace_on:
            cmds.append(f"# Enhanced Trace -- restore {fstrace_path} to captured defaults (revert)   # on {tgt}")
        # 4. pack the trace archive + any hostinfo-all dump
        if trace_on:
            cmds.append(f"tar -czf /tmp/trace-<ts>.tgz /usr/local/forescout/log/Trace_cu*   # pack, on {tgt}")
        if include_hostinfo_all:
            cmds.append(f"fstool hostinfo all > /tmp/hostinfo-all-<ts>.txt   # on {tgt}")
        # 5. attach everything into the tech-support bundle
        pflags = "".join(f"-p {p['plugin']} " for p in plugs)
        attach = ""
        if trace_on:
            attach += '--attach-file "/tmp/trace-<ts>.tgz" '
        if include_hostinfo_all:
            attach += '--attach-file "/tmp/hostinfo-all-<ts>.txt" '
        dbflags = "".join(f"--dbtable {t} " for t in dbt)
        # -comment carries the case reference into the bundle (verified it lands in info/snapshot.properties).
        # Mirror _build_combined_bundle exactly: comment = case_ref, else the "webapp-estate" fallback.
        comment = case_ref or "webapp-estate"
        cmds.append(f'fstool tech-support {pflags}{attach}{dbflags}--comment "{comment}" --pack {"--send " if send else ""}--company "{company}" -t {duration}   # on {tgt}')
        targets.append({"target": tgt, "plugins": [p["plugin"] for p in plugs], "commands": cmds})
    return jsonify({"targets": targets, "duration": duration})


@app.route("/techsupport/estate/proceed", methods=["POST"])
def do_techsupport_estate_proceed():
    """Start the estate build: per target, enable the selected plugins at their levels, wait the shared
    duration, then collect one bundle per target. Never blocks the request."""
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    case_ref, err = _validate_case_ref()
    if err:
        return jsonify({"error": err}), 400
    company, comp_err = _validate_company()
    if comp_err:
        return jsonify({"error": comp_err}), 400
    send = _parse_ts_send()
    estate, duration, perr = _parse_estate_form()
    if perr:
        return jsonify({"error": perr}), 400
    trace_changes = _parse_trace_changes_form() or None
    trace_scope = (request.form.get("trace_scope") or "all").strip()
    if trace_scope != "all" and trace_scope not in estate:
        trace_scope = "all"   # an individual scope must be one of the selected targets
    include_hostinfo_all = request.form.get("include_hostinfo_all") == "1"
    estate_dbtables = {}
    try:
        raw = json.loads(request.form.get("estate_dbtables") or "{}")
        if isinstance(raw, dict):
            for t, tbls in raw.items():
                if t in estate and isinstance(tbls, list):
                    sel = [x for x in tbls if isinstance(x, str) and re.match(r"^[a-z_][a-z0-9_]*$", x)]
                    if sel:
                        estate_dbtables[t] = sel
    except (ValueError, TypeError):
        estate_dbtables = {}
    _log_activity("techsupport_estate_proceed", case_ref=case_ref, targets=sorted(estate), send=send,
                  trace=bool(trace_changes), trace_scope=trace_scope, hostinfo_all=include_hostinfo_all,
                  dbtables={t: len(v) for t, v in estate_dbtables.items()})
    key = "ESTATE: " + ", ".join(sorted(estate))
    run_id = start_techsupport_run("estate", None, case_ref, duration=duration, company=company, send=send,
                                   estate_targets=estate,
                                   trace_changes=trace_changes, trace_scope=trace_scope,
                                   include_hostinfo_all=include_hostinfo_all, estate_dbtables=estate_dbtables)
    # Same shape as /techsupport/proceed so the shared createTsPanel JS handles all three kinds uniformly.
    if run_id is None:
        return jsonify({"runs": [], "skipped": [key]})
    return jsonify({"runs": [{"key": key, "run_id": run_id}], "skipped": []})


@app.route("/techsupport/preview", methods=["POST"])
def do_techsupport_preview_route():
    """
    Read-only -- computes and returns the exact command sequence
    /techsupport/proceed would run for the checked hosts/EM at the given
    level/duration/case_ref, without starting anything. David's ask:
    "review the commands that are going to be run on the appliance
    before going ahead," shown in a confirm dialog with a Proceed button.
    """
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    case_ref, err = _validate_case_ref()
    if err:
        return jsonify({"error": err}), 400
    company, comp_err = _validate_company()
    if comp_err:
        return jsonify({"error": comp_err}), 400
    send = _parse_ts_send()
    host_ips, include_em, resp = _checked_ts_hosts_and_em()
    if resp:
        return resp

    targets = []
    if host_ips:
        level, minutes, lvl_err = _parse_ts_level_minutes()
        if lvl_err:
            return jsonify({"error": lvl_err}), 400
        selected_plugins = _checked_ts_plugins()
        plugin_levels, pl_err = _checked_ts_plugin_levels()
        if pl_err:
            return jsonify({"error": pl_err}), 400
        selected_dbtables = _checked_ts_dbtables()
        try:
            preview = preview_techsupport(
                host_ips, level, minutes, selected_plugins=selected_plugins, plugin_levels=plugin_levels,
                selected_dbtables=selected_dbtables, company=company, send=send, case_ref=case_ref,
            )
        except ForescoutClientError as e:
            return jsonify({"error": str(e)}), 502
        targets = preview.get("targets", [])

    if include_em:
        unit = request.form.get("em_duration_unit", "m").strip()
        value = request.form.get("em_duration_value", "60").strip()
        if not DURATION_UNIT_RE.match(unit) or not value.isdigit() or not (1 <= int(value) <= 9999):
            return jsonify({"error": "Invalid EM duration."}), 400
        duration = f"{value}{unit}"
        try:
            em_preview = preview_techsupport_em(duration, company=company, send=send, case_ref=case_ref)
        except ForescoutClientError as e:
            return jsonify({"error": str(e)}), 502
        # Folded into the same "targets" list as host-derived entries (not a separate "em" key) so the UI's
        # preview renderer stays one simple function regardless of which panel asked for it. Routed through
        # the real EM-side techsupportempreview verb (not hand-written text) -- David caught the old
        # hand-written version had drifted from what build_techsupport_em actually runs (wrong -comment
        # value, missing mkdir -p, one combined mv line shown instead of the real two separate ones).
        targets.extend(em_preview.get("targets", []))

    return jsonify({"targets": targets})


@app.route("/techsupport/proceed", methods=["POST"])
def do_techsupport_proceed():
    """
    The confirmed execution -- same inputs as /techsupport/preview
    (David's ask requires the Proceed button to send exactly what was
    just previewed). Starts up to two background jobs: one covering
    every checked host IP together (enable debug on every relevant
    plugin -> wait -> collect -> centralize onto the EM's shared case
    storage) and, separately, one for the EM if checked (a general
    bundle, no debug-enable step since there's no host to scope plugins
    from) -- returns their run ids immediately; the whole sequence can
    take well over the requested duration, so this never blocks the
    request that started it. The panel's JS polls /api/techsupport_run/
    <id> per job. A job is skipped, not queued or duplicated, if the
    exact same set of hosts (or the EM) already has a build running --
    reported back separately in "skipped" so the UI can say so, same
    pattern as /appliances/run.
    """
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    case_ref, err = _validate_case_ref()
    if err:
        return jsonify({"error": err}), 400
    company, comp_err = _validate_company()
    if comp_err:
        return jsonify({"error": comp_err}), 400
    send = _parse_ts_send()
    host_ips, include_em, resp = _checked_ts_hosts_and_em()
    if resp:
        return resp
    _log_activity("techsupport_proceed", case_ref=case_ref, hosts=host_ips, include_em=include_em, send=send)

    started, skipped = [], []
    if host_ips:
        level, minutes, lvl_err = _parse_ts_level_minutes()
        if lvl_err:
            return jsonify({"error": lvl_err}), 400
        selected_plugins = _checked_ts_plugins()
        plugin_levels, pl_err = _checked_ts_plugin_levels()
        if pl_err:
            return jsonify({"error": pl_err}), 400
        selected_dbtables = _checked_ts_dbtables()
        trace_changes = _parse_trace_changes_form() or None
        run_id = start_techsupport_run(
            "host", host_ips, case_ref, level=level, minutes=minutes,
            selected_plugins=selected_plugins, selected_dbtables=selected_dbtables, company=company, send=send,
            trace_changes=trace_changes, plugin_levels=plugin_levels,
        )
        key = ", ".join(sorted(host_ips))
        (skipped if run_id is None else started).append(key if run_id is None else {"key": key, "run_id": run_id})

    if include_em:
        unit = request.form.get("em_duration_unit", "m").strip()
        value = request.form.get("em_duration_value", "60").strip()
        if not DURATION_UNIT_RE.match(unit) or not value.isdigit() or not (1 <= int(value) <= 9999):
            return jsonify({"error": "Invalid EM duration."}), 400
        duration = f"{value}{unit}"
        run_id = start_techsupport_run("em", None, case_ref, duration=duration, company=company, send=send)
        (skipped if run_id is None else started).append("EM" if run_id is None else {"key": "EM", "run_id": run_id})

    return jsonify({"runs": started, "skipped": skipped})


@app.route("/api/techsupport_run/<run_id>", methods=["GET"])
def api_techsupport_run(run_id):
    run = get_ts_run(run_id)
    if run is None:
        return jsonify({"error": "unknown run id"}), 404
    # server_now (David 2026-10-16): the panel's countdown to "collection fires" is anchored to
    # this clock, not the browser's -- waiting_until is a server epoch, so a browser whose clock
    # is off would otherwise show a wrong remaining time.
    return jsonify(dict(run, server_now=int(time.time())))


@app.route("/api/techsupport_log", methods=["GET"])
def api_techsupport_log():
    """
    David's ask, 2026-08-26: "once I hit the proceed button I need to
    see what commands are actually being run... logged to
    /tmp/ForeScoutTech-Support.log on the EM and at the same time to a
    popup window." Polled every few seconds by the popup opened right
    when Proceed is clicked -- returns the tail of that EM-side file
    (every real command the tech-support flow's own code paths execute:
    debug-enable, hostinfo/tech-support/--dbtable, centralize
    mkdir/scp/rm/split), so the popup shows genuinely what ran, not a
    hand-approximated preview. Best-effort: a transient SSH hiccup while
    polling shouldn't blow up the popup, just show a benign message
    until the next successful poll.
    """
    try:
        data = tail_techsupport_log()
    except ForescoutClientError as e:
        return jsonify({"log": f"(log temporarily unavailable: {e})"})
    return jsonify({"log": data.get("log", "")})


@app.route("/api/lookup_debug_log", methods=["GET"])
def api_lookup_debug_log():
    """
    David's ask, 2026-09-11: a remote-site deployment can't hand over a
    live SSH session when a lookup silently comes back empty, so
    webapp-query.py now traces every lookup (per-target timing, resolved
    mode/appliance, which plugin candidates were found/skipped and why,
    any unhandled exception) to LOOKUP_LOG_PATH on the EM -- this is the
    live-view poll, same shape as api_techsupport_log above.
    """
    try:
        data = tail_lookup_debug_log()
    except ForescoutClientError as e:
        return jsonify({"log": f"(log temporarily unavailable: {e})"})
    return jsonify({"log": data.get("log", "")})


@app.route("/lookup_debug_log/download", methods=["GET"])
def lookup_debug_log_download_route():
    """
    Streams the same LOOKUP_LOG_PATH tail as a downloadable .log file --
    David's ask: someone at a remote site needs to actually get the file
    back (e.g. to attach to an email), not just read it in a popup.
    """
    try:
        data = tail_lookup_debug_log()
    except ForescoutClientError as e:
        return str(e), 502
    return Response(
        data.get("log", ""),
        mimetype="text/plain",
        headers={"Content-Disposition": 'attachment; filename="lookup-debug.log"'},
    )


# ---------------------------------------------------------------------
# Support log download -- David's ask, 2026-09-12: a button for someone
# hitting a problem with THIS APP itself (not a specific Forescout host
# lookup -- that's what the Debug Log above already covers) to describe
# what's wrong and get back one zip bundling that description together
# with everything this app already logs about its own operation, so a
# case doesn't depend on someone pulling files off the EM by hand or
# pasting console output. Generated synchronously (these are small,
# already-local/already-tailed text files, not a multi-minute fstool
# build) and written to one fixed path -- a new click just overwrites
# the last one, no cleanup/retention logic needed for something this
# small and disposable.
# ---------------------------------------------------------------------
SUPPORT_LOG_PATH = os.path.join(DATA_DIR, "support_log.zip")

# Local, already-written-elsewhere logs worth bundling if present -- not
# a reason on their own to create anything new. Each entry in these
# .jsonl files carries its own "username" key (this app's own login,
# see _log_activity/api_client_debug_log above) -- stripped out below,
# not copied verbatim, since this bundle can leave the building.
_SUPPORT_LOG_LOCAL_FILES = [
    (ACTIVITY_LOG_PATH, "activity_log.jsonl"),
    (CLIENT_DEBUG_LOG_PATH, "client_debug_log.jsonl"),
    (LOG_PATH, "scheduled_debug_log.jsonl"),
]

# Credential-shaped key=value / "key": "value" patterns, redacted out of
# everything that goes into a support log bundle -- David's explicit
# ask, 2026-09-12, since this zip is meant to leave the building (email,
# a case attachment) and nothing here should ever have to be scrubbed by
# hand first. Covers this app's own JSON logs and the plain-text
# EM-side ones alike; deliberately broad (any *_password/_pwd/_secret-
# shaped key too, not just the exact words) since a future log line
# this app doesn't control the format of (fstool/EM output) could use a
# slightly different key name.
_SECRET_KV_RE = re.compile(
    r"""(?i)(\b\w*(?:user(?:name)?|pass(?:word)?|pwd|secret)\w*"?\s*[:=]\s*)("[^"\n]*"|'[^'\n]*'|\S+)"""
)


def _redact_secrets(text):
    return _SECRET_KV_RE.sub(lambda m: m.group(1) + "[redacted]", text)


def _redact_jsonl_username(path):
    """Strips the "username" field out of each entry rather than regex-guessing over already-serialized
    JSON -- exact, and doesn't risk mangling the surrounding JSON structure the way a text-level redaction
    of a JSON value could (e.g. a value containing an escaped quote)."""
    lines = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            entry.pop("username", None)
            lines.append(json.dumps(entry))
    return "\n".join(lines) + ("\n" if lines else "")


def _strip_usernames(obj):
    """Removes every "username" key at any depth (same reason as _redact_jsonl_username)."""
    if isinstance(obj, dict):
        return {k: _strip_usernames(v) for k, v in obj.items() if k != "username"}
    if isinstance(obj, list):
        return [_strip_usernames(v) for v in obj]
    return obj


def _running_runs_summary(now=None):
    """One line per run still running, for description.txt -- what it is, since when, and
    for a tech-support run in its debug window, when collection is due."""
    now = int(now or time.time())
    lines = []
    for label, load, _save, lock in _run_stores():
        with lock:
            runs = [r for r in load() if r.get("status") == "running"]
        for r in runs:
            what = r.get("key") or r.get("target") or r.get("bundle") or r.get("id")
            line = f"- {label}: {what}"
            if r.get("case_ref"):
                line += f" [case {r['case_ref']}]"
            if r.get("started_at"):
                line += f", started {_fmt_utc(r['started_at'])} ({(now - r['started_at']) // 60} min ago)"
            if r.get("phase") not in (None, "", 0):
                line += f", phase {r['phase']}"
            if r.get("phase") == "waiting" and r.get("waiting_until"):
                left = max(0, r["waiting_until"] - now) // 60
                line += (f" -- debug window open until {_fmt_utc(r['waiting_until'])} ({left} min left), "
                         "then it collects; the tech-support log shows nothing new until then")
            if r.get("duration"):
                line += f", duration {r['duration']}"
            lines.append(line)
    return lines


@app.route("/api/support_log", methods=["POST"])
def api_support_log():
    # JSON body, same reasoning as /api/client_debug_log above --
    # _check_csrf() only reads request.form.
    payload = request.get_json(silent=True) or {}
    token = payload.pop("csrf_token", "")
    if not (token and secrets.compare_digest(token, session.get("csrf_token", ""))):
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    description = (payload.get("description") or "").strip()
    generated_at = datetime.now(timezone.utc)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        info_lines = [
            f"Generated: {generated_at.isoformat()}",
            f"Remote address: {request.remote_addr}",
            f"User agent: {request.headers.get('User-Agent', '')}",
            f"App version: {APP_VERSION}+{_read_deploy_count()}",
            f"Deployed at: {DEPLOYED_AT.isoformat()}",
            "",
            "Issue description:",
            description or "(none provided)",
        ]
        info_lines += ["", "Background runs at bundle time:"] + (_running_runs_summary() or ["(none running)"])
        zf.writestr("description.txt", _redact_secrets("\n".join(info_lines)))

        for src_path, arcname in _SUPPORT_LOG_LOCAL_FILES:
            if os.path.isfile(src_path):
                zf.writestr(arcname, _redact_jsonl_username(src_path))
        # Run status (2026-09-28): without it a tech-support run still in its debug window
        # looked like an unfinished log.
        for label, load, _save, lock in _run_stores():
            with lock:
                runs = load()
            if runs:
                arc = {"appliance runs": "appliance_runs.json", "bundle analysis runs": "analyze_runs.json",
                       "tech-support runs": "techsupport_runs.json"}[label]
                zf.writestr(arc, _redact_secrets(json.dumps(_strip_usernames(runs), indent=1)))
        if os.path.isfile(CASE_LOG_PATH):
            zf.writestr("case_log.jsonl", _redact_secrets(_redact_jsonl_username(CASE_LOG_PATH)))

        # Reset.sh evidence (David 2026-10-16, after an app "crash" on a customer site left
        # nothing to diagnose): the newest capture under /data/reset-logs/ -- container log,
        # state, memory/disk, dockerd journal -- comes home inside this zip.
        reset_root = os.path.join(DATA_DIR, "reset-logs")
        if os.path.isdir(reset_root):
            caps = sorted(d for d in os.listdir(reset_root) if os.path.isdir(os.path.join(reset_root, d)))
            if caps:
                cap_dir = os.path.join(reset_root, caps[-1])
                for fn in sorted(os.listdir(cap_dir)):
                    fp = os.path.join(cap_dir, fn)
                    if os.path.isfile(fp) and os.path.getsize(fp) <= 2_000_000:
                        with open(fp, "rb") as fh:
                            zf.writestr(f"reset-logs/{caps[-1]}/{fn}", _redact_secrets(fh.read().decode("utf-8", "replace")))

        # Best-effort -- an SSH hiccup to the EM shouldn't block getting
        # the rest of the bundle back, same reasoning as the live-poll
        # log views above.
        try:
            data = tail_lookup_debug_log()
            zf.writestr("lookup_debug_log.log", _redact_secrets(data.get("log", "")))
        except ForescoutClientError as e:
            zf.writestr("lookup_debug_log.log", f"(unavailable: {e})")

        try:
            data = tail_techsupport_log()
            zf.writestr("techsupport_log.log", _redact_secrets(data.get("log", "")))
        except ForescoutClientError as e:
            zf.writestr("techsupport_log.log", f"(unavailable: {e})")

    with open(SUPPORT_LOG_PATH, "wb") as f:
        f.write(buf.getvalue())

    _log_activity(
        "support_log_generated", username=session.get("username"),
        description_preview=description[:200],
    )
    return jsonify({
        "ok": True,
        "download_url": url_for("support_log_download_route"),
        "filename": f"forescout-lookup-support-{generated_at.strftime('%Y%m%d-%H%M%S')}.zip",
    })


@app.route("/support_log/download", methods=["GET"])
def support_log_download_route():
    if not os.path.isfile(SUPPORT_LOG_PATH):
        return "No support log has been generated yet -- click Support Log and Generate first.", 404
    return send_file(
        SUPPORT_LOG_PATH, mimetype="application/zip", as_attachment=True,
        download_name="forescout-lookup-support-log.zip",
    )


# ---------------------------------------------------------------------
# Restart app (David 2026-10-16): "a reset button on the top of the screen that will hopefully
# restart the service". The app is one process (`python app.py`) in a container started with
# --restart unless-stopped, so the cleanest restart is to EXIT: Docker starts a fresh process
# in a few seconds, every thread and stuck subprocess is gone, and the start-up sweep
# (_mark_interrupted_runs) marks whatever was running as failed with a clear reason. No docker
# socket in the container, no privilege needed. Honest limit: this only works while the app can
# still answer one request -- for a fully hung app, Reset.sh on the EM does the same from
# outside (and captures evidence first). A plain `python app.py` run outside Docker just stops.
# ---------------------------------------------------------------------
@app.route("/admin/restart_app", methods=["POST"])
def admin_restart_app():
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    _log_activity("app_restart", username=session.get("username"))

    def _exit_soon():
        time.sleep(1.0)   # let this response reach the browser first
        sys.stdout.flush()
        sys.stderr.flush()
        os._exit(3)

    threading.Thread(target=_exit_soon, daemon=True).start()
    return jsonify({"ok": True})


@app.route("/api/techsupport_run/<run_id>/kill", methods=["POST"])
def api_techsupport_run_kill(run_id):
    """Same reasoning as /api/appliance_run/<id>/kill -- clears a stuck "running" state (e.g. orphaned by a
    container redeploy mid-job) rather than actually reaching into a live thread."""
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    run = get_ts_run(run_id)
    if run is None:
        return jsonify({"error": "unknown run id"}), 404
    if run["status"] != "running":
        return jsonify({"error": "run is not currently running"}), 400
    _update_ts_run(run_id, status="failed", finished_at=int(time.time()), error="Manually killed (was stuck).")
    return jsonify({"ok": True})


@app.route("/api/techsupport_run/<run_id>/delete", methods=["POST"])
def api_techsupport_run_delete(run_id):
    """Terminates and removes a tracked Review->Proceed job outright -- David's ask, 2026-08-27: "add a
    delete job, ie. term each review proceed session as a job." Distinct from /kill just above (which
    only flips a stuck "running" row to "failed" so the UI can unstick, keeping the record for history)
    and from /admin/clear_log/techsupport_runs (which wipes every tracked run at once) -- this drops ONE
    run's row entirely, regardless of its current status. A still-"running" row is no more reachable from
    here than /kill can reach it -- deleting just discards the tracked row; whatever SSH call is still in
    flight on the EM runs to completion or failure on its own, same honest limitation as /kill."""
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    run = get_ts_run(run_id)
    if run is None:
        return jsonify({"error": "unknown run id"}), 404
    with _ts_runs_lock:
        runs = _load_ts_runs()
        runs = [r for r in runs if r["id"] != run_id]
        _save_ts_runs(runs)
    _log_activity("techsupport_run_delete", username=session.get("username"), run_id=run_id)
    return jsonify({"ok": True})


@app.route("/techsupport/download", methods=["GET"])
def techsupport_download_route():
    """
    Streams a built tech-support bundle (or its -commands.txt / split
    .part-xx sibling) straight through this app's own HTTPS session --
    David's ask, 2026-08-27: no more scp-ing bundles off the EM by hand
    once a build finishes. `path` is whatever a completed run's own
    bundles[].path (or .chunks[]) already reported back to the browser --
    never accepted as free text, and re-validated against the same
    /shared/shared/case/.../.../... shape on both this side and the EM's
    own forced-command wrapper before anything is opened.
    """
    path = request.args.get("path", "")
    try:
        proc = download_techsupport_bundle(path)
    except ForescoutClientError as e:
        return str(e), 400

    def generate():
        try:
            while True:
                chunk = proc.stdout.read(262144)
                if not chunk:
                    break
                yield chunk
        finally:
            proc.stdout.close()
            proc.wait()

    filename = os.path.basename(path) or "techsupport-bundle"
    return Response(
        generate(),
        mimetype="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.route("/techsupport/cleanup", methods=["POST"])
def techsupport_cleanup_route():
    """
    Deletes a single built bundle/chunk/-commands.txt file off the EM's
    shared case storage -- David's ask, 2026-08-27: a Clean up button
    right next to each Download link. Same path-whitelist reasoning as
    the download route.
    """
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    path = request.form.get("path", "")
    try:
        delete_techsupport_bundle(path)
    except ForescoutClientError as e:
        return jsonify({"error": str(e)}), 400
    _log_activity("techsupport_bundle_cleanup", username=session.get("username"), path=path)
    return jsonify({"ok": True})


@app.route("/techsupport/analyze", methods=["POST"])
def techsupport_analyze_route():
    """
    Analyze button next to a built bundle's Download/Clean up row --
    David's ask: tech-support log analysis after the logs have been
    created, right there in the Tech Support tab. Starts the same
    background analyze run as the Live Analyze tab (start_analyze_run),
    scoped to this one bundle (-b) instead of a live target; the row's
    own JS polls /api/analyze_run/<id> the same way.
    """
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    path = request.form.get("path", "")
    if not path:
        return jsonify({"error": "No bundle path given."}), 400
    _log_activity("techsupport_bundle_analyze", username=session.get("username"), path=path)
    # target is completely ignored once bundle_path is set (see
    # analyze_admission/do_analyzeadm -- the bundle is unpacked and read
    # directly, no live target is ever contacted) -- a fixed placeholder
    # that merely satisfies valid_target's shape check, not a real box.
    # Bare "EM" isn't hostname-shaped (no dot) and was failing that check
    # before the request could even reach the EM -- confirmed live.
    run_id = start_analyze_run(BUNDLE_ANALYZE_PLACEHOLDER_TARGET, path, "1h", None, 10, 5, 7)
    if run_id is None:
        return jsonify({"error": "An analysis is already running for this bundle."}), 409
    return jsonify({"run_id": run_id})


@app.route("/bundle/upload", methods=["POST"])
def bundle_upload_route():
    """
    Upload & Review Bundle tab -- David's ask: review a tech-support
    bundle this app never built itself (a customer's own, sent in some
    other way), not just one already sitting on the EM's own
    /shared/shared/case tree. Uploads the raw bytes straight through to
    the EM (upload_bundle), then starts the same background analyze run
    as the Tech Support tab's own Analyze button, scoped to the freshly-
    uploaded path -- the panel's JS polls /api/analyze_run/<id> the same
    way as everywhere else.
    """
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    f = request.files.get("bundle")
    if f is None or not f.filename:
        return jsonify({"error": "Choose a bundle file first."}), 400
    # basename only -- strips any path component a crafted filename might
    # carry, before it ever reaches upload_bundle's own shape check.
    filename = os.path.basename(f.filename)
    # One part of a split bundle (David, 2026-09-23): the browser grouped and
    # ordered the parts and names the bundle they rebuild (join_name); the EM
    # appends this part in order. /bundle/upload/finish completes the join.
    if request.form.get("join_name"):
        join_name = os.path.basename(request.form.get("join_name", ""))
        try:
            index = int(request.form.get("part_index", ""))
            count = int(request.form.get("part_count", ""))
            size = int(request.form.get("part_size", ""))
        except ValueError:
            return jsonify({"error": "Part number, part count and size must be numbers."}), 400
        try:
            result = upload_bundle_part(join_name, index, count, size, f.stream)
        except ForescoutClientError as e:
            return jsonify({"error": str(e)}), 400
        _log_activity(
            "bundle_part_uploaded", username=session.get("username"), filename=join_name,
            part=f"{index + 1}/{count}", source=filename, size=size,
        )
        return jsonify(result)
    try:
        # f.stream, not f.read() -- werkzeug has already spooled the upload
        # to disk; it goes on to the EM in 1MB pieces instead of being
        # pulled whole into this container's RAM (see upload_bundle).
        result = upload_bundle(filename, f.stream)
    except ForescoutClientError as e:
        return jsonify({"error": str(e)}), 400
    _log_activity(
        "bundle_uploaded", username=session.get("username"), filename=filename, size=result.get("size"),
    )
    # analyze=0: the multi-bundle flow uploads first and picks what to
    # run afterwards (the tab's "Review ticked bundles").
    if request.form.get("analyze", "1") == "0":
        return jsonify({"path": result["path"], "size": result.get("size")})
    run_id = start_analyze_run(BUNDLE_ANALYZE_PLACEHOLDER_TARGET, result["path"], "1h", None, 10, 5, 7)
    if run_id is None:
        return jsonify({"error": "An analysis is already running for this bundle."}), 409
    return jsonify({"path": result["path"], "size": result.get("size"), "run_id": run_id})


@app.route("/bundle/upload/finish", methods=["POST"])
def bundle_upload_finish_route():
    """Last part of a split bundle is in -- the EM checks the count and gzip header and
    renames the joined file into the uploads directory."""
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    join_name = os.path.basename(request.form.get("join_name", ""))
    try:
        count = int(request.form.get("part_count", ""))
    except ValueError:
        return jsonify({"error": "Part count must be a number."}), 400
    try:
        result = finish_bundle_parts(join_name, count)
    except ForescoutClientError as e:
        return jsonify({"error": str(e)}), 400
    _log_activity(
        "bundle_uploaded", username=session.get("username"), filename=join_name, size=result.get("size"),
        parts=count,
    )
    return jsonify({"path": result["path"], "size": result.get("size")})


@app.route("/bundle/upload/abort", methods=["POST"])
def bundle_upload_abort_route():
    """A part failed -- throw the half-joined file away on the EM."""
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    join_name = os.path.basename(request.form.get("join_name", ""))
    try:
        abort_bundle_parts(join_name)
    except ForescoutClientError as e:
        return jsonify({"error": str(e)}), 400
    _log_activity("bundle_part_upload_aborted", username=session.get("username"), filename=join_name)
    return jsonify({"ok": True})


@app.route("/bundle/uploads", methods=["GET"])
def bundle_uploads_route():
    """Bundles currently sitting in the EM's uploads directory -- the Upload & Review tab's list."""
    try:
        return jsonify(list_uploaded_bundles())
    except ForescoutClientError as e:
        return jsonify({"error": str(e)}), 502


@app.route("/bundle/review", methods=["POST"])
def bundle_review_route():
    """
    Upload & Review Bundle tab's single "Review ticked bundles" button --
    see start_review_run. (Was /bundle/correlate, correlation only, from
    David's 2026-09-17 ask: several bundles analysed together offline, an EM
    bundle plus its appliance bundle(s).) Starts a background run; the tab
    polls /api/analyze_run/<id> like every other analyze.
    """
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    paths = [p for p in request.form.getlist("path") if p]
    if not paths:
        return jsonify({"error": "Tick at least one bundle."}), 400
    try:
        gap = int(request.form.get("gap", "150") or 150)
        context = int(request.form.get("context", "120") or 120)
        top_n = int(request.form.get("top_n", "10") or 10)
    except ValueError:
        return jsonify({"error": "Gap, context and rows must be numbers."}), 400
    _log_activity(
        "bundle_review", username=session.get("username"), bundles=[os.path.basename(p) for p in paths],
        gap=gap, context=context, top_n=top_n,
    )
    run_id = start_review_run(paths, gap, context, top_n)
    if run_id is None:
        return jsonify({"error": "A review is already running for this selection."}), 409
    return jsonify({"run_id": run_id})


@app.route("/bundle/roaming", methods=["POST"])
def bundle_roaming_route():
    """Roaming in the Review view -- David's ask, 2026-09-18: the same roaming graph as IP Lookup, but for
    a MAC/IP inside an uploaded bundle. Background run, polled via /api/analyze_run/<id>."""
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    path = request.form.get("path", "").strip()
    key = request.form.get("key", "").strip()
    if not path or not key:
        return jsonify({"error": "Pick a bundle and enter a MAC or IP address."}), 400
    _log_activity("bundle_roaming", username=session.get("username"), bundle=os.path.basename(path), key=key)
    run_id = start_bundle_roaming_run(path, key)
    if run_id is None:
        return jsonify({"error": "That lookup is already running."}), 409
    return jsonify({"run_id": run_id})


RADIUS_WINDOWS = {"15m": 900, "1h": 3600, "6h": 6 * 3600, "24h": 86400, "3d": 3 * 86400, "7d": 7 * 86400}
RADIUS_UPLOAD_MAX = 200 * 1024 * 1024


@app.route("/radius/live", methods=["POST"])
def radius_live_route():
    """Live Analyze tab, RADIUS box: analyse a live EM/appliance's radiusd.log for the last N."""
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    target = (request.form.get("target") or "").strip()
    window = request.form.get("window") or "24h"
    if not target or not valid_target(target):
        return jsonify({"error": "Select a target."}), 400
    if window not in RADIUS_WINDOWS:
        return jsonify({"error": "Pick a window."}), 400
    end = int(time.time())
    start = end - RADIUS_WINDOWS[window]
    _log_activity("radius_live", username=session.get("username"), target=target, window=window)
    run_id = start_radius_run(f"live:{target}", f"{target} (last {window})", lambda: radius_live(target, start, end))
    if run_id is None:
        return jsonify({"error": "A RADIUS analysis is already running for this target."}), 409
    return jsonify({"run_id": run_id})


@app.route("/radius/bundle", methods=["POST"])
def radius_bundle_route():
    """Upload & Review tab: RADIUS analysis of one bundle already on the EM."""
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    path = (request.form.get("path") or "").strip()
    if not path:
        return jsonify({"error": "Pick a bundle."}), 400
    _log_activity("radius_bundle", username=session.get("username"), bundle=os.path.basename(path))
    run_id = start_radius_run(f"bundle:{path}", os.path.basename(path), lambda: radius_bundle(path))
    if run_id is None:
        return jsonify({"error": "A RADIUS analysis is already running for this bundle."}), 409
    return jsonify({"run_id": run_id})


@app.route("/radius/file", methods=["POST"])
def radius_file_route():
    """Upload & Review tab: RADIUS analysis of a radiusd.log the user uploads or pastes -- the
    text goes to the EM over the verb's stdin, nothing is stored."""
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    f = request.files.get("logfile")
    text = ""
    label = "pasted log"
    if f is not None and f.filename:
        data = f.stream.read(RADIUS_UPLOAD_MAX + 1)
        if len(data) > RADIUS_UPLOAD_MAX:
            return jsonify({"error": "That file is over 200 MB -- analyse it from a tech-support bundle or live instead."}), 400
        if data[:2] == b"\x1f\x8b":
            import gzip as _gzip
            try:
                data = _gzip.decompress(data)
            except OSError:
                return jsonify({"error": "That .gz could not be decompressed."}), 400
        text = data.decode("utf-8", "replace")
        label = os.path.basename(f.filename)
    else:
        text = request.form.get("text") or ""
    if not text.strip():
        return jsonify({"error": "Paste some log lines or choose a file."}), 400
    _log_activity("radius_file", username=session.get("username"), label=label, bytes=len(text))
    run_id = start_radius_run(f"file:{session.get('username')}:{int(time.time())}", label, lambda: radius_file(text))
    if run_id is None:
        return jsonify({"error": "A RADIUS analysis is already running."}), 409
    return jsonify({"run_id": run_id})


@app.route("/bundle/upload/cleanup", methods=["POST"])
def bundle_upload_cleanup_route():
    """Deletes an uploaded bundle off the EM once it's been reviewed -- same reasoning as
    /techsupport/cleanup, scoped to the uploads directory."""
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    path = request.form.get("path", "")
    try:
        delete_uploaded_bundle(path)
    except ForescoutClientError as e:
        return jsonify({"error": str(e)}), 400
    _log_activity("bundle_upload_cleanup", username=session.get("username"), path=path)
    return jsonify({"ok": True})


# ---------------------------------------------------------------------
# Clear log history -- David's ask, 2026-08-26: a Clear button (with a
# y/n confirm client-side -- window.confirm, nothing fancier needed for
# something this reversible-in-spirit-but-not-in-fact) for each of the
# log/history sections the app tracks. Six clearable sections: five
# plain local files under DATA_DIR, plus TS_LOG_PATH which lives on the
# EM (Round 30) and needs its own verb round-trip (clear_techsupport_log)
# rather than a local truncate. "scheduled_jobs" clears BOTH the
# pending-jobs queue and its fired-outcome log together -- clearing it
# also cancels whatever hasn't fired yet, not just erasing history; the
# button's own label says so explicitly rather than leaving that as a
# surprise.
# ---------------------------------------------------------------------
LOG_SECTIONS = {
    "scheduled_jobs": {"paths": [JOBS_PATH, LOG_PATH], "lock": _jobs_lock},
    "trace_jobs": {"paths": [TRACE_JOBS_PATH, TRACE_LOG_PATH], "lock": _trace_jobs_lock},
    "appliance_runs": {"paths": [RUNS_PATH], "lock": _runs_lock},
    "techsupport_runs": {"paths": [TS_RUNS_PATH], "lock": _ts_runs_lock},
    "case_history": {"paths": [CASE_LOG_PATH], "lock": None},
    "activity_log": {"paths": [ACTIVITY_LOG_PATH], "lock": None},
}


# ---- Scripts tab (David, 2026-12-11): signed script packages, loaded through the browser and run on
# the EM or an appliance. The EM-side wrapper is the gate (signature verified at upload and again before
# every run); this side adds the login, the CSRF check, the preview-then-run id and the activity log.
_script_previews = {}
_script_lock = threading.Lock()
SCRIPT_PREVIEW_TTL = 900


def _script_expire_locked():
    now = time.time()
    for pid in [p for p, v in _script_previews.items() if now - v["created"] > SCRIPT_PREVIEW_TTL]:
        del _script_previews[pid]


def _script_args_from_form():
    try:
        values = json.loads(request.form.get("values") or "{}")
    except ValueError:
        values = None
    if not isinstance(values, dict):
        return None, None, "Argument values are malformed."
    return values, request.form.get("extra") or "", None


@app.route("/scripts/upload", methods=["POST"])
def scripts_upload_route():
    """A signed package zip straight through to the EM, which refuses it unless the signature verifies
    against a trusted signer and every file matches. Nothing is executed here."""
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    f = request.files.get("pack")
    if f is None or not f.filename:
        return jsonify({"error": "Choose a package .zip first."}), 400
    filename = os.path.basename(f.filename)
    try:
        result = upload_pack(filename, f.stream, session.get("username"))
    except ForescoutClientError as e:
        _log_activity("script_pack_refused", username=session.get("username"), filename=filename, error=str(e))
        return jsonify({"error": str(e)}), 400
    pack = result.get("pack") or {}
    _log_activity("script_pack_loaded", username=session.get("username"), filename=filename, name=pack.get("name"),
                  signer=pack.get("signer"), zip_sha256=pack.get("zip_sha256"))
    return jsonify(result)


@app.route("/api/scripts/packs", methods=["GET"])
def api_scripts_packs():
    try:
        return jsonify(list_packs())
    except ForescoutClientError as e:
        return jsonify({"error": str(e)}), 502


@app.route("/api/scripts/pack/<name>", methods=["GET"])
def api_scripts_pack(name):
    try:
        return jsonify(pack_info(name))
    except ForescoutClientError as e:
        return jsonify({"error": str(e)}), 400


@app.route("/scripts/delete", methods=["POST"])
def scripts_delete_route():
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    name = (request.form.get("name") or "").strip()
    try:
        result = delete_pack(name)
    except ForescoutClientError as e:
        return jsonify({"error": str(e)}), 400
    _log_activity("script_pack_deleted", username=session.get("username"), name=name)
    return jsonify(result)


@app.route("/scripts/preview", methods=["POST"])
def scripts_preview_route():
    """Read-only: the EM re-verifies the package and returns the exact command line + a digest. Parked
    under a single-use preview id; /scripts/run only accepts that id."""
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    name = (request.form.get("name") or "").strip()
    target = (request.form.get("target") or "").strip()
    values, extra, err = _script_args_from_form()
    if err:
        return jsonify({"error": err}), 400
    try:
        data = pack_preview(name, target, values, extra)
    except ForescoutClientError as e:
        return jsonify({"error": str(e)}), 400
    preview_id = secrets.token_hex(16)
    with _script_lock:
        _script_expire_locked()
        _script_previews[preview_id] = {"created": time.time(), "name": name, "target": target, "values": values,
                                        "extra": extra, "digest": data["digest"], "command": data["command"]}
    _log_activity("script_preview", username=session.get("username"), name=name, target=target, command=data["command"])
    return jsonify(dict(data, preview_id=preview_id, expires_in=SCRIPT_PREVIEW_TTL))


@app.route("/scripts/run", methods=["POST"])
def scripts_run_route():
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    if request.form.get("confirm") != "yes":
        return jsonify({"error": "Tick the go-ahead box first."}), 400
    with _script_lock:
        _script_expire_locked()
        preview = _script_previews.pop(request.form.get("preview_id", ""), None)
    if preview is None:
        return jsonify({"error": "That preview has expired or was already used -- preview the command again."}), 400
    try:
        result = pack_run(preview["name"], preview["target"], preview["digest"], session.get("username"),
                          preview["values"], preview["extra"])
    except ForescoutClientError as e:
        _log_activity("script_run_refused", username=session.get("username"), name=preview["name"],
                      target=preview["target"], command=preview["command"], error=str(e))
        return jsonify({"error": str(e)}), 400
    _log_activity("script_run", username=session.get("username"), name=preview["name"], target=preview["target"],
                  command=preview["command"], run_id=result.get("run_id"))
    return jsonify(result)


@app.route("/api/scripts/run/<name>/<run_id>", methods=["GET"])
def api_scripts_run(name, run_id):
    try:
        return jsonify(pack_status(name, run_id))
    except ForescoutClientError as e:
        return jsonify({"error": str(e)}), 400


@app.route("/scripts/kill", methods=["POST"])
def scripts_kill_route():
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    name = (request.form.get("name") or "").strip()
    run_id = (request.form.get("run_id") or "").strip()
    try:
        result = pack_kill(name, run_id)
    except ForescoutClientError as e:
        return jsonify({"error": str(e)}), 400
    _log_activity("script_run_killed", username=session.get("username"), name=name, run_id=run_id)
    return jsonify(result)


@app.route("/api/scripts/runs", methods=["GET"])
def api_scripts_runs():
    try:
        return jsonify(pack_runs())
    except ForescoutClientError as e:
        return jsonify({"error": str(e)}), 502


@app.route("/scripts/output/<name>/<run_id>", methods=["GET"])
def scripts_output_route(name, run_id):
    """The run's full output as a .txt download (the tab's pane shows only the last 400 KB)."""
    try:
        data = pack_output(name, run_id)
    except ForescoutClientError as e:
        return str(e), 400
    text = data.get("text") or ""
    if data.get("truncated"):
        text += "\n[output truncated at 5 MB]\n"
    return Response(text, mimetype="text/plain; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}-{run_id}-output.txt"'})


@app.route("/scripts/collect/<name>/<run_id>", methods=["GET"])
def scripts_collect_route(name, run_id):
    """Zip of the files the package's manifest lists under outputs, as they stand on the run's box."""
    try:
        proc = pack_collect(name, run_id)
    except ForescoutClientError as e:
        return str(e), 400

    def generate():
        try:
            while True:
                chunk = proc.stdout.read(262144)
                if not chunk:
                    break
                yield chunk
        finally:
            proc.stdout.close()
            proc.wait()

    _log_activity("script_outputs_downloaded", username=session.get("username"), name=name, run_id=run_id)
    return Response(generate(), mimetype="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{name}-{run_id}-outputs.zip"'})


def _reset_log_file(path):
    """.json files (a list every loader expects) reset to "[]"; .jsonl append-only logs reset to empty.
    Atomic (.tmp + os.replace) for .json files, matching every other writer of these same files -- a plain
    truncate is enough for .jsonl since nothing here ever reads a partially-written line either."""
    if not os.path.isfile(path):
        return
    if path.endswith(".jsonl"):
        open(path, "w").close()
    else:
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            json.dump([], f)
        os.replace(tmp, path)


@app.route("/admin/clear_log/<section>", methods=["POST"])
def clear_log_section(section):
    if not _check_csrf():
        return jsonify({"error": "Session expired -- please refresh and try again."}), 403
    if section == "ts_command_log":
        try:
            clear_techsupport_log()
        except ForescoutClientError as e:
            return jsonify({"error": str(e)}), 502
        _log_activity("clear_log", section=section)
        return jsonify({"ok": True})

    if section == "lookup_debug_log":
        try:
            clear_lookup_debug_log()
        except ForescoutClientError as e:
            return jsonify({"error": str(e)}), 502
        _log_activity("clear_log", section=section)
        return jsonify({"ok": True})

    spec = LOG_SECTIONS.get(section)
    if spec is None:
        return jsonify({"error": "unknown log section"}), 404
    if spec["lock"] is not None:
        with spec["lock"]:
            for path in spec["paths"]:
                _reset_log_file(path)
    else:
        for path in spec["paths"]:
            _reset_log_file(path)
    _log_activity("clear_log", section=section)
    return jsonify({"ok": True})


if __name__ == "__main__":
    # SIGTERM = `docker stop` / `docker restart` / a Docker-daemon restart (every EM engine
    # start or restart does one). This process is PID 1 in the container, and PID 1 gets no
    # default signal action, so without this handler every stop was a 10 s wait and a
    # force-kill (seen live 2026-10-16). Exit at once instead; nothing here needs a graceful
    # shutdown (the run stores are rewritten atomically, and the start-up sweep below marks
    # whatever was running as failed).
    signal.signal(signal.SIGTERM, lambda signum, frame: os._exit(0))
    _interrupted = _mark_interrupted_runs()
    if _interrupted:
        print(f"Marked runs cut off by the last restart as failed: {_interrupted}", flush=True)
    # HTTPS -- David's ask, 2026-08-26 (Phase C, the EM-hosted package):
    # only engaged when Deploy.sh mounts real certs and sets both env
    # vars (see SESSION_COOKIE_SECURE above, which keys off the same
    # FORESCOUT_SSL_CERT). Unset on the .230 deployment (start.sh never
    # sets these), so that one keeps running plain HTTP exactly as
    # before -- this is additive, not a behavior change for the
    # existing deployment.
    _ssl_cert = os.environ.get("FORESCOUT_SSL_CERT")
    _ssl_key = os.environ.get("FORESCOUT_SSL_KEY")
    if _ssl_cert and _ssl_key:
        # The EM's own Apache key is passphrase-protected, so this can't
        # use Werkzeug's plain (certfile, keyfile) shortcut -- that path
        # calls load_cert_chain with no password and always fails on an
        # encrypted key. Building the SSLContext ourselves lets us pass
        # one. The passphrase itself is never in the image or the repo --
        # Deploy.sh only mounts it if an admin has dropped it by hand
        # into certs/key_password.txt on the EM.
        _ssl_key_password = None
        _ssl_key_password_file = os.environ.get("FORESCOUT_SSL_KEY_PASSWORD_FILE")
        if _ssl_key_password_file and os.path.isfile(_ssl_key_password_file):
            with open(_ssl_key_password_file) as f:
                _ssl_key_password = f.read().strip()
        _ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        _ssl_ctx.load_cert_chain(_ssl_cert, _ssl_key, password=_ssl_key_password or None)
        app.run(host="0.0.0.0", port=5000, ssl_context=_ssl_ctx)
    else:
        app.run(host="0.0.0.0", port=5000)
