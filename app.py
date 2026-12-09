"""QR Security Audit System - Flask backend. Run: python app.py"""
import io, os, secrets, threading, time
from functools import wraps
from flask import Flask, jsonify, request, send_file, session, render_template

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)  # set SECRET_KEY for a stable key across restarts
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE") == "1")  # COOKIE_SECURE=1 once served over HTTPS
if os.environ.get("TRUST_PROXY") == "1":  # set when hosted behind a reverse proxy (Render, Heroku, nginx...)
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
if len(ADMIN_PASSWORD) < 8:
    raise SystemExit("Set ADMIN_PASSWORD (at least 8 characters) before starting the app.")

STOP_CODE = "terminate"
QR_URL = os.environ.get("QR_URL", "")  # public address stored in the join QR; blank = use the address the admin opened
LOCK, SESSIONS, EVENTS = threading.Lock(), {}, []
QR_TOKEN = secrets.token_urlsafe(6)  # random part of the join link; changes after each use
PREV_TOKEN = None  # the join link just before the current one (covers two people scanning at once)
REQUIRE_QR_TOKEN = os.environ.get("REQUIRE_QR_TOKEN", "0") == "1"
LOGIN_FAILS = {}         # ip -> [count, first_failure_time]
LOGIN_MAX, LOGIN_WINDOW = 5, 900   # 5 wrong passwords per 15 minutes per IP


def join_link():
    base = QR_URL or request.host_url
    if not base.endswith("/"): base += "/"
    return f"{base}?t={QR_TOKEN}"


def login_blocked(ip):
    c, t = LOGIN_FAILS.get(ip, (0, 0))
    if time.time() - t > LOGIN_WINDOW:
        LOGIN_FAILS.pop(ip, None); return False
    return c >= LOGIN_MAX


def login_failed(ip):
    c, t = LOGIN_FAILS.get(ip, (0, time.time()))
    if time.time() - t > LOGIN_WINDOW: c, t = 0, time.time()
    LOGIN_FAILS[ip] = [c + 1, t]


def log(msg):  # call while holding LOCK
    EVENTS.insert(0, {"t": time.strftime("%H:%M:%S"), "m": msg}); del EVENTS[100:]


def admin_only(fn):
    @wraps(fn)
    def w(*a, **k):
        if not session.get("admin"): return jsonify(error="unauthorized"), 401
        return fn(*a, **k)
    return w


def body():
    return request.get_json(silent=True) or {}


@app.get("/")
def participant(): return render_template("participant.html")


@app.get("/admin")
def admin(): return render_template("admin.html")


@app.get("/admin/page2")
def admin_page2(): return render_template("admin_page2.html")


@app.post("/api/join")
def join():
    global QR_TOKEN, PREV_TOKEN
    t = body().get("t")
    with LOCK:
        valid = bool(t) and (secrets.compare_digest(str(t), QR_TOKEN) or
                             bool(PREV_TOKEN and secrets.compare_digest(str(t), PREV_TOKEN)))
        if REQUIRE_QR_TOKEN and not valid:
            log("Join refused: missing or expired QR link")
            return jsonify(error="This link has expired. Please scan the current QR code."), 403
        sid = secrets.token_hex(4)
        SESSIONS[sid] = dict(id=sid, joined=time.strftime("%H:%M:%S"), consent=None, consent_at=None, active=True,
                             ua=request.headers.get("User-Agent", "")[:60])
        if t and secrets.compare_digest(str(t), QR_TOKEN):
            log(f"Device {sid} joined via QR"); PREV_TOKEN, QR_TOKEN = QR_TOKEN, secrets.token_urlsafe(6)
        else:
            log(f"Device {sid} joined without the current QR")
    return jsonify(sid=sid)


@app.post("/api/consent")
def consent():
    d = body()
    with LOCK:
        s = SESSIONS.get(d.get("sid"))
        if not s: return jsonify(error="unknown session"), 404
        s["consent"] = bool(d.get("consent")); s["consent_at"] = time.strftime("%H:%M:%S")
        log(f"{s['id']} {'GRANTED' if s['consent'] else 'DECLINED'} consent")
        if not s["consent"]: s["active"] = False
    return jsonify(ok=True)


@app.post("/api/terminate")
def terminate():
    d = body()
    with LOCK:
        s = SESSIONS.get(d.get("sid"))
        if not s: return jsonify(error="unknown session"), 404
        if str(d.get("code", "")).strip().lower() != STOP_CODE: return jsonify(ok=False), 403
        s["active"] = False; log(f"{s['id']} terminated by participant code")
    return jsonify(ok=True)


@app.get("/api/status/<sid>")
def status(sid):
    s = SESSIONS.get(sid)
    return jsonify(active=bool(s and s["active"]))


@app.post("/api/admin/login")
def login():
    ip = request.remote_addr or "?"
    if login_blocked(ip):
        return jsonify(ok=False, error="Too many attempts. Try again in 15 minutes."), 429
    pw = str(body().get("password", "")).strip()
    if secrets.compare_digest(pw.encode(), ADMIN_PASSWORD.strip().encode()):
        LOGIN_FAILS.pop(ip, None); session["admin"] = True; return jsonify(ok=True)
    login_failed(ip)
    with LOCK: log(f"Failed admin login from {ip}")
    return jsonify(ok=False), 403


@app.get("/api/admin/stats")
@admin_only
def stats():
    with LOCK:
        v = [dict(s) for s in SESSIONS.values()]; events = EVENTS[:30]; token = QR_TOKEN
        consent_events = [e for e in EVENTS if "consent" in e["m"]][:20]
    return jsonify(devices=len(v), sessions=sum(s["active"] for s in v),
                   submissions=sum(s["consent"] is not None for s in v),
                   consents=sum(s["consent"] is True for s in v), qr=token, link=join_link(),
                   events=events, list=v[-12:][::-1],
                   records=v[-50:][::-1], consent_events=consent_events)


@app.post("/api/admin/end/<sid>")
@admin_only
def end(sid):
    with LOCK:
        if sid in SESSIONS: SESSIONS[sid]["active"] = False; log(f"{sid} ended by admin")
    return jsonify(ok=True)


@app.post("/api/admin/delete/<sid>")
@admin_only
def delete(sid):
    with LOCK:
        if sid in SESSIONS: del SESSIONS[sid]; log(f"{sid} deleted by admin")
    return jsonify(ok=True)


@app.post("/api/admin/clear-logs")
@admin_only
def clear_logs():
    with LOCK:
        EVENTS.clear(); log("Audit log cleared by admin")
    return jsonify(ok=True)


@app.get("/api/admin/qr")
@admin_only
def qr():
    import qrcode
    img = qrcode.make(join_link()); b = io.BytesIO(); img.save(b, "PNG"); b.seek(0)
    resp = send_file(b, mimetype="image/png"); resp.headers["Cache-Control"] = "no-store"
    return resp


if __name__ == "__main__":
    print("\n  Admin dashboard : http://127.0.0.1:5000/admin")
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
