"""QR Security Audit System - Flask backend. Run: python app.py"""
import io, os, secrets, shutil, threading, time
from functools import wraps
from flask import Flask, jsonify, request, send_file, session, render_template
import re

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


TRAFFIC_LOCK = threading.Lock()
TRAFFIC = {"in": 0, "out": 0}  # cumulative bytes actually sent/received by this app (its visitors' traffic, not the host's)


@app.before_request
def _count_bytes_in():
    with TRAFFIC_LOCK:
        TRAFFIC["in"] += request.content_length or 0


@app.after_request
def _count_bytes_out(resp):
    with TRAFFIC_LOCK:
        TRAFFIC["out"] += resp.calculate_content_length() or 0
    return resp


@app.get("/api/admin/traffic")
@admin_only
def traffic():
    with TRAFFIC_LOCK:
        return jsonify(bytes_in=TRAFFIC["in"], bytes_out=TRAFFIC["out"])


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
                             ua=request.headers.get("User-Agent", "")[:220])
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


@app.post("/api/admin/logout")
def logout():
    session.pop("admin", None); return jsonify(ok=True)


@app.get("/api/admin/stats")
@admin_only
def stats():
    with LOCK:
        v = [dict(s) for s in SESSIONS.values()]; events = EVENTS[:30]; token = QR_TOKEN
        consent_events = [e for e in EVENTS if "consent" in e["m"]][:20]
    for s in v:
        s["os"], s["browser"], s["device_type"] = parse_ua(s.get("ua", ""))
        s.update(device_summary(s))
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
        EVENTS.clear()
    return jsonify(ok=True)


def parse_ua(ua):
    """Best-effort OS/browser/device-type label from a User-Agent string, no external deps."""
    ua = ua or ""
    if re.search(r"iPhone", ua): os_name = "iOS (iPhone)"
    elif re.search(r"iPad", ua): os_name = "iOS (iPad)"
    elif re.search(r"Android", ua):
        m = re.search(r"Android (\d+(\.\d+)?)", ua); os_name = f"Android {m.group(1)}" if m else "Android"
    elif re.search(r"Windows NT 10", ua): os_name = "Windows 10/11"
    elif re.search(r"Windows", ua): os_name = "Windows"
    elif re.search(r"Mac OS X", ua): os_name = "macOS"
    elif re.search(r"Linux", ua): os_name = "Linux"
    else: os_name = "Unknown OS"
    if re.search(r"Edg/", ua): browser = "Edge"
    elif re.search(r"OPR/|Opera", ua): browser = "Opera"
    elif re.search(r"SamsungBrowser", ua): browser = "Samsung Internet"
    elif re.search(r"CriOS", ua): browser = "Chrome (iOS)"
    elif re.search(r"FxiOS", ua): browser = "Firefox (iOS)"
    elif re.search(r"Firefox/", ua): browser = "Firefox"
    elif re.search(r"Chrome/", ua): browser = "Chrome"
    elif re.search(r"Safari/", ua) and "Chrome" not in ua: browser = "Safari"
    else: browser = "Unknown"
    device = "Mobile" if re.search(r"Mobi|Android|iPhone", ua) else ("Tablet" if "iPad" in ua else "Desktop")
    return os_name, browser, device


DEVICE_FIELDS = {"screen_w", "screen_h", "dpr", "lang", "tz", "battery", "charging",
                 "conn_type", "conn_downlink", "touch", "cores", "ram_gb"}
TEXT_FIELDS = {"model", "platform_version", "platform"}   # short strings from the browser's Client Hints (only after consent)
BRANDS = [("SM-", "Samsung"), ("GT-", "Samsung"), ("Pixel", "Google"), ("Redmi", "Xiaomi"), ("POCO", "Xiaomi"),
          ("CPH", "OPPO"), ("RMX", "realme"), ("moto", "Motorola"), ("iPhone", "Apple"), ("iPad", "Apple"),
          ("Nokia", "Nokia"), ("OnePlus", "OnePlus"), ("TECNO", "TECNO"), ("Infinix", "Infinix")]


def client_ip():
    xff = request.headers.get("X-Forwarded-For", "")
    return (xff.split(",")[0].strip() if xff else request.remote_addr) or "?"


def device_summary(s):
    """Device name / model / OS version / Android version from UA + Client Hints. Kernel is never available to a web page."""
    ua = s.get("ua", "")
    model = (s.get("model") or "").strip()
    if not model:
        m = re.search(r"Android [\d.]+; ([^;)]+)", ua)
        if m and m.group(1).strip() not in ("K", "Build"): model = m.group(1).strip().split(" Build")[0]
    if not model and "iPhone" in ua: model = "iPhone"
    if not model and "iPad" in ua: model = "iPad"
    brand = next((b for p, b in BRANDS if model.startswith(p)), "")
    name = (brand + " " + model).strip() if brand and brand not in model else model
    os_name = s.get("os", "")
    ver = (s.get("platform_version") or "").strip()
    if not ver:
        m = re.search(r"(?:Android |OS |Windows NT |Mac OS X )([\d._]+)", ua)
        ver = m.group(1).replace("_", ".") if m else ""
    android = ver if os_name.startswith("Android") else ""
    return dict(device_name=name, model=model, os_version=ver, android_version=android)


@app.post("/api/files")
def share_files():
    """Participant picked files/folder with their own file chooser AFTER tapping ALLOW. Only names, sizes and types arrive - never contents."""
    d = body(); sid = d.get("sid"); raw = d.get("files")
    if not isinstance(raw, list): return jsonify(ok=False), 400
    out = []
    for f in raw[:500]:
        if not isinstance(f, dict): continue
        name = str(f.get("name", ""))[:120]; path = str(f.get("p", name))[:300] or name
        try: size = max(int(f.get("size", 0)), 0)
        except (TypeError, ValueError): size = 0
        out.append(dict(name=name, p=path, size=size, type=str(f.get("type", ""))[:60]))
    with LOCK:
        s = SESSIONS.get(sid)
        if not s or s.get("consent") is not True or not s["active"]: return jsonify(ok=False), 403
        s["files"] = out; log(f"{sid} shared {len(out)} file name(s) chosen by the participant")
    return jsonify(ok=True, n=len(out))


@app.post("/api/device-info")
def device_info():
    """Participants send this only AFTER they tap ALLOW — never before consent."""
    d = body(); sid = d.get("sid")
    with LOCK:
        s = SESSIONS.get(sid)
        if not s or s.get("consent") is not True:
            return jsonify(ok=False), 403
        for k in DEVICE_FIELDS:
            if k in d: s[k] = d[k]
        for k in TEXT_FIELDS:
            if isinstance(d.get(k), str): s[k] = d[k][:60]
        s["ip"] = client_ip()      # recorded only after the participant tapped ALLOW
    return jsonify(ok=True)


BROWSE_ROOT = os.path.dirname(os.path.abspath(__file__))  # the file browser can only ever see inside this project folder
BROWSE_HIDE = re.compile(r"secrets|\.env|\.pem$|\.key$|password", re.I)  # names never listed, even though content is never served either way


def _safe_browse_path(rel):
    """Resolve rel under BROWSE_ROOT; return None if it would escape the project folder."""
    target = os.path.normpath(os.path.join(BROWSE_ROOT, (rel or "").strip("/\\")))
    if target == BROWSE_ROOT or target.startswith(BROWSE_ROOT + os.sep):
        return target
    return None


@app.get("/api/admin/browse")
@admin_only
def browse():
    target = _safe_browse_path(request.args.get("path", ""))
    if not target or not os.path.isdir(target):
        return jsonify(error="invalid path"), 400
    entries = []
    try:
        with os.scandir(target) as it:
            for e in it:
                if e.name.startswith(".") or BROWSE_HIDE.search(e.name): continue
                try: entries.append({"name": e.name, "dir": e.is_dir(), "size": 0 if e.is_dir() else e.stat().st_size})
                except OSError: continue
    except OSError:
        pass
    entries.sort(key=lambda x: (not x["dir"], x["name"].lower()))
    cwd = os.path.relpath(target, BROWSE_ROOT).replace("\\", "/"); cwd = "" if cwd == "." else cwd
    parent = None
    if target != BROWSE_ROOT:
        p = os.path.relpath(os.path.dirname(target), BROWSE_ROOT).replace("\\", "/")
        parent = "" if p == "." else p
    du = shutil.disk_usage(target)
    return jsonify(cwd=cwd, parent=parent, entries=entries, disk_used_pct=round(du.used / du.total * 100, 1))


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
