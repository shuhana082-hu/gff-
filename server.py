import hashlib, hmac, os, re, secrets, sqlite3, string, subprocess, time
from pathlib import Path
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

BASE_DOMAIN = os.getenv("BASE_DOMAIN", "nextopup.bond").lower()
API_KEYS = {k.strip() for k in os.getenv("API_KEYS", "").split(",") if k.strip()}
DATABASE_URL = os.getenv("DATABASE_URL", "")
RESERVED = {"www", "api", "admin", "app", "mail", "login", "secure", "pay", "bkash", "nagad"}
MAX_HTML = 200_000
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")
PAGE = Path(__file__).with_name("apikey.html")
failed = []  # ভুল পাসওয়ার্ডের সময়

app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["https://devyasin.online"],
                   allow_methods=["POST", "DELETE"], allow_headers=["*"])


def db(sql, args=()):
    """DATABASE_URL থাকলে Postgres, না থাকলে SQLite (শুধু টেস্টের জন্য)"""
    if DATABASE_URL:
        import psycopg
        with psycopg.connect(DATABASE_URL) as con:
            cur = con.execute(sql.replace("?", "%s"), args)
            return cur.fetchall() if cur.description else []
    con = sqlite3.connect("sites.db")
    try:
        with con:
            return con.execute(sql, args).fetchall()
    finally:
        con.close()


db("CREATE TABLE IF NOT EXISTS sites (name TEXT PRIMARY KEY, html TEXT NOT NULL, owner TEXT NOT NULL)")


db("CREATE TABLE IF NOT EXISTS api_keys (id TEXT PRIMARY KEY, name TEXT NOT NULL)")


def digest(key):
    return hashlib.sha256(key.encode()).hexdigest()


def owner_of(key):
    if key and (key in API_KEYS or db("SELECT id FROM api_keys WHERE id = ?", (digest(key),))):
        return digest(key)
    raise HTTPException(401, "API key ঠিক নেই")


def admin_only(request, password):
    host = request.headers.get("host", "").split(":")[0].lower()
    if host.endswith("." + BASE_DOMAIN) and host != "www." + BASE_DOMAIN:
        raise HTTPException(404, "Not Found")
    if len(ADMIN_PASSWORD) < 12:
        raise HTTPException(503, "Render-এ কমপক্ষে ১২ অক্ষরের ADMIN_PASSWORD বসান")
    now = time.time()
    failed[:] = [t for t in failed if now - t < 600]
    if len(failed) >= 10:
        raise HTTPException(429, "অনেকবার ভুল হয়েছে, ১০ মিনিট পর চেষ্টা করুন")
    if not hmac.compare_digest(password.encode(), ADMIN_PASSWORD.encode()):
        failed.append(now)
        raise HTTPException(401, "পাসওয়ার্ড ঠিক নেই")


class Admin(BaseModel):
    password: str
    name: str = ""
    id: str = ""


def rand():
    return "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(22))


@app.get("/apikey", response_class=HTMLResponse)
def apikey_page(request: Request):
    host = request.headers.get("host", "").split(":")[0].lower()
    if host.endswith("." + BASE_DOMAIN) and host != "www." + BASE_DOMAIN:
        raise HTTPException(404, "Not Found")
    return HTMLResponse(PAGE.read_text(encoding="utf-8"), headers={"X-Frame-Options": "DENY"})


@app.post("/admin/keys/create")
def create_key(body: Admin, request: Request):
    admin_only(request, body.password)
    name = body.name.strip()
    if not 1 <= len(name) <= 40:
        raise HTTPException(400, "১ থেকে ৪০ অক্ষরের একটা নাম দিন")
    key = f"ak-{rand()}.as-{rand()}"
    db("INSERT INTO api_keys (id, name) VALUES (?, ?)", (digest(key), name))
    return {"key": key}


@app.post("/admin/keys/list")
def list_keys(body: Admin, request: Request):
    admin_only(request, body.password)
    return {"keys": [{"id": i, "name": n} for i, n in db("SELECT id, name FROM api_keys ORDER BY name")]}


@app.post("/admin/keys/revoke")
def revoke_key(body: Admin, request: Request):
    admin_only(request, body.password)
    db("DELETE FROM sites WHERE owner = ?", (body.id,))
    db("DELETE FROM api_keys WHERE id = ?", (body.id,))
    return {"ok": True}


class Site(BaseModel):
    name: str
    html: str


@app.post("/api/sites")
def create_site(site: Site, x_api_key: str = Header("")):
    owner = owner_of(x_api_key)
    name = site.name.strip().lower()
    if not re.fullmatch(r"[a-z0-9]([a-z0-9-]{1,30}[a-z0-9])", name) or name in RESERVED:
        raise HTTPException(400, "এই নাম ব্যবহার করা যাবে না")
    if len(site.html.encode()) > MAX_HTML:
        raise HTTPException(413, "HTML অনেক বড়")
    rows = db("INSERT INTO sites (name, html, owner) VALUES (?, ?, ?) "
              "ON CONFLICT (name) DO UPDATE SET html = excluded.html "
              "WHERE sites.owner = excluded.owner RETURNING name", (name, site.html, owner))
    if not rows:
        raise HTTPException(409, "এই নাম অন্য কেউ নিয়েছে")
    return {"url": f"https://{name}.{BASE_DOMAIN}"}


@app.delete("/api/sites/{name}")
def delete_site(name: str, x_api_key: str = Header("")):
    owner = owner_of(x_api_key)
    if not db("DELETE FROM sites WHERE name = ? AND owner = ? RETURNING name", (name.lower(), owner)):
        raise HTTPException(404, "সাইট পাওয়া যায়নি")
    return {"deleted": name.lower()}


class Req(BaseModel):
    command: str


@app.post("/deploy")
def deploy(req: Req):
    tid = re.search(r"--token-id[\s=]+(ak-\w+)", req.command)
    sec = re.search(r"--token-secret[\s=]+(as-\w+)", req.command)
    if not tid or not sec:
        raise HTTPException(400, "Token ঠিক নেই")
    env = {**os.environ, "MODAL_TOKEN_ID": tid[1], "MODAL_TOKEN_SECRET": sec[1],
           "PYTHONIOENCODING": "utf-8", "COLUMNS": "200"}
    # Modal-এর প্রসেসকে আমাদের নিজের গোপন মান দেওয়া হবে না
    env.pop("API_KEYS", None)
    env.pop("DATABASE_URL", None)
    env.pop("ADMIN_PASSWORD", None)
    try:
        r = subprocess.run(["modal", "deploy", "template_app.py"], env=env,
                           capture_output=True, text=True, timeout=280)
    except subprocess.TimeoutExpired:
        raise HTTPException(504, "Deploy হতে বেশি সময় লাগছে")
    if r.returncode != 0:
        err = (r.stderr + "\n" + r.stdout).replace(sec[1], "***").replace(tid[1], "***")
        print(err, flush=True)
        raise HTTPException(500, "Deploy হয়নি: " + err.strip()[-1500:])
    url = re.search(r"https://[\w.-]+\.modal\.run", r.stdout)
    return {"url": url[0] if url else None}


@app.api_route("/", methods=["GET", "HEAD"], response_class=HTMLResponse)
def home(request: Request):
    host = request.headers.get("host", "").split(":")[0].lower()
    if host.endswith("." + BASE_DOMAIN) and host != "www." + BASE_DOMAIN:
        rows = db("SELECT html FROM sites WHERE name = ?", (host[: -len(BASE_DOMAIN) - 1],))
        if not rows:
            return HTMLResponse('<meta charset="utf-8"><h1>সাইট পাওয়া যায়নি</h1>', 404)
        return rows[0][0]
    return '<meta charset="utf-8"><h1>আমার সাইট চালু হয়েছে!</h1>'
