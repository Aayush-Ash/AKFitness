import os, json, re, time, base64, secrets
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
import bcrypt, jwt
from fastapi import FastAPI, Depends, HTTPException, Request, Response, UploadFile, File, Form, Body
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sqlalchemy import create_engine, Column, Integer, String, Boolean, Text, ForeignKey, UniqueConstraint, func
from sqlalchemy.orm import sessionmaker, declarative_base, Session

DEFAULT_DB = "sqlite:////tmp/app.db" if os.getenv("VERCEL") else "sqlite:///./app.db"
DB_URL = os.getenv("DATABASE_URL", DEFAULT_DB).replace("postgres://", "postgresql://", 1)
engine = create_engine(DB_URL, connect_args={"check_same_thread": False} if DB_URL.startswith("sqlite") else {})
SessionLocal, Base = sessionmaker(bind=engine), declarative_base()
SECRET = os.getenv("SECRET_KEY") or secrets.token_urlsafe(32)  # set SECRET_KEY in production
SECURE = (os.getenv("COOKIE_SECURE") or ("true" if os.getenv("VERCEL") else "false")).lower() == "true"
ADMIN_EMAIL = (os.getenv("ADMIN_EMAIL") or "").lower()
SITE_URL = (os.getenv("SITE_URL") or "").rstrip("/")
STATIC_DIR = Path(__file__).parent / "static"
KEYS = {"hist", "meals", "cfg", "rec"}

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    email = Column(String(255), unique=True, index=True, nullable=False)
    name = Column(String(80), nullable=False)
    pw = Column(String(100), nullable=False)
    is_admin = Column(Boolean, default=False)
    share = Column(Boolean, default=False)  # explicit opt-in to admin analytics

class Doc(Base):
    __tablename__ = "docs"
    __table_args__ = (UniqueConstraint("user_id", "key"),)
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), index=True, nullable=False)
    key = Column(String(20), nullable=False)
    data = Column(Text, default="{}")

class Event(Base):
    __tablename__ = "events"
    id = Column(Integer, primary_key=True)
    name = Column(String(40), index=True, nullable=False)
    path = Column(String(80), default="/")
    ts = Column(Integer, nullable=False)

Base.metadata.create_all(engine)
app = FastAPI(docs_url=None, redoc_url=None)
app.add_middleware(GZipMiddleware, minimum_size=500)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

@app.middleware("http")
async def perf_and_security_headers(req: Request, call_next):
    res = await call_next(req)
    res.headers.setdefault("X-Content-Type-Options", "nosniff")
    res.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    if req.url.path.startswith("/static/img/"):
        res.headers["Cache-Control"] = "public, max-age=31536000, immutable"
    elif req.url.path in ("/static/favicon.svg", "/favicon.ico"):
        res.headers["Cache-Control"] = "public, max-age=86400"
    return res

def get_db():
    s = SessionLocal()
    try: yield s
    finally: s.close()

def current(req: Request, db: Session = Depends(get_db)):
    try: uid = int(jwt.decode(req.cookies.get("session"), SECRET, algorithms=["HS256"])["sub"])
    except Exception: raise HTTPException(401, "Not signed in")
    u = db.get(User, uid)
    if not u: raise HTTPException(401, "Not signed in")
    return u

def issue(res: Response, u: User):
    tok = jwt.encode({"sub": str(u.id), "exp": time.time() + 7 * 86400}, SECRET, "HS256")
    res.set_cookie("session", tok, httponly=True, samesite="lax", secure=SECURE, max_age=7 * 86400)

def prof(u): return {"name": u.name, "email": u.email, "share": u.share, "is_admin": u.is_admin}

FAILS = defaultdict(list)
def throttle(key, add=False):
    now = time.time(); FAILS[key] = [t for t in FAILS[key] if now - t < 900]
    if add: FAILS[key].append(now)
    elif len(FAILS[key]) >= 8: raise HTTPException(429, "Too many attempts. Try again in 15 minutes.")

class Cred(BaseModel):
    email: str
    password: str
    name: str = ""

@app.post("/api/register")
def register(c: Cred, req: Request, res: Response, db: Session = Depends(get_db)):
    email = c.email.strip().lower()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email): raise HTTPException(400, "Enter a valid email address")
    if not 8 <= len(c.password) or len(c.password.encode()) > 72: raise HTTPException(400, "Password must be 8 to 72 characters")
    if db.query(User).filter_by(email=email).first(): raise HTTPException(400, "An account with this email already exists")
    first = db.query(User).count() == 0
    u = User(email=email, name=(c.name.strip() or email.split("@")[0])[:80], is_admin=first or email == ADMIN_EMAIL,
             pw=bcrypt.hashpw(c.password.encode(), bcrypt.gensalt()).decode())
    db.add(u); db.commit(); issue(res, u); return prof(u)

@app.post("/api/login")
def login(c: Cred, req: Request, res: Response, db: Session = Depends(get_db)):
    email = c.email.strip().lower(); key = email + (req.client.host if req.client else "")
    throttle(key)
    u = db.query(User).filter_by(email=email).first()
    if not u or not bcrypt.checkpw(c.password.encode()[:72], u.pw.encode()):
        throttle(key, add=True); raise HTTPException(401, "Incorrect email or password")
    issue(res, u); return prof(u)

@app.post("/api/logout")
def logout(res: Response): res.delete_cookie("session"); return {}

@app.get("/api/me")
def me(u: User = Depends(current)): return prof(u)

@app.delete("/api/me")
def delete_me(res: Response, u: User = Depends(current), db: Session = Depends(get_db)):
    db.query(Doc).filter_by(user_id=u.id).delete(); db.delete(u); db.commit(); res.delete_cookie("session"); return {}

@app.put("/api/me/share")
def share(b: dict = Body(...), u: User = Depends(current), db: Session = Depends(get_db)):
    u.share = bool(b.get("share")); db.commit(); return prof(u)

@app.get("/api/doc/{key}")
def get_doc(key: str, u: User = Depends(current), db: Session = Depends(get_db)):
    d = db.query(Doc).filter_by(user_id=u.id, key=key).first() if key in KEYS else None
    if key not in KEYS: raise HTTPException(404)
    return {"data": json.loads(d.data) if d else {}}

@app.put("/api/doc/{key}")
def put_doc(key: str, data: dict = Body(...), u: User = Depends(current), db: Session = Depends(get_db)):
    raw = json.dumps(data)
    if key not in KEYS or len(raw) > 500_000: raise HTTPException(400, "Invalid data")
    d = db.query(Doc).filter_by(user_id=u.id, key=key).first() or Doc(user_id=u.id, key=key)
    d.data = raw; db.add(d); db.commit(); return {}

def summary(db, u):
    def g(k):
        d = db.query(Doc).filter_by(user_id=u.id, key=k).first()
        return json.loads(d.data) if d else {}
    h, m, c, r = g("hist"), g("meals"), g("cfg"), g("rec")
    dates = {e["d"] for v in h.values() for e in v if any(s.get("x") for s in e.get("s", []))}
    kc = [sum(float(x.get("k") or 0) for x in m[d]) for d in sorted(m)[-7:] if isinstance(m.get(d), list)]
    sl = [float(r[d]["sl"]) for d in sorted(r)[-7:] if isinstance(r.get(d), dict) and r[d].get("sl")]
    wa = [float(r[d]["wa"]) for d in sorted(r)[-7:] if isinstance(r.get(d), dict) and r[d].get("wa")]
    return {"name": u.name, "sessions": len(dates), "lastActive": max(dates, default=""),
            "avgKcal7": round(sum(kc) / len(kc)) if kc else 0,
            "avgSleep7": round(sum(sl) / len(sl), 1) if sl else 0,
            "avgWater7": round(sum(wa) / len(wa), 1) if wa else 0,
            "bw": c.get("bw") or 0}

@app.get("/api/admin/members")
def members(u: User = Depends(current), db: Session = Depends(get_db)):
    if not u.is_admin: raise HTTPException(403, "Admins only")
    return [summary(db, x) for x in db.query(User).filter_by(share=True)]

PROMPT = ("You are a hypertrophy coach. Give: 1) visible lagging muscle groups from the photos (be tentative; photos are limited evidence), "
          "2) a revised 6-day plan, changing only what is justified by the data, 3) what to keep. Be concise. Not medical advice.\n\n")

@app.post("/api/plan")
def plan(context: str = Form(""), photos: list[UploadFile] = File(default=[]), u: User = Depends(current)):
    if not os.getenv("ANTHROPIC_API_KEY"): raise HTTPException(503, "Plan generation is off: set ANTHROPIC_API_KEY on the server")
    import anthropic
    parts = []
    for p in photos[:4]:
        b = p.file.read()
        if p.content_type in ("image/jpeg", "image/png", "image/webp") and len(b) < 5_000_000:
            parts.append({"type": "image", "source": {"type": "base64", "media_type": p.content_type, "data": base64.b64encode(b).decode()}})
    parts.append({"type": "text", "text": PROMPT + context[:6000]})
    r = anthropic.Anthropic().messages.create(model=os.getenv("CLAUDE_MODEL", "claude-sonnet-5-5"), max_tokens=1500,
                                              messages=[{"role": "user", "content": parts}])
    return {"text": "".join(b.text for b in r.content if b.type == "text")}

def base_url(req: Request) -> str:
    return SITE_URL or str(req.base_url).rstrip("/")

def serve_html(req: Request, filename: str, status_code: int = 200) -> HTMLResponse:
    html = (STATIC_DIR / filename).read_text(encoding="utf-8").replace("__BASE_URL__", base_url(req))
    return HTMLResponse(html, status_code=status_code)

class TrackIn(BaseModel):
    name: str
    path: str = "/"

@app.post("/api/track")
def track(ev: TrackIn, db: Session = Depends(get_db)):
    name = re.sub(r"[^a-zA-Z0-9_.-]", "", ev.name)[:40]
    if not name:
        return {"ok": False}
    db.add(Event(name=name, path=ev.path[:80], ts=int(time.time())))
    db.commit()
    return {"ok": True}

@app.get("/api/admin/stats")
def admin_stats(u: User = Depends(current), db: Session = Depends(get_db)):
    if not u.is_admin: raise HTTPException(403, "Admins only")
    rows = db.query(Event.name, func.count(Event.id)).group_by(Event.name).all()
    return {"events": {k: v for k, v in rows}}

@app.get("/")
def index(req: Request):
    return serve_html(req, "index.html")

@app.get("/privacy")
def privacy(req: Request):
    return serve_html(req, "privacy.html")

@app.get("/terms")
def terms(req: Request):
    return serve_html(req, "terms.html")

@app.get("/favicon.ico")
def favicon():
    return FileResponse(STATIC_DIR / "favicon.svg", media_type="image/svg+xml")

@app.get("/robots.txt")
def robots(req: Request):
    b = base_url(req)
    txt = f"User-agent: *\nAllow: /\nAllow: /privacy\nAllow: /terms\nDisallow: /api/\n\nSitemap: {b}/sitemap.xml\n"
    return PlainTextResponse(txt)

@app.get("/sitemap.xml")
def sitemap(req: Request):
    b = base_url(req)
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    urls = [("", "weekly", "1.0"), ("/privacy", "monthly", "0.4"), ("/terms", "monthly", "0.4")]
    body = "".join(f"<url><loc>{b}{p}</loc><lastmod>{today}</lastmod><changefreq>{f}</changefreq><priority>{pr}</priority></url>" for p, f, pr in urls)
    xml = f'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{body}</urlset>'
    return Response(xml, media_type="application/xml")

@app.exception_handler(404)
async def custom_404(req: Request, exc):
    if req.url.path.startswith("/api/"):
        return JSONResponse({"detail": getattr(exc, "detail", "Not found")}, status_code=404)
    return serve_html(req, "404.html", status_code=404)
