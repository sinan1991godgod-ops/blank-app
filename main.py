import os, sqlite3, hashlib, hmac, secrets, time, json
from pathlib import Path
from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, HttpUrl

APP_DIR = Path(__file__).parent
DB_PATH = os.getenv("DATABASE_PATH", str(APP_DIR / "socialrise.db"))
TOKEN_SECRET = os.getenv("TOKEN_SECRET", "development-only-change-before-production")
TOKEN_TTL = 60 * 60 * 24 * 7

app = FastAPI(title="SocialRise API", version="0.1.0")
app.mount("/assets", StaticFiles(directory=APP_DIR / "public"), name="assets")

SERVICES = [
    {"id":"ig-campaign","platform":"Instagram","category":"کمپین تبلیغاتی","name":"کمپین جذب مخاطب واقعی اینستاگرام","description":"طراحی و اجرای کمپین تبلیغاتی هدفمند؛ بدون فالوور رباتی یا تعامل ساختگی.","unit":"کمپین","min":1,"price":490000},
    {"id":"tg-placement","platform":"Telegram","category":"تبلیغات کانال","name":"تبلیغ و معرفی کانال تلگرام","description":"معرفی کانال در رسانه‌ها و کانال‌های همکار با گزارش انتشار.","unit":"نوبت انتشار","min":1,"price":350000},
    {"id":"yt-promo","platform":"YouTube","category":"ترویج محتوا","name":"کمپین ترویج ویدئوی یوتیوب","description":"برنامه‌ریزی انتشار و معرفی ویدئو به مخاطبان مرتبط؛ بدون بازدید مصنوعی.","unit":"کمپین","min":1,"price":590000},
    {"id":"content-audit","platform":"All","category":"مشاوره رشد","name":"تحلیل صفحه و برنامه رشد","description":"بررسی محتوا، مخاطب هدف و ارائه برنامه عملی رشد ارگانیک.","unit":"گزارش","min":1,"price":290000},
    {"id":"creator-collab","platform":"All","category":"همکاری با تولیدکننده محتوا","name":"کمپین همکاری با اینفلوئنسر","description":"هماهنگی تبلیغ با تولیدکنندگان محتوا؛ هزینه نهایی پس از تأیید پیشنهاد.","unit":"درخواست","min":1,"price":0}
]

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL, salt TEXT NOT NULL, password_hash TEXT NOT NULL,
            created_at INTEGER NOT NULL)""")
        c.execute("""CREATE TABLE IF NOT EXISTS orders (
            id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, service_id TEXT NOT NULL,
            platform TEXT NOT NULL, target_url TEXT NOT NULL, brief TEXT NOT NULL,
            quantity INTEGER NOT NULL, quoted_total INTEGER NOT NULL,
            status TEXT NOT NULL, created_at INTEGER NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id))""")
        c.execute("""CREATE TABLE IF NOT EXISTS payment_requests (
            id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, amount INTEGER NOT NULL,
            method TEXT NOT NULL, status TEXT NOT NULL, created_at INTEGER NOT NULL)""")
init_db()

def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 240000).hex()
    return salt, digest

def make_token(user_id):
    payload = {"sub": user_id, "exp": int(time.time()) + TOKEN_TTL}
    raw = json.dumps(payload, separators=(",", ":")).encode().hex()
    sig = hmac.new(TOKEN_SECRET.encode(), raw.encode(), hashlib.sha256).hexdigest()
    return raw + "." + sig

def current_user(authorization: str = Header(default="")):
    if not authorization.startswith("Bearer "):
        raise HTTPException(401, "برای ادامه وارد حساب شوید.")
    try:
        raw, sig = authorization[7:].split(".", 1)
        expected = hmac.new(TOKEN_SECRET.encode(), raw.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            raise ValueError()
        payload = json.loads(bytes.fromhex(raw))
        if payload["exp"] < time.time():
            raise ValueError()
        with db() as c:
            user = c.execute("SELECT id,email,name,created_at FROM users WHERE id=?", (payload["sub"],)).fetchone()
        if not user:
            raise ValueError()
        return dict(user)
    except Exception:
        raise HTTPException(401, "نشست معتبر نیست؛ دوباره وارد شوید.")

class RegisterIn(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    email: str = Field(min_length=5, max_length=160)
    password: str = Field(min_length=8, max_length=128)

class LoginIn(BaseModel):
    email: str
    password: str

class OrderIn(BaseModel):
    service_id: str
    platform: str
    target_url: str = Field(min_length=8, max_length=500)
    brief: str = Field(default="", max_length=1000)
    quantity: int = Field(default=1, ge=1, le=100)

class PaymentIn(BaseModel):
    amount: int = Field(ge=50000, le=50000000)
    method: str = Field(default="manual", max_length=40)

@app.get("/")
def home():
    return FileResponse(APP_DIR / "public" / "index.html")

@app.get("/manifest.webmanifest")
def manifest():
    return FileResponse(APP_DIR / "public" / "manifest.webmanifest", media_type="application/manifest+json")

@app.get("/sw.js")
def service_worker():
    return FileResponse(APP_DIR / "public" / "sw.js", media_type="application/javascript", headers={"Service-Worker-Allowed": "/"})

@app.get("/api/health")
def health():
    return {"ok": True, "app": "SocialRise", "version": "0.1.0"}

@app.get("/api/services")
def services():
    return SERVICES

@app.post("/api/auth/register")
def register(data: RegisterIn):
    email = data.email.strip().lower()
    if "@" not in email:
        raise HTTPException(400, "ایمیل معتبر وارد کنید.")
    salt, digest = hash_password(data.password)
    try:
        with db() as c:
            cur = c.execute("INSERT INTO users(email,name,salt,password_hash,created_at) VALUES(?,?,?,?,?)",
                (email, data.name.strip(), salt, digest, int(time.time())))
            user_id = cur.lastrowid
    except sqlite3.IntegrityError:
        raise HTTPException(409, "این ایمیل قبلاً ثبت شده است.")
    return {"token": make_token(user_id), "user": {"id": user_id, "email": email, "name": data.name.strip()}}

@app.post("/api/auth/login")
def login(data: LoginIn):
    with db() as c:
        user = c.execute("SELECT * FROM users WHERE email=?", (data.email.strip().lower(),)).fetchone()
    if not user:
        raise HTTPException(401, "ایمیل یا رمز عبور اشتباه است.")
    _, digest = hash_password(data.password, user["salt"])
    if not hmac.compare_digest(digest, user["password_hash"]):
        raise HTTPException(401, "ایمیل یا رمز عبور اشتباه است.")
    return {"token": make_token(user["id"]), "user": {"id": user["id"], "email": user["email"], "name": user["name"]}}

@app.get("/api/me")
def me(user=Depends(current_user)):
    return user

@app.get("/api/orders")
def orders(user=Depends(current_user)):
    with db() as c:
        rows = c.execute("SELECT * FROM orders WHERE user_id=? ORDER BY created_at DESC", (user["id"],)).fetchall()
    return [dict(r) for r in rows]

@app.post("/api/orders")
def create_order(data: OrderIn, user=Depends(current_user)):
    service = next((s for s in SERVICES if s["id"] == data.service_id), None)
    if not service:
        raise HTTPException(404, "سرویس پیدا نشد.")
    url = data.target_url.strip()
    if not (url.startswith("https://") or url.startswith("http://")):
        raise HTTPException(400, "لینک باید با https:// یا http:// شروع شود.")
    if service["platform"] not in ("All", data.platform):
        raise HTTPException(400, "پلتفرم با سرویس انتخاب‌شده مطابقت ندارد.")
    total = service["price"] * data.quantity
    order_id = "SR-" + secrets.token_hex(4).upper()
    with db() as c:
        c.execute("""INSERT INTO orders(id,user_id,service_id,platform,target_url,brief,quantity,quoted_total,status,created_at)
            VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (order_id,user["id"],service["id"],data.platform,url,data.brief,data.quantity,total,"pending_review",int(time.time())))
    return {"id":order_id,"quoted_total":total,"status":"pending_review","message":"درخواست ثبت شد و پس از بررسی تیم پشتیبانی تأیید می‌شود. هنوز پرداخت یا اجرای خودکاری انجام نشده است."}

@app.post("/api/wallet/topups")
def topup(data: PaymentIn, user=Depends(current_user)):
    req_id = "TP-" + secrets.token_hex(4).upper()
    with db() as c:
        c.execute("INSERT INTO payment_requests(id,user_id,amount,method,status,created_at) VALUES(?,?,?,?,?,?)",
            (req_id,user["id"],data.amount,data.method,"pending_payment_setup",int(time.time())))
    return {"id":req_id,"status":"pending_payment_setup","message":"درخواست شارژ ثبت شد؛ درگاه پرداخت هنوز متصل نشده و هیچ وجهی دریافت نشده است."}
