"""Oneway backend: FastAPI + SQLite.
Run:  uvicorn main:app --reload   (from the backend folder)
Open: http://127.0.0.1:8000/app
"""
import sqlite3, hashlib, hmac, json, secrets, os
from datetime import datetime
from typing import Optional, List
from fastapi import FastAPI, HTTPException, Header, Request, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "oneway.db")
FRONT = os.path.join(BASE, "..", "frontend")
WEBHOOK_SECRET = "oneway_test_webhook_secret"  # production: load from .env, never hardcode
TAX_RATE = 0.18
CATEGORIES = ["Electronics", "Clothes", "Utensils", "Essentials"]

app = FastAPI(title="Oneway API")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


def db():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def hash_pw(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 100_000).hex()


def sign(raw: bytes):
    return hmac.new(WEBHOOK_SECRET.encode(), raw, hashlib.sha256).hexdigest()


SEED = [
    ("Wireless Earbuds Pro", "Electronics", "Noise cancelling, 30h battery", 2499, 40, "🎧", "Deal of the day"),
    ("Smart Watch Active", "Electronics", "Heart rate, GPS, 7-day battery", 3999, 25, "⌚", "Bestseller"),
    ("20000mAh Power Bank", "Electronics", "Fast charge, dual USB-C", 1299, 60, "🔋", ""),
    ("Bluetooth Speaker Mini", "Electronics", "Waterproof, 12h playtime", 1799, 4, "🔊", "Low stock"),
    ("Classic Cotton T-Shirt", "Clothes", "100% cotton, regular fit", 499, 120, "👕", "New"),
    ("Slim Fit Denim Jeans", "Clothes", "Stretch denim, mid rise", 1499, 50, "👖", ""),
    ("Hooded Sweatshirt", "Clothes", "Fleece lined, unisex", 1199, 35, "🧥", "Bestseller"),
    ("Running Shoes Air", "Clothes", "Lightweight, breathable mesh", 2199, 0, "👟", ""),
    ("Non-Stick Frying Pan 26cm", "Utensils", "Induction base, PFOA free", 899, 45, "🍳", "Bestseller"),
    ("Steel Pressure Cooker 5L", "Utensils", "ISI marked, induction ready", 1899, 20, "🍲", ""),
    ("Chef Knife Set (6 pc)", "Utensils", "Stainless steel with block", 1299, 30, "🔪", "New"),
    ("Glass Storage Jars (Set of 6)", "Utensils", "Airtight bamboo lids", 749, 55, "🫙", ""),
    ("Laundry Detergent 2kg", "Essentials", "Front & top load, fresh scent", 399, 200, "🧴", ""),
    ("Bath Towel Set (3 pc)", "Essentials", "Soft cotton, quick dry", 799, 70, "🛁", "New"),
    ("LED Bulb Pack (4 x 9W)", "Essentials", "Cool white, 2-year warranty", 349, 3, "💡", "Low stock"),
    ("Floor Cleaner 1L", "Essentials", "Pine fragrance, kills 99.9% germs", 189, 150, "🧽", ""),
]


@app.on_event("startup")
def init():
    c = db()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT, email TEXT UNIQUE, salt TEXT,
        password_hash TEXT, address TEXT DEFAULT '', is_admin INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER);
    CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY, name TEXT, category TEXT, description TEXT,
        price REAL, stock INTEGER, icon TEXT DEFAULT '📦', badge TEXT DEFAULT '');
    CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY, user_id INTEGER, name TEXT, email TEXT, address TEXT,
        items_json TEXT, subtotal REAL, tax REAL, shipping REAL, total REAL, payment_method TEXT,
        payment_ref TEXT DEFAULT '', status TEXT DEFAULT 'PENDING', created_at TEXT);
    CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, event_id TEXT, type TEXT, order_id INTEGER,
        payload TEXT, signature_ok INTEGER, note TEXT, received_at TEXT);
    """)
    if not c.execute("SELECT 1 FROM products").fetchone():
        c.executemany("INSERT INTO products(name,category,description,price,stock,icon,badge) VALUES(?,?,?,?,?,?,?)", SEED)
    if not c.execute("SELECT 1 FROM users WHERE is_admin=1").fetchone():
        salt = secrets.token_hex(8)
        c.execute("INSERT INTO users(name,email,salt,password_hash,address,is_admin) VALUES(?,?,?,?,?,1)",
                  ("Store Owner", "admin@oneway.local", salt, hash_pw("admin123", salt), "Oneway HQ, Delhi"))
    c.commit(); c.close()


# ---------- auth ----------
def public(u):
    return {"id": u["id"], "name": u["name"], "email": u["email"], "address": u["address"], "is_admin": bool(u["is_admin"])}


def current_user(authorization: Optional[str] = Header(None)):
    if not authorization:
        return None
    c = db()
    r = c.execute("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=?",
                  (authorization.replace("Bearer ", ""),)).fetchone()
    c.close()
    return r


def need_user(u=Depends(current_user)):
    if not u:
        raise HTTPException(401, "Please log in first")
    return u


def need_admin(u=Depends(current_user)):
    if not u or not u["is_admin"]:
        raise HTTPException(403, "Store owner access only")
    return u


class SignupIn(BaseModel):
    name: str = Field(min_length=2)
    email: str = Field(min_length=5)
    password: str = Field(min_length=6)
    address: str = ""


class LoginIn(BaseModel):
    email: str
    password: str


class ProfileIn(BaseModel):
    name: str = Field(min_length=2)
    address: str = ""


def new_session(c, uid):
    t = secrets.token_hex(24)
    c.execute("INSERT INTO sessions VALUES(?,?)", (t, uid))
    return t


@app.post("/auth/signup")
def signup(b: SignupIn):
    c = db()
    email = b.email.strip().lower()
    if "@" not in email:
        raise HTTPException(400, "Enter a valid email address")
    if c.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
        raise HTTPException(400, "An account with this email already exists")
    salt = secrets.token_hex(8)
    cur = c.execute("INSERT INTO users(name,email,salt,password_hash,address) VALUES(?,?,?,?,?)",
                    (b.name.strip(), email, salt, hash_pw(b.password, salt), b.address.strip()))
    t = new_session(c, cur.lastrowid)
    u = c.execute("SELECT * FROM users WHERE id=?", (cur.lastrowid,)).fetchone()
    c.commit(); c.close()
    return {"token": t, "user": public(u)}


@app.post("/auth/login")
def login(b: LoginIn):
    c = db()
    u = c.execute("SELECT * FROM users WHERE email=?", (b.email.strip().lower(),)).fetchone()
    if not u or not hmac.compare_digest(u["password_hash"], hash_pw(b.password, u["salt"])):
        c.close(); raise HTTPException(401, "Wrong email or password")
    t = new_session(c, u["id"]); c.commit(); c.close()
    return {"token": t, "user": public(u)}


@app.get("/auth/me")
def me(u=Depends(need_user)):
    return public(u)


@app.put("/auth/me")
def update_me(b: ProfileIn, u=Depends(need_user)):
    c = db()
    c.execute("UPDATE users SET name=?, address=? WHERE id=?", (b.name.strip(), b.address.strip(), u["id"]))
    c.commit()
    r = c.execute("SELECT * FROM users WHERE id=?", (u["id"],)).fetchone(); c.close()
    return public(r)


# ---------- products ----------
class ProductIn(BaseModel):
    name: str = Field(min_length=2)
    category: str
    description: str = ""
    price: float = Field(ge=0)
    stock: int = Field(ge=0)
    icon: str = "📦"
    badge: str = ""


def check_cat(cat):
    if cat not in CATEGORIES:
        raise HTTPException(400, "Category must be one of: " + ", ".join(CATEGORIES))


@app.get("/health")
def health():
    return {"status": "ok", "time": now()}


@app.get("/products")
def products(q: str = "", category: str = ""):
    c = db()
    sql, args = "SELECT * FROM products WHERE 1=1", []
    if q:
        sql += " AND (name LIKE ? OR description LIKE ?)"; args += [f"%{q}%"] * 2
    if category and category != "All":
        sql += " AND category=?"; args.append(category)
    rows = [dict(r) for r in c.execute(sql + " ORDER BY id", args)]
    c.close()
    return rows


@app.post("/products")
def add_product(p: ProductIn, _=Depends(need_admin)):
    check_cat(p.category)
    c = db()
    cur = c.execute("INSERT INTO products(name,category,description,price,stock,icon,badge) VALUES(?,?,?,?,?,?,?)",
                    (p.name.strip(), p.category, p.description, p.price, p.stock, p.icon or "📦", p.badge))
    c.commit(); r = dict(c.execute("SELECT * FROM products WHERE id=?", (cur.lastrowid,)).fetchone()); c.close()
    return r


@app.put("/products/{pid}")
def edit_product(pid: int, p: ProductIn, _=Depends(need_admin)):
    check_cat(p.category)
    c = db()
    if not c.execute("SELECT 1 FROM products WHERE id=?", (pid,)).fetchone():
        c.close(); raise HTTPException(404, "Item not found")
    c.execute("UPDATE products SET name=?,category=?,description=?,price=?,stock=?,icon=?,badge=? WHERE id=?",
              (p.name.strip(), p.category, p.description, p.price, p.stock, p.icon or "📦", p.badge, pid))
    c.commit(); r = dict(c.execute("SELECT * FROM products WHERE id=?", (pid,)).fetchone()); c.close()
    return r


# ---------- orders ----------
class Item(BaseModel):
    product_id: int
    qty: int = Field(gt=0)


class OrderIn(BaseModel):
    address: str = Field(min_length=8)
    items: List[Item] = Field(min_length=1)
    payment_method: str = "UPI"


def order_out(r):
    d = dict(r)
    d["items"] = json.loads(d.pop("items_json"))
    return d


@app.post("/orders")
def create_order(b: OrderIn, u=Depends(need_user)):
    c = db()
    try:
        lines, subtotal = [], 0.0
        for it in b.items:
            p = c.execute("SELECT * FROM products WHERE id=?", (it.product_id,)).fetchone()
            if not p:
                raise HTTPException(404, f"Item {it.product_id} no longer exists")
            if p["stock"] < it.qty:
                raise HTTPException(409, f"Only {p['stock']} left of {p['name']}")
            c.execute("UPDATE products SET stock=stock-? WHERE id=?", (it.qty, p["id"]))
            lines.append({"product_id": p["id"], "name": p["name"], "price": p["price"], "qty": it.qty, "icon": p["icon"]})
            subtotal += p["price"] * it.qty
        tax = round(subtotal * TAX_RATE, 2)
        shipping = 0 if subtotal >= 999 else 49
        total = round(subtotal + tax + shipping, 2)
        cur = c.execute("""INSERT INTO orders(user_id,name,email,address,items_json,subtotal,tax,shipping,total,
                           payment_method,status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,'PENDING',?)""",
                        (u["id"], u["name"], u["email"], b.address.strip(), json.dumps(lines), round(subtotal, 2),
                         tax, shipping, total, b.payment_method, now()))
        c.execute("UPDATE users SET address=? WHERE id=?", (b.address.strip(), u["id"]))
        c.commit()
        return order_out(c.execute("SELECT * FROM orders WHERE id=?", (cur.lastrowid,)).fetchone())
    except Exception:
        c.rollback(); raise
    finally:
        c.close()


@app.get("/orders/mine")
def my_orders(u=Depends(need_user)):
    c = db()
    rows = [order_out(r) for r in c.execute("SELECT * FROM orders WHERE user_id=? ORDER BY id DESC", (u["id"],))]
    c.close()
    return rows


@app.get("/admin/orders")
def all_orders(_=Depends(need_admin)):
    c = db()
    rows = [order_out(r) for r in c.execute("SELECT * FROM orders ORDER BY id DESC")]
    c.close()
    return rows


# ---------- payments + webhooks ----------
def apply_event(ev, sig_ok=True):
    """The one place where a payment message changes an order. Idempotent by event id."""
    c = db()
    try:
        if c.execute("SELECT 1 FROM events WHERE event_id=?", (ev["id"],)).fetchone():
            return {"result": "duplicate_ignored"}
        o = c.execute("SELECT * FROM orders WHERE id=?", (ev.get("order_id"),)).fetchone()
        new = {"payment.captured": "PAID", "payment.failed": "FAILED", "cod.confirmed": "COD_CONFIRMED"}.get(ev["type"])
        if not o:
            note = "Order not found"
        elif not new:
            note = "Unknown event type, ignored"
        elif o["status"] != "PENDING":
            note = f"Order already {o['status']}, ignored"
        else:
            ref = ev.get("data", {}).get("gateway_ref", "")
            c.execute("UPDATE orders SET status=?, payment_ref=? WHERE id=?", (new, ref, o["id"]))
            note = f"Order #{o['id']}: PENDING -> {new}"
            if new == "FAILED":  # release the stock that was held for this order
                for l in json.loads(o["items_json"]):
                    c.execute("UPDATE products SET stock=stock+? WHERE id=?", (l["qty"], l["product_id"]))
                note += " (stock restored)"
        c.execute("INSERT INTO events(event_id,type,order_id,payload,signature_ok,note,received_at) VALUES(?,?,?,?,?,?,?)",
                  (ev["id"], ev["type"], ev.get("order_id"), json.dumps(ev), int(sig_ok), note, now()))
        c.commit()
        return {"result": note}
    finally:
        c.close()


def fire(order_id, etype, method):
    """Plays the payment gateway: builds a signed event and delivers it to our webhook logic."""
    ev = {"id": "evt_" + secrets.token_hex(6), "type": etype, "order_id": order_id, "created": now(),
          "data": {"method": method, "gateway_ref": "pay_" + secrets.token_hex(5)}}
    raw = json.dumps(ev).encode()
    return ev, sign(raw), apply_event(ev)


class PayIn(BaseModel):
    order_id: int
    method: str = "UPI"
    simulate_fail: bool = False


@app.post("/payments/pay")
def pay(p: PayIn, u=Depends(need_user)):
    c = db()
    o = c.execute("SELECT * FROM orders WHERE id=? AND user_id=?", (p.order_id, u["id"])).fetchone()
    if not o:
        c.close(); raise HTTPException(404, "Order not found")
    if o["status"] != "PENDING":
        c.close(); raise HTTPException(400, f"Order is already {o['status']}")
    c.execute("UPDATE orders SET payment_method=? WHERE id=?", (p.method, o["id"])); c.commit(); c.close()
    etype = "cod.confirmed" if p.method == "COD" else ("payment.failed" if p.simulate_fail else "payment.captured")
    ev, sig, res = fire(p.order_id, etype, p.method)
    c = db()
    out = order_out(c.execute("SELECT * FROM orders WHERE id=?", (p.order_id,)).fetchone()); c.close()
    return {"event": ev, "signature": sig, "result": res, "order": out}


@app.post("/webhooks/payment")
async def payment_webhook(request: Request, x_signature: str = Header("")):
    """Real gateways POST here. We verify the HMAC signature BEFORE trusting the message."""
    raw = await request.body()
    try:
        ev = json.loads(raw)
        ev["id"], ev["type"]
    except Exception:
        raise HTTPException(400, "Body must be JSON with id, type, order_id")
    if not hmac.compare_digest(sign(raw), x_signature):
        c = db()
        c.execute("INSERT INTO events(event_id,type,order_id,payload,signature_ok,note,received_at) VALUES(?,?,?,?,0,?,?)",
                  ("rejected_" + secrets.token_hex(4), str(ev.get("type")), ev.get("order_id"), raw.decode()[:2000],
                   "REJECTED: bad signature", now()))
        c.commit(); c.close()
        raise HTTPException(401, "Invalid signature")
    return apply_event(ev)


class TestEventIn(BaseModel):
    order_id: int
    type: str


@app.post("/admin/webhook-test")
def webhook_test(b: TestEventIn, _=Depends(need_admin)):
    ev, sig, res = fire(b.order_id, b.type, "TEST")
    return {"event": ev, "signature": sig, "result": res}


@app.get("/webhooks/events")
def events(_=Depends(need_admin)):
    c = db()
    rows = [dict(r) for r in c.execute("SELECT * FROM events ORDER BY id DESC LIMIT 100")]
    c.close()
    return rows


# ---------- serve the frontend at /app ----------
@app.get("/", include_in_schema=False)
def root():
    return RedirectResponse("/app/")


if os.path.isdir(FRONT):
    app.mount("/app", StaticFiles(directory=FRONT, html=True), name="app")