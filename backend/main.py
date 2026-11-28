import hashlib
import hmac
import json
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app = FastAPI(title="Oneway Store API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

DB_PATH = Path(__file__).resolve().parent / "oneway.db"
WEBHOOK_SECRET = "oneway_local_webhook_secret_2026"

SEED_PRODUCTS = [
    (
        "Wireless ANC Earbuds",
        "Electronics",
        1999,
        8,
        "Active noise cancellation, 28h battery case, fast USB-C charging.",
        "BESTSELLER",
    ),
    (
        "Smart Fitness Watch Pro",
        "Electronics",
        2999,
        10,
        "1.85\" AMOLED display, heart-rate & sleep tracking, IP68 water resistance.",
        "NEW",
    ),
    (
        "Classic Heavy Cotton Tee",
        "Clothes",
        499,
        20,
        "220 GSM combed cotton crew neck, breathable everyday fit.",
        "POPULAR",
    ),
    (
        "Relaxed Utility Overshirt",
        "Clothes",
        1199,
        14,
        "Soft twill weave with twin chest pockets for daily layering.",
        "DEAL",
    ),
    (
        "Tri-Ply Stainless Kadai",
        "Utensils",
        1499,
        12,
        "Even heat distribution for Indian cooking, induction & gas compatible.",
        "TOP RATED",
    ),
    (
        "Copper-Bottom Masala Dabba",
        "Utensils",
        899,
        16,
        "Airtight spice container with 7 inner bowls and measuring spoon.",
        "ESSENTIAL",
    ),
    (
        "Everyday Commuter Backpack",
        "Essentials",
        1299,
        12,
        "Water-repellent fabric, padded 15.6\" laptop sleeve, bottle pockets.",
        "BESTSELLER",
    ),
    (
        "Insulated Steel Flask 1L",
        "Essentials",
        749,
        18,
        "Keeps drinks hot for 12h or cold for 24h with leak-proof lid.",
        "VALUE",
    ),
]


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def hash_password(password: str, salt: str | None = None) -> str:
    if salt is None:
        salt = secrets.token_hex(8)
    digest = hashlib.sha256(f"{salt}:{password}".encode("utf-8")).hexdigest()
    return f"{salt}${digest}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt, digest = stored_hash.split("$", 1)
    except ValueError:
        return False
    return hmac.compare_digest(hash_password(password, salt), f"{salt}${digest}")


def init_db() -> None:
    with get_conn() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS products (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                category TEXT NOT NULL DEFAULT 'Essentials',
                price INTEGER NOT NULL,
                stock INTEGER NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                badge TEXT NOT NULL DEFAULT 'FEATURED'
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                phone TEXT NOT NULL DEFAULT '',
                address TEXT NOT NULL DEFAULT '',
                token TEXT NOT NULL DEFAULT ''
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS orders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                customer_name TEXT NOT NULL,
                customer_email TEXT NOT NULL DEFAULT '',
                shipping_address TEXT NOT NULL DEFAULT '',
                payment_method TEXT NOT NULL DEFAULT 'UPI',
                payment_status TEXT NOT NULL DEFAULT 'PENDING',
                payment_ref TEXT NOT NULL DEFAULT '',
                items_json TEXT NOT NULL,
                subtotal INTEGER NOT NULL,
                gst_amount INTEGER NOT NULL,
                shipping_fee INTEGER NOT NULL,
                total INTEGER NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS webhook_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                order_id INTEGER NOT NULL,
                payment_ref TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                signature_valid INTEGER NOT NULL,
                received_at TEXT NOT NULL
            )
        """)

        # Safe column migration if upgrading an earlier oneway.db
        existing_order_cols = {
            r["name"] for r in conn.execute("PRAGMA table_info(orders)").fetchall()
        }
        migrations = {
            "user_id": "ALTER TABLE orders ADD COLUMN user_id INTEGER",
            "customer_email": "ALTER TABLE orders ADD COLUMN customer_email TEXT NOT NULL DEFAULT ''",
            "shipping_address": "ALTER TABLE orders ADD COLUMN shipping_address TEXT NOT NULL DEFAULT ''",
            "payment_method": "ALTER TABLE orders ADD COLUMN payment_method TEXT NOT NULL DEFAULT 'UPI'",
            "payment_status": "ALTER TABLE orders ADD COLUMN payment_status TEXT NOT NULL DEFAULT 'PENDING'",
            "payment_ref": "ALTER TABLE orders ADD COLUMN payment_ref TEXT NOT NULL DEFAULT ''",
            "subtotal": "ALTER TABLE orders ADD COLUMN subtotal INTEGER NOT NULL DEFAULT 0",
            "gst_amount": "ALTER TABLE orders ADD COLUMN gst_amount INTEGER NOT NULL DEFAULT 0",
            "shipping_fee": "ALTER TABLE orders ADD COLUMN shipping_fee INTEGER NOT NULL DEFAULT 0",
            "created_at": "ALTER TABLE orders ADD COLUMN created_at TEXT NOT NULL DEFAULT ''",
        }
        for col, sql in migrations.items():
            if col not in existing_order_cols:
                conn.execute(sql)

        count = conn.execute("SELECT COUNT(*) AS cnt FROM products").fetchone()["cnt"]
        if count == 0:
            conn.executemany(
                """
                INSERT INTO products (name, category, price, stock, description, badge)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                SEED_PRODUCTS,
            )
        conn.commit()


init_db()


class SignupRequest(BaseModel):
    name: str
    email: str
    password: str
    phone: str = ""
    address: str


class LoginRequest(BaseModel):
    email: str
    password: str


class ProfileUpdateRequest(BaseModel):
    name: str
    phone: str = ""
    address: str


class ProductCreateRequest(BaseModel):
    name: str
    category: str = "Essentials"
    price: int
    stock: int
    description: str = ""
    badge: str = "NEW"


class ProductUpdateRequest(BaseModel):
    name: str | None = None
    category: str | None = None
    price: int | None = None
    stock: int | None = None
    description: str | None = None
    badge: str | None = None


class OrderItemInput(BaseModel):
    product_id: int
    quantity: int


class OrderCreateRequest(BaseModel):
    customer_name: str
    customer_email: str = ""
    shipping_address: str = ""
    payment_method: str = "UPI"
    items: list[OrderItemInput]


class PaymentWebhookPayload(BaseModel):
    event: str  # "payment.captured" or "payment.failed"
    order_id: int
    payment_ref: str
    amount: int
    method: str = "UPI"


def get_user_by_token(authorization: str | None) -> sqlite3.Row | None:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    if not token:
        return None
    with get_conn() as conn:
        return conn.execute(
            "SELECT id, name, email, phone, address FROM users WHERE token = ?",
            (token,),
        ).fetchone()


def serialize_order(row: sqlite3.Row) -> dict:
    return {
        "id": row["id"],
        "user_id": row["user_id"],
        "customer_name": row["customer_name"],
        "customer_email": row["customer_email"],
        "shipping_address": row["shipping_address"],
        "payment_method": row["payment_method"],
        "payment_status": row["payment_status"],
        "payment_ref": row["payment_ref"],
        "items": json.loads(row["items_json"]),
        "subtotal": row["subtotal"],
        "gst_amount": row["gst_amount"],
        "shipping_fee": row["shipping_fee"],
        "total": row["total"],
        "created_at": row["created_at"],
    }


@app.get("/health")
def health_check():
    return {"status": "ok", "webhook_secret_hint": WEBHOOK_SECRET}


# --- Auth & User Profile ---
@app.post("/auth/signup")
def signup(req: SignupRequest):
    email = req.email.strip().lower()
    if not req.name.strip() or "@" not in email or len(req.password) < 4:
        raise HTTPException(
            status_code=400,
            detail="Provide name, valid email, and password (at least 4 characters).",
        )
    if not req.address.strip():
        raise HTTPException(status_code=400, detail="Shipping address is required.")

    token = secrets.token_hex(24)
    pw_hash = hash_password(req.password)

    try:
        with get_conn() as conn:
            cur = conn.execute(
                """
                INSERT INTO users (name, email, password_hash, phone, address, token)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    req.name.strip(),
                    email,
                    pw_hash,
                    req.phone.strip(),
                    req.address.strip(),
                    token,
                ),
            )
            conn.commit()
            user_id = cur.lastrowid
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="An account with this email already exists.")

    return {
        "token": token,
        "user": {
            "id": user_id,
            "name": req.name.strip(),
            "email": email,
            "phone": req.phone.strip(),
            "address": req.address.strip(),
        },
    }


@app.post("/auth/login")
def login(req: LoginRequest):
    email = req.email.strip().lower()
    with get_conn() as conn:
        user = conn.execute(
            "SELECT id, name, email, password_hash, phone, address FROM users WHERE email = ?",
            (email,),
        ).fetchone()
        if not user or not verify_password(req.password, user["password_hash"]):
            raise HTTPException(status_code=401, detail="Invalid email or password.")

        token = secrets.token_hex(24)
        conn.execute("UPDATE users SET token = ? WHERE id = ?", (token, user["id"]))
        conn.commit()

    return {
        "token": token,
        "user": {
            "id": user["id"],
            "name": user["name"],
            "email": user["email"],
            "phone": user["phone"],
            "address": user["address"],
        },
    }


@app.get("/auth/me")
def get_me(authorization: str | None = Header(default=None)):
    user = get_user_by_token(authorization)
    if not user:
        raise HTTPException(status_code=401, detail="Not authenticated.")
    return {"user": dict(user)}


@app.put("/auth/profile")
def update_profile(
    req: ProfileUpdateRequest,
    authorization: str | None = Header(default=None),
):
    user = get_user_by_token(authorization)
    if not user:
        raise HTTPException(status_code=401, detail="Please log in to update profile.")
    if not req.name.strip() or not req.address.strip():
        raise HTTPException(status_code=400, detail="Name and address are required.")

    with get_conn() as conn:
        conn.execute(
            "UPDATE users SET name = ?, phone = ?, address = ? WHERE id = ?",
            (req.name.strip(), req.phone.strip(), req.address.strip(), user["id"]),
        )
        conn.commit()
        updated = conn.execute(
            "SELECT id, name, email, phone, address FROM users WHERE id = ?",
            (user["id"],),
        ).fetchone()

    return {"user": dict(updated)}


# --- Products & Store Owner Inventory ---
@app.get("/products")
def get_products(category: str | None = None, q: str | None = None):
    sql = "SELECT id, name, category, price, stock, description, badge FROM products WHERE 1=1"
    params: list = []

    if category and category.lower() != "all":
        sql += " AND LOWER(category) = LOWER(?)"
        params.append(category.strip())

    if q and q.strip():
        sql += " AND (LOWER(name) LIKE LOWER(?) OR LOWER(description) LIKE LOWER(?) OR LOWER(category) LIKE LOWER(?))"
        pattern = f"%{q.strip()}%"
        params.extend([pattern, pattern, pattern])

    sql += " ORDER BY id ASC"
    with get_conn() as conn:
        rows = conn.execute(sql, params).fetchall()
    return {"products": [dict(row) for row in rows]}


@app.post("/products")
def create_product(req: ProductCreateRequest):
    if not req.name.strip():
        raise HTTPException(status_code=400, detail="Product name is required.")
    if req.price <= 0:
        raise HTTPException(status_code=400, detail="Price must be greater than 0.")
    if req.stock < 0:
        raise HTTPException(status_code=400, detail="Stock cannot be negative.")

    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO products (name, category, price, stock, description, badge)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                req.name.strip(),
                req.category.strip() or "Essentials",
                req.price,
                req.stock,
                req.description.strip(),
                req.badge.strip().upper() or "NEW",
            ),
        )
        conn.commit()
        row = conn.execute(
            "SELECT id, name, category, price, stock, description, badge FROM products WHERE id = ?",
            (cur.lastrowid,),
        ).fetchone()

    return {"product": dict(row)}


@app.patch("/products/{product_id}")
def update_product(product_id: int, req: ProductUpdateRequest):
    with get_conn() as conn:
        existing = conn.execute(
            "SELECT id, name, category, price, stock, description, badge FROM products WHERE id = ?",
            (product_id,),
        ).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Product not found.")

        name = req.name.strip() if req.name is not None and req.name.strip() else existing["name"]
        category = (
            req.category.strip()
            if req.category is not None and req.category.strip()
            else existing["category"]
        )
        price = req.price if req.price is not None else existing["price"]
        stock = req.stock if req.stock is not None else existing["stock"]
        description = (
            req.description.strip() if req.description is not None else existing["description"]
        )
        badge = (
            req.badge.strip().upper()
            if req.badge is not None and req.badge.strip()
            else existing["badge"]
        )

        if price <= 0:
            raise HTTPException(status_code=400, detail="Price must be greater than 0.")
        if stock < 0:
            raise HTTPException(status_code=400, detail="Stock cannot be negative.")

        conn.execute(
            """
            UPDATE products
            SET name = ?, category = ?, price = ?, stock = ?, description = ?, badge = ?
            WHERE id = ?
            """,
            (name, category, price, stock, description, badge, product_id),
        )
        conn.commit()
        updated = conn.execute(
            "SELECT id, name, category, price, stock, description, badge FROM products WHERE id = ?",
            (product_id,),
        ).fetchone()

    return {"product": dict(updated)}


# --- Orders & Billing ---
@app.get("/orders")
def list_orders():
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM orders ORDER BY id DESC").fetchall()
    return {"orders": [serialize_order(r) for r in rows]}


@app.post("/orders")
def create_order(
    order: OrderCreateRequest,
    authorization: str | None = Header(default=None),
):
    user = get_user_by_token(authorization)

    customer_name = order.customer_name.strip() or (user["name"] if user else "")
    customer_email = order.customer_email.strip() or (user["email"] if user else "")
    shipping_address = order.shipping_address.strip() or (user["address"] if user else "")

    if not customer_name:
        raise HTTPException(status_code=400, detail="Customer name is required.")
    if not shipping_address:
        raise HTTPException(status_code=400, detail="Shipping address is required.")
    if not order.items:
        raise HTTPException(status_code=400, detail="Your cart is empty.")

    with get_conn() as conn:
        subtotal = 0
        line_items = []

        for item in order.items:
            row = conn.execute(
                "SELECT id, name, price, stock FROM products WHERE id = ?",
                (item.product_id,),
            ).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail=f"Product {item.product_id} not found.")
            if item.quantity <= 0 or row["stock"] < item.quantity:
                raise HTTPException(
                    status_code=400,
                    detail=f"Insufficient stock for {row['name']} (available: {row['stock']}).",
                )

            new_stock = row["stock"] - item.quantity
            conn.execute("UPDATE products SET stock = ? WHERE id = ?", (new_stock, row["id"]))

            line_total = row["price"] * item.quantity
            subtotal += line_total
            line_items.append({
                "product_id": row["id"],
                "name": row["name"],
                "price": row["price"],
                "quantity": item.quantity,
                "subtotal": line_total,
            })

        gst_amount = round(subtotal * 0.12)
        shipping_fee = 0 if subtotal >= 999 else 79
        total = subtotal + gst_amount + shipping_fee

        payment_method = order.payment_method.strip().upper() or "UPI"
        payment_status = "COD_PENDING" if payment_method == "COD" else "AWAITING_WEBHOOK"
        payment_ref = f"pay_oneway_{secrets.token_hex(6)}"
        created_at = utc_now()

        cur = conn.execute(
            """
            INSERT INTO orders (
                user_id, customer_name, customer_email, shipping_address,
                payment_method, payment_status, payment_ref, items_json,
                subtotal, gst_amount, shipping_fee, total, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user["id"] if user else None,
                customer_name,
                customer_email,
                shipping_address,
                payment_method,
                payment_status,
                payment_ref,
                json.dumps(line_items),
                subtotal,
                gst_amount,
                shipping_fee,
                total,
                created_at,
            ),
        )
        conn.commit()
        order_id = cur.lastrowid
        saved = conn.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()

    return {
        "order": serialize_order(saved),
        "webhook_secret_hint": WEBHOOK_SECRET,
    }


# --- Webhook Simulator & Incoming Event Log ("How Big Sites Get Messages") ---
@app.post("/webhooks/payment")
def receive_payment_webhook(
    payload: PaymentWebhookPayload,
    x_oneway_signature: str | None = Header(default=None),
):
    raw_body = json.dumps(payload.model_dump(), separators=(",", ":"), sort_keys=True)
    expected_sig = hmac.new(
        WEBHOOK_SECRET.encode("utf-8"),
        raw_body.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    is_valid = int(bool(x_oneway_signature and hmac.compare_digest(x_oneway_signature, expected_sig)))

    with get_conn() as conn:
        order_row = conn.execute("SELECT * FROM orders WHERE id = ?", (payload.order_id,)).fetchone()
        if not order_row:
            raise HTTPException(status_code=404, detail=f"Order #{payload.order_id} not found.")

        if not is_valid:
            conn.execute(
                """
                INSERT INTO webhook_events (
                    event_type, order_id, payment_ref, payload_json, signature_valid, received_at
                )
                VALUES (?, ?, ?, ?, 0, ?)
                """,
                (
                    payload.event,
                    payload.order_id,
                    payload.payment_ref,
                    raw_body,
                    utc_now(),
                ),
            )
            conn.commit()
            raise HTTPException(status_code=401, detail="Invalid webhook signature.")

        new_status = "PAID" if payload.event == "payment.captured" else "PAYMENT_FAILED"
        conn.execute(
            "UPDATE orders SET payment_status = ?, payment_ref = ? WHERE id = ?",
            (new_status, payload.payment_ref, payload.order_id),
        )
        conn.execute(
            """
            INSERT INTO webhook_events (
                event_type, order_id, payment_ref, payload_json, signature_valid, received_at
            )
            VALUES (?, ?, ?, ?, 1, ?)
            """,
            (
                payload.event,
                payload.order_id,
                payload.payment_ref,
                raw_body,
                utc_now(),
            ),
        )
        conn.commit()
        updated_order = conn.execute(
            "SELECT * FROM orders WHERE id = ?", (payload.order_id,)
        ).fetchone()
        latest_event = conn.execute(
            "SELECT * FROM webhook_events ORDER BY id DESC LIMIT 1"
        ).fetchone()

    return {
        "message": f"Webhook '{payload.event}' verified & processed for Order #{payload.order_id}.",
        "order": serialize_order(updated_order),
        "event": dict(latest_event),
    }


@app.post("/webhooks/simulate-gateway")
def simulate_gateway_message(order_id: int, outcome: str = "captured"):
    """
    Helper for learning/testing: signs and sends a payment gateway message
    to the exact same webhook logic as an external payment provider.
    """
    with get_conn() as conn:
        order_row = conn.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
        if not order_row:
            raise HTTPException(status_code=404, detail=f"Order #{order_id} not found.")

    event_name = "payment.captured" if outcome == "captured" else "payment.failed"
    payload = PaymentWebhookPayload(
        event=event_name,
        order_id=order_id,
        payment_ref=order_row["payment_ref"] or f"pay_sim_{order_id}",
        amount=order_row["total"],
        method=order_row["payment_method"],
    )
    raw_body = json.dumps(payload.model_dump(), separators=(",", ":"), sort_keys=True)
    sig = hmac.new(
        WEBHOOK_SECRET.encode("utf-8"),
        raw_body.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    return receive_payment_webhook(payload=payload, x_oneway_signature=sig)


@app.get("/webhooks/events")
def list_webhook_events():
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM webhook_events ORDER BY id DESC LIMIT 30").fetchall()
    return {
        "events": [
            {
                **dict(r),
                "payload": json.loads(r["payload_json"]),
            }
            for r in rows
        ]
    }