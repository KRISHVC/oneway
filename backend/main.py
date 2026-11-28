import json
import sqlite3
from pathlib import Path
from fastapi import FastAPI, HTTPException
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

SEED_PRODUCTS = [
    (1, "Classic Cotton Tee", 499, 20),
    (2, "Everyday Backpack", 1299, 12),
    (3, "Wireless Earbuds", 1999, 8),
]


def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_conn() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS products (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                price INTEGER NOT NULL,
                stock INTEGER NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS orders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                customer_name TEXT NOT NULL,
                items_json TEXT NOT NULL,
                total INTEGER NOT NULL
            )
        """)
        count = conn.execute("SELECT COUNT(*) AS cnt FROM products").fetchone()["cnt"]
        if count == 0:
            conn.executemany(
                "INSERT INTO products (id, name, price, stock) VALUES (?, ?, ?, ?)",
                SEED_PRODUCTS,
            )
        conn.commit()


init_db()


class OrderItem(BaseModel):
    product_id: int
    quantity: int


class OrderRequest(BaseModel):
    customer_name: str
    items: list[OrderItem]


@app.get("/health")
def health_check():
    return {"status": "ok"}


@app.get("/products")
def get_products():
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT id, name, price, stock FROM products ORDER BY id"
        ).fetchall()
    return {"products": [dict(row) for row in rows]}


@app.post("/orders")
def create_order(order: OrderRequest):
    if not order.customer_name.strip():
        raise HTTPException(status_code=400, detail="Customer name is required")
    if not order.items:
        raise HTTPException(status_code=400, detail="Cart is empty")

    with get_conn() as conn:
        total = 0
        line_items = []

        for item in order.items:
            row = conn.execute(
                "SELECT id, name, price, stock FROM products WHERE id = ?",
                (item.product_id,),
            ).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail=f"Product {item.product_id} not found")
            if item.quantity <= 0 or row["stock"] < item.quantity:
                raise HTTPException(status_code=400, detail=f"Insufficient stock for {row['name']}")

            new_stock = row["stock"] - item.quantity
            conn.execute(
                "UPDATE products SET stock = ? WHERE id = ?",
                (new_stock, row["id"]),
            )
            subtotal = row["price"] * item.quantity
            total += subtotal
            line_items.append({
                "product_id": row["id"],
                "name": row["name"],
                "quantity": item.quantity,
                "subtotal": subtotal,
            })

        cursor = conn.execute(
            "INSERT INTO orders (customer_name, items_json, total) VALUES (?, ?, ?)",
            (order.customer_name.strip(), json.dumps(line_items), total),
        )
        conn.commit()
        order_id = cursor.lastrowid

    return {
        "order": {
            "id": order_id,
            "customer_name": order.customer_name.strip(),
            "items": line_items,
            "total": total,
        }
    }