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

PRODUCTS = [
    {"id": 1, "name": "Classic Cotton Tee", "price": 499, "stock": 20},
    {"id": 2, "name": "Everyday Backpack", "price": 1299, "stock": 12},
    {"id": 3, "name": "Wireless Earbuds", "price": 1999, "stock": 8},
]

ORDERS = []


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
    return {"products": PRODUCTS}


@app.post("/orders")
def create_order(order: OrderRequest):
    if not order.customer_name.strip():
        raise HTTPException(status_code=400, detail="Customer name is required")
    if not order.items:
        raise HTTPException(status_code=400, detail="Cart is empty")

    total = 0
    line_items = []

    for item in order.items:
        product = next((p for p in PRODUCTS if p["id"] == item.product_id), None)
        if not product:
            raise HTTPException(status_code=404, detail=f"Product {item.product_id} not found")
        if item.quantity <= 0 or product["stock"] < item.quantity:
            raise HTTPException(status_code=400, detail=f"Insufficient stock for {product['name']}")

        product["stock"] -= item.quantity
        subtotal = product["price"] * item.quantity
        total += subtotal
        line_items.append({
            "product_id": product["id"],
            "name": product["name"],
            "quantity": item.quantity,
            "subtotal": subtotal,
        })

    saved_order = {
        "id": len(ORDERS) + 1,
        "customer_name": order.customer_name.strip(),
        "items": line_items,
        "total": total,
    }
    ORDERS.append(saved_order)
    return {"order": saved_order}