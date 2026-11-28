from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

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


@app.get("/health")
def health_check():
    return {"status": "ok"}


@app.get("/products")
def get_products():
    return {"products": PRODUCTS}