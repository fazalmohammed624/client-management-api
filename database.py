import os
from contextlib import asynccontextmanager
from collections.abc import Generator


import psycopg
from dotenv import load_dotenv
from psycopg_pool import ConnectionPool

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")

if not DATABASE_URL:
    raise RuntimeError("Missing DATABASE_URL in .env")

# Connection pool
pool = ConnectionPool(
    conninfo=DATABASE_URL,
    min_size=1,
    max_size=10,
    open=False,
)

# Dependency to get database connection
def get_conn() -> Generator[psycopg.Connection, None, None]:
    with pool.connection() as conn:
        yield conn

# Lifespan for startup/shutdown
@asynccontextmanager
async def lifespan(app):
    pool.open()
    try:
        yield
    finally:
        pool.close()
