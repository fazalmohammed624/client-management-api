
import os

import pytest
from dotenv import load_dotenv
from fastapi.testclient import TestClient
from psycopg_pool import ConnectionPool

from main import app
from database import get_conn

load_dotenv()


@pytest.fixture(scope="session")
def test_pool():
    test_database_url = os.getenv("TEST_DATABASE_URL")

    if not test_database_url:
        raise RuntimeError("Missing TEST_DATABASE_URL")

    pool = ConnectionPool(
        conninfo=test_database_url,
        min_size=1,
        max_size=5,
        open=True,
    )

    try:
        yield pool
    finally:
        pool.close()


@pytest.fixture(scope="session")
def test_app(test_pool):

    def override_get_conn():
        with test_pool.connection() as conn:
            yield conn

    app.dependency_overrides[get_conn] = override_get_conn

    yield app

    app.dependency_overrides.clear()


@pytest.fixture(scope="session")
def client(test_app):
    return TestClient(test_app)
