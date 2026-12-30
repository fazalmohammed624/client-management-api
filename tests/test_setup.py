
def test_database_connection(test_pool):
    with test_pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT current_database()")
            database_name = cur.fetchone()[0]

    assert database_name == "client_api_test"
