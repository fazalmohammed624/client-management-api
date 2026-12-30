
from uuid import uuid4


def test_login_invalid_credentials(client):
    response = client.post(
        "/login",
        data={
            "username": "wrong_user",
            "password": "wrong_password"
        }
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Incorrect username or password"


def test_register_user(client):
    unique_id = uuid4().hex[:8]

    response = client.post(
        "/register",
        json={
            "username": f"testuser_{unique_id}",
            "email": f"test_{unique_id}@example.com",
            "password": "TestPassword123!"
        }
    )

    assert response.status_code == 201

    data = response.json()

    assert data["username"] == f"testuser_{unique_id}"
    assert data["email"] == f"test_{unique_id}@example.com"
    assert "id" in data
    assert "hashed_password" not in data




def test_successful_login(client):
    from uuid import uuid4

    unique_id = uuid4().hex[:8]
    username = f"loginuser_{unique_id}"
    password = "TestPassword123!"

    # Register user
    register_response = client.post(
        "/register",
        json={
            "username": username,
            "email": f"{username}@example.com",
            "password": password
        }
    )

    assert register_response.status_code == 201

    # Login with correct credentials
    login_response = client.post(
        "/login",
        data={
            "username": username,
            "password": password
        }
    )

    assert login_response.status_code == 200

    data = login_response.json()

    assert data["access_token"]
    assert data["token_type"] == "bearer"

        # Access protected endpoint using JWT
    token = data["access_token"]

    protected_response = client.get(
        "/clients",
        headers={
            "Authorization": f"Bearer {token}"
        }
    )

    assert protected_response.status_code == 200



def test_clients_requires_authentication(client):
    response = client.get("/clients")

    assert response.status_code == 401

def test_clients_rejects_invalid_token(client):
    response = client.get(
        "/clients",
        headers={
            "Authorization": "Bearer invalid.token.here"
        }
    )

    assert response.status_code == 401



def test_user_can_access_own_client(client):
    from uuid import uuid4

    unique_id = uuid4().hex[:8]
    username = f"clientuser_{unique_id}"
    password = "TestPassword123!"

    # Register user
    client.post(
        "/register",
        json={
            "username": username,
            "email": f"{username}@example.com",
            "password": password
        }
    )

    # Login
    login_response = client.post(
        "/login",
        data={
            "username": username,
            "password": password
        }
    )

    token = login_response.json()["access_token"]

    # Create client
    create_response = client.post(
        "/clients",
        json={
            "name": f"Test Client {unique_id}",
            "email": f"{unique_id}@example.com"
        },
        headers={"Authorization": f"Bearer {token}"}
    )

    assert create_response.status_code == 201

    client_id = create_response.json()["id"]

    # Access own client
    response = client.get(
        f"/clients/{client_id}",
        headers={"Authorization": f"Bearer {token}"}
    )

    assert response.status_code == 200
    assert response.json()["id"] == client_id


def test_user_cannot_access_another_users_client(client):
    from uuid import uuid4

    unique_id = uuid4().hex[:8]

    # Register two users
    users = []

    for username in [f"user_a_{unique_id}", f"user_b_{unique_id}"]:
        client.post(
            "/register",
            json={
                "username": username,
                "email": f"{username}@example.com",
                "password": "TestPassword123!"
            }
        )

        login_response = client.post(
            "/login",
            data={
                "username": username,
                "password": "TestPassword123!"
            }
        )

        users.append(login_response.json()["access_token"])

    token_a, token_b = users

    # User A creates a client
    create_response = client.post(
        "/clients",
        json={
            "name": f"Private Client {unique_id}",
            "email": f"private_{unique_id}@example.com"
        },
        headers={"Authorization": f"Bearer {token_a}"}
    )

    assert create_response.status_code == 201

    client_id = create_response.json()["id"]

    # User B tries to access User A's client
    response = client.get(
        f"/clients/{client_id}",
        headers={"Authorization": f"Bearer {token_b}"}
    )

    assert response.status_code == 404


def test_user_cannot_update_another_users_client(client):
    from uuid import uuid4

    unique_id = uuid4().hex[:8]
    tokens = []

    for username in [f"owner_{unique_id}", f"outsider_{unique_id}"]:
        client.post(
            "/register",
            json={
                "username": username,
                "email": f"{username}@example.com",
                "password": "TestPassword123!"
            }
        )

        login = client.post(
            "/login",
            data={
                "username": username,
                "password": "TestPassword123!"
            }
        )
        tokens.append(login.json()["access_token"])

    owner_token, outsider_token = tokens

    created = client.post(
        "/clients",
        json={
            "name": f"Original Client {unique_id}",
            "email": f"original_{unique_id}@example.com"
        },
        headers={"Authorization": f"Bearer {owner_token}"}
    )

    assert created.status_code == 201
    client_id = created.json()["id"]

    response = client.put(
        f"/clients/{client_id}",
        json={"name": "Unauthorized Change"},
        headers={"Authorization": f"Bearer {outsider_token}"}
    )

    assert response.status_code == 404

def test_user_cannot_delete_another_users_client(client):
    from uuid import uuid4

    unique_id = uuid4().hex[:8]
    tokens = []

    for username in [f"delete_owner_{unique_id}", f"delete_outsider_{unique_id}"]:
        client.post(
            "/register",
            json={
                "username": username,
                "email": f"{username}@example.com",
                "password": "TestPassword123!"
            }
        )

        login = client.post(
            "/login",
            data={
                "username": username,
                "password": "TestPassword123!"
            }
        )
        tokens.append(login.json()["access_token"])

    owner_token, outsider_token = tokens

    created = client.post(
        "/clients",
        json={
            "name": f"Protected Client {unique_id}",
            "email": f"protected_{unique_id}@example.com"
        },
        headers={"Authorization": f"Bearer {owner_token}"}
    )

    assert created.status_code == 201
    client_id = created.json()["id"]

    response = client.delete(
        f"/clients/{client_id}",
        headers={"Authorization": f"Bearer {outsider_token}"}
    )

    assert response.status_code == 404

    # Confirm the original owner still has access
    verify = client.get(
        f"/clients/{client_id}",
        headers={"Authorization": f"Bearer {owner_token}"}
    )

    assert verify.status_code == 200

def test_admin_can_access_another_users_client(client, test_pool):
    from uuid import uuid4

    unique_id = uuid4().hex[:8]
    password = "TestPassword123!"

    # Register normal user
    owner_username = f"owner_{unique_id}"

    owner_register = client.post(
        "/register",
        json={
            "username": owner_username,
            "email": f"{owner_username}@example.com",
            "password": password
        }
    )
    assert owner_register.status_code == 201

    # Register admin test account
    admin_username = f"admin_{unique_id}"

    admin_register = client.post(
        "/register",
        json={
            "username": admin_username,
            "email": f"{admin_username}@example.com",
            "password": password
        }
    )
    assert admin_register.status_code == 201

    admin_id = admin_register.json()["id"]

    # Promote test account in test database
    with test_pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE users SET role = %s WHERE id = %s",
                ("admin", admin_id)
            )
        conn.commit()

    # Login owner
    owner_login = client.post(
        "/login",
        data={
            "username": owner_username,
            "password": password
        }
    )
    owner_token = owner_login.json()["access_token"]

    # Owner creates a client
    created = client.post(
        "/clients",
        json={
            "name": f"Admin Test Client {unique_id}",
            "email": f"admin_test_{unique_id}@example.com"
        },
        headers={"Authorization": f"Bearer {owner_token}"}
    )

    assert created.status_code == 201
    client_id = created.json()["id"]

    # Login admin
    admin_login = client.post(
        "/login",
        data={
            "username": admin_username,
            "password": password
        }
    )
    admin_token = admin_login.json()["access_token"]

    # Admin accesses another user's client
    response = client.get(
        f"/clients/{client_id}",
        headers={"Authorization": f"Bearer {admin_token}"}
    )

    assert response.status_code == 200
    assert response.json()["id"] == client_id


def test_admin_can_update_another_users_client(client, test_pool):
    from uuid import uuid4

    unique_id = uuid4().hex[:8]
    password = "TestPassword123!"

    owner_username = f"owner_{unique_id}"
    admin_username = f"admin_{unique_id}"

    # Register both users
    for username in [owner_username, admin_username]:
        response = client.post(
            "/register",
            json={
                "username": username,
                "email": f"{username}@example.com",
                "password": password
            }
        )
        assert response.status_code == 201

    # Get admin ID
    with test_pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id FROM users WHERE username = %s",
                (admin_username,)
            )
            admin_id = cur.fetchone()[0]

            cur.execute(
                "UPDATE users SET role = 'admin' WHERE id = %s",
                (admin_id,)
            )
        conn.commit()

    # Login owner and admin
    def get_token(username):
        response = client.post(
            "/login",
            data={"username": username, "password": password}
        )
        assert response.status_code == 200
        return response.json()["access_token"]

    owner_token = get_token(owner_username)
    admin_token = get_token(admin_username)

    # Owner creates client
    created = client.post(
        "/clients",
        json={
            "name": f"Original {unique_id}",
            "email": f"update_{unique_id}@example.com"
        },
        headers={"Authorization": f"Bearer {owner_token}"}
    )
    assert created.status_code == 201

    client_id = created.json()["id"]

    # Admin updates owner's client
    response = client.put(
        f"/clients/{client_id}",
        json={"name": f"Updated by Admin {unique_id}"},
        headers={"Authorization": f"Bearer {admin_token}"}
    )

    assert response.status_code == 200
    assert response.json()["name"] == f"Updated by Admin {unique_id}"

def test_admin_can_delete_another_users_client(client, test_pool):
    from uuid import uuid4

    unique_id = uuid4().hex[:8]
    password = "TestPassword123!"

    owner_username = f"owner_{unique_id}"
    admin_username = f"admin_{unique_id}"

    # Register both users
    for username in [owner_username, admin_username]:
        response = client.post(
            "/register",
            json={
                "username": username,
                "email": f"{username}@example.com",
                "password": password
            }
        )
        assert response.status_code == 201

    # Promote admin account in test database
    with test_pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id FROM users WHERE username = %s",
                (admin_username,)
            )
            admin_id = cur.fetchone()[0]

            cur.execute(
                "UPDATE users SET role = 'admin' WHERE id = %s",
                (admin_id,)
            )
        conn.commit()

    def get_token(username):
        response = client.post(
            "/login",
            data={"username": username, "password": password}
        )
        assert response.status_code == 200
        return response.json()["access_token"]

    owner_token = get_token(owner_username)
    admin_token = get_token(admin_username)

    # Owner creates client
    created = client.post(
        "/clients",
        json={
            "name": f"Delete Test {unique_id}",
            "email": f"delete_{unique_id}@example.com"
        },
        headers={"Authorization": f"Bearer {owner_token}"}
    )
    assert created.status_code == 201

    client_id = created.json()["id"]

    # Admin deletes owner's client
    response = client.delete(
        f"/clients/{client_id}",
        headers={"Authorization": f"Bearer {admin_token}"}
    )

    assert response.status_code == 204

    # Confirm client no longer exists
    verify = client.get(
        f"/clients/{client_id}",
        headers={"Authorization": f"Bearer {owner_token}"}
    )

    assert verify.status_code == 404