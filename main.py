from fastapi import FastAPI, Depends, HTTPException, status, Request
from fastapi.responses import JSONResponse
from typing import Annotated
import psycopg
from psycopg.rows import dict_row
import logging

from database import  get_conn, lifespan
from models import UserCreate, UserResponse, ClientCreate, ClientResponse, Token, ClientUpdate, NoteCreate, NoteResponse
from auth import get_current_user, create_access_token, password_hash
from fastapi.security import OAuth2PasswordRequestForm

logging.basicConfig(level=logging.INFO)

logger = logging.getLogger(__name__)

app = FastAPI(
    title="Client Management API",
    description="""
A secure backend API built using Python, FastAPI and PostgreSQL.

Features:
 - JWT Authentication
- Role-Based Access Control
- Client Management
- Notes Management
- Search, Filtering and Pagination
""",
    version="1.0.0",
    lifespan=lifespan
)

@app.exception_handler(Exception)
async def global_exception_handler(
    request: Request,
    exc: Exception
):
    logger.error(
        "Unhandled exception: %s %s - %s",
        request.method,
        request.url.path,
        exc,
        exc_info=(type(exc), exc, exc.__traceback__)
    )

    return JSONResponse(
        status_code=500,
        content={
            "detail": "Internal server error. Please try again later."
        }
    )

#User registration endpoint
@app.post("/register",tags=["Authentication"] ,response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def register(user_in: UserCreate, conn: Annotated[psycopg.Connection, Depends(get_conn)]):
    hashed = password_hash.hash(user_in.password)

    with conn.cursor(row_factory=dict_row) as cur:
        try:
            cur.execute(
                """
                INSERT INTO users (username, email, hashed_password, role)
                VALUES(%s, %s, %s, %s)
                RETURNING id, username, email
                """,
                (user_in.username, user_in.email, hashed, "user")
            )

            new_user = cur.fetchone()

        except psycopg.errors.UniqueViolation:
            conn.rollback()

            raise HTTPException(status_code=409, detail="username or email already exist")

    conn.commit()
    return new_user

#Login endpoint
@app.post("/login",tags=["Authentication"], response_model=Token)
def login(
    form_data: Annotated[OAuth2PasswordRequestForm, Depends()],
    conn: Annotated[psycopg.Connection, Depends(get_conn)],
):

    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(
            "SELECT id, username, hashed_password FROM users WHERE username = %s",
            (form_data.username,)
        )
        user = cur.fetchone()

    if not user or not password_hash.verify(form_data.password, user["hashed_password"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    access_token = create_access_token(
        data={"sub": str(user["id"])},
        expires_minutes=30,
    )

    return {"access_token": access_token, "token_type": "bearer"}

# Client creation endpoint
@app.post("/clients",tags=["Clients"], response_model=ClientResponse, status_code=status.HTTP_201_CREATED)
def create_client(
    client_in: ClientCreate,
    current_user: Annotated[dict, Depends(get_current_user)],
    conn: Annotated[psycopg.Connection, Depends(get_conn)],
):
    try:

        with conn.cursor(row_factory=dict_row) as cur:
            cur.execute(
                """
                INSERT INTO clients (name, email, phone, company, status, assigned_to)
                VALUES (%s, %s, %s, %s, %s, %s)
                RETURNING id, name, email, phone, company, status, created_at, assigned_to
                """,
                (
                    client_in.name,
                    client_in.email,
                    client_in.phone,
                    client_in.company,
                    client_in.status,
                    current_user["id"]
                )
            )
            new_client = cur.fetchone()
        conn.commit()
        return new_client
    
    except psycopg.errors.UniqueViolation:
        conn.rollback()
        raise HTTPException(status_code=409, detail="A client with this email already exists")
    except psycopg.Error as e:
        conn.rollback()
        logger.error(f"Database error creating client: {e}")
        raise HTTPException(status_code=500, detail="Database operation failed")

@app.get("/clients/{client_id}", tags=["Clients"], response_model=ClientResponse)
def get_client(
    client_id: int,
    current_user: Annotated[dict, Depends(get_current_user)],
    conn: Annotated[psycopg.Connection, Depends(get_conn)],
):
    with conn.cursor(row_factory=dict_row) as cur:
        if current_user["role"] == "admin":
            # Admin can see any client by ID
            cur.execute(
                """
                SELECT id, name, email, phone, company, status, created_at, assigned_to 
                FROM clients 
                WHERE id = %s
                """,
                (client_id,)
            )
        else:
            # Regular users can only see their own clients
            cur.execute(
                """
                SELECT id, name, email, phone, company, status, created_at, assigned_to 
                FROM clients 
                WHERE id = %s AND assigned_to = %s
                """,
                (client_id, current_user["id"])
            )
        
        client = cur.fetchone()

    if not client:
        raise HTTPException(status_code=404, detail="Client not found")

    return client

@app.get("/clients", tags=["Clients"], response_model=list[ClientResponse])
def get_all_clients(
    current_user: Annotated[dict, Depends(get_current_user)],
    conn: Annotated[psycopg.Connection, Depends(get_conn)],
    search: str | None = None,
    status_filter: str | None = None,
    skip: int = 0,  #Default to 0 
    limit: int = 10  #Default to 10 items per page
):

    with conn.cursor(row_factory=dict_row) as cur:

        base_query = "SELECT id, name, email, phone, company, status, created_at, assigned_to FROM clients"
        params = []
        conditions = []


        #1. Authorization condition
        if current_user["role"] != "admin":
            conditions.append("assigned_to = %s")
            params.append(current_user["id"])

        #2. Search condition
        if search:
            conditions.append("name ILIKE %s")
            params.append(f"%{search}%")

        #3. Status filter
        if status_filter:
            conditions.append("status = %s")
            params.append(status_filter)

        #4. Build WHERE Clause
        if conditions:
            base_query += " WHERE " + " AND ".join(conditions)

        base_query += " ORDER BY created_at DESC LIMIT %s OFFSET %s"
        params.extend([limit, skip])
        
        cur.execute(base_query, tuple(params))

        clients = cur.fetchall()

    return clients


@app.put("/clients/{client_id}", tags=["Clients"], response_model=ClientResponse)
def update_client(
    client_id: int,
    client_in: ClientUpdate,
    current_user: Annotated[dict, Depends(get_current_user)],
    conn: Annotated[psycopg.Connection, Depends(get_conn)],
):

    with conn.cursor(row_factory=dict_row) as cur:
        if current_user["role"] == "admin":
            cur.execute(
                     """
                    UPDATE clients
                    SET
                        name = COALESCE(%s,name),
                        email = COALESCE(%s, email),
                        phone = COALESCE(%s, phone),
                        company = COALESCE(%s, company),
                        status = COALESCE(%s, status)
                    WHERE id = %s
                    RETURNING id, name, email, phone, company, status, created_at, assigned_to
                    """,
                    (
                        client_in.name,
                        client_in.email,
                        client_in.phone,
                        client_in.company,
                        client_in.status,
                        client_id,        
                    )
            )

        else:

            cur.execute(
                """
                UPDATE clients
                SET
                    name = COALESCE(%s,name),
                    email = COALESCE(%s, email),
                    phone = COALESCE(%s, phone),
                    company = COALESCE(%s, company),
                    status = COALESCE(%s, status)
                    WHERE id = %s AND assigned_to = %s
                    RETURNING id, name, email, phone, company, status, created_at, assigned_to
                """,
                (
                    client_in.name,
                    client_in.email,
                    client_in.phone,
                    client_in.company,
                    client_in.status,
                    client_id,
                    current_user["id"]  # 🔒 SECURITY: Ensures they own it
                )
            )
    
        updated_client = cur.fetchone()

    if not updated_client:
        raise HTTPException(status_code=404, detail="Client not found or you dont have permission")

    conn.commit()
    return updated_client

@app.delete("/clients/{client_id}", tags=["Clients"], status_code=status.HTTP_204_NO_CONTENT)
def delete_client(
    client_id: int,
    current_user: Annotated[dict, Depends(get_current_user)],
    conn: Annotated[psycopg.Connection, Depends(get_conn)],
):

    if client_id <= 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid client ID"
        )

    try:
        with conn.cursor() as cur:

            if current_user["role"] == "admin":
                cur.execute(
                    """
                    DELETE FROM clients
                    WHERE id = %s
                    """,
                    (client_id,)
                )

            elif current_user["role"] == "user":
                cur.execute(
                    """
                    DELETE FROM clients 
                    WHERE id = %s AND assigned_to = %s
                    """,
                    (client_id, current_user["id"])
                )

            else:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Insufficient permission"
                )
            

    
    
            # Check if any row was actually deleted
            if cur.rowcount == 0:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND, 
                    detail="Client not found or you don't have permission to delete it"
                )
            
        conn.commit()

    except HTTPException:
        conn.rollback()
        raise

    except psycopg.Error:
        conn.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Database operation failed"
        )

    return None



@app.post("/clients/{client_id}/notes", tags=["Notes"], response_model=NoteResponse, status_code=status.HTTP_201_CREATED)
def create_note(
    client_id: int,
    note_in: NoteCreate,
    current_user: Annotated[dict, Depends(get_current_user)],
    conn: Annotated[psycopg.Connection, Depends(get_conn)],
):

    with conn.cursor(row_factory=dict_row) as cur:
        if current_user["role"] == "admin":
            cur.execute(
                "SELECT id FROM clients WHERE id = %s", (client_id,))

        else:
            cur.execute(
                "SELECT id FROM clients WHERE id = %s AND assigned_to = %s", (client_id, current_user["id"]))
            
        client = cur.fetchone()

        if not client:
            raise HTTPException(status_code=404, detail="Client not found")

        cur.execute(
            """INSERT INTO client_notes (client_id, user_id, note)
            VALUES(%s, %s, %s)
            RETURNING id, client_id, user_id, note, created_at
            """,
            (client_id, current_user["id"], note_in.note)
        )
        new_note = cur.fetchone()

    conn.commit()
    return new_note


@app.get("/clients/{client_id}/notes", tags=["Notes"], response_model=list[NoteResponse])
def get_client_notes(
    client_id: int,
    current_user: Annotated[dict, Depends(get_current_user)],
    conn: Annotated[psycopg.Connection, Depends(get_conn)],
):
    with conn.cursor(row_factory=dict_row) as cur:
        if current_user["role"] == "admin":
            # Admin can see notes for any client
            cur.execute(
                """
                SELECT id, client_id, user_id, note, created_at 
                FROM client_notes 
                WHERE client_id = %s
                ORDER BY created_at DESC
                """,
                (client_id,)
            )
        else:
            # Regular users can only see notes for their own clients
            # We JOIN with the clients table to verify ownership
            cur.execute(
                """
                SELECT cn.id, cn.client_id, cn.user_id, cn.note, cn.created_at 
                FROM client_notes cn
                JOIN clients c ON cn.client_id = c.id
                WHERE cn.client_id = %s AND c.assigned_to = %s
                ORDER BY cn.created_at DESC
                """,
                (client_id, current_user["id"])
            )
        
        notes = cur.fetchall()

    return notes

@app.put("/clients/{client_id}/notes/{note_id}", tags=["Notes"], response_model=NoteResponse)
def update_note(
    client_id: int,
    note_id: int,
    note_in: NoteCreate,
    current_user: Annotated[dict, Depends(get_current_user)],
    conn: Annotated[psycopg.Connection, Depends(get_conn)],
):


    with conn.cursor(row_factory=dict_row) as cur:
        if current_user["role"] == "admin":
            cur.execute(
                """
                UPDATE client_notes
                SET note = %s
                WHERE id = %s AND client_id = %s
                RETURNING id, client_id, user_id, note, created_at
                """,
                (note_in.note, note_id, client_id)
            )

        else:
            cur.execute(
                """UPDATE client_notes
                SET note = %s
                WHERE id = %s AND client_id = %s AND user_id = %s
                RETURNING id, client_id, user_id, note, created_at
                """,
                (note_in.note, note_id, client_id, current_user["id"])
            )

        updated_note = cur.fetchone()

    if not updated_note:
        raise HTTPException(status_code=404, detail="Note not found or u dont have permission")

    conn.commit()
    return updated_note


@app.delete("/clients/{client_id}/notes/{note_id}", tags=["Notes"], status_code=status.HTTP_204_NO_CONTENT)
def delete_note(
    client_id: int,
    note_id: int,
    current_user: Annotated[dict, Depends(get_current_user)],
    conn: Annotated[psycopg.Connection, Depends(get_conn)],
):
    with conn.cursor() as cur:
        if current_user["role"] == "admin":
            cur.execute(
                "DELETE FROM client_notes WHERE id = %s AND client_id = %s",
                (note_id, client_id)
            )
        else:
            cur.execute(
                "DELETE FROM client_notes WHERE id = %s AND client_id = %s AND user_id = %s",
                (note_id, client_id, current_user["id"])
            )
        
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Note not found or you don't have permission")

    conn.commit()





