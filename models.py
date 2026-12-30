from pydantic import BaseModel
from typing import Optional
from datetime import datetime

#user schemas
class UserCreate(BaseModel):
    username: str
    email: str
    password: str

class UserResponse(BaseModel):
    id: int
    username: str
    email: str

#client schemas
class ClientCreate(BaseModel):
    name: str
    email: Optional[str] = None
    phone: Optional[str] = None
    company: Optional[str] = None
    status: Optional[str] = "active"

class ClientResponse(BaseModel):
    id: int
    name: str
    email: Optional[str]
    phone: Optional[str]
    company: Optional[str]
    status: str
    created_at: datetime
    assigned_to: int

#Note schemas
class NoteCreate(BaseModel):
    note: str

class NoteResponse(BaseModel):
    id: int
    client_id: int
    user_id: int
    note: str
    created_at: datetime

#Token schema
class Token(BaseModel):
    access_token: str
    token_type: str


class ClientUpdate(BaseModel):
    name: Optional[str] = None
    email: Optional[str] = None
    phone: Optional[str] = None
    company: Optional[str] = None
    status: Optional[str] = None