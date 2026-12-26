from aiogram.utils.web_app import WebAppUser
from msgspec import Struct
from x_model.types import Xs

from x_auth.enums import Role


class AuthUser(Struct):
    id: int
    blocked: bool
    role: Role


class TgUser(Xs):
    id: int
    first_name: str
    auth_date: int
    hash: str
    username: str | None = None
    photo_url: str | None = None
    last_name: str | None = None


class XyncUser(WebAppUser):
    xid: int
    pub: bytes
    prv: bytes | None
