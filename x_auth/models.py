from datetime import datetime

from aiogram.utils.web_app import WebAppUser
from litestar.exceptions import NotAuthorizedException, NotFoundException
from pyrogram.enums.client_platform import ClientPlatform
from pyrogram.types import User as PyroUser
from aiogram.types import User as AioUser
from tortoise.fields import (
    BigIntField,
    BooleanField,
    CharField,
    IntEnumField,
    ForeignKeyRelation,
    ForeignKeyField,
    IntField,
    BinaryField,
    OneToOneRelation,
    OneToOneNullableRelation,
    OneToOneField,
    BackwardOneToOneRelation,
    BackwardFKRelation,
    ForeignKeyNullableRelation,
    JSONField,
    CASCADE,
    Now,
)
from tortoise.exceptions import IntegrityError
from tortoise.fields.data import CharEnumFieldInstance
from webshare import AsyncWebshare
from webshare.types import Proxy as WsProxy

from x_model.field import DatetimeSecField, UInt8Field, UInt1Field, UInt2Field, UInt4Field
from x_model.models import Model, TsTrait
from tortoise import Model as TortModel

from x_auth.enums import Lang, Role, PeerType


class Username(TortModel):
    id: int = BigIntField(True, description="tg_id")
    username: str = CharField(127, null=True, unique=True)
    phone = UInt8Field(null=True)

    user: BackwardOneToOneRelation["User"]
    peers: BackwardFKRelation["Peer"]
    session: BackwardOneToOneRelation["Session"]

    def nick_or_id(self):
        return "@" + self.username if self.username else f"id: {self.id}"


class User(Model):
    username: OneToOneRelation[Username] = OneToOneField("models.Username", "user", on_update=CASCADE)
    username_id: int
    first_name: str | None = CharField(63)
    pic: str | None = CharField(127, null=True)
    last_name: str | None = CharField(31, null=True)
    blocked: bool = BooleanField(null=True)
    lang: Lang | None = IntEnumField(Lang, db_default=Lang.ru, null=True)
    role: Role = IntEnumField(Role, db_default=Role.READER)

    app: BackwardOneToOneRelation["App"]

    @classmethod
    async def tg2in(cls, u: PyroUser | AioUser | WebAppUser, blocked: bool = None) -> dict:
        un, _ = await cls._meta.fields_map["username"].related_model.update_or_create({"username": u.username}, id=u.id)
        pic = hasattr(u, "photo_url") and u.photo_url and u.photo_url.replace("https://t.me/i/userpic/320/", "")[:-4]
        pic = (
            pic
            or isinstance(u, AioUser)
            and (photos := (await u.bot.get_user_profile_photos(u.id)).photos)
            and photos[0][-1].file_id
            or None
        )
        user_dict = {
            "first_name": u.first_name,
            "last_name": u.last_name,
            "lang": Lang.ru if u.language_code == "ru" else Lang.en,
            "pic": pic,
        }
        if blocked is not None:
            user_dict["blocked"] = blocked
        return user_dict

    def banned(self) -> bool:
        """Бан: не выдаём токен ни на логине, ни при продлении. Решает приложение — переопределив метод."""
        return False

    @classmethod
    async def permissions(cls, self_id: str) -> tuple[bool, Role]:
        if not (user := await cls.get_or_none(id=self_id)):
            raise NotFoundException(f"Wrong Token: no User#{self_id}")
        if user.banned():
            raise NotAuthorizedException("banned")
        return user.blocked, user.role

    @classmethod
    async def tg_upsert(cls, u: PyroUser | AioUser | WebAppUser, blocked: bool = None) -> tuple["User", bool]:
        user_in: dict = await cls.tg2in(u, blocked)
        return await cls.update_or_create(user_in, username_id=u.id)


class Country(Model):
    id = UInt1Field(True)
    code: int | None = UInt2Field(null=True)
    short: str | None = CharField(3, null=True)
    name: str | None = CharField(63, unique=True, null=True)

    proxies: BackwardFKRelation["Proxy"]

    @classmethod
    async def get_or_create_by_shortcode(cls, code: str, tries: int = 5) -> "Country":
        """Страна по ISO-коду с сайта; незнакомую заводим, как и город: справочник ведёт сайт.

        Сайт кладёт в карточку код и молчит о названии, поэтому имя ставим тем же кодом. Id
        считаем сами: у country он uint1 и без sequence.

        Оттого и цикл, а не одна попытка: номер мы берём чтением, и пока считали, соседняя ветка
        успевает занять и его, и сам код — карточки пачки заводят страны разом. Конфликт значит
        «кто-то уже завёл», и после него всё начинается сначала: либо найдётся чужая строка, либо
        возьмётся следующий свободный номер.
        """
        while True:
            if row := await cls.get_or_none(short=code):
                return row
            last = await cls.all().order_by("-id").first()
            try:
                return await cls.create(id=(last.id if last else 0) + 1, short=code, name=code)
            except IntegrityError:
                if (tries := tries - 1) <= 0:
                    raise


class ProxyUser(Model):
    """Логин прокси webshare: основного аккаунта (subuser — None) или его суб-юзера (subuser — id суб-юзера)."""

    id: int = IntField(True)
    username: str = CharField(63, unique=True)
    password: str = CharField(63)
    subuser: int | None = UInt4Field(null=True)

    proxies: BackwardFKRelation["Proxy"]

    class Meta:
        table = "proxy_user"


class Proxy(Model, TsTrait):
    id: int = CharField(63, primary_key=True)
    host: str = CharField(63)
    port: str = UInt2Field()
    proxy_user: ForeignKeyRelation[ProxyUser] = ForeignKeyField("models.ProxyUser", "proxies", on_update=CASCADE)
    proxy_user_id: int
    valid: bool = BooleanField(null=True)
    country: ForeignKeyRelation[Country] = ForeignKeyField(
        "models.Country", "proxies", on_update=CASCADE, null=True
    )  # todo rm nullable

    class Meta:
        unique_together = (("host", "port"),)

    @staticmethod
    async def get_list(wst: str) -> list[WsProxy]:
        async with AsyncWebshare(api_key=wst) as ws:
            return [p async for p in await ws.proxies.list(mode="direct", page_size=100)]

    @classmethod
    async def load_list(cls, wst: str):
        prxs = await cls.get_list(wst)
        ccl = cls._meta.fields_map["country"].related_model
        cmap = dict(await ccl.filter(short__in=[p.country_code for p in prxs]).values_list("short", "id"))
        pus: dict[str, int] = {}  # логин -> proxy_user.id
        for r in prxs:
            if r.username not in pus:
                pu, _ = await ProxyUser.update_or_create({"password": r.password}, username=r.username)
                pus[r.username] = pu.id
            df = {"valid": r.valid, "country_id": cmap[r.country_code], "proxy_user_id": pus[r.username]}
            host, port = r.proxy_address, r.port
            # у webshare независимо меняются и id, и пара (host, port) - ищем по обоим уникальным ключам
            if prx := await cls.get_or_none(host=host, port=port):
                await prx.update_from_dict({**df, "id": r.id}).save()
            elif prx := await cls.get_or_none(id=r.id):
                await prx.update_from_dict({**df, "host": host, "port": port}).save()
            else:
                await cls.create(**df, id=r.id, host=host, port=port)

    @staticmethod
    async def traffic_left(wst: str) -> float:
        """Остаток трафика аккаунта webshare в текущем месяце его подписки, байт (тариф без лимита — inf)."""
        async with AsyncWebshare(api_key=wst) as ws:
            sub = await ws.subscription.get()
            if not (gb := (await ws.plans.get(sub.plan)).bandwidth_limit):
                return float("inf")
            stats = await ws.stats.aggregate(timestamp__gte=sub.start_date, timestamp__lte=sub.end_date)
            return gb * 1e9 - (stats.bandwidth_total or 0)

    def str(self):
        """URL прокси; требует подгруженного proxy_user (prefetch_related / fetch_related)."""
        pu = self.proxy_user
        # noinspection HttpUrlsUsage
        return f"http://{pu.username}:{pu.password}@{self.host}:{self.port}"


class Dc(TortModel):
    id: int = UInt1Field(True)
    ip = CharField(15, unique=True)
    pub = CharField(495, null=True)

    apps: BackwardFKRelation["App"]
    sessions: BackwardFKRelation["App"]


class Fcm(TortModel):
    id: int = UInt1Field(True)
    json: dict = JSONField(db_default={})

    apps: BackwardFKRelation["App"]


class App(Model):
    id: int = IntField(True)
    hsh = CharField(32, unique=True)
    dc: ForeignKeyRelation[Dc] = ForeignKeyField("models.Dc", "apps", on_update=CASCADE, db_default=2)
    dc_id: int
    title = CharField(127)
    short = CharField(76)
    ver = CharField(18, db_default="0.0.1")
    fcm: ForeignKeyNullableRelation[Fcm] = ForeignKeyField("models.Fcm", "apps", on_update=CASCADE, null=True)
    fcm_id: int
    platform: ClientPlatform = CharEnumFieldInstance(ClientPlatform)
    owner: OneToOneNullableRelation["User"] = OneToOneField("models.User", "app", on_update=CASCADE, null=True)

    sessions: BackwardFKRelation["Session"]


class Session(TortModel):
    id = BigIntField(True)
    api: ForeignKeyRelation[App] = ForeignKeyField("models.App", "sessions", on_update=CASCADE)
    api_id: int
    dc: ForeignKeyRelation[Dc] = ForeignKeyField("models.Dc", "sessions", on_update=CASCADE, db_default=2)
    dc_id: int
    # default дублирует db_default не зря: при явном pk tortoise вставляет строку целиком и шлёт по
    # таким колонкам NULL вместо того, что б их опустить и дать сработать дефолту базы
    test_mode = BooleanField(db_default=False, default=False)
    auth_key = BinaryField(null=True)
    date = IntField(db_default=0, default=0)  # todo: refact to datetime?
    user: OneToOneNullableRelation[Username] = OneToOneField("models.Username", "session", on_update=CASCADE, null=True)
    user_id: int
    is_bot = CharField(42, null=True)
    state: dict = JSONField(db_default={}, default=dict)
    proxy: ForeignKeyNullableRelation[Proxy] = ForeignKeyField("models.Proxy", "sessions", on_update=CASCADE, null=True)

    peers: BackwardFKRelation["Peer"]
    update_states: BackwardFKRelation["UpdateState"]

    class Meta:
        unique_together = (("user_id", "api_id"),)


class Peer(TortModel):
    id: int = BigIntField(True, description="access_hash")
    username: ForeignKeyRelation[Username] = ForeignKeyField("models.Username", "peers", on_update=CASCADE)
    username_id: int
    session: ForeignKeyRelation[Session] = ForeignKeyField("models.Session", "peers", on_update=CASCADE)
    session_id: int
    type: PeerType = IntEnumField(PeerType)
    phone_number = UInt8Field(null=True)  # duplicated to Username.phone
    last_update_on: datetime | None = DatetimeSecField(auto_now=True, db_default=Now())

    class Meta:
        unique_together = (("username_id", "session_id"),)


class UpdateState(TortModel):
    id: int = IntField(True)
    session: ForeignKeyRelation[Session] = ForeignKeyField("models.Session", "update_states", on_update=CASCADE)
    session_id: int
    chat_id = BigIntField(db_default=0, description="pyrogram get_channel_id(-100..), 0 = common state")
    pts = UInt4Field()
    qts = UInt4Field(null=True)  # pyrogram шлёт None на update-пути, значение приходит только из recover_gaps
    date = UInt4Field()
    seq = UInt4Field(null=True)  # None на UpdateShort(Chat)Message

    class Meta:
        unique_together = (("session_id", "chat_id"),)


class Version(TortModel):
    number = UInt2Field(True)
