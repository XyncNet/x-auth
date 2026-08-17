"""Реальные вызовы Proxy: живые запросы в webshare, load_list ещё и пишет в базу."""

from datetime import datetime
from os import getenv

import pytest
import pytest_asyncio
from dotenv import load_dotenv
from tortoise import Tortoise

from x_auth.models import Proxy
from x_auth.types import Replacement

load_dotenv()

WST = getenv("WS_TOKEN")

pytestmark = pytest.mark.asyncio


@pytest_asyncio.fixture
async def db():
    await Tortoise.init(
        {
            "connections": {"default": getenv("PG_DSN")},
            "apps": {"models": {"models": ["x_auth.models"]}},
            "use_tz": True,
            "timezone": "UTC",
        }
    )
    yield
    await Tortoise.close_connections()


async def test_load_list(db):
    prxs = await Proxy.get_list(WST)
    assert prxs, "webshare вернул пустой список"
    was = await Proxy.all().count()

    await Proxy.load_list(WST)

    print(f"\nиз webshare {len(prxs)} шт., в базе было {was}, стало {await Proxy.all().count()}")
    for r in prxs:
        prx = await Proxy.get_or_none(id=r.id)
        assert prx, f"{r.host}:{r.port} (id={r.id}) не доехал до базы"
        assert (prx.host, prx.port) == (r.host, r.port)
        assert (prx.username, prx.password) == (r.username, r.password)
        assert prx.valid is r.valid
        # last_verification из webshare до базы не доезжает: TsTrait.updated_at это auto_now
        assert prx.updated_at != r.updated_at
        country = await prx.country
        assert country.short == r.country_code
        print(f"  {prx.id} {country.short} {prx.str()} valid={prx.valid} upd={prx.updated_at:%F %T}")


async def test_load_list_idempotent(db):
    """Повторный прогон не должен плодить дубли: апсерт идёт по pk и по (host, port)."""
    await Proxy.load_list(WST)
    was = await Proxy.all().count()

    await Proxy.load_list(WST)

    assert await Proxy.all().count() == was


async def test_get_replaced():
    """В базу не ходит, поэтому без фикстуры db."""
    reps = await Proxy.get_replaced(WST)

    assert isinstance(reps, list)
    if not reps:
        pytest.skip("у аккаунта нет замен (count=0) - разбор ответа проверить не на чем")

    print(f"\nзамен: {len(reps)}")
    for r in reps:
        print(f"  {r.created_at:%F %T} {r.reason}: {r.proxy}:{r.proxy_port} ({r.proxy_country_code})")
        print(f"    -> {r.replaced_with}:{r.replaced_with_port} ({r.replaced_with_country_code})")

    for r in reps:
        assert isinstance(r, Replacement)
        # reason в структуре Literal - на неизвестном значении convert упал бы ещё в get_replaced
        assert r.reason in ("auto_invalidated", "auto_out_of_rotation")
        assert r.proxy and r.proxy_port
        assert r.replaced_with and r.replaced_with_port
        assert len(r.proxy_country_code) == len(r.replaced_with_country_code) == 2
        assert isinstance(r.created_at, datetime)
