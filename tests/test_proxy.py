"""Реальные вызовы Proxy: живые запросы в webshare, load_list ещё и пишет в базу."""

from os import getenv

import pytest
import pytest_asyncio
from dotenv import load_dotenv
from tortoise import Tortoise

from x_auth.models import Proxy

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
        assert prx, f"{r.proxy_address}:{r.port} (id={r.id}) не доехал до базы"
        assert (prx.host, prx.port) == (r.proxy_address, r.port)
        await prx.fetch_related("proxy_user")
        pu = prx.proxy_user
        assert (pu.username, pu.password) == (r.username, r.password)
        assert prx.valid is r.valid
        country = await prx.country
        assert country.short == r.country_code
        print(f"  {prx.id} {country.short} {prx.str()} valid={prx.valid} upd={prx.updated_at:%F %T}")


async def test_load_list_idempotent(db):
    """Повторный прогон не должен плодить дубли: апсерт идёт по pk и по (host, port)."""
    await Proxy.load_list(WST)
    was = await Proxy.all().count()

    await Proxy.load_list(WST)

    assert await Proxy.all().count() == was


async def test_traffic_left():
    """В базу не ходит, поэтому без фикстуры db."""
    assert await Proxy.traffic_left(WST) > float("-inf")
