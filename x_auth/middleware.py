import logging
from datetime import datetime, timedelta, timezone
from typing import Sequence, Any

from jwt import ExpiredSignatureError
from litestar.datastructures import MutableScopeHeaders, Headers
from litestar.exceptions import NotAuthorizedException

# from litestar.exceptions import NotAuthorizedException
from litestar.types import Scope, Receive, Send, Message
from litestar.security.jwt import JWTCookieAuthenticationMiddleware, Token
from litestar.security.jwt.token import JWTDecodeOptions
from msgspec import convert

from x_auth.exceptions import ExpiredSignature

# кука живёт на столько дольше токена: просроченный токен ещё доходит до сервера и продлевается здесь сам,
# а не теряется вместе с кукой. Это и есть срок «запомненного» входа: веб-вход через бота (app.xync.net)
# держится только на куке — короткий запас выкидывал юзера на логин после каждого простоя
COOKIE_GRACE = timedelta(days=30)


class Tok(Token):
    @classmethod
    def decode_payload(
        cls,
        encoded_token: str,
        secret: str,
        algorithms: list[str],
        issuer: list[str] | None = None,
        audience: str | Sequence[str] | None = None,
        options: JWTDecodeOptions | None = None,
    ) -> Any:
        try:
            return super().decode_payload(encoded_token, secret, algorithms, issuer, audience, options)
        except ExpiredSignatureError as e:
            logging.warning("JWToken expired")
            options["verify_exp"] = False
            payload = super().decode_payload(encoded_token, secret, algorithms, issuer, audience, options)
            raise ExpiredSignature(payload) from e  # подпись проверена, просрочен только exp


class JWTAuthMiddleware(JWTCookieAuthenticationMiddleware):
    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await super().__call__(scope, receive, send)
        except ExpiredSignature as e:
            (payload,) = e.args
            # продлеваем всем, кроме бана (permissions → 401 banned), extras — свежие из БД; что делать с blocked (бот не пишет в ЛС), решает приложение
            blocked, role = await scope["app"].state.get("user_model").permissions(int(payload["sub"]))
            now = int(datetime.now(timezone.utc).timestamp())
            ttl = payload["exp"] - payload["iat"]
            payload.update(exp=now + ttl, iat=now)
            payload["extras"].update(role=role.value, blocked=blocked)
            uet = convert(payload, Tok, strict=False).encode(self.token_secret, self.algorithm)
            max_age = ttl + int(COOKIE_GRACE.total_seconds())

            async def send_wrapper(msg: Message) -> None:
                if msg["type"] == "http.response.start":
                    headers = MutableScopeHeaders.from_message(msg)
                    headers["Set-Cookie"] = (
                        f"token=Bearer {uet}; Max-Age={max_age}; Domain=.xync.net; Path=/; SameSite=none; Secure"
                    )
                await send(msg)

            # todo: refact dirty header update
            # noinspection PyUnresolvedReferences
            scope["state"]["_ls_connection_state"].headers = Headers({"authorization": "Bearer " + uet})
            await super().__call__(scope, receive, send_wrapper)
        except NotAuthorizedException as e:
            if e.detail == "No JWT token found in request header or cookies" and e.status_code == 401:
                # клиент не прислал токен (кука удалена браузером по max_age) — штатный кейс,
                # не ERROR: ERROR-записи уходят админ-алертом в TG
                logging.warning(e)
            raise e
        except Exception as e:
            logging.error(scope)
            raise e
