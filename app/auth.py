"""Вход по паролю: подписанный токен в httpOnly-cookie (stdlib, без лишних зависимостей)."""
import base64
import hashlib
import hmac
import os
import secrets
import time

ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")
# Если SECRET_KEY не задан, сессии сбросятся при перезапуске — задайте его в переменных окружения.
SECRET_KEY = os.getenv("SECRET_KEY") or secrets.token_hex(32)
SESSION_TTL = int(os.getenv("SESSION_TTL_DAYS", "30")) * 86400
COOKIE_NAME = "me_admin"


def check_password(pw: str) -> bool:
    if not ADMIN_PASSWORD:
        return False
    return hmac.compare_digest(pw.encode(), ADMIN_PASSWORD.encode())


def _sign(payload: str) -> str:
    return hmac.new(SECRET_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()


def make_token() -> str:
    exp = str(int(time.time()) + SESSION_TTL)
    raw = f"{exp}.{_sign(exp)}"
    return base64.urlsafe_b64encode(raw.encode()).decode()


def verify_token(token: str | None) -> bool:
    if not token:
        return False
    try:
        exp, sig = base64.urlsafe_b64decode(token.encode()).decode().split(".", 1)
        return hmac.compare_digest(sig, _sign(exp)) and int(exp) > time.time()
    except Exception:
        return False
