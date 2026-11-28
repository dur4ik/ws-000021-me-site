"""Вход в кабинет.

- Первый вход: временный пароль из переменной ADMIN_PASSWORD (Railway).
  Такая сессия может только сменить пароль.
- После смены пароль хранится в SQLite как хеш PBKDF2. ADMIN_PASSWORD
  перестаёт работать, все старые сессии сбрасываются.
- Сброс, если клиентка забыла пароль: ADMIN_RESET_PASSWORD=1 + новый
  ADMIN_PASSWORD, деплой, потом удалить ADMIN_RESET_PASSWORD.
"""
import base64
import hashlib
import hmac
import os
import secrets
import time

from . import db

TEMP_PASSWORD = os.getenv("ADMIN_PASSWORD", "")
# Если SECRET_KEY не задан, сессии сбросятся при перезапуске — задайте его в переменных окружения.
SECRET_KEY = os.getenv("SECRET_KEY") or secrets.token_hex(32)
SESSION_TTL = int(os.getenv("SESSION_TTL_DAYS", "30")) * 86400
COOKIE_NAME = "me_admin"
MIN_LEN = 12
_ITER = 310_000


# ---------- хеширование ----------
def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, _ITER)
    return f"pbkdf2_sha256${_ITER}${salt.hex()}${h.hex()}"


def _verify_hash(pw: str, stored: str) -> bool:
    try:
        _, it, salt, h = stored.split("$")
        calc = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), int(it))
        return hmac.compare_digest(calc.hex(), h)
    except Exception:
        return False


# ---------- состояние пароля ----------
def _version() -> int:
    return int(db.get_setting("pw_version", "0"))


def has_own_password() -> bool:
    return bool(db.get_setting("pw_hash"))


def reset_if_requested() -> None:
    if os.getenv("ADMIN_RESET_PASSWORD") == "1" and has_own_password():
        db.delete_settings("pw_hash")
        db.set_settings(pw_version=str(_version() + 1))
        print("admin password reset: temporary ADMIN_PASSWORD is active again")


def check_login(pw: str) -> str | None:
    """'own' — свой пароль, 'temp' — временный, None — неверно."""
    stored = db.get_setting("pw_hash")
    if stored:
        return "own" if _verify_hash(pw, stored) else None
    if TEMP_PASSWORD and hmac.compare_digest(pw.encode(), TEMP_PASSWORD.encode()):
        return "temp"
    return None


def check_current(pw: str) -> bool:
    stored = db.get_setting("pw_hash")
    return bool(stored) and _verify_hash(pw, stored)


def validate_new(pw: str, repeat: str) -> str | None:
    if len(pw) < MIN_LEN:
        return f"Пароль должен быть не короче {MIN_LEN} символов"
    if len(pw) > 200:
        return "Слишком длинный пароль"
    if pw != repeat:
        return "Пароли не совпадают"
    if TEMP_PASSWORD and pw == TEMP_PASSWORD:
        return "Новый пароль должен отличаться от временного"
    return None


def set_password(pw: str) -> None:
    """Сохраняет новый пароль и сбрасывает все прежние сессии."""
    db.set_settings(pw_hash=hash_password(pw), pw_version=str(_version() + 1))


# ---------- сессия ----------
def _sign(payload: str) -> str:
    return hmac.new(SECRET_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()


def make_token(temp: bool) -> str:
    payload = f"{int(time.time()) + SESSION_TTL}.{_version()}.{int(temp)}"
    return base64.urlsafe_b64encode(f"{payload}.{_sign(payload)}".encode()).decode()


def read_token(token: str | None) -> dict | None:
    """{'temp': bool} для живой сессии, иначе None."""
    if not token:
        return None
    try:
        exp, ver, temp, sig = base64.urlsafe_b64decode(token.encode()).decode().split(".")
        if not hmac.compare_digest(sig, _sign(f"{exp}.{ver}.{temp}")):
            return None
        if int(exp) < time.time() or int(ver) != _version():
            return None
        if temp == "1" and has_own_password():  # временный пароль уже заменён
            return None
        return {"temp": temp == "1"}
    except Exception:
        return None
