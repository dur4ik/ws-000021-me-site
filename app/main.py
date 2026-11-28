"""Сайт «me.» + «Спроси эксперта» + личный кабинет /admin.

Запуск: uvicorn app.main:app --host 0.0.0.0 --port $PORT
"""
import json
import os
import threading
import time
import urllib.parse
import urllib.request
from collections import defaultdict, deque
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from . import auth, db

BASE = Path(__file__).resolve().parent.parent
STATIC = BASE / "static"
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "1") == "1"
TG_TOKEN = os.getenv("TG_BOT_TOKEN", "")
TG_CHAT_ID = os.getenv("TG_CHAT_ID", "")
SITE_URL = os.getenv("SITE_URL", "")

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
db.init()
auth.reset_if_requested()


# ---------- защита от спама: простой лимит по IP в памяти ----------
_hits: dict[str, deque] = defaultdict(deque)
_hits_lock = threading.Lock()


def client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for", "")
    return fwd.split(",")[0].strip() if fwd else (request.client.host if request.client else "?")


def rate_limit(key: str, limit: int, window: int) -> None:
    now = time.time()
    with _hits_lock:
        q = _hits[key]
        while q and q[0] < now - window:
            q.popleft()
        if len(q) >= limit:
            raise HTTPException(429, "Слишком много запросов, попробуйте позже")
        q.append(now)


# ---------- уведомление в Telegram (необязательно) ----------
def notify_telegram(q: dict) -> None:
    if not (TG_TOKEN and TG_CHAT_ID):
        return

    def send():
        who = q["name"] or "Аноним"
        text = f"💌 Новый вопрос на сайте\n\nОт: {who}\n\n{q['text']}"
        if SITE_URL:
            text += f"\n\nОтветить: {SITE_URL.rstrip('/')}/admin"
        data = urllib.parse.urlencode({"chat_id": TG_CHAT_ID, "text": text}).encode()
        try:
            urllib.request.urlopen(
                f"https://api.telegram.org/bot{TG_TOKEN}/sendMessage", data=data, timeout=10
            )
        except Exception as e:  # уведомление не должно ломать сайт
            print("telegram notify failed:", e)

    threading.Thread(target=send, daemon=True).start()


# ---------- страницы ----------
@app.get("/", include_in_schema=False)
def index():
    return FileResponse(STATIC / "index.html")


@app.get("/admin", include_in_schema=False)
def admin_page():
    return FileResponse(STATIC / "admin.html", headers={"X-Robots-Tag": "noindex"})


# ---------- публичное API ----------
class QuestionIn(BaseModel):
    name: str = Field("", max_length=60)
    text: str = Field(..., min_length=3, max_length=1000)
    website: str = ""  # honeypot: люди это поле не видят


@app.get("/api/questions")
def public_questions():
    return db.list_published()


@app.post("/api/questions", status_code=201)
def ask(q: QuestionIn, request: Request):
    if q.website:  # бот заполнил скрытое поле — делаем вид, что всё ок
        return {"ok": True}
    rate_limit("ask:" + client_ip(request), limit=5, window=600)
    text = q.text.strip()
    if len(text) < 3:
        raise HTTPException(422, "Вопрос слишком короткий")
    saved = db.add_question(q.name.strip(), text)
    notify_telegram(saved)
    return {"ok": True}


# ---------- кабинет ----------
def session(request: Request) -> dict:
    s = auth.read_token(request.cookies.get(auth.COOKIE_NAME))
    if not s:
        raise HTTPException(401, "Нужно войти")
    return s


def require_admin(s: dict = Depends(session)) -> dict:
    if s["temp"]:
        raise HTTPException(403, "Сначала установите свой пароль")
    return s


def _set_cookie(response: Response, temp: bool) -> None:
    response.set_cookie(
        auth.COOKIE_NAME,
        auth.make_token(temp),
        max_age=auth.SESSION_TTL,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="strict",
    )


class LoginIn(BaseModel):
    password: str = Field(..., max_length=200)


@app.post("/api/admin/login")
def login(body: LoginIn, request: Request, response: Response):
    rate_limit("login:" + client_ip(request), limit=10, window=900)
    kind = auth.check_login(body.password)
    if not kind:
        raise HTTPException(401, "Неверный пароль")
    _set_cookie(response, temp=(kind == "temp"))
    return {"ok": True, "must_change": kind == "temp"}


@app.post("/api/admin/logout")
def logout(response: Response):
    response.delete_cookie(auth.COOKIE_NAME)
    return {"ok": True}


@app.get("/api/admin/me")
def me(s: dict = Depends(session)):
    if s["temp"]:
        return {"ok": True, "must_change": True}
    return {"ok": True, "must_change": False, "counts": db.counts()}


class PasswordIn(BaseModel):
    current: str = Field("", max_length=200)
    new: str = Field(..., max_length=200)
    repeat: str = Field(..., max_length=200)


@app.post("/api/admin/password")
def change_password(body: PasswordIn, request: Request, response: Response, s: dict = Depends(session)):
    rate_limit("pw:" + client_ip(request), limit=10, window=900)
    if not s["temp"] and not auth.check_current(body.current):
        raise HTTPException(400, "Текущий пароль указан неверно")
    err = auth.validate_new(body.new, body.repeat)
    if err:
        raise HTTPException(422, err)
    auth.set_password(body.new)          # временный пароль и старые сессии больше не работают
    _set_cookie(response, temp=False)    # текущее устройство остаётся в кабинете
    return {"ok": True}


@app.get("/api/admin/questions", dependencies=[Depends(require_admin)])
def admin_list(status: str = "new"):
    if status not in db.STATUSES:
        raise HTTPException(400, "Неизвестный статус")
    return {"items": db.list_by_status(status), "counts": db.counts()}


class AnswerIn(BaseModel):
    answer: str = Field(..., max_length=4000)
    publish: bool = True


@app.post("/api/admin/questions/{qid}/answer", dependencies=[Depends(require_admin)])
def answer(qid: int, body: AnswerIn):
    if not db.get(qid):
        raise HTTPException(404, "Вопрос не найден")
    text = body.answer.strip()
    if body.publish and not text:
        raise HTTPException(422, "Нельзя опубликовать пустой ответ")
    return db.save_answer(qid, text, body.publish)


class StatusIn(BaseModel):
    status: str


@app.post("/api/admin/questions/{qid}/status", dependencies=[Depends(require_admin)])
def change_status(qid: int, body: StatusIn):
    q = db.get(qid)
    if not q:
        raise HTTPException(404, "Вопрос не найден")
    if body.status not in db.STATUSES:
        raise HTTPException(400, "Неизвестный статус")
    if body.status == "published" and not q["answer"].strip():
        raise HTTPException(422, "Сначала напишите ответ")
    return db.set_status(qid, body.status)


@app.delete("/api/admin/questions/{qid}", dependencies=[Depends(require_admin)])
def remove(qid: int):
    if not db.delete(qid):
        raise HTTPException(404, "Вопрос не найден")
    return {"ok": True}


@app.get("/health", include_in_schema=False)
def health():
    return {"ok": True}
