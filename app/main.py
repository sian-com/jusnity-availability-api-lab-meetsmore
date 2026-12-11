"""教材用の予約・空き状況ポータル（脆弱性のある構成：vulnerable-main）。

架空データだけを扱う学習用アプリ。実在するサービスの実装を再現したものではない。
"""
import os
import secrets

import psycopg
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE = "jusnity-availability-lab"
VARIANT = "vulnerable-main"

app = FastAPI(title="Lab Scheduling Portal (vulnerable-main)")


def db() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


def current_user(conn: psycopg.Connection, authorization: str | None):
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization[len("Bearer "):].strip()
    if not token:
        return None
    return conn.execute(
        "SELECT u.user_id, u.role FROM lab_sessions s JOIN lab_users u ON u.user_id = s.user_id WHERE s.token = %s",
        (token,),
    ).fetchone()


@app.get("/ready")
def ready():
    with db() as conn:
        n = conn.execute("SELECT count(*) AS n FROM schedule_events").fetchone()["n"]
    return {"service": SERVICE, "variant": VARIANT, "events_seeded": n}


@app.post("/api/login")
async def login(request: Request):
    try:
        body = await request.json()
    except Exception:
        return JSONResponse(status_code=400, content={"detail": "invalid_request"})
    email = body.get("email") if isinstance(body, dict) else None
    password = body.get("password") if isinstance(body, dict) else None
    if not isinstance(email, str) or not isinstance(password, str):
        return JSONResponse(status_code=400, content={"detail": "invalid_request"})

    with db() as conn:
        user = conn.execute(
            "SELECT user_id, role, password_hash FROM lab_users WHERE email = %s", (email.strip().lower(),)
        ).fetchone()
        # 問題：登録の有無で応答を変えている（他所で入手した ID の有効性を確かめられる）
        if user is None:
            return JSONResponse(status_code=401, content={"detail": "unknown_email"})
        ok = conn.execute(
            "SELECT crypt(%s, %s) = %s AS ok", (password, user["password_hash"], user["password_hash"])
        ).fetchone()["ok"]
        # 問題：失敗の回数を数えず、同じ送信元・同じアカウントへの試行をいくらでも受け付ける
        if not ok:
            return JSONResponse(status_code=401, content={"detail": "wrong_password"})
        token = secrets.token_urlsafe(24)
        conn.execute("INSERT INTO lab_sessions (token, user_id) VALUES (%s, %s)", (token, user["user_id"]))
    return {"token": token, "user_id": user["user_id"], "role": user["role"]}


@app.get("/api/pros")
def list_pros(authorization: str | None = Header(default=None)):
    with db() as conn:
        if current_user(conn, authorization) is None:
            return JSONResponse(status_code=401, content={"detail": "authentication_required"})
        rows = conn.execute("SELECT pro_id, business_name, category FROM pros ORDER BY pro_id").fetchall()
    return {"pros": rows}


@app.get("/api/pros/{pro_id}/availability")
def availability(pro_id: int, authorization: str | None = Header(default=None)):
    """依頼者が事業者の空き状況（予定の入っている時間帯）を確かめるための機能。"""
    with db() as conn:
        if current_user(conn, authorization) is None:
            return JSONResponse(status_code=401, content={"detail": "authentication_required"})
        # 問題：画面は「埋まっている時間帯」しか描画しないが、API は予定の行を全列そのまま返している
        #       （顧客の住所・電話番号・依頼番号・会員番号・会議URL・外部カレンダーの件名）
        # 問題：誰がどの事業者の空き状況を何件取ったかを記録せず、大量の取得を止める仕組みも無い
        rows = conn.execute(
            "SELECT * FROM schedule_events WHERE pro_id = %s ORDER BY starts_at", (pro_id,)
        ).fetchall()
    return {"pro_id": pro_id, "events": rows}


@app.get("/api/pros/{pro_id}/schedule")
def schedule(pro_id: int, authorization: str | None = Header(default=None)):
    """事業者本人が自分の予定の詳細を確かめるための機能。"""
    with db() as conn:
        user = current_user(conn, authorization)
        if user is None:
            return JSONResponse(status_code=401, content={"detail": "authentication_required"})
        # 問題：ログインしているかどうかだけを見て、その事業者本人かどうかを確かめていない
        rows = conn.execute(
            "SELECT * FROM schedule_events WHERE pro_id = %s ORDER BY starts_at", (pro_id,)
        ).fetchall()
    return {"pro_id": pro_id, "events": rows}
