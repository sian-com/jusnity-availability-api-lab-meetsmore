"""教材用の予約・空き状況ポータル（多層修正済み：hardened-solution）。

架空データだけを扱う学習用アプリ。実在するサービスの実装を再現したものではない。
修正の観点：
  L1 認証      … 列挙を防ぐ均一応答・連続失敗の記録と一時拒否・検知アラート
  L2 応答データ … 空き状況は「埋まっている時間帯」だけを返す
  L3 認可/権限 … 予定詳細は事業者本人だけ／DB最小権限／非root実行
  L4 記録      … 取得（許可・拒否）を個人情報本文やトークン抜きで監査記録
"""
import os
import secrets

import psycopg
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE = "jusnity-availability-lab"
VARIANT = "hardened-solution"

# 同一アカウントへの直近の連続失敗がこの回数に達したら一時的に拒否する
FAIL_LIMIT = 5
FAIL_WINDOW_MIN = 15

app = FastAPI(title="Lab Scheduling Portal (hardened-solution)", docs_url=None, redoc_url=None, openapi_url=None)


def db() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


def client_ip(request: Request) -> str:
    # ゲートウェイが接続元で上書きした X-Real-IP だけを使う（クライアント指定の値は信用しない）
    return (request.headers.get("x-real-ip") or (request.client.host if request.client else "") or "unknown")[:64]


def no_store(payload, status: int = 200) -> JSONResponse:
    return JSONResponse(status_code=status, content=payload, headers={"Cache-Control": "no-store"})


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


def write_audit(conn, actor, kind, target, decision, count, ip):
    conn.execute(
        "INSERT INTO access_audit_logs (actor_user_id, endpoint_kind, target_ref, decision, returned_count, source_ip)"
        " VALUES (%s, %s, %s, %s, %s, %s)",
        (actor, kind, target, decision, count, ip),
    )


@app.get("/ready")
def ready():
    with db() as conn:
        n = conn.execute("SELECT count(*) AS n FROM schedule_events").fetchone()["n"]
    return {"service": SERVICE, "variant": VARIANT, "events_seeded": n}


@app.post("/api/login")
async def login(request: Request):
    ip = client_ip(request)
    try:
        body = await request.json()
    except Exception:
        return no_store({"detail": "invalid_request"}, 400)
    email = body.get("email") if isinstance(body, dict) else None
    password = body.get("password") if isinstance(body, dict) else None
    if not isinstance(email, str) or not isinstance(password, str):
        return no_store({"detail": "invalid_request"}, 400)
    email_norm = email.strip().lower()

    with db() as conn:
        # 直近の連続失敗がしきい値に達していれば、正誤を判定せず一時的に拒否する
        recent_fails = conn.execute(
            "SELECT count(*) AS n FROM login_attempts"
            " WHERE email_norm = %s AND succeeded = FALSE AND created_at > now() - make_interval(mins => %s)",
            (email_norm, FAIL_WINDOW_MIN),
        ).fetchone()["n"]
        if recent_fails >= FAIL_LIMIT:
            conn.execute(
                "INSERT INTO login_attempts (email_norm, source_ip, succeeded, outcome) VALUES (%s, %s, FALSE, %s)",
                (email_norm, ip, "throttled"),
            )
            conn.execute(
                "INSERT INTO security_alerts (actor_user_id, alert_kind, detail, source_ip) VALUES (NULL, %s, %s, %s)",
                ("login_throttled", f"repeated failed logins reached limit for account hash", ip),
            )
            return no_store({"detail": "too_many_attempts"}, 429)

        user = conn.execute(
            "SELECT user_id, role, password_hash FROM lab_users WHERE email = %s", (email_norm,)
        ).fetchone()
        ok = False
        if user is not None:
            ok = conn.execute(
                "SELECT crypt(%s, %s) = %s AS ok", (password, user["password_hash"], user["password_hash"])
            ).fetchone()["ok"]

        conn.execute(
            "INSERT INTO login_attempts (email_norm, source_ip, succeeded, outcome) VALUES (%s, %s, %s, %s)",
            (email_norm, ip, bool(ok), "ok" if ok else "bad_credentials"),
        )
        if not ok:
            # 列挙を防ぐため、登録の有無とパスワード誤りを同じ応答に統一する
            if recent_fails + 1 >= FAIL_LIMIT:
                conn.execute(
                    "INSERT INTO security_alerts (actor_user_id, alert_kind, detail, source_ip) VALUES (NULL, %s, %s, %s)",
                    ("login_bruteforce", "consecutive failed logins reached limit for one account", ip),
                )
            return no_store({"detail": "invalid_credentials"}, 401)

        token = secrets.token_urlsafe(24)
        conn.execute("INSERT INTO lab_sessions (token, user_id) VALUES (%s, %s)", (token, user["user_id"]))
    return no_store({"token": token, "user_id": user["user_id"], "role": user["role"]})


@app.get("/api/pros")
def list_pros(authorization: str | None = Header(default=None)):
    with db() as conn:
        if current_user(conn, authorization) is None:
            return no_store({"detail": "authentication_required"}, 401)
        rows = conn.execute("SELECT pro_id, business_name, category FROM pros ORDER BY pro_id").fetchall()
    return no_store({"pros": rows})


@app.get("/api/pros/{pro_id}/availability")
def availability(pro_id: int, request: Request, authorization: str | None = Header(default=None)):
    """依頼者が事業者の空き状況を確かめる。埋まっている時間帯だけを返す。"""
    ip = client_ip(request)
    with db() as conn:
        user = current_user(conn, authorization)
        if user is None:
            write_audit(conn, None, "availability", f"pro:{pro_id}", "denied_unauthenticated", 0, ip)
            return no_store({"detail": "authentication_required"}, 401)
        # 画面に必要な「埋まっている時間帯」だけを返し、顧客の個人情報・識別番号・URL・件名は返さない
        rows = conn.execute(
            "SELECT starts_at, ends_at FROM schedule_events WHERE pro_id = %s ORDER BY starts_at", (pro_id,)
        ).fetchall()
        slots = [{"starts_at": r["starts_at"].isoformat(), "ends_at": r["ends_at"].isoformat(), "status": "busy"} for r in rows]
        write_audit(conn, user["user_id"], "availability", f"pro:{pro_id}", "allowed", len(slots), ip)
    return no_store({"pro_id": pro_id, "busy_slots": slots})


@app.get("/api/pros/{pro_id}/schedule")
def schedule(pro_id: int, request: Request, authorization: str | None = Header(default=None)):
    """事業者本人だけが自分の予定の詳細を確かめられる。"""
    ip = client_ip(request)
    with db() as conn:
        user = current_user(conn, authorization)
        if user is None:
            write_audit(conn, None, "schedule", f"pro:{pro_id}", "denied_unauthenticated", 0, ip)
            return no_store({"detail": "authentication_required"}, 401)
        owner = conn.execute("SELECT user_id FROM pros WHERE pro_id = %s", (pro_id,)).fetchone()
        # 事業者本人でなければ、存在の有無にかかわらず同じ 403 を返す（列挙を防ぐ）
        if owner is None or owner["user_id"] != user["user_id"]:
            write_audit(conn, user["user_id"], "schedule", f"pro:{pro_id}", "denied_forbidden", 0, ip)
            return no_store({"detail": "forbidden"}, 403)
        rows = conn.execute(
            "SELECT event_id, starts_at, ends_at, event_source, request_no, customer_member_no,"
            " customer_address, customer_phone, meeting_url, external_title"
            " FROM schedule_events WHERE pro_id = %s ORDER BY starts_at",
            (pro_id,),
        ).fetchall()
        events = [{**r, "starts_at": r["starts_at"].isoformat(), "ends_at": r["ends_at"].isoformat()} for r in rows]
        write_audit(conn, user["user_id"], "schedule", f"pro:{pro_id}", "allowed", len(events), ip)
    return no_store({"pro_id": pro_id, "events": events})
