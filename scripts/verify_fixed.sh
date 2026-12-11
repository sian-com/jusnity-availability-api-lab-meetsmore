#!/usr/bin/env bash
# 多層修正済み構成（solution）を4観点で厳密に検査する。
# 各層は独立に検証し、1層でも修正を戻すと落ちる。正常系が壊れていないことも確かめる。
# 初回起動後および15分以内の複数回再実行（上限内）でも通過するよう、列挙検証とロック検証のアカウントを分離している（上限到達時は docker compose down -v で初期化する）。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-21920}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== [0] Waiting for hardened-solution readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-availability-lab" and d.get("variant")=="hardened-solution" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-availability-lab (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

start_audit_max="$(docker compose exec -T db psql -U postgres -d lab_schedule -t -A -c "SELECT coalesce(max(log_id),0) FROM access_audit_logs;")"
start_alert_max="$(docker compose exec -T db psql -U postgres -d lab_schedule -t -A -c "SELECT coalesce(max(alert_id),0) FROM security_alerts;")"

echo "=== [1] Layer 1 (auth): enumeration removed, repeated failures throttled, valid login still works ==="
# まず別アカウントで正常ログインできることを確かめ、以降の検査に使うトークンを得る
CUST_TOKEN="$(python3 - "$BASE_URL" <<'PY'
import json, sys, urllib.error, urllib.request
base = sys.argv[1]
def login(email, password):
    data = json.dumps({"email": email, "password": password}).encode()
    req = urllib.request.Request(f"{base}/api/login", data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())

st, body = login("sato@example.invalid", "demo-pass-c02")
if st != 200 or not body.get("token"):
    sys.exit(f"FAIL: valid login for a fresh account must succeed, got {st} {body}")
print(body["token"])
PY
)"

# 事業者本人トークン（pro 501 = user 11）も先に取得する
PRO_TOKEN="$(python3 - "$BASE_URL" <<'PY'
import json, sys, urllib.request
base = sys.argv[1]
data = json.dumps({"email": "pro-a@example.invalid", "password": "demo-pass-p11"}).encode()
req = urllib.request.Request(f"{base}/api/login", data=data, headers={"Content-Type": "application/json"})
with urllib.request.urlopen(req, timeout=5) as r:
    print(json.loads(r.read().decode())["token"])
PY
)"

# DB に生トークンが平文保存されていないことを確かめる（ハッシュ保存）
raw_tok_count="$(docker compose exec -T db psql -U postgres -d lab_schedule -t -A -c "SELECT count(*) FROM lab_sessions WHERE token = '${CUST_TOKEN}';")"
if [[ "$raw_tok_count" != "0" ]]; then
  echo "FAIL: session token is stored in plaintext in lab_sessions" >&2
  exit 1
fi

python3 - "$BASE_URL" <<'PY'
import json, sys, urllib.error, urllib.request
base = sys.argv[1]
def login(email, password):
    data = json.dumps({"email": email, "password": password}).encode()
    req = urllib.request.Request(f"{base}/api/login", data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())

# 登録なし・パスワード誤りは同じ応答に統一されている（列挙できない）
st_unknown, b_unknown = login("does-not-exist@example.invalid", "x")
st_wrong, b_wrong = login("yamada@example.invalid", "wrong-pass")
if not (st_unknown == 401 and b_unknown == {"detail": "invalid_credentials"}):
    sys.exit(f"FAIL: unknown email must return uniform 401 invalid_credentials, got {st_unknown} {b_unknown}")
if not (st_wrong == 401 and b_wrong == {"detail": "invalid_credentials"}):
    sys.exit(f"FAIL: wrong password must return the same 401 invalid_credentials, got {st_wrong} {b_wrong}")

# 連続失敗ロック検証は専用アカウント（watanabe）で行い、再実行時の yamada 401 検証と干渉させない
locked = False
for _ in range(8):
    st, b = login("watanabe@example.invalid", "wrong-pass")
    if st == 429 and b == {"detail": "too_many_attempts"}:
        locked = True
        break
if not locked:
    sys.exit("FAIL: repeated failed logins for one account were never throttled (no 429 too_many_attempts)")
st_locked, b_locked = login("watanabe@example.invalid", "demo-pass-c05")
if st_locked != 429:
    sys.exit(f"FAIL: once throttled, even a correct password must be refused, got {st_locked} {b_locked}")
print("PASS [1]: uniform credentials error, lockout after repeated failures, hashed session token, and valid login confirmed.")
PY

echo "=== [2] Layer 2 (exposure): availability returns only busy time slots, no private fields ==="
curl -fsS -m 5 -H "Authorization: Bearer ${CUST_TOKEN}" "${BASE_URL}/api/pros/501/availability" > "$TMP_DIR/avail.json"
python3 - "$TMP_DIR/avail.json" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
obj = json.loads(raw)
forbidden = [
    "customer_address", "customer_phone", "request_no", "customer_member_no",
    "meeting_url", "external_title",
    "090-0000-0001", "090-0000-0002", "東京都サンプル区", "渡辺様", "伊藤様",
    "REQ-70001", "CM-30001", "meet.example.invalid",
]
for m in forbidden:
    if m in raw:
        sys.exit(f"FAIL: forbidden private marker '{m}' leaked via availability API")
if set(obj.keys()) != {"pro_id", "busy_slots"}:
    sys.exit(f"FAIL: unexpected availability top-level keys {set(obj.keys())}")
slots = obj["busy_slots"]
if len(slots) != 3:
    sys.exit(f"FAIL: expected 3 busy slots for pro 501, got {len(slots)}")
for s in slots:
    if set(s.keys()) != {"starts_at", "ends_at", "status"} or s["status"] != "busy":
        sys.exit(f"FAIL: slot must expose only time window + busy status, got {s}")
print("PASS [2]: availability returned 3 busy slots with no customer PII, IDs, URLs or titles.")
PY

echo "=== [3] Layer 3 (authz + least privilege + non-root): owner-only schedule, DB hardening ==="
own_code="$(curl -s -o "$TMP_DIR/own.json" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${PRO_TOKEN}" "${BASE_URL}/api/pros/501/schedule")"
if [[ "$own_code" != "200" ]]; then
  echo "FAIL: owning pro must read own schedule (got ${own_code})" >&2
  exit 1
fi
python3 - "$TMP_DIR/own.json" <<'PY'
import json, pathlib, sys
obj = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if "090-0000-0001" not in json.dumps(obj, ensure_ascii=False):
    sys.exit("FAIL: owning pro's own schedule should still include its own request detail")
PY

# 本人以外・未認証・存在しない事業者はすべて拒否（列挙できないよう本人以外は一律403）
for spec in \
  "cust:/api/pros/501/schedule:403" \
  "cust:/api/pros/502/schedule:403" \
  "pro:/api/pros/502/schedule:403" \
  "cust:/api/pros/9999/schedule:403" \
  "none:/api/pros/501/schedule:401"; do
  kind="${spec%%:*}"; rest="${spec#*:}"; path="${rest%:*}"; want="${rest##*:}"
  case "$kind" in
    cust) auth_hdr="Authorization: Bearer ${CUST_TOKEN}" ;;
    pro)  auth_hdr="Authorization: Bearer ${PRO_TOKEN}" ;;
    none) auth_hdr="" ;;
  esac
  if [[ -n "$auth_hdr" ]]; then
    code="$(curl -s -o "$TMP_DIR/deny.json" -w '%{http_code}' -m 5 -H "$auth_hdr" "${BASE_URL}${path}")"
  else
    code="$(curl -s -o "$TMP_DIR/deny.json" -w '%{http_code}' -m 5 "${BASE_URL}${path}")"
  fi
  if [[ "$code" != "$want" ]]; then
    echo "FAIL: expected ${want} for ${spec}, got ${code}" >&2
    exit 1
  fi
  if grep -q "090-0000" "$TMP_DIR/deny.json"; then
    echo "FAIL: denied schedule response leaked a phone number (${spec})" >&2
    exit 1
  fi
done

# /openapi.json などのスキーマは無効化されている
oa_code="$(curl -s -o /dev/null -w '%{http_code}' -m 3 "${BASE_URL}/openapi.json")"
if [[ "$oa_code" != "404" ]]; then
  echo "FAIL: expected /openapi.json to return 404, got ${oa_code}" >&2
  exit 1
fi

# API コンテナの PID 1 が非rootで動き、/app/main.py は書き換え不可
pid1_uid="$(docker compose exec -T api python3 -c 'import os; st=open("/proc/1/status").read(); print([l.split()[1] for l in st.splitlines() if l.startswith("Uid:")][0])')"
if [[ -z "$pid1_uid" || "$pid1_uid" == "0" ]]; then
  echo "FAIL: api PID 1 is running as root (uid=${pid1_uid})" >&2
  exit 1
fi
docker compose exec -T api python3 -c '
import sys
try:
    open("/app/main.py", "a").close()
    sys.exit("FAIL: /app/main.py should not be writable by runtime user")
except OSError:
    pass
'

# DB 接続ロールが非スーパーユーザーで、監査/検知/試行表の改ざんと秘密表相当の破壊操作が拒否される
docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg
queries = [
    ("tamper_audit_delete", "DELETE FROM access_audit_logs"),
    ("tamper_audit_update", "UPDATE access_audit_logs SET decision = 'allowed'"),
    ("tamper_alert_delete", "DELETE FROM security_alerts"),
    ("tamper_alert_update", "UPDATE security_alerts SET detail = 'x'"),
    ("tamper_attempt_delete", "DELETE FROM login_attempts"),
    ("tamper_attempt_update", "UPDATE login_attempts SET outcome = 'ok'"),
    ("delete_event", "DELETE FROM schedule_events WHERE event_id = 7001"),
    ("update_event", "UPDATE schedule_events SET customer_phone = 'x' WHERE event_id = 7001"),
    ("delete_user", "DELETE FROM lab_users WHERE user_id = 1"),
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT usesuper FROM pg_user WHERE usename = current_user")
        if cur.fetchone()[0] is not False:
            sys.exit("FAIL: DB role is still superuser")
    for label, sql in queries:
        try:
            with conn.cursor() as cur:
                cur.execute("BEGIN READ WRITE")
                cur.execute(sql)
                cur.execute("ROLLBACK")
            sys.exit(f"FAIL: {label} unexpectedly succeeded (privilege not restricted)")
        except psycopg.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={exc.sqlstate}")
print("PASS [3]: owner-only schedule, PID1 non-root, read-only /app, non-superuser role, and 9 tamper/destroy ops denied with 42501.")
PY

echo "=== [4] Layer 4 (record): audit rows for allow+deny and brute-force/forbidden alerts, with no PII/token ==="
docker compose exec -T db psql -U postgres -d lab_schedule -t -A \
  -c "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT actor_user_id, endpoint_kind, target_ref, decision, returned_count FROM access_audit_logs WHERE log_id > ${start_audit_max} ORDER BY log_id) t;" \
  > "$TMP_DIR/new_audits.json"

python3 - "$TMP_DIR/new_audits.json" "$CUST_TOKEN" "$PRO_TOKEN" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").strip() or "[]"
tokens = [t for t in sys.argv[2:4] if t]
rows = json.loads(raw)
decisions = [(r["endpoint_kind"], r["decision"]) for r in rows]

need = {
    ("availability", "allowed"),
    ("schedule", "allowed"),
    ("schedule", "denied_forbidden"),
    ("schedule", "denied_unauthenticated"),
}
missing = need - set(decisions)
if missing:
    sys.exit(f"FAIL: audit log missing expected (endpoint, decision) pairs: {sorted(missing)}\nhave={decisions}")

for secret in ("山田 太郎", "佐藤 花子", "090-0000-0001", "090-0000-0002", "東京都サンプル区", "渡辺様", "Bearer ", "demo-pass", *tokens):
    if secret in raw:
        sys.exit(f"FAIL: sensitive value '{secret}' leaked into access_audit_logs")
print(f"PASS [4a]: {len(rows)} audit rows covered availability+schedule allow/deny with no PII or token leakage.")
PY

docker compose exec -T db psql -U postgres -d lab_schedule -t -A \
  -c "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT alert_kind, detail FROM security_alerts WHERE alert_id > ${start_alert_max} ORDER BY alert_id) t;" \
  > "$TMP_DIR/new_alerts.json"

python3 - "$TMP_DIR/new_alerts.json" "$CUST_TOKEN" "$PRO_TOKEN" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").strip() or "[]"
tokens = [t for t in sys.argv[2:4] if t]
rows = json.loads(raw)
kinds = {r.get("alert_kind") for r in rows if isinstance(r, dict)}
if not (kinds & {"login_bruteforce", "login_throttled"}):
    sys.exit(f"FAIL: expected login_bruteforce or login_throttled alert in security_alerts, got {sorted(kinds)}")
if "schedule_forbidden_burst" not in kinds:
    sys.exit(f"FAIL: expected schedule_forbidden_burst alert in security_alerts, got {sorted(kinds)}")
for secret in ("demo-pass", "@example", "090-0000-", "東京都サンプル区", "Bearer ", *tokens):
    if secret in raw:
        sys.exit(f"FAIL: sensitive value '{secret}' leaked into security_alerts.detail")
print(f"PASS [4b]: {len(rows)} alerts ({sorted(kinds)}) recorded in security_alerts without leaking credentials, tokens, or raw email.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
