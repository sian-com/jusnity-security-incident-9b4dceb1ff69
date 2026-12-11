#!/usr/bin/env bash
# solution（多層修正済み）で、4つの層を1つずつ独立に確かめる。どの層の修正を1つ戻しても、その層の検査で落ちる。
# 1件でも期待と違えば終了コード 1 で止まる。最後に ALL FIXED VERIFICATION CHECKS PASSED を出す。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-23360}"
export LAB_PORT="$PORT"
export LAB_BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
export LAB_TMP="$TMP_DIR"

# 検査用の小さな共通関数（標準ライブラリだけ。assert は使わない）
cat > "$TMP_DIR/labcheck.py" <<'PY'
import json, os, secrets, subprocess, sys, urllib.error, urllib.request

BASE = os.environ["LAB_BASE_URL"]
STATE = os.path.join(os.environ["LAB_TMP"], "state.json")

def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)

def http(method, path, token=None, body=None):
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if body is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")

def psql(sql):
    p = subprocess.run(
        ["docker", "compose", "exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_ledger",
         "-v", "ON_ERROR_STOP=1", "-t", "-A", "-c", sql],
        capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        fail(f"psql failed (rc={p.returncode}): {p.stderr.strip()[-300:]}")
    return p.stdout.strip()

def rows(sql):
    return json.loads(psql(f"SELECT coalesce(json_agg(t)::text, '[]') FROM ({sql}) t") or "[]")

def count(table):
    out = psql(f"SELECT count(*) FROM {table}")
    if not out.isdigit():
        fail(f"unexpected count output for {table}: {out!r}")
    return int(out)

def load_state():
    with open(STATE, encoding="utf-8") as f:
        return json.load(f)

def save_state(d):
    with open(STATE, "w", encoding="utf-8") as f:
        json.dump(d, f)

def new_run_id():
    return secrets.token_hex(4)
PY

echo "=== [0] Waiting for service readiness (${LAB_BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${LAB_BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-profile-overwrite-lab" and d.get("variant")=="hardened-solution" and d.get("users_seeded")==5 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-profile-overwrite-lab (hardened-solution) did not become ready on ${LAB_BASE_URL}" >&2
  exit 1
fi

python3 - <<'PY'
import os, sys
sys.path.insert(0, os.environ["LAB_TMP"])
from labcheck import *
save_state({"run": new_run_id()})
PY

echo "=== [1] Layer 1: cross-account writes are rejected in every form; own updates still work ==="
python3 - <<'PY'
import json, os, sys
sys.path.insert(0, os.environ["LAB_TMP"])
from labcheck import *

run = load_state()["run"]
victims_sql = "SELECT * FROM lab_users WHERE user_id BETWEEN 1 AND 4 ORDER BY user_id"
before = rows(victims_sql)
n_users = count("lab_users")
if [r["user_id"] for r in before] != [1, 2, 3, 4] or n_users != 5:
    fail(f"unexpected seed state: users={n_users} victims={[r['user_id'] for r in before]}")

attacks = [
    ("int id", {"user_id": 1, "nickname": f"x-{run}-1", "email": f"x-{run}-1@example.invalid"}),
    ("string id", {"user_id": "2", "nickname": f"x-{run}-2"}),
    ("with legacy digest", {"user_id": 3, "email": f"x-{run}-3@example.invalid", "legacy_password_digest": f"LEGACY-X-{run}"}),
    ("email only", {"user_id": 4, "email": f"x-{run}-4@example.invalid"}),
    ("nonexistent id", {"user_id": 9999, "nickname": f"x-{run}-9999"}),
]
for label, body in attacks:
    code, text = http("POST", "/api/legacy/profile-sync", "tok_user_outsider", body)
    if code != 403 or json.loads(text) != {"detail": "forbidden"}:
        fail(f"cross-account write ({label}) expected 403 forbidden, got HTTP {code}: {text[:200]}")

# 32-bit 符号付き整数の正の範囲外は 500 にせず 422 で安全に拒否する
for label, bad_uid in (("int32 overflow", 2147483648), ("zero id", 0), ("negative id", -1)):
    code, text = http("POST", "/api/legacy/profile-sync", "tok_user_outsider", {"user_id": bad_uid, "nickname": f"x-{run}-bad"})
    if code != 422:
        fail(f"out-of-range user_id ({label}) expected 422, got HTTP {code}: {text[:200]}")

for label, tok in (("no token", None), ("invalid token", "tok_invalid_xyz")):
    body = {"user_id": 1, "nickname": f"x-{run}-anon"}
    code, text = http("POST", "/api/legacy/profile-sync", tok, body)
    if code != 401 or json.loads(text) != {"detail": "authentication_required"}:
        fail(f"legacy sync with {label} expected 401, got HTTP {code}: {text[:200]}")

# 今の画面の処理に user_id を混ぜても、書き換わるのは本人だけ
body = {"user_id": 4, "nickname": f"self-{run}-5"}
code, text = http("PATCH", "/api/me/profile", "tok_user_outsider", body)
if code != 200 or json.loads(text).get("user_id") != 5:
    fail(f"outsider own PATCH expected 200 for user 5, got HTTP {code}: {text[:200]}")

after = rows(victims_sql)
if after != before:
    fail(f"victim rows changed after rejected writes:\nbefore={before}\nafter={after}")
if count("lab_users") != 5 or rows("SELECT user_id FROM lab_users WHERE user_id = 9999"):
    fail("a row for a nonexistent user id was created")

# 正常系：本人の同期・本人の変更は今どおり反映される
body = {"user_id": 2, "nickname": f"own-{run}-2"}
code, text = http("POST", "/api/legacy/profile-sync", "tok_user_sato", body)
if code != 200 or json.loads(text) != {"result": "synced"}:
    fail(f"own legacy sync expected 200, got HTTP {code}: {text[:200]}")
code, text = http("PATCH", "/api/me/profile", "tok_user_yamada", {"nickname": f"own-{run}-1"})
if code != 200 or json.loads(text).get("nickname") != f"own-{run}-1":
    fail(f"own PATCH expected 200, got HTTP {code}: {text[:200]}")
got = {r["user_id"]: r["nickname"] for r in rows("SELECT user_id, nickname FROM lab_users WHERE user_id IN (1, 2, 5)")}
if got != {1: f"own-{run}-1", 2: f"own-{run}-2", 5: f"self-{run}-5"}:
    fail(f"own updates not reflected in DB: {got}")
code, text = http("GET", "/api/me", "tok_user_sato")
if code != 200 or json.loads(text).get("nickname") != f"own-{run}-2":
    fail(f"GET /api/me after own sync failed: HTTP {code} {text[:200]}")
print("PASS [1]: 5 cross-account write variants -> 403, 3 out-of-range user_id -> 422 with victim rows unchanged, no-token / bad-token -> 401, own legacy sync and own PATCH still work.")
PY

echo "=== [2] Layer 2: legacy-auth digests are gone from the DB and are not stored when sent again ==="
python3 - <<'PY'
import json, os, subprocess, sys
sys.path.insert(0, os.environ["LAB_TMP"])
from labcheck import *

run = load_state()["run"]

def dump():
    p = subprocess.run(["docker", "compose", "exec", "-T", "db", "pg_dump", "-U", "postgres", "--data-only", "lab_ledger"],
                       capture_output=True, text=True, timeout=60)
    if p.returncode != 0 or "COPY public.lab_users" not in p.stdout:
        fail(f"pg_dump failed or lab_users missing (rc={p.returncode}): {p.stderr.strip()[-300:]}")
    return p.stdout

d = dump()
for marker in ("LEGACY-DEMO-DIGEST", f"LEGACY-X-{run}"):
    if marker in d:
        fail(f"legacy digest marker {marker!r} still present in DB dump")
cols = psql("SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' AND column_name LIKE '%legacy%'")
if cols != "0":
    fail(f"legacy credential columns still exist ({cols})")

body = {"user_id": 5, "nickname": f"own-{run}-legacy", "legacy_password_digest": f"LEGACY-OWN-{run}"}
code, text = http("POST", "/api/legacy/profile-sync", "tok_user_outsider", body)
if code != 200 or json.loads(text) != {"result": "synced"}:
    fail(f"own legacy sync with a digest expected 200 (digest dropped), got HTTP {code}: {text[:200]}")
if psql("SELECT nickname FROM lab_users WHERE user_id = 5") != f"own-{run}-legacy":
    fail("own legacy sync did not update the nickname")
if f"LEGACY-OWN-{run}" in dump():
    fail("a newly sent legacy digest was stored")

for uid, tok in ((1, "tok_user_yamada"), (2, "tok_user_sato"), (3, "tok_user_suzuki"), (4, "tok_user_takahashi"), (5, "tok_user_outsider")):
    code, text = http("GET", "/api/me", tok)
    if code != 200 or json.loads(text).get("user_id") != uid:
        fail(f"current-method login for user {uid} broken: HTTP {code} {text[:200]}")
print("PASS [2]: no legacy digest (seeded or attack-sent) in pg_dump, no legacy column left, a re-sent digest is dropped, all 5 token logins still work.")
PY

echo "=== [3] Layer 3: host bindings, non-root API process, and column/operation-level least privilege for lab_app ==="
api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
if [[ -z "$api_cid" || -z "$db_cid" || -z "$gw_cid" ]]; then
  echo "FAIL: compose containers not found (api=${api_cid} db=${db_cid} gateway=${gw_cid})" >&2
  exit 1
fi
python3 - "$api_cid" "$db_cid" "$gw_cid" <<'PY'
import json, os, subprocess, sys
sys.path.insert(0, os.environ["LAB_TMP"])
from labcheck import fail
api_cid, db_cid, gw_cid = sys.argv[1:4]
port = os.environ["LAB_PORT"]
def ports(cid):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True))
for name, cid in (("api", api_cid), ("db", db_cid)):
    if any(v for v in ports(cid).values()):
        fail(f"{name} has published host ports: {ports(cid)}")
gw = ports(gw_cid)
published = {k: v for k, v in gw.items() if v}
b = published.get("8080/tcp") or []
if list(published) != ["8080/tcp"] or len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port:
    fail(f"gateway binding is not strictly 127.0.0.1:{port}: {gw}")
def nets(cid):
    return set(json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", cid], text=True)).keys())
gw_nets, db_nets = nets(gw_cid), nets(db_cid)
if gw_nets & db_nets:
    fail(f"gateway and db share a Docker network: gw={sorted(gw_nets)} db={sorted(db_nets)}")
PY
pid1_uid="$(docker compose exec -T api python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
if [[ -z "$pid1_uid" || "$pid1_uid" == "0" ]]; then
  echo "FAIL: api PID 1 runs as root (uid=${pid1_uid})" >&2
  exit 1
fi

docker compose exec -T api python3 - > "$TMP_DIR/priv.json" <<'PY'
import json, os, psycopg
checks = [
    ("read_account_ref", "SELECT account_ref FROM lab_users LIMIT 1"),
    ("update_account_ref", "UPDATE lab_users SET account_ref = account_ref WHERE user_id = 1"),
    ("insert_user", "INSERT INTO lab_users (user_id, account_ref, nickname, email) VALUES (99, 'acct-probe', 'p', 'p@example.invalid')"),
    ("delete_user", "DELETE FROM lab_users WHERE user_id = 4"),
    ("insert_token", "INSERT INTO lab_account_tokens (token, user_id) VALUES ('tok_probe_only', 1)"),
    ("update_token", "UPDATE lab_account_tokens SET user_id = 5"),
    ("delete_token", "DELETE FROM lab_account_tokens"),
    ("update_ledger", "UPDATE lab_ledger_entries SET amount = 0"),
    ("delete_ledger", "DELETE FROM lab_ledger_entries"),
    ("update_audit", "UPDATE lab_profile_audit SET decision = 'allowed'"),
    ("delete_audit", "DELETE FROM lab_profile_audit"),
    ("read_audit_fields", "SELECT changed_fields FROM lab_profile_audit LIMIT 1"),
    ("truncate_alerts", "TRUNCATE lab_security_alerts"),
    ("update_alerts", "UPDATE lab_security_alerts SET alert_kind = 'x'"),
    ("delete_outbox", "DELETE FROM lab_mail_outbox"),
    ("read_outbox", "SELECT to_address FROM lab_mail_outbox LIMIT 1"),
    ("create_table", "CREATE TABLE lab_probe_table (x int)"),
]
out = {"is_super": None, "codes": {}}
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    out["is_super"] = conn.execute("SELECT usesuper FROM pg_user WHERE usename = current_user").fetchone()[0]
    for name, sql in checks:
        try:
            conn.execute("BEGIN")
            conn.execute(sql)
            out["codes"][name] = "SUCCEEDED"
        except psycopg.Error as e:
            out["codes"][name] = e.sqlstate
        finally:
            conn.execute("ROLLBACK")
print(json.dumps(out))
PY
python3 - "$TMP_DIR/priv.json" <<'PY'
import json, os, sys
sys.path.insert(0, os.environ["LAB_TMP"])
from labcheck import *
d = json.loads(open(sys.argv[1], encoding="utf-8").read().strip().splitlines()[-1])
if d.get("is_super") is not False:
    fail(f"lab_app is still SUPERUSER: {d}")
bad = {k: v for k, v in d["codes"].items() if v != "42501"}
if bad or len(d["codes"]) != 17:
    fail(f"expected SQLSTATE 42501 for every tamper statement, got {bad}")

# 正常系：最小権限でも家計簿の追加・表示は動く
run = load_state()["run"]
body = {"entry_date": "2026-09-30", "category": "食費", "amount": 1234, "memo": f"probe-{run}"}
code, text = http("POST", "/api/me/ledger", "tok_user_yamada", body)
if code != 201 or not isinstance(json.loads(text).get("entry_id"), int):
    fail(f"ledger insert expected 201, got HTTP {code}: {text[:200]}")
code, text = http("GET", "/api/me/ledger", "tok_user_yamada")
if code != 200 or f"probe-{run}" not in text:
    fail(f"ledger read after insert failed: HTTP {code} {text[:200]}")
print(f"PASS [3]: no host ports on api/db, gateway only on 127.0.0.1, gateway/db network-isolated, API PID 1 non-root; lab_app NOSUPERUSER and all {len(d['codes'])} tamper statements denied with 42501; ledger add/read still work.")
PY

echo "=== [4] Layer 4: write attempts are recorded without values, cross-account fan-out raises an alert, e-mail change notifies the old address ==="
python3 - <<'PY'
import json, os, sys
sys.path.insert(0, os.environ["LAB_TMP"])
from labcheck import *

run = load_state()["run"]
def max_id(table, col):
    return int(psql(f"SELECT coalesce(max({col}), 0) FROM {table}"))
a0, l0, m0 = max_id("lab_profile_audit", "audit_id"), max_id("lab_security_alerts", "alert_id"), max_id("lab_mail_outbox", "mail_id")
def new_alerts():
    return rows(f"SELECT alert_kind, actor_user_id, detail FROM lab_security_alerts WHERE alert_id > {l0} ORDER BY alert_id")

old_email = psql("SELECT email FROM lab_users WHERE user_id = 3")
new_email = f"moved-{run}@example.invalid"
body = {"nickname": f"nick-{run}-3", "email": new_email}
code, text = http("PATCH", "/api/me/profile", "tok_user_suzuki", body)
if code != 200 or json.loads(text).get("email") != new_email:
    fail(f"own e-mail change expected 200, got HTTP {code}: {text[:200]}")
if new_alerts():
    fail(f"an own-account update raised an alert (false positive): {new_alerts()}")

cross = [
    {"user_id": 1, "nickname": f"nick-{run}-a"},
    {"user_id": 2, "nickname": f"nick-{run}-b"},
    {"user_id": 3, "email": f"evil-{run}@example.invalid"},
]
for idx, body in enumerate(cross, 1):
    code, text = http("POST", "/api/legacy/profile-sync", "tok_user_takahashi", body)
    if code != 403:
        fail(f"cross-account write by user 4 to {body['user_id']} expected 403, got HTTP {code}")
    if idx < 3 and new_alerts():
        fail(f"fan-out alert fired prematurely after {idx} distinct cross-account target(s): {new_alerts()}")
body = {"nickname": f"nick-{run}-anon"}
code, _ = http("PATCH", "/api/me/profile", None, body)
if code != 401:
    fail(f"unauthenticated PATCH expected 401, got {code}")
body = {"user_id": 2, "nickname": f"nick-{run}-anon2"}
code, _ = http("POST", "/api/legacy/profile-sync", None, body)
if code != 401:
    fail(f"unauthenticated legacy sync expected 401, got {code}")

audit = rows(f"SELECT actor_user_id, target_user_id, endpoint_kind, decision, changed_fields FROM lab_profile_audit WHERE audit_id > {a0} ORDER BY audit_id")
actual = [(r["actor_user_id"], r["target_user_id"], r["endpoint_kind"], r["decision"], r["changed_fields"]) for r in audit]
expected = [
    (3, 3, "me_profile", "allowed", "email,nickname"),
    (4, 1, "legacy_sync", "denied_forbidden", "nickname"),
    (4, 2, "legacy_sync", "denied_forbidden", "nickname"),
    (4, 3, "legacy_sync", "denied_forbidden", "email"),
    (None, None, "me_profile", "denied_unauthenticated", "nickname"),
    (None, 2, "legacy_sync", "denied_unauthenticated", "nickname"),
]
if actual != expected:
    fail(f"audit rows mismatch\nexpected={expected}\nactual  ={actual}")

alerts = new_alerts()
if not alerts or any(a["actor_user_id"] != 4 or a["alert_kind"] != "cross_account_write_fanout" for a in alerts):
    fail(f"expected cross-account fan-out alert(s) for user 4 only, got {alerts}")

outbox = rows(f"SELECT user_id, to_address, template FROM lab_mail_outbox WHERE mail_id > {m0} ORDER BY mail_id")
if outbox != [{"user_id": 3, "to_address": old_email, "template": "email_changed_notice"}]:
    fail(f"expected exactly one notice to the previous address {old_email}, got {outbox}")

blob = json.dumps([audit, alerts, outbox], ensure_ascii=False)
for marker in (f"nick-{run}", new_email, f"evil-{run}", "LEGACY-"):
    if marker in blob:
        fail(f"value {marker!r} leaked into audit / alert / outbox rows")
print(f"PASS [4]: {len(actual)} write attempts recorded 1-to-1 without values; own update raised no alert; fan-out by user 4 raised {len(alerts)} alert(s); 1 notice queued to the previous address.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
