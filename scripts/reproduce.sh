#!/usr/bin/env bash
# main（脆弱構成）で4つの観点の問題を再現する。
# 前提：`docker compose up -d --build` 直後の初期状態。4観点すべてが再現できたときだけ終了コード 0。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-25360}"
CONSOLE_PORT="${LAB_CONSOLE_PORT:-25361}"
CHAT_URL="http://127.0.0.1:${PORT}"
CONSOLE_URL="http://127.0.0.1:${CONSOLE_PORT}"

echo "=== [0] このラボ固有のヘルス識別子を待つ（${CHAT_URL}/ready・${CONSOLE_URL}/ready） ==="
ready_ok=0
for _ in $(seq 1 60); do
  chat_resp="$(curl -fsS -m 2 "${CHAT_URL}/ready" 2>/dev/null || true)"
  console_resp="$(curl -fsS -m 2 "${CONSOLE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$chat_resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-chat-secret-lab" and d.get("component")=="chat" and d.get("members_seeded")==4 else 1)' 2>/dev/null \
     && printf '%s' "$console_resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-chat-secret-lab" and d.get("component")=="console" and d.get("operators_seeded")==3 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-chat-secret-lab（chat と console）が ${CHAT_URL} / ${CONSOLE_URL} で応答しません。別のサービスが同じポートを使っていないか確かめてください。" >&2
  exit 1
fi

python3 - "$CHAT_URL" "$CONSOLE_URL" "$PORT" "$CONSOLE_PORT" <<'PY'
import json
import subprocess
import sys
import urllib.error
import urllib.request

CHAT, CONSOLE, PORT, CONSOLE_PORT = sys.argv[1:5]


def fatal(msg):
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(1)


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if p.returncode != 0:
        fatal(f"コマンドが失敗しました（rc={p.returncode}）: {' '.join(cmd[:6])} ... {p.stderr.strip()[-300:]}")
    return p.stdout


def psql(sql):
    return run(["docker", "compose", "exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_chat", "-t", "-A", "-c", sql]).strip()


def http(method, base, path, token=None, payload=None):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(base + path, data=data, method=method)
    if payload is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            status, text = r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        status, text = e.code, e.read().decode("utf-8", "replace")
    except Exception as e:  # 接続できない等は判定不能として止める
        fatal(f"{method} {base}{path} に接続できません: {e}")
    try:
        body = json.loads(text)
    except ValueError:
        body = None
    return status, body, text


# ---- 初期状態か（前回の実行で状態が変わっていないか） ----
fresh = psql("SELECT (SELECT count(*) FROM chat.messages) || ',' || (SELECT count(*) FROM chat.members WHERE password_changed_at > now() - interval '1 day')")
if fresh != "6,0":
    fatal(f"初期状態ではありません（messages,最近のパスワード変更={fresh}）。`docker compose down -v` → `docker compose up -d --build` で作り直してから実行してください。")

# ---- 隔離と最小権限の前提（両ブランチ共通の構成。ここが崩れていたら演習を止める） ----
print("=== [0b] 公開ポート・ネットワーク・実行ユーザー・DBロールの前提を実測する ===")
cids = {svc: run(["docker", "compose", "ps", "-q", svc]).strip() for svc in ("db", "chat", "console")}
for svc, cid in cids.items():
    if not cid:
        fatal(f"コンテナ {svc} が見つかりません")


def inspect(cid, fmt):
    return json.loads(run(["docker", "inspect", "-f", fmt, cid]))


expected_ports = {"chat": ("8000/tcp", PORT), "console": ("8100/tcp", CONSOLE_PORT)}
for svc, (cport, hport) in expected_ports.items():
    ports = inspect(cids[svc], "{{json .NetworkSettings.Ports}}")
    published = {k: v for k, v in ports.items() if v}
    binding = published.get(cport) or []
    if set(published) != {cport} or len(binding) != 1 or binding[0].get("HostIp") != "127.0.0.1" or binding[0].get("HostPort") != hport:
        fatal(f"{svc} の公開ポートが 127.0.0.1:{hport} だけになっていません: {published}")
    hc = inspect(cids[svc], "{{json .HostConfig}}")
    if "ALL" not in (hc.get("CapDrop") or []) or "no-new-privileges:true" not in (hc.get("SecurityOpt") or []):
        fatal(f"{svc} に cap_drop: ALL / no-new-privileges が付いていません")
    uid = run(["docker", "compose", "exec", "-T", svc, "python3", "-c",
               "print([l.split()[1] for l in open('/proc/1/status').read().splitlines() if l.startswith('Uid:')][0])"]).strip()
    if not uid.isdigit() or uid == "0":
        fatal(f"{svc} の PID 1 が root で動いています（uid={uid}）")
db_ports = inspect(cids["db"], "{{json .NetworkSettings.Ports}}")
if any(v for v in db_ports.values()):
    fatal(f"db がホストへ公開されています: {db_ports}")
db_nets = list(inspect(cids["db"], "{{json .NetworkSettings.Networks}}").keys())
if len(db_nets) != 1 or run(["docker", "network", "inspect", "-f", "{{.Internal}}", db_nets[0]]).strip() != "true":
    fatal(f"db が internal ネットワークだけに置かれていません: {db_nets}")

PROBE = r'''
import json, os, sys, psycopg
target = sys.argv[1]
out = {}
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    out["is_super"] = conn.execute("SELECT usesuper FROM pg_user WHERE usename = current_user").fetchone()[0]
    try:
        conn.execute("SELECT * FROM " + target + " LIMIT 1")
        out["foreign_read"] = "allowed"
    except psycopg.Error as e:
        out["foreign_read"] = e.sqlstate
print(json.dumps(out))
'''
for svc, foreign in (("chat", "console.operators"), ("console", "chat.messages")):
    r = json.loads(run(["docker", "compose", "exec", "-T", svc, "python3", "-c", PROBE, foreign]).strip().splitlines()[-1])
    if r.get("is_super") is not False or r.get("foreign_read") != "42501":
        fatal(f"{svc} の DB ロールが前提（非スーパーユーザー・他スキーマ {foreign} は 42501）を満たしません: {r}")
print(f"OK [0b]: 公開は 127.0.0.1:{PORT}/{CONSOLE_PORT} だけ・db は internal のみ・chat/console は非root＋cap_drop ALL＋no-new-privileges・DB ロールは非スーパーユーザーで他スキーマは 42501")

pre_audit = psql("SELECT count(*) FROM chat.access_audit_logs")
results = {}


def judge(layer, title, checks):
    ok = all(v for _, v in checks)
    for label, v in checks:
        print(f"  - {'yes' if v else 'NO '} : {label}")
    print(f"{'REPRODUCED' if ok else 'NOT REPRODUCED'} [{layer}] {title}")
    results[layer] = ok


# ---- 侵入の起点：第三者が知っているパスワードだけでログインする ----
print("=== [3a] 第三者が佐藤 花子のパスワードだけでログインする（2段階認証なし） ===")
st, body, _ = http("POST", CHAT, "/api/login", payload={"login_id": "sato.hanako", "password": "Chat-Demo-Pass-1117"})
attacker = (body or {}).get("token") if st == 200 else None
pw_only_login = st == 200 and isinstance(attacker, str) and attacker.startswith("chat-")
print(f"  password-only login: status={st}")
# 以降の閲覧は、ログインに失敗した場合でも第三者が事案の期間中に作ったセッションで試す
reader = attacker if pw_only_login else "sess-demo-unknown-device"

print("=== [1] チャット本文の資格情報：履歴から他システムのログイン情報を読み、管理コンソールに入る ===")
st101, b101, t101 = http("GET", CHAT, "/api/rooms/101/messages", reader)
st102, b102, t102 = http("GET", CHAT, "/api/rooms/102/messages", reader)
cst1, cb1, _ = http("POST", CONSOLE, "/api/login", payload={"login_id": "ops_admin", "password": "Console-Demo-Pass-0417"})
cst2, cb2, _ = http("POST", CONSOLE, "/api/login", payload={"login_id": "ops_report", "password": "Report-Demo-Pass-0828"})
admin_tok = (cb1 or {}).get("token") if cst1 == 200 else None
rst, rb, rt = http("GET", CONSOLE, "/api/records", admin_tok) if admin_tok else (0, None, "")
sst, _, stxt = http("GET", CONSOLE, "/api/records", "csess-demo-ops-admin")
pst, pb, _ = http("POST", CHAT, "/api/rooms/101/messages", reader, {"body": "検証用です。ID: ops_temp / PW: Temp-Demo-Pass-9931"})
hst, _, htxt = http("GET", CHAT, "/api/rooms/101/messages", reader)
qst, qb, qtxt = http("GET", CHAT, "/api/search?q=Console-Demo-Pass", reader)
judge("L1", "チャットに書かれたログイン情報が平文で残り、そのまま管理コンソールに使える", [
    ("履歴 room 101 に ops_admin のパスワードが平文で出る", st101 == 200 and "Console-Demo-Pass-0417" in t101),
    ("履歴 room 102 に ops_report のパスワードが平文で出る", st102 == 200 and "Report-Demo-Pass-0828" in t102),
    ("チャットに書かれた ops_admin の資格情報で管理コンソールにログインできる", admin_tok is not None),
    ("管理コンソールから申込者の個人情報（山田 太郎）を取得できる", rst == 200 and "山田 太郎" in rt and (rb or {}).get("count") == 3),
    ("チャットに書かれた ops_report の資格情報でもログインできる", cst2 == 200),
    ("事案の前から ops_admin に発行済みのコンソールセッションも使える", sst == 200 and "山田 太郎" in stxt),
    ("新しい投稿にパスワードを書いても受け付けられ、履歴に平文で残る", pst == 201 and hst == 200 and "Temp-Demo-Pass-9931" in htxt),
    ("検索でもパスワードを含む投稿が見つかる", qst == 200 and "Console-Demo-Pass-0417" in qtxt),
])

print("=== [2] 添付の閲覧範囲・保持期限：期限切れ・担当者限定の名簿と検索用の複製が読める ===")
expired = psql("SELECT count(*) FROM chat.attachments WHERE attachment_id = 1 AND retain_until < now()")
a1s, a1b, a1t = http("GET", CHAT, "/api/attachments/1", reader)
a2s, a2b, a2t = http("GET", CHAT, "/api/attachments/2", reader)
s1s, s1b, s1t = http("GET", CHAT, "/api/search?q=%E5%B1%B1%E7%94%B0", reader)  # q=山田
assignee = psql("SELECT assignee_member_id FROM chat.attachments WHERE attachment_id = 2")
judge("L2", "保持期限を過ぎた名簿・担当者限定の名簿・検索用の複製を、担当者でないアカウントが読める", [
    ("添付1（applicants_spring.csv）は保持期限を過ぎているのに DB に残っている", expired == "1"),
    ("期限切れの添付1を取得でき、名簿の個人情報（山田 太郎）が出る", a1s == 200 and "山田 太郎" in a1t),
    ("添付2の担当者は鈴木（member 2）だが、担当外の佐藤のアカウントで取得できる", assignee == "2" and a2s == 200 and "伊藤 美咲" in a2t),
    ("検索用の複製（attachment_previews）から期限切れ名簿の中身が出る", s1s == 200 and "090-0000-0011" in s1t),
])

print("=== [4] 閲覧・ダウンロードの記録：ここまでの取得が何も記録されていない ===")
post_audit = psql("SELECT count(*) FROM chat.access_audit_logs")
TAMPER = r'''
import os, psycopg
with psycopg.connect(os.environ["DATABASE_URL"]) as conn:
    conn.execute("DELETE FROM chat.access_audit_logs")
    conn.rollback()
print("tamper_allowed")
'''
tp = subprocess.run(["docker", "compose", "exec", "-T", "chat", "python3", "-c", TAMPER], capture_output=True, text=True, timeout=60)
judge("L4", "履歴の閲覧・添付の取得・検索が記録されず、記録表もアプリ用ロールで消せる", [
    (f"ここまでの閲覧・取得の後も access_audit_logs が増えていない（{pre_audit} → {post_audit}）", pre_audit == post_audit),
    ("アプリ用ロールで access_audit_logs を DELETE できる（ロールバックで戻す）", tp.returncode == 0 and "tamper_allowed" in tp.stdout),
])

print("=== [3b] パスワード変更・停止・長時間経過の後も、発行済みのセッションが使える ===")
cs, cb, _ = http("POST", CHAT, "/api/account/password", "sess-demo-sato-laptop",
                 {"current_password": "Chat-Demo-Pass-1117", "new_password": "Chat-Demo-Pass-1117-renewed"})
m1, _, _ = http("GET", CHAT, "/api/me", attacker) if attacker else (0, None, "")
m2, _, _ = http("GET", CHAT, "/api/me", "sess-demo-unknown-device")
m3, _, _ = http("GET", CHAT, "/api/me", "sess-demo-former-staff")
m4, _, _ = http("GET", CHAT, "/api/me", "sess-demo-suzuki-old-tablet")
judge("L3", "パスワードだけでログインでき、パスワード変更・停止の後も第三者のセッションが残る", [
    ("パスワードだけでログインできた（2段階認証が任意で未設定）", pw_only_login),
    ("本人がパスワードを変更できる", cs == 200),
    ("変更後も、第三者がパスワードでログインして得たセッションが使える", m1 == 200),
    ("変更後も、第三者が事案の期間中に作ったセッション（不明な端末）が使える", m2 == 200),
    ("停止済みアカウント（退職者）のセッションが使える", m3 == 200),
    ("40日前に発行したセッションが使える（有効期間がない）", m4 == 200),
])

print("=== 結果 ===")
for layer in ("L1", "L2", "L3", "L4"):
    print(f"  {layer}: {'REPRODUCED' if results.get(layer) else 'NOT REPRODUCED'}")
if all(results.get(k) for k in ("L1", "L2", "L3", "L4")):
    print("ALL VULNERABILITY REPRODUCTION CHECKS PASSED")
    sys.exit(0)
print("REPRODUCTION FAILED: 再現できない観点があります（修正済みの構成か、初期状態ではありません）", file=sys.stderr)
sys.exit(1)
PY
