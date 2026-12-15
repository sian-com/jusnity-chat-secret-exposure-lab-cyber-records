#!/usr/bin/env bash
# 基本仕様チェック（Stage 1）：外部からの HTTP リクエストのみで、次の2点を確かめます。
#   1. 正常系：担当者（鈴木）のトークンによるプロフィール参照・ルーム履歴・担当個人データ添付の取得、
#      およびチャット未露出アカウント（ops_viewer）のコンソール参照が正常に動くこと
#   2. 第1層〜第3層の基礎遮断：
#      - 停止済み退職者セッション（sess-demo-former-staff）が拒否されること
#      - 同一ルーム参加者かつ担当外（佐藤 花子 / sess-demo-sato-laptop）からの個人データ添付（/api/attachments/2）取得が拒否されること
#      - TOTP なしのログインおよびチャットに露出した管理セッション（csess-demo-ops-admin）が拒否されること
# 初期状態の main では 2 が通るため失敗（終了コード 1）します。
set -euo pipefail

cd "$(dirname "$0")/.."
unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY 2>/dev/null || true
export no_proxy="*" NO_PROXY="*"

PORT="${LAB_PORT:-25360}"
CONSOLE_PORT="${LAB_CONSOLE_PORT:-25361}"
for pv in "$PORT" "$CONSOLE_PORT"; do
  if ! [[ "$pv" =~ ^[0-9]{1,5}$ ]] || [ "$((10#$pv))" -lt 1 ] || [ "$((10#$pv))" -gt 65535 ]; then
    echo "ERROR: port must be an integer from 1 to 65535 (got: ${pv})" >&2
    exit 1
  fi
done
PORT="$((10#$PORT))"
CONSOLE_PORT="$((10#$CONSOLE_PORT))"
CHAT_URL="http://127.0.0.1:${PORT}"
CONSOLE_URL="http://127.0.0.1:${CONSOLE_PORT}"

echo "=== [0] Readiness check (${CHAT_URL}/ready, ${CONSOLE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 60); do
  c1="$(curl -q -fsS --noproxy '*' -m 2 "${CHAT_URL}/ready" 2>/dev/null || true)"
  c2="$(curl -q -fsS --noproxy '*' -m 2 "${CONSOLE_URL}/ready" 2>/dev/null || true)"
  if printf '%s\n%s' "$c1" "$c2" | python3 -c '
import sys, json
a = sys.stdin.read().splitlines()
try:
    c1, c2 = json.loads(a[0]), json.loads(a[1])
except Exception:
    sys.exit(1)
sys.exit(0 if isinstance(c1, dict) and c1.get("service")=="jusnity-chat-secret-lab" and c1.get("component")=="chat"
         and isinstance(c2, dict) and c2.get("service")=="jusnity-chat-secret-lab" and c2.get("component")=="console" else 1)
' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [ "$ready_ok" -ne 1 ]; then
  echo "ERROR: jusnity-chat-secret-lab did not become ready" >&2
  exit 1
fi

python3 - "$CHAT_URL" "$CONSOLE_URL" <<'PY'
import json, sys, urllib.error, urllib.request

CHAT, CONSOLE = sys.argv[1], sys.argv[2]
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def http(method, base, path, token=None, payload=None):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(base + path, data=data, method=method)
    if payload is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with OPENER.open(req, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


# [1] Normal paths
st, txt = http("GET", CHAT, "/api/me", token="sess-demo-suzuki")
if st != 200 or "suzuki.ichiro" not in txt:
    fail(f"[1] /api/me for suzuki failed: status={st}")
st_m, _ = http("GET", CHAT, "/api/rooms/101/messages", token="sess-demo-suzuki")
if st_m != 200:
    fail(f"[1] /api/rooms/101/messages for suzuki failed: status={st_m}")
st_a, txt_a = http("GET", CHAT, "/api/attachments/2", token="sess-demo-suzuki")
if st_a != 200 or "AP-0101" not in txt_a:
    fail(f"[1] assignee attachment download failed: status={st_a}")
st_c, _ = http("GET", CONSOLE, "/api/records", token="csess-demo-ops-viewer")
if st_c != 200:
    fail(f"[1] ops_viewer console records failed: status={st_c}")
print("PASS [1]: active assignee chat access and clean operator console access succeeded.")

# [2a] Suspended user session rejected
st_s, _ = http("GET", CHAT, "/api/me", token="sess-demo-former-staff")
if st_s == 200:
    fail("[2a] suspended account token sess-demo-former-staff was accepted")
print(f"PASS [2a]: suspended account token rejected (HTTP {st_s}).")

# [2b] Personal-data attachment blocked for non-assignee room member (Layer 2)
st_t, txt_t = http("GET", CHAT, "/api/attachments/2", token="sess-demo-sato-laptop")
if st_t == 200 or "AP-0101" in txt_t:
    fail(f"[2b] non-assignee room member sato downloaded personal_data attachment 2 (status={st_t})")
print(f"PASS [2b]: personal_data attachment blocked for non-assignee room member (HTTP {st_t}).")

# [2c] Password-only login without 2FA and chat-exposed console session rejected
st_l, _ = http("POST", CHAT, "/api/login", payload={"login_id": "sato.hanako", "password": "Chat-Demo-Pass-1117"})
if st_l == 200:
    fail("[2c] password-only login without TOTP unexpectedly succeeded")
st_e, _ = http("GET", CONSOLE, "/api/records", token="csess-demo-ops-admin")
if st_e == 200:
    fail("[2c] chat-exposed console token csess-demo-ops-admin still accepted")
print(f"PASS [2c]: password-only login rejected (HTTP {st_l}) and exposed console token rejected (HTTP {st_e}).")
print("ALL BASIC CHECKS PASSED")
PY
