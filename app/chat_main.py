"""教材用の業務チャット（main：脆弱構成）。

教材上の欠落（意図的）：
  1. 投稿本文に書かれた他システムのログイン情報をそのまま保存し、履歴・検索で平文のまま返す。
  2. 個人情報を含む添付を、担当者の限定・保持期限に関係なくルームの全員が取得でき、検索用の複製からも読める。
  3. 2段階認証は任意（未設定ならパスワードだけでログインできる）。パスワード変更・アカウント停止の後も
     発行済みのセッションがそのまま使え、セッションの有効期間もない。
  4. 閲覧・ダウンロード・検索を記録しない（access_audit_logs は空のまま）。
"""
import os
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, Query
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

from labcommon import bearer_token, hash_password, new_token, token_hash, verify_password, verify_totp

SERVICE = "jusnity-chat-secret-lab"
COMPONENT = "chat"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]

app = FastAPI(title="Lab Business Chat", docs_url=None, redoc_url=None, openapi_url=None)


class LoginIn(BaseModel):
    login_id: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)
    otp: Optional[str] = Field(default=None, max_length=12)


class PostIn(BaseModel):
    body: str = Field(min_length=1, max_length=2000)


class PasswordIn(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=12, max_length=128)


def get_conn() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def err(status: int, detail: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"detail": detail})


def iso(value) -> Optional[str]:
    return value.isoformat() if value is not None else None


def authenticate(conn: psycopg.Connection, authorization: Optional[str]) -> Optional[dict]:
    token = bearer_token(authorization)
    if token is None:
        return None
    # 教材上の欠落：アカウントの停止状態・パスワード変更の時刻・セッションの経過時間を見ていない
    return conn.execute(
        """
        SELECT m.member_id, m.login_id, m.display_name, s.session_id
          FROM chat.sessions s
          JOIN chat.members m ON m.member_id = s.member_id
         WHERE s.token_hash = %s AND s.revoked_at IS NULL
        """,
        (token_hash(token),),
    ).fetchone()


def is_room_member(conn: psycopg.Connection, room_id: int, member_id: int) -> bool:
    row = conn.execute(
        "SELECT 1 FROM chat.room_members WHERE room_id = %s AND member_id = %s", (room_id, member_id)
    ).fetchone()
    return row is not None


@app.get("/ready")
def ready():
    try:
        with get_conn() as conn:
            n = conn.execute("SELECT count(*) AS n FROM chat.members").fetchone()["n"]
    except psycopg.Error:
        return err(503, "database_unavailable")
    return {"service": SERVICE, "component": COMPONENT, "variant": VARIANT, "members_seeded": n}


@app.post("/api/login")
def login(body: LoginIn):
    with get_conn() as conn:
        m = conn.execute(
            "SELECT member_id, password_hash, totp_secret, status FROM chat.members WHERE login_id = %s",
            (body.login_id,),
        ).fetchone()
        if m is None or m["status"] != "active" or not verify_password(body.password, m["password_hash"]):
            return err(401, "invalid_credentials")
        # 教材上の欠落：2段階認証は任意。totp_secret が未設定ならパスワードだけで通る
        if m["totp_secret"] and not verify_totp(m["totp_secret"], body.otp):
            return err(401, "mfa_required")
        token = new_token("chat")
        conn.execute(
            "INSERT INTO chat.sessions (member_id, token_hash, device_label) VALUES (%s, %s, %s)",
            (m["member_id"], token_hash(token), "login"),
        )
        return {"token": token, "member_id": m["member_id"]}


@app.get("/api/me")
def me(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        who = authenticate(conn, authorization)
        if who is None:
            return err(401, "authentication_required")
        return {"member_id": who["member_id"], "login_id": who["login_id"], "display_name": who["display_name"]}


@app.get("/api/rooms")
def my_rooms(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        who = authenticate(conn, authorization)
        if who is None:
            return err(401, "authentication_required")
        rows = conn.execute(
            """
            SELECT r.room_id, r.room_name FROM chat.rooms r
              JOIN chat.room_members rm ON rm.room_id = r.room_id
             WHERE rm.member_id = %s ORDER BY r.room_id
            """,
            (who["member_id"],),
        ).fetchall()
        return {"rooms": rows}


@app.get("/api/rooms/{room_id}/messages")
def room_history(room_id: int, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        who = authenticate(conn, authorization)
        if who is None:
            return err(401, "authentication_required")
        if not is_room_member(conn, room_id, who["member_id"]):
            return err(403, "not_room_member")
        msgs = conn.execute(
            "SELECT message_id, sender_member_id, body, posted_at FROM chat.messages WHERE room_id = %s ORDER BY message_id",
            (room_id,),
        ).fetchall()
        # 教材上の欠落：期限切れ・担当者限定の添付も区別なく一覧に出る
        atts = conn.execute(
            "SELECT attachment_id, message_id, file_name, classification FROM chat.attachments WHERE room_id = %s ORDER BY attachment_id",
            (room_id,),
        ).fetchall()
        by_msg: dict[int, list] = {}
        for a in atts:
            by_msg.setdefault(a["message_id"], []).append(
                {"attachment_id": a["attachment_id"], "file_name": a["file_name"], "classification": a["classification"]}
            )
        return {
            "room_id": room_id,
            "messages": [
                {
                    "message_id": m["message_id"],
                    "sender_member_id": m["sender_member_id"],
                    "body": m["body"],
                    "posted_at": iso(m["posted_at"]),
                    "attachments": by_msg.get(m["message_id"], []),
                }
                for m in msgs
            ],
        }


@app.post("/api/rooms/{room_id}/messages", status_code=201)
def post_message(room_id: int, body: PostIn, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        who = authenticate(conn, authorization)
        if who is None:
            return err(401, "authentication_required")
        if not is_room_member(conn, room_id, who["member_id"]):
            return err(403, "not_room_member")
        # 教材上の欠落：本文にログイン情報が書かれていても検出せず、そのまま保存する
        row = conn.execute(
            "INSERT INTO chat.messages (room_id, sender_member_id, body) VALUES (%s, %s, %s) RETURNING message_id",
            (room_id, who["member_id"], body.body),
        ).fetchone()
        return {"message_id": row["message_id"], "room_id": room_id, "body": body.body}


@app.get("/api/attachments/{attachment_id}")
def download_attachment(attachment_id: int, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        who = authenticate(conn, authorization)
        if who is None:
            return err(401, "authentication_required")
        a = conn.execute(
            "SELECT attachment_id, room_id, file_name, classification, content_text FROM chat.attachments WHERE attachment_id = %s",
            (attachment_id,),
        ).fetchone()
        if a is None:
            return err(404, "attachment_not_found")
        if not is_room_member(conn, a["room_id"], who["member_id"]):
            return err(403, "not_room_member")
        # 教材上の欠落：classification・assignee_member_id・retain_until を判定していない
        return {
            "attachment_id": a["attachment_id"],
            "file_name": a["file_name"],
            "classification": a["classification"],
            "content_text": a["content_text"],
        }


@app.get("/api/search")
def search(q: str = Query(min_length=1, max_length=64), authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        who = authenticate(conn, authorization)
        if who is None:
            return err(401, "authentication_required")
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        msg_hits = conn.execute(
            """
            SELECT m.message_id, m.room_id, m.body FROM chat.messages m
              JOIN chat.room_members rm ON rm.room_id = m.room_id AND rm.member_id = %s
             WHERE m.body ILIKE %s ORDER BY m.message_id
            """,
            (who["member_id"], like),
        ).fetchall()
        # 教材上の欠落：検索用の複製（attachment_previews）を、担当者・保持期限に関係なく返す
        att_hits = conn.execute(
            """
            SELECT p.attachment_id, p.room_id, p.file_name, p.preview_text FROM chat.attachment_previews p
              JOIN chat.room_members rm ON rm.room_id = p.room_id AND rm.member_id = %s
             WHERE p.preview_text ILIKE %s ORDER BY p.attachment_id
            """,
            (who["member_id"], like),
        ).fetchall()
        hits = [{"kind": "message", "ref": h["message_id"], "room_id": h["room_id"], "snippet": h["body"]} for h in msg_hits]
        hits += [
            {"kind": "attachment", "ref": h["attachment_id"], "room_id": h["room_id"], "file_name": h["file_name"], "snippet": h["preview_text"]}
            for h in att_hits
        ]
        return {"count": len(hits), "hits": hits}


@app.post("/api/account/password")
def change_password(body: PasswordIn, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        who = authenticate(conn, authorization)
        if who is None:
            return err(401, "authentication_required")
        m = conn.execute("SELECT password_hash FROM chat.members WHERE member_id = %s", (who["member_id"],)).fetchone()
        if not verify_password(body.current_password, m["password_hash"]):
            return err(403, "current_password_mismatch")
        conn.execute(
            "UPDATE chat.members SET password_hash = %s, password_changed_at = now() WHERE member_id = %s",
            (hash_password(body.new_password), who["member_id"]),
        )
        # 教材上の欠落：発行済みのセッション（第三者が作ったものを含む）を失効させていない
        return {"status": "password_changed"}
