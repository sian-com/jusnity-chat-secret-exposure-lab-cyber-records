"""教材用の架空の管理コンソール（main：脆弱構成）。チャットとは別のシステムという設定。

教材上の欠落（意図的）：チャットに書かれて第三者が読めた資格情報（ops_admin・ops_report）が
失効されず、そのままログインでき、発行済みのセッションも使い続けられる。
"""
import os
from typing import Optional

import psycopg
from fastapi import FastAPI, Header
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

from labcommon import bearer_token, new_token, token_hash, verify_password

SERVICE = "jusnity-chat-secret-lab"
COMPONENT = "console"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]

app = FastAPI(title="Lab Operations Console", docs_url=None, redoc_url=None, openapi_url=None)


class LoginIn(BaseModel):
    login_id: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


def get_conn() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def err(status: int, detail: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"detail": detail})


def authenticate(conn: psycopg.Connection, authorization: Optional[str]) -> Optional[dict]:
    token = bearer_token(authorization)
    if token is None:
        return None
    return conn.execute(
        """
        SELECT o.operator_id, o.login_id FROM console.sessions s
          JOIN console.operators o ON o.operator_id = s.operator_id
         WHERE s.token_hash = %s AND s.revoked_at IS NULL AND o.status = 'active'
        """,
        (token_hash(token),),
    ).fetchone()


@app.get("/ready")
def ready():
    try:
        with get_conn() as conn:
            n = conn.execute("SELECT count(*) AS n FROM console.operators").fetchone()["n"]
    except psycopg.Error:
        return err(503, "database_unavailable")
    return {"service": SERVICE, "component": COMPONENT, "variant": VARIANT, "operators_seeded": n}


@app.post("/api/login")
def login(body: LoginIn):
    with get_conn() as conn:
        op = conn.execute(
            "SELECT operator_id, password_hash, status FROM console.operators WHERE login_id = %s", (body.login_id,)
        ).fetchone()
        if op is None or op["status"] != "active" or not verify_password(body.password, op["password_hash"]):
            return err(401, "invalid_credentials")
        # 教材上の欠落：チャットに書かれた（第三者が読めた）資格情報かどうかを見ていない
        token = new_token("console")
        conn.execute(
            "INSERT INTO console.sessions (operator_id, token_hash) VALUES (%s, %s)", (op["operator_id"], token_hash(token))
        )
        return {"token": token, "operator_id": op["operator_id"]}


@app.get("/api/records")
def records(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        who = authenticate(conn, authorization)
        if who is None:
            return err(401, "authentication_required")
        rows = conn.execute(
            "SELECT record_id, applicant_code, applicant_name, phone, email, amount_yen, gift_item FROM console.applicant_records ORDER BY record_id"
        ).fetchall()
        return {"count": len(rows), "records": rows}
