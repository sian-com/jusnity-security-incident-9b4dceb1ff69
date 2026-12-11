"""教材用の家計簿デモ API（main：意図的に脆弱な構成）。

実在のサービス・システムの実装を写したものではない。公式発表が明かしていない
「不具合の種類」「書き込みの経路」は、教材として創作した最小の形で置き換えている。
"""
import os
from datetime import date
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

SERVICE_ID = "jusnity-profile-overwrite-lab"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]
EMAIL_PATTERN = r"^[^@\s]+@[^@\s]+$"

app = FastAPI(title="Lab Ledger Demo", docs_url=None, redoc_url=None, openapi_url=None)


def connect():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def bearer_token(authorization: Optional[str]) -> Optional[str]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization[len("Bearer "):].strip()
    return token or None


def current_user(conn, authorization: Optional[str]):
    """今のログイン方式（Bearer トークン）で本人を特定する。旧認証方式の情報は使わない。"""
    token = bearer_token(authorization)
    if token is None:
        return None
    return conn.execute(
        "SELECT u.user_id, u.nickname, u.email FROM lab_account_tokens t "
        "JOIN lab_users u ON u.user_id = t.user_id WHERE t.token = %s",
        (token,),
    ).fetchone()


class ProfileUpdate(BaseModel):
    nickname: Optional[str] = Field(default=None, min_length=1, max_length=40)
    email: Optional[str] = Field(default=None, min_length=3, max_length=254, pattern=EMAIL_PATTERN)


class LegacyProfileSync(BaseModel):
    """旧アプリ（旧認証方式の時代のクライアント）が送ってくる同期データ。"""

    user_id: int
    nickname: Optional[str] = Field(default=None, min_length=1, max_length=40)
    email: Optional[str] = Field(default=None, min_length=3, max_length=254, pattern=EMAIL_PATTERN)
    legacy_password_digest: Optional[str] = Field(default=None, max_length=200)


class LedgerEntryIn(BaseModel):
    entry_date: date
    category: str = Field(min_length=1, max_length=20)
    amount: int = Field(ge=1, le=10_000_000)
    memo: str = Field(default="", max_length=100)


@app.get("/ready")
def ready():
    with connect() as conn:
        n = conn.execute("SELECT count(user_id) AS n FROM lab_users").fetchone()["n"]
    return {"service": SERVICE_ID, "variant": VARIANT, "users_seeded": n}


@app.get("/api/me")
def read_me(authorization: Optional[str] = Header(default=None)):
    with connect() as conn:
        user = current_user(conn, authorization)
    if user is None:
        raise HTTPException(status_code=401, detail="authentication_required")
    return {"user_id": user["user_id"], "nickname": user["nickname"], "email": user["email"]}


@app.patch("/api/me/profile")
def update_my_profile(body: ProfileUpdate, authorization: Optional[str] = Header(default=None)):
    """今のアプリの登録情報の変更。書き換える相手はログイン中の本人に固定されている。"""
    fields = body.model_dump(exclude_none=True)
    with connect() as conn:
        user = current_user(conn, authorization)
        if user is None:
            raise HTTPException(status_code=401, detail="authentication_required")
        if not fields:
            raise HTTPException(status_code=400, detail="no_fields")
        row = conn.execute(
            "UPDATE lab_users SET nickname = coalesce(%s, nickname), email = coalesce(%s, email), "
            "updated_at = now() WHERE user_id = %s RETURNING nickname, email",
            (fields.get("nickname"), fields.get("email"), user["user_id"]),
        ).fetchone()
        # 足りない点：変更の記録も、元のメールアドレスへの通知も残さない
    return {"user_id": user["user_id"], "nickname": row["nickname"], "email": row["email"]}


@app.post("/api/legacy/profile-sync")
def legacy_profile_sync(body: LegacyProfileSync, authorization: Optional[str] = Header(default=None)):
    """旧アプリ向けの互換処理（移行後も残っている）。"""
    with connect() as conn:
        user = current_user(conn, authorization)
        if user is None:
            raise HTTPException(status_code=401, detail="authentication_required")
        # 不具合：ログインしているかは確かめるが、body の user_id がログイン中の本人かを確かめていない。
        # そのため、ログインできる人なら誰でも、他人の登録情報（旧認証方式の情報を含む）を書き換えられる。
        conn.execute(
            "UPDATE lab_users SET nickname = coalesce(%s, nickname), email = coalesce(%s, email), "
            "legacy_password_digest = coalesce(%s, legacy_password_digest), updated_at = now() "
            "WHERE user_id = %s",
            (body.nickname, body.email, body.legacy_password_digest, body.user_id),
        )
        # 足りない点：書き込みの試行を記録せず、複数アカウントへの書き込みにも気づけない
    # 書き込みの結果だけを返し、元の登録情報は返さない（読み取りはできない形）
    return {"result": "synced"}


@app.get("/api/me/ledger")
def read_my_ledger(authorization: Optional[str] = Header(default=None)):
    with connect() as conn:
        user = current_user(conn, authorization)
        if user is None:
            raise HTTPException(status_code=401, detail="authentication_required")
        rows = conn.execute(
            "SELECT entry_id, entry_date, category, amount, memo FROM lab_ledger_entries "
            "WHERE user_id = %s ORDER BY entry_id",
            (user["user_id"],),
        ).fetchall()
    items = [{**r, "entry_date": r["entry_date"].isoformat()} for r in rows]
    return {"count": len(items), "items": items}


@app.post("/api/me/ledger", status_code=201)
def add_my_ledger_entry(body: LedgerEntryIn, authorization: Optional[str] = Header(default=None)):
    with connect() as conn:
        user = current_user(conn, authorization)
        if user is None:
            raise HTTPException(status_code=401, detail="authentication_required")
        row = conn.execute(
            "INSERT INTO lab_ledger_entries (user_id, entry_date, category, amount, memo) "
            "VALUES (%s, %s, %s, %s, %s) RETURNING entry_id",
            (user["user_id"], body.entry_date, body.category, body.amount, body.memo),
        ).fetchone()
    return {"entry_id": row["entry_id"]}
