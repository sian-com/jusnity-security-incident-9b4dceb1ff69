"""教材用の家計簿デモ API（solution：多層修正済み）。

実在のサービス・システムの実装を写したものではない。公式発表が明かしていない
「不具合の種類」「書き込みの経路」は、教材として創作した最小の形で置き換えている。

層1（書き込み認可）：旧アプリ互換の同期処理でも、書き換える相手をログイン中の本人に限る。
層2（旧認証情報の最小化）：旧認証方式の情報は受け取っても保存しない（DB からは移行で廃棄済み）。
層4（検知・通知）：書き込みの試行を値なしで記録し、複数アカウントへの書き込み試行に警告を立て、
                  メールアドレスが変わったら元の宛先への通知を積む。
"""
import os
from datetime import date
from typing import Iterable, Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field

SERVICE_ID = "jusnity-profile-overwrite-lab"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]
EMAIL_PATTERN = r"^[^@\s]+@[^@\s]+$"

# 層4：1人の操作者が FANOUT_WINDOW_MINUTES 分以内に自分以外の FANOUT_THRESHOLD アカウント以上へ
# 書き込もうとしたら（許可・拒否を問わず）警告を立てる
FANOUT_WINDOW_MINUTES = 10
FANOUT_THRESHOLD = 3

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


def record_audit(conn, actor_id, target_id, endpoint_kind: str, decision: str, fields: Iterable[str]) -> None:
    """層4：書き込みの試行を記録する。項目の名前だけを残し、値（ニックネーム・メール等）は残さない。"""
    conn.execute(
        "INSERT INTO lab_profile_audit (actor_user_id, target_user_id, endpoint_kind, decision, changed_fields) "
        "VALUES (%s, %s, %s, %s, %s)",
        (actor_id, target_id, endpoint_kind, decision, ",".join(sorted(fields))),
    )


def detect_cross_account_fanout(conn, actor_id: int) -> None:
    """層4：同じ操作者が短時間に複数の他人のアカウントへ書き込もうとしていたら警告を立てる。"""
    n = conn.execute(
        "SELECT count(DISTINCT target_user_id) AS n FROM lab_profile_audit "
        "WHERE actor_user_id = %s AND target_user_id IS NOT NULL AND target_user_id <> %s "
        "AND created_at > now() - make_interval(mins => %s)",
        (actor_id, actor_id, FANOUT_WINDOW_MINUTES),
    ).fetchone()["n"]
    if n >= FANOUT_THRESHOLD:
        conn.execute(
            "INSERT INTO lab_security_alerts (alert_kind, actor_user_id, detail) VALUES (%s, %s, %s)",
            ("cross_account_write_fanout", actor_id, f"distinct_targets={n} window_minutes={FANOUT_WINDOW_MINUTES}"),
        )


def apply_own_profile_update(conn, user, fields: dict, endpoint_kind: str):
    """本人の登録情報だけを書き換え、記録と（メールが変わったら）元の宛先への通知を残す。"""
    row = conn.execute(
        "UPDATE lab_users SET nickname = coalesce(%s, nickname), email = coalesce(%s, email), "
        "updated_at = now() WHERE user_id = %s RETURNING nickname, email",
        (fields.get("nickname"), fields.get("email"), user["user_id"]),
    ).fetchone()
    record_audit(conn, user["user_id"], user["user_id"], endpoint_kind, "allowed", fields.keys())
    if "email" in fields and fields["email"] != user["email"]:
        # 層4：元のメールアドレス宛てに「変更されました」の通知を積む（新しいアドレスは載せない）
        conn.execute(
            "INSERT INTO lab_mail_outbox (user_id, to_address, template) VALUES (%s, %s, %s)",
            (user["user_id"], user["email"], "email_changed_notice"),
        )
    return row


class ProfileUpdate(BaseModel):
    nickname: Optional[str] = Field(default=None, min_length=1, max_length=40)
    email: Optional[str] = Field(default=None, min_length=3, max_length=254, pattern=EMAIL_PATTERN)


class LegacyProfileSync(BaseModel):
    """旧アプリ（旧認証方式の時代のクライアント）が送ってくる同期データ。

    層2：legacy_password_digest などの旧認証方式の情報は受け付けない（届いても捨てる）。
    """

    model_config = ConfigDict(extra="ignore")

    # PostgreSQL の integer（32-bit 符号付き）の正の範囲に収め、範囲外入力で 500 を起こさない
    user_id: int = Field(ge=1, le=2_147_483_647)
    nickname: Optional[str] = Field(default=None, min_length=1, max_length=40)
    email: Optional[str] = Field(default=None, min_length=3, max_length=254, pattern=EMAIL_PATTERN)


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
            record_audit(conn, None, None, "me_profile", "denied_unauthenticated", fields.keys())
            conn.commit()
            raise HTTPException(status_code=401, detail="authentication_required")
        if not fields:
            raise HTTPException(status_code=400, detail="no_fields")
        row = apply_own_profile_update(conn, user, fields, "me_profile")
    return {"user_id": user["user_id"], "nickname": row["nickname"], "email": row["email"]}


@app.post("/api/legacy/profile-sync")
def legacy_profile_sync(body: LegacyProfileSync, authorization: Optional[str] = Header(default=None)):
    """旧アプリ向けの互換処理。層1：書き換える相手をログイン中の本人に限る。"""
    fields = body.model_dump(exclude_none=True, exclude={"user_id"})
    with connect() as conn:
        user = current_user(conn, authorization)
        if user is None:
            record_audit(conn, None, body.user_id, "legacy_sync", "denied_unauthenticated", fields.keys())
            conn.commit()
            raise HTTPException(status_code=401, detail="authentication_required")
        if body.user_id != user["user_id"]:
            record_audit(conn, user["user_id"], body.user_id, "legacy_sync", "denied_forbidden", fields.keys())
            detect_cross_account_fanout(conn, user["user_id"])
            conn.commit()
            # 存在しない ID でも同じ応答にして、ID の有無を探れないようにする
            raise HTTPException(status_code=403, detail="forbidden")
        if not fields:
            raise HTTPException(status_code=400, detail="no_fields")
        apply_own_profile_update(conn, user, fields, "legacy_sync")
    # 書き込みの結果だけを返し、登録情報は返さない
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
