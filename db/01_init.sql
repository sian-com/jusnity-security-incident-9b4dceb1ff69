-- 教材用の架空データだけを入れる初期化スクリプト（solution：多層修正済み）。
-- 実在の人物・会社・サービスのデータや構成を写したものではない。

-- 層3（DB最小権限）：アプリの接続ロールは SUPERUSER にしない。必要な列・操作だけを末尾で GRANT する。
CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;

CREATE TABLE lab_users (
    user_id                integer PRIMARY KEY,
    account_ref            text NOT NULL UNIQUE,
    nickname               text NOT NULL,
    email                  text NOT NULL,
    -- 旧認証方式のパスワード関連情報（今のログインでは使わない）。02_retire_legacy_auth.sql で中身ごと廃棄する
    legacy_password_digest text,
    created_at             timestamptz NOT NULL DEFAULT now(),
    updated_at             timestamptz NOT NULL DEFAULT now()
);

-- 今のログイン方式（教材では Bearer トークン）。旧認証方式の情報は参照しない
CREATE TABLE lab_account_tokens (
    token   text PRIMARY KEY,
    user_id integer NOT NULL REFERENCES lab_users (user_id)
);

CREATE TABLE lab_ledger_entries (
    entry_id   serial PRIMARY KEY,
    user_id    integer NOT NULL REFERENCES lab_users (user_id),
    entry_date date NOT NULL,
    category   text NOT NULL,
    amount     integer NOT NULL,
    memo       text NOT NULL DEFAULT ''
);

-- 登録情報の書き込みの記録・警告・通知の置き場所（main では何も書き込まれない）
CREATE TABLE lab_profile_audit (
    audit_id       bigserial PRIMARY KEY,
    actor_user_id  integer,
    target_user_id integer,
    endpoint_kind  text NOT NULL,
    decision       text NOT NULL,
    changed_fields text NOT NULL DEFAULT '',
    created_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE lab_security_alerts (
    alert_id      bigserial PRIMARY KEY,
    alert_kind    text NOT NULL,
    actor_user_id integer,
    detail        text NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE lab_mail_outbox (
    mail_id    bigserial PRIMARY KEY,
    user_id    integer,
    to_address text NOT NULL,
    template   text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO lab_users (user_id, account_ref, nickname, email, legacy_password_digest) VALUES
    (1, 'acct-0001', '山田 太郎', 'taro.yamada@example.invalid',     'LEGACY-DEMO-DIGEST-0001'),
    (2, 'acct-0002', '佐藤 花子', 'hanako.sato@example.invalid',     'LEGACY-DEMO-DIGEST-0002'),
    (3, 'acct-0003', '鈴木 一郎', 'ichiro.suzuki@example.invalid',   'LEGACY-DEMO-DIGEST-0003'),
    (4, 'acct-0004', '高橋 美咲', 'misaki.takahashi@example.invalid', 'LEGACY-DEMO-DIGEST-0004'),
    (5, 'acct-0005', '外部 試験', 'outsider.demo@example.invalid',   'LEGACY-DEMO-DIGEST-0005');

INSERT INTO lab_account_tokens (token, user_id) VALUES
    ('tok_user_yamada', 1),
    ('tok_user_sato', 2),
    ('tok_user_suzuki', 3),
    ('tok_user_takahashi', 4),
    ('tok_user_outsider', 5);

INSERT INTO lab_ledger_entries (user_id, entry_date, category, amount, memo) VALUES
    (1, '2026-09-01', '食費', 3200, '東京都サンプル区のスーパー'),
    (1, '2026-09-03', '交通費', 840, ''),
    (2, '2026-09-02', '日用品', 1580, ''),
    (2, '2026-09-05', '食費', 2750, ''),
    (3, '2026-09-04', '光熱費', 6400, ''),
    (4, '2026-09-06', '通信費', 3300, '連絡先 090-0000-0041'),
    (5, '2026-09-07', '食費', 1000, '');

-- 層3（DB最小権限）：テーブルは postgres が所有し、lab_app には次の列・操作だけを許す。
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO lab_app;

-- 登録情報：読むのは画面に要る列だけ。書き換えられるのはニックネーム・メール・更新日時だけ
GRANT SELECT (user_id, account_ref, nickname, email, created_at, updated_at) ON lab_users TO lab_app;
GRANT UPDATE (nickname, email, updated_at) ON lab_users TO lab_app;
-- 今のログイン方式：読むだけ
GRANT SELECT (token, user_id) ON lab_account_tokens TO lab_app;
-- 家計簿：読む・追加するだけ（更新・削除はしない）
GRANT SELECT, INSERT ON lab_ledger_entries TO lab_app;
GRANT USAGE ON SEQUENCE lab_ledger_entries_entry_id_seq TO lab_app;
-- 記録・警告・通知：追加だけ（更新・削除・TRUNCATE は不可）。検知に要る3列だけ読める
GRANT INSERT ON lab_profile_audit, lab_security_alerts, lab_mail_outbox TO lab_app;
GRANT SELECT (actor_user_id, target_user_id, created_at) ON lab_profile_audit TO lab_app;
GRANT USAGE ON SEQUENCE lab_profile_audit_audit_id_seq, lab_security_alerts_alert_id_seq, lab_mail_outbox_mail_id_seq TO lab_app;
