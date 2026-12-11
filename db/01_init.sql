-- 教材用の架空データだけを入れる初期化スクリプト（main：脆弱な構成）。
-- 実在の人物・会社・サービスのデータや構成を写したものではない。

-- 設定の不備：アプリの接続ロールが SUPERUSER。アプリが乗っ取られたり処理に不具合があったりすると、
-- 認証情報・家計簿・監査記録までどれでも書き換え・削除できてしまう。
CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass' SUPERUSER;

CREATE TABLE lab_users (
    user_id                integer PRIMARY KEY,
    account_ref            text NOT NULL UNIQUE,
    nickname               text NOT NULL,
    email                  text NOT NULL,
    -- 旧認証方式のパスワード関連情報。今のログイン（lab_account_tokens）では使っていないが、移行後も残っている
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
