-- 層2（旧認証情報の最小化）：今のログイン（lab_account_tokens）で使っていない旧認証方式の情報を廃棄する。
-- 初期化のときに1回だけ流す移行処理（定期の処理ではない）。アプリ側も、この情報を受け取っても保存しない。
UPDATE lab_users SET legacy_password_digest = NULL;
ALTER TABLE lab_users DROP COLUMN legacy_password_digest;
-- 列を消しただけでは古い行の中身がファイルに残るため、表を書き直す（WAL・バックアップは教材の範囲外）
VACUUM FULL lab_users;
