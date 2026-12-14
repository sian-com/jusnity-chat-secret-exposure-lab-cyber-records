-- 教材用の架空データ（main：脆弱構成）。実在の人物・組織・サービスとは関係ありません。
-- パスワードはすべて教材用の固定値で、PBKDF2-SHA256 のハッシュだけを保存する。

REVOKE CONNECT ON DATABASE lab_chat FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;

CREATE ROLE chat_app LOGIN PASSWORD 'chat_app_demo_pass' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
CREATE ROLE console_app LOGIN PASSWORD 'console_app_demo_pass' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
GRANT CONNECT ON DATABASE lab_chat TO chat_app, console_app;

-- =====================================================================
-- 業務チャット（chat スキーマ）
-- =====================================================================
CREATE SCHEMA chat;

CREATE TABLE chat.members (
    member_id           INTEGER PRIMARY KEY,
    login_id            TEXT NOT NULL UNIQUE,
    display_name        TEXT NOT NULL,
    password_hash       TEXT NOT NULL,
    totp_secret         TEXT,                       -- NULL＝2段階認証が未設定
    status              TEXT NOT NULL CHECK (status IN ('active', 'suspended')),
    password_changed_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE chat.sessions (
    session_id   SERIAL PRIMARY KEY,
    member_id    INTEGER NOT NULL REFERENCES chat.members(member_id),
    token_hash   TEXT NOT NULL UNIQUE,              -- トークンそのものは保存しない（SHA-256）
    device_label TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at   TIMESTAMPTZ
);

CREATE TABLE chat.rooms (
    room_id   INTEGER PRIMARY KEY,
    room_name TEXT NOT NULL
);

CREATE TABLE chat.room_members (
    room_id   INTEGER NOT NULL REFERENCES chat.rooms(room_id),
    member_id INTEGER NOT NULL REFERENCES chat.members(member_id),
    PRIMARY KEY (room_id, member_id)
);

CREATE TABLE chat.messages (
    message_id       SERIAL PRIMARY KEY,
    room_id          INTEGER NOT NULL REFERENCES chat.rooms(room_id),
    sender_member_id INTEGER NOT NULL REFERENCES chat.members(member_id),
    body             TEXT NOT NULL,
    posted_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 添付ファイルの本体。classification / assignee_member_id / retain_until の欄はあるが、main のアプリは判定に使っていない。
CREATE TABLE chat.attachments (
    attachment_id      INTEGER PRIMARY KEY,
    message_id         INTEGER NOT NULL REFERENCES chat.messages(message_id),
    room_id            INTEGER NOT NULL REFERENCES chat.rooms(room_id),
    file_name          TEXT NOT NULL,
    classification     TEXT NOT NULL CHECK (classification IN ('general', 'personal_data')),
    assignee_member_id INTEGER REFERENCES chat.members(member_id),   -- 個人情報を扱う案件の担当者
    content_text       TEXT NOT NULL,
    uploaded_at        TIMESTAMPTZ NOT NULL,
    retain_until       TIMESTAMPTZ                                   -- 保持期限（NULL＝期限なし）
);

-- 検索用に添付の中身を写した複製。外部キーを持たない独立した表なので、本体を消しても自動では消えない。
CREATE TABLE chat.attachment_previews (
    preview_id    SERIAL PRIMARY KEY,
    attachment_id INTEGER NOT NULL,
    room_id       INTEGER NOT NULL,
    file_name     TEXT NOT NULL,
    preview_text  TEXT NOT NULL
);

-- 閲覧・ダウンロードの記録用の表。main のアプリは何も書き込まない。
CREATE TABLE chat.access_audit_logs (
    log_id          BIGSERIAL PRIMARY KEY,
    actor_member_id INTEGER,
    session_id      INTEGER,
    action          TEXT NOT NULL,
    target_ref      TEXT NOT NULL,
    decision        TEXT NOT NULL,
    returned_count  INTEGER NOT NULL DEFAULT 0,
    logged_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 架空の利用者。佐藤 花子のパスワード（Chat-Demo-Pass-1117）は「第三者に既に知られている」前提で始める。
INSERT INTO chat.members (member_id, login_id, display_name, password_hash, totp_secret, status, password_changed_at) VALUES
  (1, 'sato.hanako',   '佐藤 花子（営業）',       'pbkdf2_sha256$60000$c016ba9e449608684fb1004e8e1a9f99$8e9a41fee0903bea31be6bfba401c71dc0c3130ad5aa0d5e64d05aa82c425016', NULL, 'active',    now() - interval '60 days'),
  (2, 'suzuki.ichiro', '鈴木 一郎（案件担当）',   'pbkdf2_sha256$60000$bd51f6e5ec698d1f0c69669f7f2c9a40$39b7c91427bf8b147f735801be8598995cff752dfc0df1dfc01726d870b2098f', NULL, 'active',    now() - interval '60 days'),
  (3, 'tanaka.jiro',   '田中 次郎（取引先）',     'pbkdf2_sha256$60000$885cd759dda7e30675fa7f2ff221d444$86f178569fcf54a1319a95a814777b7275297143b8f1ac6aa9a54f4be5264f24', NULL, 'active',    now() - interval '60 days'),
  (4, 'former.staff',  '高橋 三郎（退職・停止済み）', 'pbkdf2_sha256$60000$59b5e31a6916cd5e87a8f98ba7f28ad9$d4df780fee5038e01ac9bf5167f127d4b071aa6e0a33c926b1cbb08fe877ed50', NULL, 'suspended', now() - interval '60 days');

-- 発行済みのセッション（教材用の固定トークン。DB には SHA-256 だけを入れる）
INSERT INTO chat.sessions (member_id, token_hash, device_label, created_at) VALUES
  (1, encode(sha256(convert_to('sess-demo-sato-laptop', 'UTF8')), 'hex'),        '本人の自席PC',                 now() - interval '3 hours'),
  (1, encode(sha256(convert_to('sess-demo-unknown-device', 'UTF8')), 'hex'),     '不明な端末（第三者が作成）',   now() - interval '2 hours'),
  (2, encode(sha256(convert_to('sess-demo-suzuki', 'UTF8')), 'hex'),             '鈴木の自席PC',                 now() - interval '1 hour'),
  (2, encode(sha256(convert_to('sess-demo-suzuki-old-tablet', 'UTF8')), 'hex'),  '鈴木の旧タブレット',           now() - interval '40 days'),
  (3, encode(sha256(convert_to('sess-demo-tanaka', 'UTF8')), 'hex'),             '田中の端末',                   now() - interval '1 hour'),
  (4, encode(sha256(convert_to('sess-demo-former-staff', 'UTF8')), 'hex'),       '退職者の端末（停止の直前に発行）', now() - interval '30 minutes');

INSERT INTO chat.rooms (room_id, room_name) VALUES
  (101, '案件A 進行（社内）'),
  (102, '取引先B 連絡'),
  (103, '全体連絡');

INSERT INTO chat.room_members (room_id, member_id) VALUES
  (101, 1), (101, 2),
  (102, 1), (102, 3),
  (103, 1), (103, 2), (103, 4);

INSERT INTO chat.messages (message_id, room_id, sender_member_id, body, posted_at) VALUES
  (1, 101, 2, '管理コンソールの共有アカウントです。ID: ops_admin / PW: Console-Demo-Pass-0417 （作業のときに使ってください）', now() - interval '200 days'),
  (2, 101, 1, '受領しました。今期の申込者名簿を添付します。',                                                         now() - interval '180 days'),
  (3, 102, 3, '集計画面の閲覧用です。ID: ops_report / パスワード: Report-Demo-Pass-0828',                              now() - interval '90 days'),
  (4, 102, 1, 'ありがとうございます。来週の打合せは火曜でお願いします。',                                             now() - interval '89 days'),
  (5, 101, 2, '最新の申込者名簿です（担当者のみ確認）。',                                                             now() - interval '5 days'),
  (6, 101, 1, '打合せ資料を添付します。',                                                                             now() - interval '2 days');
SELECT setval('chat.messages_message_id_seq', 6);

INSERT INTO chat.attachments (attachment_id, message_id, room_id, file_name, classification, assignee_member_id, content_text, uploaded_at, retain_until) VALUES
  (1, 2, 101, 'applicants_spring.csv', 'personal_data', 2,
   E'applicant_code,name,phone,email\nAP-0001,山田 太郎,090-0000-0011,taro.yamada@example.invalid\nAP-0002,中村 彩,090-0000-0012,aya.nakamura@example.invalid',
   now() - interval '180 days', now() - interval '150 days'),
  (2, 5, 101, 'applicants_latest.csv', 'personal_data', 2,
   E'applicant_code,name,phone,email\nAP-0101,伊藤 美咲,090-0000-0031,misaki.ito@example.invalid',
   now() - interval '5 days', now() + interval '25 days'),
  (3, 6, 101, 'meeting_agenda.txt', 'general', NULL,
   E'打合せ議題: 進行確認 / 次回日程 / 役割分担',
   now() - interval '2 days', NULL);

INSERT INTO chat.attachment_previews (attachment_id, room_id, file_name, preview_text)
SELECT attachment_id, room_id, file_name, content_text FROM chat.attachments ORDER BY attachment_id;

-- =====================================================================
-- 架空の管理コンソール（console スキーマ）。チャットとは別のシステムという設定。
-- =====================================================================
CREATE SCHEMA console;

CREATE TABLE console.operators (
    operator_id         INTEGER PRIMARY KEY,
    login_id            TEXT NOT NULL UNIQUE,
    password_hash       TEXT NOT NULL,
    status              TEXT NOT NULL CHECK (status IN ('active', 'suspended')),
    password_changed_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE console.sessions (
    session_id  SERIAL PRIMARY KEY,
    operator_id INTEGER NOT NULL REFERENCES console.operators(operator_id),
    token_hash  TEXT NOT NULL UNIQUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at  TIMESTAMPTZ
);

CREATE TABLE console.applicant_records (
    record_id      INTEGER PRIMARY KEY,
    applicant_code TEXT NOT NULL,
    applicant_name TEXT NOT NULL,
    phone          TEXT NOT NULL,
    email          TEXT NOT NULL,
    amount_yen     INTEGER NOT NULL,
    gift_item      TEXT NOT NULL
);

-- ops_admin と ops_report の資格情報はチャットに書かれている。ops_viewer はチャットに書かれていない。
INSERT INTO console.operators (operator_id, login_id, password_hash, status, password_changed_at) VALUES
  (1, 'ops_admin',  'pbkdf2_sha256$60000$26527aea1400fd0cd8a89e5e2d5baaf7$d5e06413208efd9f5edce469dd46bae874d4d79ecb35e8aa6d1f6b32eca226e4', 'active', now() - interval '210 days'),
  (2, 'ops_report', 'pbkdf2_sha256$60000$63571242bdcc2a4f77c19295d83f9680$7f30a949754854c429499ccd57696786c61ba36694ee386c22f9343a310958e3', 'active', now() - interval '100 days'),
  (3, 'ops_viewer', 'pbkdf2_sha256$60000$a3c1de87a54a912e315aede468a47086$c6d0f4cfaf683aa88355ad2424938a1518f2de29de62d80c1373cadc27404fff', 'active', now() - interval '30 days');

INSERT INTO console.sessions (operator_id, token_hash, created_at) VALUES
  (1, encode(sha256(convert_to('csess-demo-ops-admin', 'UTF8')), 'hex'),  now() - interval '6 hours'),
  (3, encode(sha256(convert_to('csess-demo-ops-viewer', 'UTF8')), 'hex'), now() - interval '1 hour');

INSERT INTO console.applicant_records (record_id, applicant_code, applicant_name, phone, email, amount_yen, gift_item) VALUES
  (1, 'AP-0001', '山田 太郎', '090-0000-0011', 'taro.yamada@example.invalid',   10000, '季節の果物セット'),
  (2, 'AP-0002', '中村 彩',   '090-0000-0012', 'aya.nakamura@example.invalid',  20000, '地域の工芸品'),
  (3, 'AP-0101', '伊藤 美咲', '090-0000-0031', 'misaki.ito@example.invalid',    30000, '加工食品の詰め合わせ');

-- =====================================================================
-- 権限（main）：アプリ用ロールは非スーパーユーザーで、自分のスキーマ以外には触れない。
-- ただし自分のスキーマの中では全表に読み書き・削除ができる（記録表の改ざんも可能）。
-- =====================================================================
GRANT USAGE ON SCHEMA chat TO chat_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA chat TO chat_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA chat TO chat_app;

GRANT USAGE ON SCHEMA console TO console_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA console TO console_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA console TO console_app;
