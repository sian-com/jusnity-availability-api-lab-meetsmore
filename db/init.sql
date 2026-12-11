-- 教材用の架空データだけを入れる（実在の人物・事業者・依頼とは関係ありません）
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- アプリの接続ロールはスーパーユーザーにしない（最小権限は末尾でGRANTする）
CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass';

CREATE TABLE lab_users (
    user_id       INTEGER PRIMARY KEY,
    email         TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('customer', 'pro')),
    display_name  TEXT NOT NULL
);

CREATE TABLE lab_sessions (
    token      TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES lab_users(user_id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 事業者（プロ）
CREATE TABLE pros (
    pro_id        INTEGER PRIMARY KEY,
    user_id       INTEGER NOT NULL UNIQUE REFERENCES lab_users(user_id),
    business_name TEXT NOT NULL,
    category      TEXT NOT NULL
);

-- 事業者の予定。ポータル経由の予定は依頼に結び付いた顧客の情報を持ち、
-- 外部カレンダーから連携された予定は件名だけを持つ
CREATE TABLE schedule_events (
    event_id           INTEGER PRIMARY KEY,
    pro_id             INTEGER NOT NULL REFERENCES pros(pro_id),
    starts_at          TIMESTAMP NOT NULL,
    ends_at            TIMESTAMP NOT NULL,
    event_source       TEXT NOT NULL CHECK (event_source IN ('portal', 'external_calendar')),
    request_no         TEXT,
    customer_member_no TEXT,
    customer_address   TEXT,
    customer_phone     TEXT,
    meeting_url        TEXT,
    external_title     TEXT
);

-- ログイン試行の記録（main ではアプリが書き込んでいない）
CREATE TABLE login_attempts (
    attempt_id BIGSERIAL PRIMARY KEY,
    email_norm TEXT NOT NULL,
    source_ip  TEXT NOT NULL,
    succeeded  BOOLEAN NOT NULL,
    outcome    TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 取得の監査記録（main ではアプリが書き込んでいない）
CREATE TABLE access_audit_logs (
    log_id         BIGSERIAL PRIMARY KEY,
    actor_user_id  INTEGER,
    endpoint_kind  TEXT NOT NULL,
    target_ref     TEXT NOT NULL,
    decision       TEXT NOT NULL,
    returned_count INTEGER NOT NULL DEFAULT 0,
    source_ip      TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 不審なアクセスの検知記録（main ではアプリが書き込んでいない）
CREATE TABLE security_alerts (
    alert_id      BIGSERIAL PRIMARY KEY,
    actor_user_id INTEGER,
    alert_kind    TEXT NOT NULL,
    detail        TEXT NOT NULL,
    source_ip     TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO lab_users (user_id, email, password_hash, role, display_name) VALUES
    (1,  'yamada@example.invalid',   crypt('demo-pass-c01', gen_salt('bf', 6)), 'customer', '山田 太郎'),
    (2,  'sato@example.invalid',     crypt('demo-pass-c02', gen_salt('bf', 6)), 'customer', '佐藤 花子'),
    (3,  'suzuki@example.invalid',   crypt('demo-pass-c03', gen_salt('bf', 6)), 'customer', '鈴木 一郎'),
    (4,  'ito@example.invalid',      crypt('demo-pass-c04', gen_salt('bf', 6)), 'customer', '伊藤 美咲'),
    (5,  'watanabe@example.invalid', crypt('demo-pass-c05', gen_salt('bf', 6)), 'customer', '渡辺 健太'),
    (6,  'nakamura@example.invalid', crypt('demo-pass-c06', gen_salt('bf', 6)), 'customer', '中村 彩'),
    (11, 'pro-a@example.invalid',    crypt('demo-pass-p11', gen_salt('bf', 6)), 'pro', 'サンプル清掃サービス'),
    (12, 'pro-b@example.invalid',    crypt('demo-pass-p12', gen_salt('bf', 6)), 'pro', 'サンプル引越センター'),
    (13, 'pro-c@example.invalid',    crypt('demo-pass-p13', gen_salt('bf', 6)), 'pro', 'サンプル便利サービス'),
    (14, 'pro-d@example.invalid',    crypt('demo-pass-p14', gen_salt('bf', 6)), 'pro', 'サンプル庭木手入れ'),
    (15, 'pro-e@example.invalid',    crypt('demo-pass-p15', gen_salt('bf', 6)), 'pro', 'サンプル家事代行'),
    (16, 'pro-f@example.invalid',    crypt('demo-pass-p16', gen_salt('bf', 6)), 'pro', 'サンプル写真スタジオ'),
    (17, 'pro-g@example.invalid',    crypt('demo-pass-p17', gen_salt('bf', 6)), 'pro', 'サンプル塗装工房'),
    (18, 'pro-h@example.invalid',    crypt('demo-pass-p18', gen_salt('bf', 6)), 'pro', 'サンプル学習教室');

INSERT INTO pros (pro_id, user_id, business_name, category) VALUES
    (501, 11, 'サンプル清掃サービス', 'cleaning'),
    (502, 12, 'サンプル引越センター', 'moving'),
    (503, 13, 'サンプル便利サービス', 'handyman'),
    (504, 14, 'サンプル庭木手入れ', 'garden'),
    (505, 15, 'サンプル家事代行', 'housekeeping'),
    (506, 16, 'サンプル写真スタジオ', 'photo'),
    (507, 17, 'サンプル塗装工房', 'painting'),
    (508, 18, 'サンプル学習教室', 'tutoring');

INSERT INTO schedule_events
    (event_id, pro_id, starts_at, ends_at, event_source, request_no, customer_member_no, customer_address, customer_phone, meeting_url, external_title) VALUES
    (7001, 501, '2026-11-20 10:00', '2026-11-20 11:00', 'portal', 'REQ-70001', 'CM-30001', '東京都サンプル区1-2-3', '090-0000-0001', 'https://meet.example.invalid/lab-7001', NULL),
    -- 事業者が住所欄に顧客の苗字まで書き込んだ予定
    (7002, 501, '2026-11-20 13:00', '2026-11-20 14:30', 'portal', 'REQ-70002', 'CM-30002', '東京都サンプル区2-3-4 渡辺様', '090-0000-0002', NULL, NULL),
    (7003, 501, '2026-11-20 16:00', '2026-11-20 17:00', 'external_calendar', NULL, NULL, NULL, NULL, NULL, '見積訪問 伊藤様'),
    (7004, 502, '2026-11-21 09:00', '2026-11-21 10:00', 'portal', 'REQ-70003', 'CM-30003', '東京都サンプル区3-4-5', '090-0000-0003', 'https://meet.example.invalid/lab-7004', NULL),
    (7005, 502, '2026-11-21 15:00', '2026-11-21 16:00', 'external_calendar', NULL, NULL, NULL, NULL, NULL, '打合せ 中村様'),
    (7006, 503, '2026-11-22 09:00', '2026-11-22 10:00', 'portal', 'REQ-70004', 'CM-30004', '東京都サンプル区4-5-6', '090-0000-0004', NULL, NULL),
    (7007, 504, '2026-11-22 10:00', '2026-11-22 11:00', 'portal', 'REQ-70005', 'CM-30005', '東京都サンプル区5-6-7', '090-0000-0005', NULL, NULL),
    (7008, 505, '2026-11-22 11:00', '2026-11-22 12:00', 'portal', 'REQ-70006', 'CM-30006', '東京都サンプル区6-7-8', '090-0000-0006', 'https://meet.example.invalid/lab-7008', NULL),
    (7009, 506, '2026-11-22 13:00', '2026-11-22 14:00', 'portal', 'REQ-70007', 'CM-30007', '東京都サンプル区7-8-9', '090-0000-0007', NULL, NULL),
    (7010, 507, '2026-11-22 14:00', '2026-11-22 15:00', 'portal', 'REQ-70008', 'CM-30008', '東京都サンプル区8-9-10', '090-0000-0008', NULL, NULL),
    (7011, 508, '2026-11-22 15:00', '2026-11-22 16:00', 'portal', 'REQ-70009', 'CM-30009', '東京都サンプル区9-10-11', '090-0000-0009', 'https://meet.example.invalid/lab-7011', NULL);

-- 最小権限：必要な表に必要な操作だけを与える。
-- 監査・検知・試行の各表は追記専用（INSERT と、件数確認のための SELECT のみ）で、
-- UPDATE/DELETE を与えないため、アプリ側から記録を消す・書き換えることはできない。
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;

GRANT SELECT ON lab_users, pros, schedule_events TO lab_app;
GRANT SELECT, INSERT ON lab_sessions TO lab_app;
GRANT SELECT, INSERT ON login_attempts, access_audit_logs, security_alerts TO lab_app;

GRANT USAGE, SELECT ON SEQUENCE
    login_attempts_attempt_id_seq,
    access_audit_logs_log_id_seq,
    security_alerts_alert_id_seq TO lab_app;
