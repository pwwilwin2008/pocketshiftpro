-- PocketShift Relational SQL Schema (PostgreSQL on Render / SQLite Compatible)

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name VARCHAR(120) NOT NULL,
    phone VARCHAR(24) NOT NULL,
    email VARCHAR(160),
    google_sub VARCHAR(128),
    firebase_uid VARCHAR(128),
    password_hash VARCHAR(255),
    role VARCHAR(24) NOT NULL,
    location VARCHAR(120) NOT NULL DEFAULT 'Kerala',
    preferred_lang VARCHAR(12) NOT NULL DEFAULT 'en',
    institution_type VARCHAR(120),
    skills TEXT,
    business_name VARCHAR(160),
    registration_completed BOOLEAN NOT NULL DEFAULT 0,
    registration_fee_paid BOOLEAN NOT NULL DEFAULT 0,
    subscription_plan VARCHAR(48) NOT NULL DEFAULT 'student_monthly_100',
    subscription_started_at TIMESTAMP,
    subscription_expires_at TIMESTAMP,
    subscription_waived_by_admin BOOLEAN NOT NULL DEFAULT 0,
    terms_accepted BOOLEAN NOT NULL DEFAULT 0,
    terms_accepted_at TIMESTAMP,
    autopay_enabled BOOLEAN NOT NULL DEFAULT 0,
    autopay_mandate_id VARCHAR(80),
    autopay_upi_id VARCHAR(120),
    autopay_upi_app VARCHAR(40),
    autopay_next_charge_at TIMESTAMP,
    upi_id VARCHAR(120),
    bank_upi_id VARCHAR(120),
    wallet_balance REAL NOT NULL DEFAULT 0,
    total_bank_wages_earned REAL NOT NULL DEFAULT 0,
    pocket_shift_credits REAL NOT NULL DEFAULT 0,
    pocket_goal REAL NOT NULL DEFAULT 3000,
    upi_outgoing_volume REAL NOT NULL DEFAULT 0,
    upi_outgoing_month VARCHAR(10) NOT NULL DEFAULT '',
    upi_outgoing_monthly_volume REAL NOT NULL DEFAULT 0,
    referral_code VARCHAR(48),
    referred_by_user_id INTEGER,
    referral_total_count INTEGER NOT NULL DEFAULT 0,
    referral_cycle_count INTEGER NOT NULL DEFAULT 0,
    referral_total_earned REAL NOT NULL DEFAULT 0,
    aadhaar_number VARCHAR(32),
    pan_number VARCHAR(32),
    driving_license VARCHAR(48),
    kyc_selected_doc_type VARCHAR(32),
    kyc_masked_number VARCHAR(64),
    kyc_original_number_enc TEXT,
    dob VARCHAR(16),
    email_verified BOOLEAN NOT NULL DEFAULT 0,
    phone_verified BOOLEAN NOT NULL DEFAULT 0,
    phone_verified_at TIMESTAMP,
    phone_verification_method VARCHAR(48),
    kyc_photo_proof_file VARCHAR(255),
    kyc_photo_proof_mime VARCHAR(64),
    kyc_back_photo_proof_file VARCHAR(255),
    kyc_back_photo_proof_mime VARCHAR(64),
    business_reg_type VARCHAR(48),
    business_reg_number VARCHAR(80),
    business_proof_file VARCHAR(255),
    business_proof_mime VARCHAR(64),
    kyc_photo_proof_uploaded_at TIMESTAMP,
    kyc_verified BOOLEAN NOT NULL DEFAULT 0,
    kyc_status VARCHAR(24) NOT NULL DEFAULT 'not_submitted',
    kyc_verification_mode VARCHAR(64) NOT NULL DEFAULT 'not_submitted',
    kyc_provider_ref VARCHAR(120),
    kyc_provider_message TEXT,
    kyc_reviewed_by VARCHAR(160),
    kyc_review_note VARCHAR(300),
    kyc_submitted_at TIMESTAMP,
    kyc_verified_at TIMESTAMP,
    kyc_documents_json TEXT,
    kyc_history_json TEXT,
    account_suspended BOOLEAN NOT NULL DEFAULT 0,
    permanently_banned BOOLEAN NOT NULL DEFAULT 0,
    violation_strike_count INTEGER NOT NULL DEFAULT 0,
    vacancy_suspended_until TIMESTAMP,
    suspension_public_notice TEXT,
    rating_average REAL NOT NULL DEFAULT 5.0,
    rating_count INTEGER NOT NULL DEFAULT 0,
    last_login_at TIMESTAMP,
    deleted_at TIMESTAMP,
    token_version INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (phone, role),
    CHECK (wallet_balance >= 0),
    CHECK (pocket_shift_credits >= 0)
);

CREATE INDEX IF NOT EXISTS idx_users_phone ON users (phone);
CREATE INDEX IF NOT EXISTS idx_users_email ON users (email);
CREATE INDEX IF NOT EXISTS idx_users_role ON users (role);
CREATE INDEX IF NOT EXISTS idx_users_kyc_status ON users (kyc_status);
CREATE INDEX IF NOT EXISTS idx_users_referral_code ON users (referral_code);
CREATE INDEX IF NOT EXISTS idx_users_firebase_uid ON users (firebase_uid);

CREATE TABLE IF NOT EXISTS shifts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    merchant_id INTEGER NOT NULL REFERENCES users(id),
    title VARCHAR(160) NOT NULL,
    category VARCHAR(120) NOT NULL DEFAULT 'General',
    job_mode VARCHAR(20) NOT NULL DEFAULT 'offline',
    description TEXT NOT NULL DEFAULT '',
    location VARCHAR(140) NOT NULL DEFAULT 'Remote',
    shift_date VARCHAR(32),
    timing VARCHAR(120) NOT NULL DEFAULT 'Flexible',
    pay_amount REAL NOT NULL,
    poster_image TEXT,
    is_urgent_sos BOOLEAN NOT NULL DEFAULT 0,
    required_skills VARCHAR(300),
    vacancies_count INTEGER NOT NULL DEFAULT 1,
    status VARCHAR(24) NOT NULL DEFAULT 'open',
    assigned_student_id INTEGER REFERENCES users(id),
    arrival_otp VARCHAR(12),
    arrival_verified BOOLEAN NOT NULL DEFAULT 0,
    otp_verified_at TIMESTAMP,
    completed_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_shifts_merchant ON shifts (merchant_id);
CREATE INDEX IF NOT EXISTS idx_shifts_status ON shifts (status);

CREATE TABLE IF NOT EXISTS shift_applications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    shift_id INTEGER NOT NULL REFERENCES shifts(id),
    student_id INTEGER NOT NULL REFERENCES users(id),
    note TEXT NOT NULL DEFAULT '',
    screening_note TEXT,
    status VARCHAR(24) NOT NULL DEFAULT 'pending',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (shift_id, student_id)
);

CREATE TABLE IF NOT EXISTS work_progress_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    shift_id INTEGER NOT NULL REFERENCES shifts(id),
    student_id INTEGER NOT NULL REFERENCES users(id),
    merchant_id INTEGER NOT NULL REFERENCES users(id),
    milestone_title VARCHAR(160) NOT NULL,
    work_summary TEXT NOT NULL DEFAULT '',
    deliverable_url VARCHAR(300),
    checklist_json TEXT NOT NULL DEFAULT '[]',
    progress_percent INTEGER NOT NULL DEFAULT 0,
    hours_logged REAL NOT NULL DEFAULT 0,
    status VARCHAR(32) NOT NULL DEFAULT 'milestone_submitted',
    merchant_feedback TEXT,
    ai_summary TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS wallet_transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    tx_ref VARCHAR(64) NOT NULL UNIQUE,
    gateway_order_id VARCHAR(80),
    tx_type VARCHAR(16) NOT NULL,
    title VARCHAR(240) NOT NULL,
    amount REAL NOT NULL,
    upi_handle VARCHAR(120),
    utr_number VARCHAR(32),
    status VARCHAR(32) NOT NULL DEFAULT 'SUCCESS',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS payment_orders (
    order_id VARCHAR(80) PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    purpose VARCHAR(48) NOT NULL,
    amount REAL NOT NULL,
    mode VARCHAR(32) NOT NULL,
    merchant_upi_id VARCHAR(120) NOT NULL,
    upi_intent_url TEXT NOT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'pending',
    utr_number VARCHAR(32),
    razorpay_payment_id VARCHAR(80),
    reviewed_by VARCHAR(160),
    reviewed_at TIMESTAMP,
    review_note VARCHAR(300),
    idempotency_key VARCHAR(128) UNIQUE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    paid_at TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_payment_orders_user ON payment_orders (user_id);

CREATE TABLE IF NOT EXISTS used_utrs (
    utr_number VARCHAR(32) PRIMARY KEY,
    user_id INTEGER REFERENCES users(id),
    order_id VARCHAR(80),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS referral_rewards (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    referrer_user_id INTEGER NOT NULL REFERENCES users(id),
    referred_user_id INTEGER NOT NULL REFERENCES users(id),
    referred_user_name VARCHAR(120) NOT NULL,
    referral_code_used VARCHAR(48) NOT NULL,
    reward_amount_inr REAL NOT NULL,
    tier VARCHAR(48) NOT NULL,
    global_referral_number INTEGER NOT NULL,
    student_cycle_step INTEGER NOT NULL,
    restarted_cycle BOOLEAN NOT NULL DEFAULT 0,
    note TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_referral_rewards_referrer ON referral_rewards (referrer_user_id);

CREATE TABLE IF NOT EXISTS shop_reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    shift_id INTEGER REFERENCES shifts(id),
    shopkeeper_id INTEGER NOT NULL REFERENCES users(id),
    student_id INTEGER NOT NULL REFERENCES users(id),
    stars INTEGER NOT NULL,
    problem_from_merchant_side BOOLEAN NOT NULL DEFAULT 0,
    is_big_problem BOOLEAN NOT NULL DEFAULT 0,
    private_reason_enc TEXT,
    ai_credible BOOLEAN NOT NULL DEFAULT 1,
    ai_credibility_score INTEGER NOT NULL DEFAULT 0,
    ai_severity VARCHAR(32) NOT NULL DEFAULT 'none',
    ai_detected_categories_json TEXT NOT NULL DEFAULT '[]',
    ai_action_taken VARCHAR(48) NOT NULL DEFAULT 'none',
    ai_public_verdict TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_shop_reviews_shopkeeper ON shop_reviews (shopkeeper_id);
CREATE INDEX IF NOT EXISTS idx_shop_reviews_student ON shop_reviews (student_id);

CREATE TABLE IF NOT EXISTS free_registration_passes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    code VARCHAR(48) NOT NULL UNIQUE,
    role VARCHAR(24) NOT NULL DEFAULT 'student',
    target_phone VARCHAR(24),
    target_email VARCHAR(160),
    max_uses INTEGER NOT NULL DEFAULT 1,
    used_count INTEGER NOT NULL DEFAULT 0,
    auto_approve_kyc BOOLEAN NOT NULL DEFAULT 0,
    note VARCHAR(200) NOT NULL DEFAULT '',
    active BOOLEAN NOT NULL DEFAULT 1,
    created_by VARCHAR(160) NOT NULL,
    redeemed_by_json TEXT NOT NULL DEFAULT '[]',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS admin_settings (
    id INTEGER PRIMARY KEY,
    owner_email VARCHAR(160) NOT NULL,
    owner_phone VARCHAR(24),
    passcode_hash VARCHAR(255),
    owner_totp_secret_enc TEXT,
    owner_totp_enabled BOOLEAN NOT NULL DEFAULT 0,
    owner_token_version INTEGER NOT NULL DEFAULT 1,
    claimed_at TIMESTAMP,
    free_registration_test_mode BOOLEAN NOT NULL DEFAULT 0,
    free_test_auto_kyc BOOLEAN NOT NULL DEFAULT 0,
    total_platform_referrals INTEGER NOT NULL DEFAULT 0,
    global_cycle_count INTEGER NOT NULL DEFAULT 0,
    global_reset_threshold INTEGER NOT NULL DEFAULT 35
);

CREATE TABLE IF NOT EXISTS admin_team_members (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email VARCHAR(160) NOT NULL UNIQUE,
    phone VARCHAR(24) NOT NULL,
    name VARCHAR(120) NOT NULL,
    role VARCHAR(24) NOT NULL DEFAULT 'team',
    permissions_json TEXT NOT NULL DEFAULT '[]',
    passcode_hash VARCHAR(255) NOT NULL,
    token_version INTEGER NOT NULL DEFAULT 1,
    active BOOLEAN NOT NULL DEFAULT 1,
    added_by VARCHAR(160) NOT NULL,
    added_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS admin_snapshot_archives (
    id VARCHAR(80) PRIMARY KEY,
    label VARCHAR(120) NOT NULL,
    from_date VARCHAR(16),
    to_date VARCHAR(16),
    saved_by VARCHAR(160) NOT NULL,
    saved_at VARCHAR(48) NOT NULL,
    total_rows INTEGER NOT NULL DEFAULT 0,
    files_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS rtc_signals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    application_id INTEGER NOT NULL REFERENCES shift_applications(id),
    caller_id INTEGER NOT NULL REFERENCES users(id),
    student_id INTEGER REFERENCES users(id),
    channel_code VARCHAR(64) NOT NULL,
    virtual_number VARCHAR(40),
    status VARCHAR(32) NOT NULL DEFAULT 'BRIDGE_CONNECTED',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    expires_at TIMESTAMP NOT NULL,
    used_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_password_reset_tokens_user ON password_reset_tokens (user_id);

CREATE TABLE IF NOT EXISTS admin_support_sessions (
    id VARCHAR(64) PRIMARY KEY,
    target_user_id INTEGER NOT NULL REFERENCES users(id),
    target_role VARCHAR(24) NOT NULL,
    admin_email VARCHAR(160) NOT NULL,
    admin_role VARCHAR(24) NOT NULL DEFAULT 'owner',
    reason VARCHAR(300) NOT NULL DEFAULT '',
    read_only BOOLEAN NOT NULL DEFAULT 1,
    started_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP NOT NULL,
    ended_at TIMESTAMP,
    is_active BOOLEAN NOT NULL DEFAULT 1,
    ip_address VARCHAR(80)
);
CREATE INDEX IF NOT EXISTS idx_admin_support_sessions_target ON admin_support_sessions (target_user_id);
CREATE INDEX IF NOT EXISTS idx_admin_support_sessions_active ON admin_support_sessions (is_active);

CREATE TABLE IF NOT EXISTS admin_handoff_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    target_user_id INTEGER NOT NULL REFERENCES users(id),
    target_role VARCHAR(24) NOT NULL,
    admin_email VARCHAR(160) NOT NULL,
    admin_role VARCHAR(24) NOT NULL DEFAULT 'owner',
    support_session_id VARCHAR(64),
    read_only BOOLEAN NOT NULL DEFAULT 1,
    created_ip VARCHAR(80),
    expires_at TIMESTAMP NOT NULL,
    used_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_admin_handoff_tokens_hash ON admin_handoff_tokens (token_hash);
CREATE INDEX IF NOT EXISTS idx_admin_handoff_tokens_expires ON admin_handoff_tokens (expires_at);

CREATE TABLE IF NOT EXISTS rate_limit_buckets (
    bucket_key VARCHAR(240) PRIMARY KEY,
    window_start INTEGER NOT NULL,
    request_count INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rate_limit_buckets_expires ON rate_limit_buckets (expires_at);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scope VARCHAR(64) NOT NULL,
    user_id INTEGER NOT NULL,
    idem_key VARCHAR(128) NOT NULL,
    response_json TEXT NOT NULL DEFAULT '{}',
    status_code INTEGER NOT NULL DEFAULT 200,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (scope, user_id, idem_key)
);

CREATE TABLE IF NOT EXISTS webhook_events (
    event_key VARCHAR(160) PRIMARY KEY,
    provider VARCHAR(32) NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    order_id VARCHAR(80),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_webhook_events_provider ON webhook_events (provider);

CREATE TABLE IF NOT EXISTS whatsapp_otp_challenges (
    id VARCHAR(64) PRIMARY KEY,
    role VARCHAR(24) NOT NULL,
    phone_e164 VARCHAR(20) NOT NULL,
    code_hash VARCHAR(64) NOT NULL UNIQUE,
    poll_token_hash VARCHAR(64) NOT NULL,
    claim_token_hash VARCHAR(64) NOT NULL,
    client_ip_hash VARCHAR(64) NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'pending',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP NOT NULL,
    verified_at TIMESTAMP,
    consumed_at TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_wa_otp_phone ON whatsapp_otp_challenges (phone_e164);
CREATE INDEX IF NOT EXISTS idx_wa_otp_expires ON whatsapp_otp_challenges (expires_at);

CREATE TABLE IF NOT EXISTS whatsapp_inbound_events (
    message_id VARCHAR(180) PRIMARY KEY,
    received_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_wa_inbound_events_received ON whatsapp_inbound_events (received_at);




