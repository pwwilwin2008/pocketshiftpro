-- PocketShift Relational SQL Schema (PostgreSQL on Render / SQLite Compatible)

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name VARCHAR(120) NOT NULL,
    phone VARCHAR(24) NOT NULL,
    email VARCHAR(160),
    google_sub VARCHAR(128),
    password_hash VARCHAR(255),
    role VARCHAR(24) NOT NULL,
    location VARCHAR(120) NOT NULL DEFAULT 'Kerala',
    preferred_lang VARCHAR(12) NOT NULL DEFAULT 'en',
    institution_type VARCHAR(120),
    skills TEXT,
    business_name VARCHAR(160),
    registration_completed BOOLEAN NOT NULL DEFAULT 0,
    registration_fee_paid BOOLEAN NOT NULL DEFAULT 0,
    subscription_plan VARCHAR(48) NOT NULL DEFAULT 'student_annual_100',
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
    wallet_balance REAL NOT NULL DEFAULT 0,
    pocket_goal REAL NOT NULL DEFAULT 3000,
    upi_outgoing_volume REAL NOT NULL DEFAULT 0,
    upi_outgoing_month VARCHAR(10) NOT NULL DEFAULT '',
    upi_outgoing_monthly_volume REAL NOT NULL DEFAULT 0,
    kyc_selected_doc_type VARCHAR(32),
    kyc_masked_number VARCHAR(64),
    kyc_photo_proof_file VARCHAR(255),
    kyc_verified BOOLEAN NOT NULL DEFAULT 0,
    kyc_status VARCHAR(24) NOT NULL DEFAULT 'not_submitted',
    kyc_provider_ref VARCHAR(80),
    kyc_reviewed_by VARCHAR(160),
    kyc_review_note VARCHAR(300),
    kyc_submitted_at TIMESTAMP,
    kyc_verified_at TIMESTAMP,
    account_suspended BOOLEAN NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (phone, role)
);

CREATE INDEX IF NOT EXISTS idx_users_phone ON users (phone);
CREATE INDEX IF NOT EXISTS idx_users_email ON users (email);
CREATE INDEX IF NOT EXISTS idx_users_role ON users (role);
CREATE INDEX IF NOT EXISTS idx_users_kyc_status ON users (kyc_status);

CREATE TABLE IF NOT EXISTS shifts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    merchant_id INTEGER NOT NULL REFERENCES users(id),
    title VARCHAR(160) NOT NULL,
    job_mode VARCHAR(20) NOT NULL DEFAULT 'offline',
    description TEXT NOT NULL DEFAULT '',
    location VARCHAR(140) NOT NULL DEFAULT 'Remote',
    timing VARCHAR(120) NOT NULL DEFAULT 'Flexible',
    pay_amount REAL NOT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'open',
    assigned_student_id INTEGER REFERENCES users(id),
    arrival_otp VARCHAR(12),
    arrival_verified BOOLEAN NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_shifts_merchant ON shifts (merchant_id);
CREATE INDEX IF NOT EXISTS idx_shifts_status ON shifts (status);

CREATE TABLE IF NOT EXISTS shift_applications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    shift_id INTEGER NOT NULL REFERENCES shifts(id),
    student_id INTEGER NOT NULL REFERENCES users(id),
    note TEXT NOT NULL DEFAULT '',
    status VARCHAR(24) NOT NULL DEFAULT 'applied',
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
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS wallet_transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    tx_ref VARCHAR(64) NOT NULL UNIQUE,
    tx_type VARCHAR(16) NOT NULL,
    title VARCHAR(200) NOT NULL,
    amount REAL NOT NULL,
    upi_handle VARCHAR(120),
    utr_number VARCHAR(32),
    status VARCHAR(32) NOT NULL DEFAULT 'completed',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS free_registration_passes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    code VARCHAR(48) NOT NULL UNIQUE,
    role VARCHAR(24) NOT NULL DEFAULT 'both',
    target_phone VARCHAR(24),
    target_email VARCHAR(160),
    max_uses INTEGER NOT NULL DEFAULT 1,
    used_count INTEGER NOT NULL DEFAULT 0,
    active BOOLEAN NOT NULL DEFAULT 1,
    created_by VARCHAR(160) NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS admin_settings (
    id INTEGER PRIMARY KEY,
    owner_email VARCHAR(160) NOT NULL,
    owner_phone VARCHAR(24),
    passcode_hash VARCHAR(255),
    claimed_at TIMESTAMP,
    free_registration_test_mode BOOLEAN NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS admin_team_members (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email VARCHAR(160) NOT NULL UNIQUE,
    phone VARCHAR(24) NOT NULL,
    name VARCHAR(120) NOT NULL,
    role VARCHAR(24) NOT NULL DEFAULT 'team',
    passcode_hash VARCHAR(255) NOT NULL,
    active BOOLEAN NOT NULL DEFAULT 1,
    added_by VARCHAR(160) NOT NULL,
    added_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS rtc_signals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    application_id INTEGER NOT NULL REFERENCES shift_applications(id),
    caller_id INTEGER NOT NULL REFERENCES users(id),
    channel_code VARCHAR(64) NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
