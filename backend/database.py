"""SQLAlchemy 2.0 SQL database engine, session management, table creation, and safe additive migrations."""

from __future__ import annotations

from collections.abc import Generator

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from backend.config import normalize_database_url, resolve_configured_owner_email

DATABASE_URL = normalize_database_url()
IS_SQLITE = DATABASE_URL.startswith("sqlite:")

connect_args = {"check_same_thread": False} if IS_SQLITE else {}
engine_kwargs: dict[str, object] = {
    "echo": False,
    "pool_pre_ping": True,
    "connect_args": connect_args,
}
if not IS_SQLITE:
    engine_kwargs.update(
        {
            "pool_size": 5,
            "max_overflow": 10,
            "pool_recycle": 300,
            "pool_timeout": 30,
        }
    )

engine = create_engine(DATABASE_URL, **engine_kwargs)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, class_=Session)


class Base(DeclarativeBase):
    """Base declarative class for all PocketShift SQL models."""


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def reconfigure_database(database_url: str | None = None) -> str:
    """Dispose the current SQLAlchemy engine and rebind DATABASE_URL/engine/SessionLocal safely.

    Primarily used by isolated integration tests so importing backend modules before setting
    DATABASE_URL never leaves SessionLocal bound to a stale database.
    """
    global DATABASE_URL, IS_SQLITE, engine, SessionLocal

    new_url = normalize_database_url(database_url)
    new_is_sqlite = new_url.startswith("sqlite:")
    new_connect_args = {"check_same_thread": False} if new_is_sqlite else {}
    new_kwargs: dict[str, object] = {
        "echo": False,
        "pool_pre_ping": True,
        "connect_args": new_connect_args,
    }
    if not new_is_sqlite:
        new_kwargs.update(
            {
                "pool_size": 5,
                "max_overflow": 10,
                "pool_recycle": 300,
                "pool_timeout": 30,
            }
        )

    old_engine = engine
    new_engine = create_engine(new_url, **new_kwargs)
    DATABASE_URL = new_url
    IS_SQLITE = new_is_sqlite
    engine = new_engine
    SessionLocal.configure(bind=new_engine)
    try:
        old_engine.dispose()
    except Exception:
        pass
    return new_url


def check_sql_connection() -> bool:
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


def check_db_readiness() -> dict[str, object]:
    """Return non-sensitive database readiness status for /api/ready."""
    ok = check_sql_connection()
    return {"connected": ok, "dialect": "sqlite" if IS_SQLITE else "postgresql"}


def _ensure_missing_columns() -> None:
    """Safely add any newly introduced ORM columns to existing PostgreSQL / SQLite tables."""
    inspector = inspect(engine)
    bool_false = "0" if IS_SQLITE else "FALSE"

    additions: dict[str, list[tuple[str, str]]] = {
        "users": [
            ("firebase_uid", "VARCHAR(128)"),
            ("bank_upi_id", "VARCHAR(120)"),
            ("total_bank_wages_earned", "REAL NOT NULL DEFAULT 0"),
            ("pocket_shift_credits", "REAL NOT NULL DEFAULT 0"),
            ("referral_code", "VARCHAR(48)"),
            ("referred_by_user_id", "INTEGER"),
            ("referral_total_count", "INTEGER NOT NULL DEFAULT 0"),
            ("referral_cycle_count", "INTEGER NOT NULL DEFAULT 0"),
            ("referral_total_earned", "REAL NOT NULL DEFAULT 0"),
            ("aadhaar_number", "VARCHAR(32)"),
            ("pan_number", "VARCHAR(32)"),
            ("driving_license", "VARCHAR(48)"),
            ("kyc_original_number_enc", "TEXT"),
            ("kyc_photo_proof_mime", "VARCHAR(64)"),
            ("kyc_photo_proof_uploaded_at", "TIMESTAMP"),
            ("kyc_verification_mode", "VARCHAR(64) NOT NULL DEFAULT 'not_submitted'"),
            ("kyc_provider_message", "TEXT"),
            ("kyc_documents_json", "TEXT"),
            ("permanently_banned", f"BOOLEAN NOT NULL DEFAULT {bool_false}"),
            ("violation_strike_count", "INTEGER NOT NULL DEFAULT 0"),
            ("vacancy_suspended_until", "TIMESTAMP"),
            ("suspension_public_notice", "TEXT"),
            ("rating_average", "REAL NOT NULL DEFAULT 5.0"),
            ("rating_count", "INTEGER NOT NULL DEFAULT 0"),
            ("resume_file", "VARCHAR(255)"),
            ("resume_filename", "VARCHAR(180)"),
            ("resume_uploaded_at", "TIMESTAMP"),
            ("whatsapp_opt_in", f"BOOLEAN NOT NULL DEFAULT {'1' if IS_SQLITE else 'TRUE'}"),
            ("whatsapp_last_reminder_at", "TIMESTAMP"),
            ("whatsapp_opted_out_at", "TIMESTAMP"),
            ("dob", "VARCHAR(16)"),
            ("email_verified", f"BOOLEAN NOT NULL DEFAULT {bool_false}"),
            ("phone_verified", f"BOOLEAN NOT NULL DEFAULT {bool_false}"),
            ("phone_verified_at", "TIMESTAMP"),
            ("phone_verification_method", "VARCHAR(48)"),
            ("kyc_back_photo_proof_file", "VARCHAR(255)"),
            ("kyc_back_photo_proof_mime", "VARCHAR(64)"),
            ("business_reg_type", "VARCHAR(48)"),
            ("business_reg_number", "VARCHAR(80)"),
            ("business_proof_file", "VARCHAR(255)"),
            ("business_proof_mime", "VARCHAR(64)"),
            ("kyc_history_json", "TEXT"),
            ("last_login_at", "TIMESTAMP"),
            ("deleted_at", "TIMESTAMP"),
            ("token_version", "INTEGER NOT NULL DEFAULT 1"),
        ],
        "shifts": [
            ("category", "VARCHAR(120) NOT NULL DEFAULT 'General'"),
            ("shift_date", "VARCHAR(32)"),
            ("poster_image", "TEXT"),
            ("is_urgent_sos", f"BOOLEAN NOT NULL DEFAULT {bool_false}"),
            ("required_skills", "VARCHAR(300)"),
            ("vacancies_count", "INTEGER NOT NULL DEFAULT 1"),
            ("arrival_otp_hash", "VARCHAR(255)"),
            ("arrival_otp_expires_at", "TIMESTAMP"),
            ("arrival_otp_attempts", "INTEGER NOT NULL DEFAULT 0"),
            ("arrival_otp_locked_until", "TIMESTAMP"),
            ("otp_verified_at", "TIMESTAMP"),
            ("completed_at", "TIMESTAMP"),
        ],
        "shift_applications": [
            ("screening_note", "TEXT"),
        ],
        "work_progress_reports": [
            ("updated_at", "TIMESTAMP"),
        ],
        "wallet_transactions": [
            ("gateway_order_id", "VARCHAR(80)"),
        ],
        "payment_orders": [
            ("reviewed_by", "VARCHAR(160)"),
            ("reviewed_at", "TIMESTAMP"),
            ("review_note", "VARCHAR(300)"),
            ("idempotency_key", "VARCHAR(128)"),
        ],
        "free_registration_passes": [
            ("auto_approve_kyc", f"BOOLEAN NOT NULL DEFAULT {bool_false}"),
            ("note", "VARCHAR(200) NOT NULL DEFAULT ''"),
            ("redeemed_by_json", "TEXT NOT NULL DEFAULT '[]'"),
        ],
        "admin_settings": [
            ("owner_totp_secret_enc", "TEXT"),
            ("owner_totp_enabled", f"BOOLEAN NOT NULL DEFAULT {bool_false}"),
            ("owner_token_version", "INTEGER NOT NULL DEFAULT 1"),
            ("free_test_auto_kyc", f"BOOLEAN NOT NULL DEFAULT {bool_false}"),
            ("total_platform_referrals", "INTEGER NOT NULL DEFAULT 0"),
            ("global_cycle_count", "INTEGER NOT NULL DEFAULT 0"),
            ("global_reset_threshold", "INTEGER NOT NULL DEFAULT 35"),
        ],
        "admin_team_members": [
            ("permissions_json", "TEXT NOT NULL DEFAULT '[]'"),
            ("token_version", "INTEGER NOT NULL DEFAULT 1"),
        ],
        "rtc_signals": [
            ("student_id", "INTEGER"),
            ("virtual_number", "VARCHAR(40)"),
            ("status", "VARCHAR(32) NOT NULL DEFAULT 'BRIDGE_CONNECTED'"),
        ],
    }

    with engine.begin() as conn:
        existing_tables = set(inspector.get_table_names())
        for table_name, cols in additions.items():
            if table_name not in existing_tables:
                continue
            existing_cols = {c["name"] for c in inspector.get_columns(table_name)}
            for col_name, col_ddl in cols:
                if col_name not in existing_cols:
                    conn.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_ddl}"))
        # Safe additive indexes / constraints for PostgreSQL & SQLite
        try:
            conn.execute(
                text(
                    "CREATE UNIQUE INDEX IF NOT EXISTS uq_payment_orders_idempotency_key "
                    "ON payment_orders (idempotency_key) WHERE idempotency_key IS NOT NULL"
                )
            )
        except Exception:
            pass
        if not IS_SQLITE:
            for constraint_sql in (
                "ALTER TABLE users ADD CONSTRAINT ck_users_wallet_non_negative CHECK (wallet_balance >= 0)",
                "ALTER TABLE users ADD CONSTRAINT ck_users_credits_non_negative CHECK (pocket_shift_credits >= 0)",
            ):
                try:
                    conn.execute(text(constraint_sql))
                except Exception:
                    pass



def init_db() -> None:
    """Create all SQL tables, apply safe additive migrations, and initialize AdminSettings row."""
    from backend import models  # noqa: F401
    from backend.domain import pick_next_global_referral_reset_threshold

    Base.metadata.create_all(bind=engine)
    _ensure_missing_columns()

    with SessionLocal() as db:
        existing = db.get(models.AdminSettings, 1)
        if not existing:
            db.add(
                models.AdminSettings(
                    id=1,
                    owner_email=resolve_configured_owner_email() or "unconfigured@invalid.local",
                    free_registration_test_mode=False,
                    free_test_auto_kyc=False,
                    total_platform_referrals=0,
                    global_cycle_count=0,
                    global_reset_threshold=pick_next_global_referral_reset_threshold(),
                )
            )
            db.commit()
