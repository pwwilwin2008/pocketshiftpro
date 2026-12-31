"""Normalized SQLAlchemy 2.0 ORM tables for PocketShift (PostgreSQL via DATABASE_URL / SQLite locally)."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    phone: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    email: Mapped[str | None] = mapped_column(String(160), nullable=True, index=True)
    google_sub: Mapped[str | None] = mapped_column(String(128), nullable=True)
    firebase_uid: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    role: Mapped[str] = mapped_column(String(24), nullable=False, index=True)  # student | shopkeeper
    location: Mapped[str] = mapped_column(String(120), nullable=False, default="Kerala")
    preferred_lang: Mapped[str] = mapped_column(String(12), nullable=False, default="en")

    institution_type: Mapped[str | None] = mapped_column(String(120), nullable=True)
    skills: Mapped[str | None] = mapped_column(Text, nullable=True)
    business_name: Mapped[str | None] = mapped_column(String(160), nullable=True)

    registration_completed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    registration_fee_paid: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    subscription_plan: Mapped[str] = mapped_column(String(48), default="student_monthly_100", nullable=False)
    subscription_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    subscription_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    subscription_waived_by_admin: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    terms_accepted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    terms_accepted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    autopay_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    autopay_mandate_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    autopay_upi_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    autopay_upi_app: Mapped[str | None] = mapped_column(String(40), nullable=True)
    autopay_next_charge_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    upi_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    bank_upi_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    wallet_balance: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    total_bank_wages_earned: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    pocket_shift_credits: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    pocket_goal: Mapped[float] = mapped_column(Float, default=3000.0, nullable=False)
    upi_outgoing_volume: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    upi_outgoing_month: Mapped[str] = mapped_column(String(10), default="", nullable=False)
    upi_outgoing_monthly_volume: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)

    referral_code: Mapped[str | None] = mapped_column(String(48), nullable=True, index=True)
    referred_by_user_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    referral_total_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    referral_cycle_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    referral_total_earned: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)

    # Privacy-first KYC: legacy raw ID columns are kept nullable solely for DB compatibility and are NEVER populated.
    aadhaar_number: Mapped[str | None] = mapped_column(String(32), nullable=True)
    pan_number: Mapped[str | None] = mapped_column(String(32), nullable=True)
    driving_license: Mapped[str | None] = mapped_column(String(48), nullable=True)
    kyc_selected_doc_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    kyc_masked_number: Mapped[str | None] = mapped_column(String(64), nullable=True)
    kyc_original_number_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    dob: Mapped[str | None] = mapped_column(String(16), nullable=True)
    email_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    phone_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    phone_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    phone_verification_method: Mapped[str | None] = mapped_column(String(48), nullable=True)
    kyc_photo_proof_file: Mapped[str | None] = mapped_column(String(255), nullable=True)
    kyc_photo_proof_mime: Mapped[str | None] = mapped_column(String(64), nullable=True)
    kyc_back_photo_proof_file: Mapped[str | None] = mapped_column(String(255), nullable=True)
    kyc_back_photo_proof_mime: Mapped[str | None] = mapped_column(String(64), nullable=True)
    business_reg_type: Mapped[str | None] = mapped_column(String(48), nullable=True)
    business_reg_number: Mapped[str | None] = mapped_column(String(80), nullable=True)
    business_proof_file: Mapped[str | None] = mapped_column(String(255), nullable=True)
    business_proof_mime: Mapped[str | None] = mapped_column(String(64), nullable=True)
    kyc_photo_proof_uploaded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    kyc_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    kyc_status: Mapped[str] = mapped_column(String(24), default="not_submitted", nullable=False, index=True)
    kyc_verification_mode: Mapped[str] = mapped_column(String(64), default="not_submitted", nullable=False)
    kyc_provider_ref: Mapped[str | None] = mapped_column(String(120), nullable=True)
    kyc_provider_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    kyc_reviewed_by: Mapped[str | None] = mapped_column(String(160), nullable=True)
    kyc_review_note: Mapped[str | None] = mapped_column(String(300), nullable=True)
    kyc_submitted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    kyc_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    kyc_documents_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    kyc_history_json: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Mandatory student resume PDF (uploaded after registration & payment; shared with merchants on application)
    resume_file: Mapped[str | None] = mapped_column(String(255), nullable=True)
    resume_filename: Mapped[str | None] = mapped_column(String(180), nullable=True)
    resume_uploaded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    account_suspended: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    permanently_banned: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    violation_strike_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    vacancy_suspended_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    suspension_public_notice: Mapped[str | None] = mapped_column(Text, nullable=True)
    rating_average: Mapped[float] = mapped_column(Float, default=5.0, nullable=False)
    rating_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    whatsapp_opt_in: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    whatsapp_last_reminder_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    whatsapp_opted_out_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    token_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (
        UniqueConstraint("phone", "role", name="uq_users_phone_role"),
        CheckConstraint("wallet_balance >= 0", name="ck_users_wallet_non_negative"),
        CheckConstraint("pocket_shift_credits >= 0", name="ck_users_credits_non_negative"),
    )


class Shift(Base):
    __tablename__ = "shifts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    merchant_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    category: Mapped[str] = mapped_column(String(120), default="General", nullable=False)
    job_mode: Mapped[str] = mapped_column(String(20), default="offline", nullable=False)  # offline | online
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    location: Mapped[str] = mapped_column(String(140), default="Remote", nullable=False)
    shift_date: Mapped[str | None] = mapped_column(String(32), nullable=True)
    timing: Mapped[str] = mapped_column(String(120), default="Flexible", nullable=False)
    pay_amount: Mapped[float] = mapped_column(Float, nullable=False)
    poster_image: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_urgent_sos: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    required_skills: Mapped[str | None] = mapped_column(String(300), nullable=True)
    vacancies_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="open", nullable=False, index=True)
    assigned_student_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True, index=True)
    arrival_otp: Mapped[str | None] = mapped_column(String(12), nullable=True)  # Deprecated plaintext column (always NULL)
    arrival_otp_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    arrival_otp_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    arrival_otp_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    arrival_otp_locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    arrival_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    otp_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    merchant: Mapped[User] = relationship("User", foreign_keys=[merchant_id])
    assigned_student: Mapped[User | None] = relationship("User", foreign_keys=[assigned_student_id])


class ShiftApplication(Base):
    __tablename__ = "shift_applications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    shift_id: Mapped[int] = mapped_column(ForeignKey("shifts.id"), nullable=False, index=True)
    student_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    note: Mapped[str] = mapped_column(Text, default="", nullable=False)
    screening_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(24), default="pending", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (UniqueConstraint("shift_id", "student_id", name="uq_shift_application"),)


class WorkProgressReport(Base):
    __tablename__ = "work_progress_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    shift_id: Mapped[int] = mapped_column(ForeignKey("shifts.id"), nullable=False, index=True)
    student_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    merchant_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    milestone_title: Mapped[str] = mapped_column(String(160), nullable=False)
    work_summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    deliverable_url: Mapped[str | None] = mapped_column(String(300), nullable=True)
    checklist_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    progress_percent: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    hours_logged: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="milestone_submitted", nullable=False)
    merchant_feedback: Mapped[str | None] = mapped_column(Text, nullable=True)
    ai_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class WalletTransaction(Base):
    __tablename__ = "wallet_transactions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    tx_ref: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    gateway_order_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    tx_type: Mapped[str] = mapped_column(String(16), nullable=False)  # credit | debit
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    amount: Mapped[float] = mapped_column(Float, nullable=False)
    upi_handle: Mapped[str | None] = mapped_column(String(120), nullable=True)
    utr_number: Mapped[str | None] = mapped_column(String(32), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="SUCCESS", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class PaymentOrder(Base):
    __tablename__ = "payment_orders"

    order_id: Mapped[str] = mapped_column(String(80), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    purpose: Mapped[str] = mapped_column(String(48), nullable=False)
    amount: Mapped[float] = mapped_column(Float, nullable=False)
    mode: Mapped[str] = mapped_column(String(32), nullable=False)  # live_razorpay | upi_direct_checkout
    merchant_upi_id: Mapped[str] = mapped_column(String(120), nullable=False)
    upi_intent_url: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(
        String(24), default="pending", nullable=False, index=True
    )  # pending | pending_review | paid | rejected | failed
    utr_number: Mapped[str | None] = mapped_column(String(32), nullable=True)
    razorpay_payment_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    reviewed_by: Mapped[str | None] = mapped_column(String(160), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    review_note: Mapped[str | None] = mapped_column(String(300), nullable=True)
    idempotency_key: Mapped[str | None] = mapped_column(String(128), nullable=True, unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    paid_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class UsedUtr(Base):
    """Atomic duplicate-UTR guard: prevents 12-digit UTR replay attacks (HTTP 409 Conflict)."""

    __tablename__ = "used_utrs"

    utr_number: Mapped[str] = mapped_column(String(32), primary_key=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    order_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class WhatsAppOtpChallenge(Base):
    """Single-use inbound-only WhatsApp Reverse OTP challenge bound to pending signup role & E.164 phone."""

    __tablename__ = "whatsapp_otp_challenges"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    role: Mapped[str] = mapped_column(String(24), nullable=False, index=True)  # student | shopkeeper
    phone_e164: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    code_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    poll_token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    claim_token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    client_ip_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(20), default="pending", nullable=False, index=True)  # pending | verified | consumed
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class WhatsAppInboundEvent(Base):
    """Atomic deduplication ledger for inbound Meta WhatsApp message IDs (prevents webhook replay)."""

    __tablename__ = "whatsapp_inbound_events"

    message_id: Mapped[str] = mapped_column(String(180), primary_key=True)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)



class ReferralReward(Base):
    __tablename__ = "referral_rewards"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    referrer_user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    referred_user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    referred_user_name: Mapped[str] = mapped_column(String(120), nullable=False)
    referral_code_used: Mapped[str] = mapped_column(String(48), nullable=False)
    reward_amount_inr: Mapped[float] = mapped_column(Float, nullable=False)
    tier: Mapped[str] = mapped_column(String(48), nullable=False)
    global_referral_number: Mapped[int] = mapped_column(Integer, nullable=False)
    student_cycle_step: Mapped[int] = mapped_column(Integer, nullable=False)
    restarted_cycle: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    note: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ShopReview(Base):
    __tablename__ = "shop_reviews"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    shift_id: Mapped[int | None] = mapped_column(ForeignKey("shifts.id"), nullable=True, index=True)
    shopkeeper_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    student_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    stars: Mapped[int] = mapped_column(Integer, nullable=False)
    problem_from_merchant_side: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_big_problem: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    private_reason_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    ai_credible: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    ai_credibility_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    ai_severity: Mapped[str] = mapped_column(String(32), default="none", nullable=False)
    ai_detected_categories_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    ai_action_taken: Mapped[str] = mapped_column(String(48), default="none", nullable=False)
    ai_public_verdict: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class FreeRegistrationPass(Base):
    __tablename__ = "free_registration_passes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    code: Mapped[str] = mapped_column(String(48), nullable=False, unique=True, index=True)
    role: Mapped[str] = mapped_column(String(24), default="student", nullable=False)
    target_phone: Mapped[str | None] = mapped_column(String(24), nullable=True)
    target_email: Mapped[str | None] = mapped_column(String(160), nullable=True)
    max_uses: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    used_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    auto_approve_kyc: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    note: Mapped[str] = mapped_column(String(200), default="", nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_by: Mapped[str] = mapped_column(String(160), nullable=False)
    redeemed_by_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AdminSettings(Base):
    __tablename__ = "admin_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    owner_email: Mapped[str] = mapped_column(String(160), nullable=False)
    owner_phone: Mapped[str | None] = mapped_column(String(24), nullable=True)
    passcode_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    owner_totp_secret_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    owner_totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    owner_token_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    free_registration_test_mode: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    free_test_auto_kyc: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    total_platform_referrals: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    global_cycle_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    global_reset_threshold: Mapped[int] = mapped_column(Integer, default=35, nullable=False)


class AdminTeamMember(Base):
    __tablename__ = "admin_team_members"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    email: Mapped[str] = mapped_column(String(160), nullable=False, unique=True, index=True)
    phone: Mapped[str] = mapped_column(String(24), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    role: Mapped[str] = mapped_column(String(24), default="team", nullable=False)
    permissions_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    passcode_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    token_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    added_by: Mapped[str] = mapped_column(String(160), nullable=False)
    added_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AdminLoginLockout(Base):
    """Persistent DB-backed admin login lockout after 5 failed attempts."""

    __tablename__ = "admin_login_lockouts"

    identifier: Mapped[str] = mapped_column(String(180), primary_key=True)
    failed_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_attempt_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_ip: Mapped[str | None] = mapped_column(String(80), nullable=True)


class AdminAuditLog(Base):
    """Persistent audit trail for owner/admin actions (impersonation, approvals, suspensions, team changes)."""

    __tablename__ = "admin_audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    actor_email: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    actor_role: Mapped[str] = mapped_column(String(24), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    target_user_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    target_label: Mapped[str | None] = mapped_column(String(200), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(80), nullable=True)
    details_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


class AiDailyUsage(Base):
    """Daily AI usage counter per user and globally to prevent API quota/bill exhaustion."""

    __tablename__ = "ai_daily_usage"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    usage_date: Mapped[str] = mapped_column(String(12), nullable=False, index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    endpoint: Mapped[str] = mapped_column(String(64), nullable=False)
    request_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (UniqueConstraint("usage_date", "user_id", "endpoint", name="uq_ai_daily_usage"),)


class SafetyReport(Base):
    """User safety & wage-not-received reports for students and merchants."""

    __tablename__ = "safety_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    reporter_user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    target_user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    shift_id: Mapped[int | None] = mapped_column(ForeignKey("shifts.id"), nullable=True, index=True)
    category: Mapped[str] = mapped_column(String(48), nullable=False, index=True)  # wage_not_received | harassment | fraud | safety | other
    description: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="open", nullable=False, index=True)  # open | resolved | dismissed
    admin_note: Mapped[str | None] = mapped_column(String(300), nullable=True)
    resolved_by: Mapped[str | None] = mapped_column(String(160), nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class UserBlock(Base):
    """Peer-to-peer block list between students and merchants."""

    __tablename__ = "user_blocks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    blocker_user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    blocked_user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    reason: Mapped[str | None] = mapped_column(String(240), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (UniqueConstraint("blocker_user_id", "blocked_user_id", name="uq_user_block"),)


class AdminSnapshotArchive(Base):
    __tablename__ = "admin_snapshot_archives"

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    label: Mapped[str] = mapped_column(String(120), nullable=False)
    from_date: Mapped[str | None] = mapped_column(String(16), nullable=True)
    to_date: Mapped[str | None] = mapped_column(String(16), nullable=True)
    saved_by: Mapped[str] = mapped_column(String(160), nullable=False)
    saved_at: Mapped[str] = mapped_column(String(48), nullable=False)
    total_rows: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    files_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)


class RtcSignal(Base):
    """Masked call bridge audit logs for merchant-to-student applicant screening calls."""

    __tablename__ = "rtc_signals"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    application_id: Mapped[int] = mapped_column(ForeignKey("shift_applications.id"), nullable=False, index=True)
    caller_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    student_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    channel_code: Mapped[str] = mapped_column(String(64), nullable=False)
    virtual_number: Mapped[str | None] = mapped_column(String(40), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="BRIDGE_CONNECTED", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class WhatsAppMessageLog(Base):
    """Audit log and webhook deduplication ledger for weekly reminders and AI replies."""

    __tablename__ = "whatsapp_message_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True, index=True)
    phone: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    direction: Mapped[str] = mapped_column(String(32), nullable=False, index=True)  # outbound_reminder | inbound | outbound_ai | opt_event
    message_type: Mapped[str] = mapped_column(String(24), default="text", nullable=False)
    body_preview: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    meta_message_id: Mapped[str | None] = mapped_column(String(160), nullable=True, unique=True, index=True)
    status: Mapped[str] = mapped_column(String(32), default="sent", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class PasswordResetToken(Base):
    """Single-use, SHA-256-hashed expiring password reset tokens."""

    __tablename__ = "password_reset_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AdminSupportSession(Base):
    """Persistent, audited, temporary read-only admin 'View as Customer' support sessions."""

    __tablename__ = "admin_support_sessions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    target_user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    target_role: Mapped[str] = mapped_column(String(24), nullable=False)  # student | shopkeeper
    admin_email: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    admin_role: Mapped[str] = mapped_column(String(24), nullable=False, default="owner")
    reason: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    read_only: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, index=True)
    ip_address: Mapped[str | None] = mapped_column(String(80), nullable=True)


class AdminHandoffToken(Base):
    """Persistent, single-use, SHA-256-hashed expiring handoff tokens for cross-worker support sessions."""

    __tablename__ = "admin_handoff_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    target_user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    target_role: Mapped[str] = mapped_column(String(24), nullable=False)
    admin_email: Mapped[str] = mapped_column(String(160), nullable=False)
    admin_role: Mapped[str] = mapped_column(String(24), nullable=False, default="owner")
    support_session_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    read_only: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_ip: Mapped[str | None] = mapped_column(String(80), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class RateLimitBucket(Base):
    """Persistent SQL fallback rate-limit counter for multi-instance deployments without Redis."""

    __tablename__ = "rate_limit_buckets"

    bucket_key: Mapped[str] = mapped_column(String(240), primary_key=True)
    window_start: Mapped[int] = mapped_column(Integer, nullable=False)
    request_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    expires_at: Mapped[int] = mapped_column(Integer, nullable=False, index=True)


class IdempotencyKey(Base):
    """Persistent idempotency ledger preventing duplicate financial orders and retries."""

    __tablename__ = "idempotency_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scope: Mapped[str] = mapped_column(String(64), nullable=False)
    user_id: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    idem_key: Mapped[str] = mapped_column(String(128), nullable=False)
    response_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    status_code: Mapped[int] = mapped_column(Integer, default=200, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (UniqueConstraint("scope", "user_id", "idem_key", name="uq_idempotency_scope_user_key"),)


class WebhookEvent(Base):
    """Deduplication ledger for payment provider webhooks (prevents replay attacks)."""

    __tablename__ = "webhook_events"

    event_key: Mapped[str] = mapped_column(String(160), primary_key=True)
    provider: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    order_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)




