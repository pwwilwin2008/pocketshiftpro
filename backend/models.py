"""Normalized SQLAlchemy ORM tables for PocketShift (PostgreSQL on Render / SQLite locally)."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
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
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    role: Mapped[str] = mapped_column(String(24), nullable=False, index=True)  # student | shopkeeper
    location: Mapped[str] = mapped_column(String(120), nullable=False, default="Kerala")
    preferred_lang: Mapped[str] = mapped_column(String(12), nullable=False, default="en")

    institution_type: Mapped[str | None] = mapped_column(String(120), nullable=True)
    skills: Mapped[str | None] = mapped_column(Text, nullable=True)
    business_name: Mapped[str | None] = mapped_column(String(160), nullable=True)

    registration_completed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    registration_fee_paid: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    subscription_plan: Mapped[str] = mapped_column(String(48), default="student_annual_100", nullable=False)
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
    wallet_balance: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    pocket_goal: Mapped[float] = mapped_column(Float, default=3000.0, nullable=False)
    upi_outgoing_volume: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    upi_outgoing_month: Mapped[str] = mapped_column(String(10), default="", nullable=False)
    upi_outgoing_monthly_volume: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)

    kyc_selected_doc_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    kyc_masked_number: Mapped[str | None] = mapped_column(String(64), nullable=True)
    kyc_photo_proof_file: Mapped[str | None] = mapped_column(String(255), nullable=True)
    kyc_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    kyc_status: Mapped[str] = mapped_column(String(24), default="not_submitted", nullable=False, index=True)
    kyc_provider_ref: Mapped[str | None] = mapped_column(String(80), nullable=True)
    kyc_reviewed_by: Mapped[str | None] = mapped_column(String(160), nullable=True)
    kyc_review_note: Mapped[str | None] = mapped_column(String(300), nullable=True)
    kyc_submitted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    kyc_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    account_suspended: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (UniqueConstraint("phone", "role", name="uq_users_phone_role"),)


class Shift(Base):
    __tablename__ = "shifts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    merchant_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    job_mode: Mapped[str] = mapped_column(String(20), default="offline", nullable=False)  # offline | online
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    location: Mapped[str] = mapped_column(String(140), default="Remote", nullable=False)
    timing: Mapped[str] = mapped_column(String(120), default="Flexible", nullable=False)
    pay_amount: Mapped[float] = mapped_column(Float, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="open", nullable=False, index=True)
    assigned_student_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True, index=True)
    arrival_otp: Mapped[str | None] = mapped_column(String(12), nullable=True)
    arrival_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    merchant: Mapped[User] = relationship("User", foreign_keys=[merchant_id])
    assigned_student: Mapped[User | None] = relationship("User", foreign_keys=[assigned_student_id])


class ShiftApplication(Base):
    __tablename__ = "shift_applications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    shift_id: Mapped[int] = mapped_column(ForeignKey("shifts.id"), nullable=False, index=True)
    student_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    note: Mapped[str] = mapped_column(Text, default="", nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="applied", nullable=False)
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


class WalletTransaction(Base):
    __tablename__ = "wallet_transactions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    tx_ref: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    tx_type: Mapped[str] = mapped_column(String(16), nullable=False)  # credit | debit
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    amount: Mapped[float] = mapped_column(Float, nullable=False)
    upi_handle: Mapped[str | None] = mapped_column(String(120), nullable=True)
    utr_number: Mapped[str | None] = mapped_column(String(32), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="completed", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class FreeRegistrationPass(Base):
    __tablename__ = "free_registration_passes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    code: Mapped[str] = mapped_column(String(48), nullable=False, unique=True, index=True)
    role: Mapped[str] = mapped_column(String(24), default="both", nullable=False)
    target_phone: Mapped[str | None] = mapped_column(String(24), nullable=True)
    target_email: Mapped[str | None] = mapped_column(String(160), nullable=True)
    max_uses: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    used_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_by: Mapped[str] = mapped_column(String(160), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AdminSettings(Base):
    __tablename__ = "admin_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    owner_email: Mapped[str] = mapped_column(String(160), nullable=False)
    owner_phone: Mapped[str | None] = mapped_column(String(24), nullable=True)
    passcode_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    free_registration_test_mode: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class AdminTeamMember(Base):
    __tablename__ = "admin_team_members"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    email: Mapped[str] = mapped_column(String(160), nullable=False, unique=True, index=True)
    phone: Mapped[str] = mapped_column(String(24), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    role: Mapped[str] = mapped_column(String(24), default="team", nullable=False)
    passcode_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    added_by: Mapped[str] = mapped_column(String(160), nullable=False)
    added_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class RtcSignal(Base):
    __tablename__ = "rtc_signals"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    application_id: Mapped[int] = mapped_column(ForeignKey("shift_applications.id"), nullable=False, index=True)
    caller_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    channel_code: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
