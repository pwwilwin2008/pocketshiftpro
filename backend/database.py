"""SQLAlchemy 2.0 SQL database engine, session management, and table initialization."""

from __future__ import annotations

from collections.abc import Generator

from sqlalchemy import create_engine, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from backend.config import normalize_database_url, resolve_configured_owner_email

DATABASE_URL = normalize_database_url()
IS_SQLITE = DATABASE_URL.startswith("sqlite:")

connect_args = {"check_same_thread": False} if IS_SQLITE else {}

engine = create_engine(
    DATABASE_URL,
    echo=False,
    pool_pre_ping=True,
    connect_args=connect_args,
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, class_=Session)


class Base(DeclarativeBase):
    """Base declarative class for all PocketShift SQL models."""


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def check_sql_connection() -> bool:
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


def init_db() -> None:
    """Create all SQL tables if they do not exist and initialize the Admin Vault settings row."""
    from backend import models  # noqa: F401

    Base.metadata.create_all(bind=engine)

    with SessionLocal() as db:
        existing = db.get(models.AdminSettings, 1)
        if not existing:
            db.add(
                models.AdminSettings(
                    id=1,
                    owner_email=resolve_configured_owner_email(),
                    free_registration_test_mode=False,
                )
            )
            db.commit()
