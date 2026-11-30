"""Self-contained Python unit & SQL schema tests for PocketShift backend/ package."""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from backend.config import (
    PROJECT_ROOT,
    calculate_monthly_upi_fee,
    is_origin_allowed,
    is_valid_utr,
    normalize_admin_phone,
    normalize_database_url,
    resolve_configured_owner_email,
)
from backend.security import (
    SlidingWindowRateLimiter,
    hash_password,
    resolve_safe_path,
    validate_password_strength,
    verify_password,
)


class BackedUnitTests(unittest.TestCase):
    def test_database_url_normalization_for_render_postgres_and_sqlite_fallback(self) -> None:
        self.assertEqual(
            normalize_database_url("postgres://user:pass@dpg-abc.render.com/pocketshift"),
            "postgresql+psycopg://user:pass@dpg-abc.render.com/pocketshift",
        )
        self.assertEqual(
            normalize_database_url("postgresql://user:pass@host/db"),
            "postgresql+psycopg://user:pass@host/db",
        )
        self.assertTrue(normalize_database_url("").startswith("sqlite:///"))

    def test_owner_email_and_admin_phone_normalization(self) -> None:
        self.assertEqual(resolve_configured_owner_email(""), "wilwin2008pw@gmail.com")
        self.assertEqual(resolve_configured_owner_email("wilwin2008@pw"), "wilwin2008pw@gmail.com")
        self.assertEqual(resolve_configured_owner_email("ADMIN@POCKETSHIFT.IN"), "admin@pocketshift.in")

        self.assertEqual(normalize_admin_phone("+91 98470-11223"), "9847011223")
        self.assertEqual(normalize_admin_phone("09847011223"), "9847011223")
        self.assertEqual(normalize_admin_phone("12345"), "")

    def test_strict_cors_origin_allowlist(self) -> None:
        self.assertTrue(is_origin_allowed(None, ""))
        self.assertTrue(is_origin_allowed("http://localhost:3000", ""))
        self.assertTrue(is_origin_allowed("https://pocketshift-api.onrender.com", ""))
        self.assertTrue(is_origin_allowed("https://pocketshift.in", "https://pocketshift.in"))
        self.assertFalse(is_origin_allowed("https://evil.example.com", "https://pocketshift.in"))

    def test_scrypt_password_hashing_and_strength(self) -> None:
        ok_weak, _ = validate_password_strength("short1")
        self.assertFalse(ok_weak)
        ok_good, _ = validate_password_strength("CampusPass2026")
        self.assertTrue(ok_good)

        h1 = hash_password("CampusPass2026")
        h2 = hash_password("CampusPass2026")
        self.assertNotEqual(h1, h2)
        self.assertTrue(verify_password("CampusPass2026", h1))
        self.assertFalse(verify_password("WrongPass2026", h1))

    def test_path_traversal_confinement(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            safe = resolve_safe_path(base, "proof_1.png")
            self.assertIsNotNone(safe)
            self.assertIsNone(resolve_safe_path(base, "../secret.txt"))
            self.assertIsNone(resolve_safe_path(base, "sub/file.png"))

    def test_upi_fee_and_utr_validation(self) -> None:
        self.assertTrue(is_valid_utr("415263748596"))
        self.assertFalse(is_valid_utr("12345"))
        free = calculate_monthly_upi_fee("student", 3000, 2000)
        self.assertFalse(free["fee_applied"])
        self.assertEqual(free["fee_amount"], 0.0)
        merchant_fee = calculate_monthly_upi_fee("shopkeeper", 12000, 2000)
        self.assertTrue(merchant_fee["fee_applied"])
        self.assertEqual(merchant_fee["fee_amount"], 8.0)

    def test_rate_limiter_enforces_limit(self) -> None:
        rl = SlidingWindowRateLimiter(window_seconds=60, max_requests=2)
        self.assertTrue(rl.allow("k1")[0])
        self.assertTrue(rl.allow("k1")[0])
        self.assertFalse(rl.allow("k1")[0])

    def test_sql_schema_ddl_creates_all_tables_and_supports_parameterized_crud(self) -> None:
        schema_path = PROJECT_ROOT / "backend" / "schema.sql"
        self.assertTrue(schema_path.exists())
        ddl = schema_path.read_text(encoding="utf-8")

        conn = sqlite3.connect(":memory:")
        try:
            conn.executescript(ddl)
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            for required in (
                "users",
                "shifts",
                "shift_applications",
                "work_progress_reports",
                "wallet_transactions",
                "free_registration_passes",
                "admin_settings",
                "admin_team_members",
                "rtc_signals",
            ):
                self.assertIn(required, tables)

            # Parameterized insert & query check
            conn.execute(
                "INSERT INTO users (name, phone, email, role, password_hash) VALUES (?, ?, ?, ?, ?)",
                ("Aarav", "9847001122", "aarav@student.in", "student", hash_password("CampusPass2026")),
            )
            row = conn.execute(
                "SELECT name, role FROM users WHERE phone = ?",
                ("9847001122",),
            ).fetchone()
            self.assertEqual(row, ("Aarav", "student"))
        finally:
            conn.close()

    def test_translation_normalization_cache_and_fences(self) -> None:
        from backend.ai_service import (
            _normalize_lookup,
            _strip_json_fences,
            translate_batch_with_ai,
        )

        self.assertEqual(_normalize_lookup("  Student   Portal \n "), "Student Portal")
        self.assertEqual(_strip_json_fences('```json\n[{"id":0,"translated":"ഹലോ"}]\n```'), '[{"id":0,"translated":"ഹലോ"}]')

        cached_ml = translate_batch_with_ai(["  Student  Portal ", "Pricing"], "ml")
        self.assertEqual(cached_ml["target_lang"], "ml")
        self.assertTrue(cached_ml["ai_powered"])
        self.assertEqual(cached_ml["translations"]["Student Portal"], "സ്റ്റുഡന്റ് പോർട്ടൽ")
        self.assertEqual(cached_ml["translations"]["Pricing"], "നിരക്കുകൾ")

        identity_en = translate_batch_with_ai(["Hello World"], "en")
        self.assertEqual(identity_en["engine"], "identity")
        self.assertEqual(identity_en["translations"]["Hello World"], "Hello World")


if __name__ == "__main__":
    unittest.main()
