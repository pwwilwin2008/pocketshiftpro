"""Comprehensive Python unit, domain, security, SQL schema, and Node-to-Python route parity tests."""

from __future__ import annotations

import ast
import base64
import re
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from backend.audit import build_full_work_progress_audit_csv
from backend.config import (
    PROJECT_ROOT,
    calculate_monthly_upi_fee,
    is_origin_allowed,
    is_valid_utr,
    normalize_admin_phone,
    normalize_database_url,
    resolve_configured_owner_email,
)
from backend.domain import (
    REFERRAL_GLOBAL_UNLOCK_20_MAX,
    REFERRAL_GLOBAL_UNLOCK_20_MIN,
    build_30day_completion_trend,
    build_upi_payment_uri,
    calculate_auto_renewal_split,
    calculate_credit_subscription_redemption,
    calculate_progress_analytics,
    calculate_student_referral_reward,
    calculate_student_referral_wallet_breakdown,
    compute_annual_expiry,
    compute_monthly_expiry,
    evaluate_shop_rating_and_complaint,
    evaluate_subscription,
    generate_student_referral_code,
    match_free_registration_pass,
    parse_upi_qr_payload,
    pick_next_global_referral_reset_threshold,
)
from backend.kyc import (
    validate_aadhaar,
    validate_driving_license,
    validate_kyc_photo_proof_data_url,
    validate_pan,
)
from backend.security import (
    SlidingWindowRateLimiter,
    consume_admin_handoff_code,
    create_admin_handoff_code,
    decrypt_sensitive_value,
    encrypt_sensitive_value,
    hash_password,
    resolve_safe_path,
    sanitize_json_payload,
    validate_password_strength,
    verify_password,
)


def _normalize_route_path(raw: str) -> str:
    """Normalize Express `:param` and FastAPI `{param}` / `{param:path}` placeholders for parity diff."""
    p = re.sub(r"\{[^}:]+(?::[^}]+)?\}", "{id}", raw)
    p = re.sub(r":[A-Za-z_][A-Za-z0-9_]*", "{id}", p)
    return p


def _extract_node_api_routes() -> set[tuple[str, str]]:
    routes: set[tuple[str, str]] = set()
    router_files = [
        ("/api/auth", PROJECT_ROOT / "src" / "routes" / "auth.ts"),
        ("/api/payments", PROJECT_ROOT / "src" / "routes" / "payments.ts"),
        ("/api/shifts", PROJECT_ROOT / "src" / "routes" / "shifts.ts"),
        ("/api/reports", PROJECT_ROOT / "src" / "routes" / "reports.ts"),
        ("/api/rtc", PROJECT_ROOT / "src" / "routes" / "rtc.ts"),
        ("/api/admin", PROJECT_ROOT / "src" / "routes" / "admin.ts"),
        ("/api/cloud", PROJECT_ROOT / "src" / "routes" / "cloud.ts"),
    ]
    route_re = re.compile(
        r"""\b(?:[a-zA-Z]+Router)\.(get|post|put|patch|delete)\(\s*["']([^"']+)["']""",
        re.MULTILINE,
    )
    for prefix, fpath in router_files:
        text = fpath.read_text(encoding="utf-8")
        for method, sub in route_re.findall(text):
            routes.add((method.upper(), _normalize_route_path(prefix + sub)))

    server_text = (PROJECT_ROOT / "server.ts").read_text(encoding="utf-8")
    app_re = re.compile(
        r"""\bapp\.(get|post|put|patch|delete)\(\s*["'](/api/[^"']+)["']""",
        re.MULTILINE,
    )
    for method, path in app_re.findall(server_text):
        routes.add((method.upper(), _normalize_route_path(path)))

    return routes


def _extract_python_api_routes() -> set[tuple[str, str]]:
    routes: set[tuple[str, str]] = set()
    py_files = [
        PROJECT_ROOT / "backend" / "main.py",
        *(PROJECT_ROOT / "backend" / "routes").glob("*.py"),
    ]
    for fpath in py_files:
        if fpath.name == "__init__.py":
            continue
        tree = ast.parse(fpath.read_text(encoding="utf-8"), filename=str(fpath))
        prefix = ""
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "APIRouter":
                for kw in node.keywords:
                    if kw.arg == "prefix" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                        prefix = kw.value.value
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for dec in node.decorator_list:
                    if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
                        method = dec.func.attr.upper()
                        if method in ("GET", "POST", "PUT", "PATCH", "DELETE") and dec.args:
                            arg0 = dec.args[0]
                            if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                                full_path = prefix + arg0.value if prefix else arg0.value
                                if full_path.startswith("/api/"):
                                    routes.add((method, _normalize_route_path(full_path)))
    return routes


class BackendUnitTests(unittest.TestCase):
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

    def test_authenticated_field_encryption_and_tamper_detection(self) -> None:
        enc = encrypt_sensitive_value("234123412346")
        self.assertTrue(enc.startswith("enc2$"))
        self.assertEqual(decrypt_sensitive_value(enc), "234123412346")
        # Tamper ciphertext byte -> must fail MAC check and return None
        tampered = enc[:-2] + ("00" if enc[-2:] != "00" else "ff")
        self.assertIsNone(decrypt_sensitive_value(tampered))

    def test_prototype_pollution_sanitizer(self) -> None:
        dirty = {
            "name": "Aarav",
            "__proto__": {"isAdmin": True},
            "nested": {"constructor": "bad", "prototype": "bad", "ok": 1},
        }
        clean = sanitize_json_payload(dirty)
        self.assertEqual(clean, {"name": "Aarav", "nested": {"ok": 1}})

    def test_admin_handoff_single_use_and_role_check(self) -> None:
        code = create_admin_handoff_code(user_id=42, role="student", admin_email="wilwin2008pw@gmail.com")
        # Wrong role must reject (and consume code)
        self.assertIsNone(consume_admin_handoff_code(code, expected_role="shopkeeper"))
        # Replay must fail
        self.assertIsNone(consume_admin_handoff_code(code, expected_role="student"))

        code2 = create_admin_handoff_code(user_id=7, role="shopkeeper", admin_email="wilwin2008pw@gmail.com")
        consumed = consume_admin_handoff_code(code2, expected_role="shopkeeper")
        self.assertIsNotNone(consumed)
        self.assertEqual(consumed["user_id"], 7)
        self.assertIsNone(consume_admin_handoff_code(code2, expected_role="shopkeeper"))

    def test_path_traversal_confinement(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            self.assertIsNotNone(resolve_safe_path(base, "proof_1.png"))
            self.assertIsNotNone(resolve_safe_path(base, "snap_123", "01_all_registered_users.csv"))
            self.assertIsNone(resolve_safe_path(base, "../secret.txt"))
            self.assertIsNone(resolve_safe_path(base, "sub/file.png"))
            self.assertIsNone(resolve_safe_path(base, "snap_123", "../evil.csv"))

    def test_subscriptions_monthly_student_and_merchant_year1_free(self) -> None:
        now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
        start, exp = compute_monthly_expiry(None, now)
        self.assertEqual((exp - start).days, 30)
        sub_active = evaluate_subscription("student", start, exp, "student_monthly_100", now)
        self.assertTrue(sub_active["is_active"])
        self.assertEqual(sub_active["subscription_days_remaining"], 30)

        sub_expired = evaluate_subscription(
            "student", start, exp, "student_monthly_100", now + timedelta(days=31)
        )
        self.assertFalse(sub_expired["is_active"])
        self.assertEqual(sub_expired["subscription_status"], "expired")

        m_start, m_exp = compute_annual_expiry(None, now)
        self.assertEqual((m_exp - m_start).days, 365)
        m_sub = evaluate_subscription("shopkeeper", m_start, m_exp, "merchant_year1_free", now)
        self.assertTrue(m_sub["is_active"])
        self.assertEqual(m_sub["subscription_plan"], "merchant_year1_free")

    def test_referral_rewards_global_reset_and_11th_milestone(self) -> None:
        threshold = pick_next_global_referral_reset_threshold(0.5)
        self.assertGreaterEqual(threshold, REFERRAL_GLOBAL_UNLOCK_20_MIN)
        self.assertLessEqual(threshold, REFERRAL_GLOBAL_UNLOCK_20_MAX)

        # Standard ₹5-₹15 reward
        r_std = calculate_student_referral_reward(
            global_referrals_before=5,
            global_cycle_count_before=5,
            global_reset_threshold=35,
            student_cycle_count_before=2,
            random_roll=0.4,
        )
        self.assertEqual(r_std["tier"], "standard_5_to_15")
        self.assertGreaterEqual(r_std["reward_amount_inr"], 5)
        self.assertLessEqual(r_std["reward_amount_inr"], 15)
        self.assertEqual(r_std["next_student_cycle_count"], 3)

        # Global randomized cycle reset at threshold -> ₹20 and resets cycle counter to 0
        r_reset = calculate_student_referral_reward(
            global_referrals_before=34,
            global_cycle_count_before=34,
            global_reset_threshold=35,
            student_cycle_count_before=4,
            next_threshold_roll=0.2,
        )
        self.assertEqual(r_reset["tier"], "unlocked_20_after_30_global")
        self.assertEqual(r_reset["reward_amount_inr"], 20)
        self.assertEqual(r_reset["next_global_cycle_count"], 0)
        self.assertTrue(r_reset["global_cycle_reset"])

        # 11th student referral -> ₹25 direct bonus and restarts student cycle at 0
        r_11 = calculate_student_referral_reward(
            global_referrals_before=15,
            global_cycle_count_before=15,
            global_reset_threshold=40,
            student_cycle_count_before=10,
        )
        self.assertEqual(r_11["tier"], "milestone_25_over_10")
        self.assertEqual(r_11["reward_amount_inr"], 25)
        self.assertEqual(r_11["next_student_cycle_count"], 0)
        self.assertTrue(r_11["restarted_cycle"])

    def test_referral_wallet_split_and_auto_renewal_modes(self) -> None:
        # First ₹100 locked for renewal; balance above ₹100 withdrawable
        b_under = calculate_student_referral_wallet_breakdown(75)
        self.assertEqual(b_under["reserved_for_renewal_inr"], 75)
        self.assertEqual(b_under["withdrawable_available_inr"], 0)
        self.assertEqual(b_under["shortfall_for_next_renewal_inr"], 25)

        b_over = calculate_student_referral_wallet_breakdown(145)
        self.assertEqual(b_over["reserved_for_renewal_inr"], 100)
        self.assertEqual(b_over["withdrawable_available_inr"], 45)

        # Auto-renewal split: all 4 modes
        s1 = calculate_auto_renewal_split(125, False, None)
        self.assertEqual(s1["mode"], "wallet_full_100")
        self.assertEqual(s1["remaining_wallet_after_inr"], 25)

        s2 = calculate_auto_renewal_split(20, True, "student@okaxis")
        self.assertEqual(s2["mode"], "wallet_plus_autopay_split")
        self.assertEqual(s2["wallet_deducted_inr"], 20)
        self.assertEqual(s2["autopay_deducted_inr"], 80)

        s3 = calculate_auto_renewal_split(0, True, "student@okaxis")
        self.assertEqual(s3["mode"], "autopay_full_100")
        self.assertEqual(s3["autopay_deducted_inr"], 100)

        s4 = calculate_auto_renewal_split(30, False, None)
        self.assertEqual(s4["mode"], "needs_autopay_for_balance")
        self.assertFalse(s4["can_auto_renew"])

        red = calculate_credit_subscription_redemption(60, 100)
        self.assertEqual(red["credits_applied"], 60)
        self.assertEqual(red["remaining_upi_payable"], 40)

    def test_kyc_validators_verhoeff_pan_dl_and_photo_magic_bytes(self) -> None:
        self.assertTrue(validate_aadhaar("234123412346")["valid"])
        self.assertFalse(validate_aadhaar("234123412345")["valid"])  # bad Verhoeff checksum
        self.assertFalse(validate_aadhaar("134123412346")["valid"])  # starts with 1

        self.assertTrue(validate_pan("ABCPE1234F")["valid"])
        self.assertFalse(validate_pan("ABCZE1234F")["valid"])  # invalid 4th entity char

        self.assertTrue(validate_driving_license("KL0820220012345")["valid"])
        self.assertFalse(validate_driving_license("ZZ0820220012345")["valid"])  # invalid state

        # Valid PNG magic header (>= 64 bytes)
        png_bytes = b"\x89PNG\r\n\x1a\n" + (b"\x00" * 80)
        png_url = "data:image/png;base64," + base64.b64encode(png_bytes).decode("ascii")
        self.assertTrue(validate_kyc_photo_proof_data_url(png_url)["valid"])

        # Spoofed bytes claiming PNG -> rejected
        fake_url = "data:image/png;base64," + base64.b64encode(b"NOT_A_PNG" * 12).decode("ascii")
        self.assertFalse(validate_kyc_photo_proof_data_url(fake_url)["valid"])

    def test_shop_rating_ai_two_strike_enforcement(self) -> None:
        happy = evaluate_shop_rating_and_complaint(5, False, False, "", True, 0)
        self.assertTrue(happy["is_five_star"])
        self.assertEqual(happy["action_taken"], "none")

        spam = evaluate_shop_rating_and_complaint(0, True, True, "bad", True, 0)
        self.assertFalse(spam["is_credible"])
        self.assertEqual(spam["action_taken"], "unverified_no_penalty")

        strike1 = evaluate_shop_rating_and_complaint(
            0, True, True, "Merchant refused to pay promised shift wages after 8 hours of work.", True, 0
        )
        self.assertEqual(strike1["action_taken"], "suspended_1_year")
        self.assertEqual(strike1["new_strike_count"], 1)
        self.assertFalse(strike1["permanently_banned"])

        strike2 = evaluate_shop_rating_and_complaint(
            0, True, True, "Shop owner shouted, threatened and withheld wages again today.", True, 1
        )
        self.assertEqual(strike2["action_taken"], "banned_permanently")
        self.assertTrue(strike2["permanently_banned"])
        self.assertTrue(strike2["account_suspended"])

    def test_upi_qr_uri_parser_fee_utr_and_audit_csv(self) -> None:
        uri = build_upi_payment_uri(pa="student@okaxis", pn="Aarav", am=550, tn="Shift Wage")
        parsed = parse_upi_qr_payload(uri)
        self.assertEqual(parsed["upiId"], "student@okaxis")
        self.assertEqual(parsed["amount"], 550.0)

        self.assertTrue(is_valid_utr("415263748596"))
        self.assertFalse(is_valid_utr("12345"))
        self.assertFalse(calculate_monthly_upi_fee("student", 3000, 2000)["fee_applied"])
        self.assertEqual(calculate_monthly_upi_fee("shopkeeper", 12000, 2000)["fee_amount"], 8.0)

        viewer = SimpleNamespace(
            role="student",
            name="Aarav",
            business_name=None,
            location="Kochi",
            kyc_verified=True,
            kyc_status="verified",
            subscription_started_at=datetime.now(timezone.utc),
            subscription_expires_at=datetime.now(timezone.utc) + timedelta(days=30),
            subscription_plan="student_monthly_100",
        )
        csv_out = build_full_work_progress_audit_csv(viewer, datetime.now(timezone.utc), [], [])
        self.assertTrue(csv_out.startswith("\ufeff"))
        self.assertIn("POCKETSHIFT FULL WORK PROGRESS AUDIT REPORT", csv_out)

        trend = build_30day_completion_trend([])
        self.assertEqual(len(trend), 30)
        self.assertEqual(calculate_progress_analytics([])["total_reports"], 0)
        self.assertTrue(generate_student_referral_code(12, "9847011223").startswith("PSREF12"))
        self.assertTrue(
            match_free_registration_pass("student", "9847011223", None, "", True, False, [])["waived"]
        )

    def test_rate_limiter_enforces_20_per_min(self) -> None:
        rl = SlidingWindowRateLimiter(window_seconds=60, max_requests=20)
        for _ in range(20):
            self.assertTrue(rl.allow("login:1.2.3.4")[0])
        allowed, retry = rl.allow("login:1.2.3.4")
        self.assertFalse(allowed)
        self.assertGreaterEqual(retry, 1)

    def test_sql_schema_ddl_creates_all_14_tables_and_enforces_unique_utr(self) -> None:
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
                "payment_orders",
                "used_utrs",
                "referral_rewards",
                "shop_reviews",
                "free_registration_passes",
                "admin_settings",
                "admin_team_members",
                "admin_snapshot_archives",
                "rtc_signals",
            ):
                self.assertIn(required, tables)

            conn.execute(
                "INSERT INTO users (name, phone, email, role, password_hash) VALUES (?, ?, ?, ?, ?)",
                ("Aarav", "9847001122", "aarav@student.in", "student", hash_password("CampusPass2026")),
            )
            conn.execute(
                "INSERT INTO used_utrs (utr_number, user_id, order_id) VALUES (?, ?, ?)",
                ("415263748596", 1, "PSORD1"),
            )
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO used_utrs (utr_number, user_id, order_id) VALUES (?, ?, ?)",
                    ("415263748596", 1, "PSORD2"),
                )
        finally:
            conn.close()

    def test_translation_normalization_cache_and_fences(self) -> None:
        from backend.ai_service import (
            _normalize_lookup,
            _strip_json_fences,
            translate_batch_with_ai,
        )

        self.assertEqual(_normalize_lookup("  Student   Portal \n "), "Student Portal")
        self.assertEqual(
            _strip_json_fences('```json\n[{"id":0,"translated":"ഹലോ"}]\n```'),
            '[{"id":0,"translated":"ഹലോ"}]',
        )
        cached_ml = translate_batch_with_ai(["  Student  Portal ", "Pricing"], "ml")
        self.assertEqual(cached_ml["translations"]["Student Portal"], "സ്റ്റുഡന്റ് പോർട്ടൽ")
        self.assertEqual(cached_ml["translations"]["Pricing"], "നിരക്കുകൾ")

    def test_poster_and_pdf_resume_validation_and_normalization(self) -> None:
        from backend.ai_service import (
            normalize_extracted_poster_vacancy,
            normalize_extracted_student_resume,
            sanitize_stored_poster_image,
            validate_and_parse_poster_data_url,
            validate_and_parse_resume_upload,
        )

        # Poster validation & normalization
        valid_png = "data:image/png;base64," + base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"\x00" * 40).decode("ascii")
        self.assertTrue(validate_and_parse_poster_data_url(valid_png)["valid"])
        self.assertIsNotNone(sanitize_stored_poster_image(valid_png))

        fake_png = "data:image/png;base64," + base64.b64encode(b"<svg>bad</svg>" * 4).decode("ascii")
        self.assertFalse(validate_and_parse_poster_data_url(fake_png)["valid"])
        self.assertIsNone(sanitize_stored_poster_image(fake_png))

        vac = normalize_extracted_poster_vacancy(
            {
                "job_mode": "offline",
                "title": "Store Helper",
                "pay_amount": "₹700/day",
                "shift_date": "2020-01-01",
                "is_urgent_sos": True,
            },
            today_iso="2026-12-13",
        )
        self.assertEqual(vac["pay_amount"], 700)
        self.assertEqual(vac["shift_date"], "2026-12-13")
        self.assertTrue(vac["is_urgent_sos"])

        # Strict PDF-only student resume validation
        valid_pdf = "data:application/pdf;base64," + base64.b64encode(
            b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF"
        ).decode("ascii")
        self.assertTrue(validate_and_parse_resume_upload(valid_pdf, "muhsin.pdf")["valid"])
        self.assertFalse(validate_and_parse_resume_upload(valid_png, "resume.png")["valid"])
        fake_pdf = "data:application/pdf;base64," + base64.b64encode(b"NOT_A_PDF_DATA_12345").decode("ascii")
        self.assertFalse(validate_and_parse_resume_upload(fake_pdf, "fake.pdf")["valid"])

        prof = normalize_extracted_student_resume(
            {
                "name": "Muhammed Muhsin A",
                "phone": "+91 8590160800",
                "email": "muhsiii@gmail.com",
                "institution_type": "Royal College of Engineering and Technology",
                "location": "Malappuram",
                "skills": ["Html", "Java", "Python"],
            }
        )
        self.assertEqual(prof["phone"], "8590160800")
        self.assertEqual(prof["skills"], "Html, Java, Python")
        self.assertEqual(prof["missing_required_fields"], [])

        # Confirm shifts.poster_image exists in schema.sql
        ddl = (PROJECT_ROOT / "backend" / "schema.sql").read_text(encoding="utf-8")
        self.assertIn("poster_image", ddl)

    def test_100_percent_node_to_python_api_route_parity(self) -> None:
        node_routes = _extract_node_api_routes()
        py_routes = _extract_python_api_routes()
        missing = sorted(node_routes - py_routes)
        self.assertGreaterEqual(len(node_routes), 70)
        self.assertEqual(
            missing,
            [],
            f"Node API routes still missing in Python FastAPI backend: {missing}",
        )


if __name__ == "__main__":
    unittest.main()
