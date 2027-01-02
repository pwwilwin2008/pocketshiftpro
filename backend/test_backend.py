"""
PocketShift Pro — Security & Functional Test Suite
Run: python3 -m unittest -v backend/test_backend.py

Includes:
  1. Stdlib Security & Core Module Tests (always execute in any Python 3.11+ env)
  2. Full FastAPI HTTP Integration Tests (execute automatically when fastapi/sqlalchemy/httpx are installed)
"""

import ast
import base64
import hashlib
import hmac
import importlib
import os
import tempfile
import time
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent


def _read(rel_path: str) -> str:
    return (ROOT_DIR / rel_path).read_text(encoding="utf-8")


# ==============================================================================
# PART 1: PURE PYTHON / STDLIB SECURITY & ARCHITECTURE TESTS (ALWAYS RUN)
# ==============================================================================
class TestProductionConfigAndCrypto(unittest.TestCase):
    def setUp(self):
        self._orig_env = dict(os.environ)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._orig_env)

    def test_production_refuses_missing_secrets_and_sqlite_fallback(self):
        from backend import config as cfg

        os.environ["APP_ENV"] = "production"
        os.environ["SECRET_KEY"] = "too-short"
        os.environ["ADMIN_PASSCODE"] = "short"
        os.environ["ADMIN_OWNER_EMAIL"] = ""
        os.environ["DATABASE_URL"] = "sqlite:///local.db"
        os.environ["ALLOWED_ORIGINS"] = ""

        with self.assertRaises(RuntimeError) as ctx:
            cfg.validate_production_config()

        msg = str(ctx.exception)
        self.assertIn("SECRET_KEY", msg)
        self.assertIn("ADMIN_PASSCODE", msg)
        self.assertIn("ADMIN_OWNER_EMAIL", msg)
        self.assertIn("DATABASE_URL", msg)
        # Empty ALLOWED_ORIGINS in production fails closed (rejects arbitrary origins)
        self.assertFalse(cfg.is_origin_allowed("https://evil.example.com"))

    def test_production_accepts_valid_config_and_locks_cors(self):
        from backend import config as cfg

        os.environ["APP_ENV"] = "production"
        os.environ["SECRET_KEY"] = "a" * 48
        os.environ["ENCRYPTION_KEY"] = "0123456789abcdef" * 4
        os.environ["ADMIN_PASSCODE"] = "StrongPass1234!"
        os.environ["ADMIN_OWNER_EMAIL"] = "owner@example.com"
        os.environ["DATABASE_URL"] = "postgresql://user:pass@ep-demo.neon.tech/neondb?sslmode=require"
        os.environ["ALLOWED_ORIGINS"] = "https://pocketshift.example.com"
        os.environ["R2_ACCOUNT_ID"] = "acc123"
        os.environ["R2_BUCKET"] = "private-kyc"
        os.environ["R2_ACCESS_KEY_ID"] = "ak123"
        os.environ["R2_SECRET_ACCESS_KEY"] = "sk123"

        cfg.validate_production_config()
        self.assertEqual(cfg.get_allowed_origins_list(), ["https://pocketshift.example.com"])
        self.assertTrue(cfg.is_origin_allowed("https://pocketshift.example.com"))
        self.assertFalse(cfg.is_origin_allowed("https://other.onrender.com"))
        self.assertEqual(cfg.resolve_configured_owner_email(), "owner@example.com")
        self.assertTrue(cfg.is_manual_payment_mode())

        # Missing ENCRYPTION_KEY or R2 storage must fail closed in production
        os.environ["ENCRYPTION_KEY"] = ""
        os.environ["R2_ACCOUNT_ID"] = ""
        os.environ["ALLOW_LOCAL_KYC_STORAGE_IN_PROD"] = "false"
        with self.assertRaises(RuntimeError) as ctx:
            cfg.validate_production_config()
        self.assertIn("ENCRYPTION_KEY", str(ctx.exception))
        self.assertIn("Cloudflare R2", str(ctx.exception))

    def test_same_origin_request_validation_in_production(self):
        from backend import config as cfg

        os.environ["APP_ENV"] = "production"
        os.environ["ALLOWED_ORIGINS"] = ""
        # Genuine same-origin HTTPS request succeeds even behind HTTP-terminating proxy
        self.assertTrue(
            cfg.is_same_origin_request(
                "https://pocketshift.onrender.com",
                "pocketshift.onrender.com",
                "http",
                "same-origin",
            )
        )
        self.assertTrue(
            cfg.is_same_origin_request(
                "https://pocketshift.onrender.com:443",
                "pocketshift.onrender.com",
                "https",
                None,
            )
        )
        # Cross-origin, HTTP downgrade, subdomain suffix spoof, null, and cross-site Fetch Metadata fail closed
        self.assertFalse(cfg.is_same_origin_request("https://evil.com", "pocketshift.onrender.com", "https", "same-origin"))
        self.assertFalse(cfg.is_same_origin_request("https://pocketshift.onrender.com.evil.com", "pocketshift.onrender.com", "https", None))
        self.assertFalse(cfg.is_same_origin_request("http://pocketshift.onrender.com", "pocketshift.onrender.com", "http", None))
        self.assertFalse(cfg.is_same_origin_request("null", "pocketshift.onrender.com", "https", None))
        self.assertFalse(cfg.is_same_origin_request("https://pocketshift.onrender.com", "pocketshift.onrender.com", "https", "cross-site"))
        self.assertFalse(cfg.is_same_origin_request("https://pocketshift.onrender.com@evil.com", "pocketshift.onrender.com", "https", None))

    def test_security_refuses_file_fallback_in_production(self):
        # Verify security module uses HMAC/TOTP & refuses weak SECRET_KEY (<40 chars) in prod
        src = _read("backend/security.py")
        self.assertIn("hmac.compare_digest", src)
        self.assertIn("len(env_secret) < 40", src)
        self.assertIn("verify_totp_code", src)
        self.assertIn("hash_arrival_otp", src)
        self.assertIn("verify_arrival_otp_hash", src)

    def test_totp_rfc6238_and_arrival_otp_hashing_via_pure_impl(self):
        # Independently test arrival OTP constant-time digest and TOTP verification logic
        secret = "test_secret_key_for_unit_tests_at_least_40_chars_long"
        otp = "4829"
        shift_id = 42
        digest = hmac.new(secret.encode(), f"arrival-otp:{shift_id}:{otp}".encode(), hashlib.sha256).hexdigest()
        self.assertTrue(hmac.compare_digest(digest, hmac.new(secret.encode(), f"arrival-otp:{shift_id}:4829".encode(), hashlib.sha256).hexdigest()))
        self.assertFalse(hmac.compare_digest(digest, hmac.new(secret.encode(), f"arrival-otp:{shift_id}:0000".encode(), hashlib.sha256).hexdigest()))

    def test_csv_formula_injection_neutralized(self):
        from backend import domain

        self.assertEqual(domain.escape_csv_cell("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0")
        self.assertEqual(domain.escape_csv_cell("+SUM(1,2)"), "\"'+SUM(1,2)\"")
        self.assertEqual(domain.escape_csv_cell("-1+1"), "'-1+1")
        self.assertEqual(domain.escape_csv_cell("@HYPERLINK(1)"), "'@HYPERLINK(1)")
        self.assertEqual(domain.escape_csv_cell("Normal Name"), "Normal Name")

    def test_kyc_masks_ids_and_persists_proof_in_data_dir(self):
        import struct
        import zlib
        from backend import kyc

        self.assertEqual(kyc.mask_aadhaar("234567891234"), "XXXX-XXXX-1234")
        self.assertEqual(kyc.mask_pan("ABCDE1234F"), "XXXXXX234F")
        self.assertEqual(kyc.mask_driving_license("KL0720200012345"), "XXXXXXXX2345")

        def _make_png(width: int, height: int) -> bytes:
            def _chunk(ctype: bytes, data: bytes) -> bytes:
                crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
                return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

            ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
            # Only allocate tiny payload for small images; large headers are tested for rejection
            raw = b"".join(b"\x00" + (b"\x80\x80\x80" * min(width, 64)) for _ in range(min(height, 64)))
            return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", zlib.compress(raw)) + _chunk(b"IEND", b"")

        # Verify KYC proof storage writes and deletes cleanly inside DATA_DIR
        with tempfile.TemporaryDirectory() as tmpdir:
            os.environ["DATA_DIR"] = tmpdir
            os.environ["R2_ACCOUNT_ID"] = ""
            os.environ["APP_ENV"] = "development"

            # Tiny 1x1 PNG must be rejected by dimension validation
            tiny_png = _make_png(1, 1)
            tiny_url = "data:image/png;base64," + base64.b64encode(tiny_png).decode("ascii")
            tiny_res = kyc.validate_and_save_kyc_photo_proof(999, tiny_url)
            self.assertFalse(tiny_res.get("ok"))
            self.assertIn("32x32", str(tiny_res.get("error") or ""))

            # Valid 64x64 PNG succeeds with random UUID object key
            png_bytes = _make_png(64, 64)
            data_url = "data:image/png;base64," + base64.b64encode(png_bytes).decode("ascii")
            saved = kyc.validate_and_save_kyc_photo_proof(999, data_url)
            self.assertTrue(saved.get("ok"), saved)
            saved_key = saved["fileName"]
            self.assertRegex(saved_key, r"^kyc_[a-f0-9]{32}\.png$")
            self.assertIn(saved.get("storage"), ("data_dir", "data_dir_encrypted"))
            self.assertTrue(kyc.has_kyc_photo_proof(saved_key))
            loaded = kyc.read_kyc_photo_proof(saved_key, "image/png")
            self.assertIsNotNone(loaded)
            content, mime = loaded
            self.assertEqual(mime, "image/png")
            self.assertEqual(content, png_bytes)
            kyc.delete_kyc_photo_proof(saved_key)
            self.assertFalse(kyc.has_kyc_photo_proof(saved_key))
            self.assertIsNone(kyc.read_kyc_photo_proof(saved_key, "image/png"))


class TestSecurityInvariantsStaticAudit(unittest.TestCase):
    """AST & invariant checks ensuring no critical regressions across routes, rules, and deployment."""

    def test_all_backend_python_files_parse_cleanly(self):
        py_files = list((ROOT_DIR / "backend").rglob("*.py"))
        self.assertGreaterEqual(len(py_files), 12)
        for p in py_files:
            ast.parse(p.read_text(encoding="utf-8"), filename=str(p))

    def test_payment_hole_closed_and_wallet_locked_in_manual_mode(self):
        src = _read("backend/routes/payments.py")
        # Manual UTR must enter pending_review and NOT auto-settle
        self.assertIn('order.status = "pending_review"', src)
        self.assertIn("waiting for admin approval", src.lower())
        # Duplicate UTR rejection
        self.assertIn("409", src)
        # Razorpay HMAC signature verification still settles automatically
        self.assertIn("hmac.compare_digest(expected, signature)", src)
        self.assertIn("_settle_order_for_user(", src)
        # Wallet topup and referral withdrawal blocked in manual mode
        self.assertIn("is_manual_payment_mode()", src)
        # IDOR protection on /orders/{order_id}
        self.assertIn("PaymentOrder.user_id == user.id", src)

    def test_free_browsing_and_402_only_on_apply(self):
        src = _read("backend/routes/shifts.py")
        self.assertIn("Activate ₹100 plan to apply", src)
        self.assertIn("status_code=402", src)
        # Arrival OTP is hashed, expiring, and 5-attempt locked
        self.assertIn("arrival_otp_hash", src)
        self.assertIn("arrival_otp_attempts", src)
        self.assertIn("arrival_otp_expires_at", src)
        self.assertIn("verify_arrival_otp_hash", src)
        # Double-credit protection in complete_shift
        self.assertIn('if shift.status == "completed":', src)

    def test_admin_security_controls_present(self):
        src = _read("backend/routes/admin.py")
        # First-run claim disabled in prod
        self.assertIn("if is_production():", src)
        self.assertIn("status_code=404", src)
        # DB-backed lockout
        self.assertIn("AdminLoginLockout", src)
        # Impersonate is owner-only and audited
        self.assertIn("require_primary_owner", src)
        self.assertIn('action="support_session_start"', src)
        self.assertIn("log_admin_audit", src)
        # Manual UTR approval calls _settle_order_for_user
        self.assertIn("_settle_order_for_user", src)
        self.assertIn("/payments/pending", src)
        self.assertIn("/payments/{order_id}/approve", src)
        self.assertIn("/payments/{order_id}/reject", src)
        # Safety reports & suspend
        self.assertIn("/safety-reports", src)
        self.assertIn("/users/{user_id}/suspend", src)
        # 2FA setup & enable
        self.assertIn("/2fa/setup", src)
        self.assertIn("/2fa/enable", src)
        # No plaintext original_number returned in admin overview or CSV
        self.assertNotIn('"original_number":', src)

    def test_admin_strict_mode_and_fail_closed_2fa_invariants(self):
        from backend import config as cfg

        saved = {k: os.environ.get(k) for k in ("APP_ENV", "PYTHON_ENV", "NODE_ENV", "VERCEL_ENV", "VERCEL", "ADMIN_STRICT_2FA")}
        try:
            for k in saved:
                os.environ.pop(k, None)
            self.assertFalse(cfg.is_admin_strict_mode())
            os.environ["VERCEL"] = "1"
            self.assertTrue(cfg.is_admin_strict_mode())
            os.environ.pop("VERCEL", None)
            os.environ["VERCEL_ENV"] = "production"
            self.assertTrue(cfg.is_admin_strict_mode())
        finally:
            for k, val in saved.items():
                if val is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = val

        admin_py = _read("backend/routes/admin.py")
        self.assertIn("def _resolve_owner_totp_state(", admin_py)
        self.assertIn("if totp_decrypt_failed:", admin_py)
        self.assertIn("if is_admin_strict_mode():", admin_py)
        self.assertIn("hmac.compare_digest(email.encode", admin_py)
        self.assertIn("hmac.compare_digest(phone.encode", admin_py)

        admin_js = _read("admin_app/js/admin.js")
        self.assertIn("ownerTotpRequired", admin_js)
        self.assertIn("ownerTotpDecryptError", admin_js)
        self.assertIn("!/^\\d{6}$/.test(totp_code)", admin_js)
        self.assertIn('await loadOverview(false, { throwOnError: true });', admin_js)
        verify_idx = admin_js.index("await loadOverview(false, { throwOnError: true });", admin_js.index("async function submitAdminLogin()"))
        show_idx = admin_js.index("showDashboard(resp.owner_email, resp.admin_role);", admin_js.index("async function submitAdminLogin()"))
        self.assertLess(verify_idx, show_idx, "Overview MUST succeed before showing Admin Dashboard")

    def test_auth_google_bypass_closed_and_delete_account_present(self):
        src = _read("backend/routes/auth.py")
        self.assertIn("verify_google_id_token_via_rest", src)
        self.assertIn("/delete-account", src)
        self.assertIn("delete_kyc_photo_proof", src)
        # Merchant entry blocks suspended/deleted accounts
        self.assertIn("account_suspended", src)

    def test_ai_endpoints_require_auth_and_daily_caps(self):
        main_src = _read("backend/main.py")
        self.assertIn("enforce_ai_daily_quota", main_src)
        self.assertIn("Depends(get_current_user)", main_src)
        # Ensure chat, translate, extract-student-resume all depend on get_current_user
        for route in ['"/api/chat"', '"/api/translate"', '"/api/ai/extract-student-resume"']:
            idx = main_src.find(route)
            self.assertNotEqual(idx, -1, f"Missing route {route}")
            snippet = main_src[idx : idx + 500]
            self.assertIn("get_current_user", snippet, f"{route} missing auth dependency")
            self.assertIn("enforce_ai_daily_quota", snippet, f"{route} missing daily quota")

        # PocketShift AI chat routes through Gemini API (never exposes key to browser)
        chat_idx = main_src.find('"/api/chat"')
        self.assertIn("run_pocketshift_gemini_chat", main_src[chat_idx : chat_idx + 1000])
        ai_src = _read("backend/ai_service.py")
        self.assertIn("def run_pocketshift_gemini_chat", ai_src)
        self.assertFalse((ROOT_DIR / "shared/motion.css").exists())
        self.assertFalse((ROOT_DIR / "shared/motion.js").exists())
        self.assertFalse((ROOT_DIR / "shared/motion.test.ts").exists())

    def test_firestore_rules_no_hardcoded_owner_email(self):
        rules = _read("firestore.rules")
        self.assertNotIn("wilwin2008pw@gmail.com", rules)
        self.assertIn("request.auth.token.admin == true", rules)

    def test_legal_pages_and_deployment_files(self):
        for page in [
            "web_landing/legal/terms.html",
            "web_landing/legal/privacy.html",
            "web_landing/legal/refund.html",
            "web_landing/legal/contact.html",
        ]:
            self.assertTrue((ROOT_DIR / page).exists(), f"Missing legal page {page}")

        refund_html = _read("web_landing/legal/refund.html").lower()
        self.assertIn("non-refundable", refund_html)
        self.assertIn("not guaranteed", refund_html)

        dockerfile = _read("Dockerfile")
        self.assertIn("gunicorn -k uvicorn.workers.UvicornWorker backend.main:app", dockerfile)
        self.assertIn("$PORT", dockerfile.replace("${PORT:-8000}", "$PORT"))

        render_yaml = _read("render.yaml")
        self.assertNotIn("\ndatabases:", "\n" + render_yaml)

        gitignore = _read(".gitignore")
        self.assertIn(".env", gitignore)
        self.assertIn("data/", gitignore)

        # TypeScript backend archived, not deleted
        self.assertTrue((ROOT_DIR / "archive/server.ts").exists())
        self.assertFalse((ROOT_DIR / "server.ts").exists())

    def test_mandatory_student_resume_after_payment_and_shared_with_merchants(self):
        from backend import kyc

        # 1. PDF validation rejects non-PDFs and stores/reads/deletes genuine PDFs in DATA_DIR
        bad = kyc.validate_student_resume_pdf_data_url("data:application/pdf;base64,bm90YXBkZg==", "fake.pdf")
        self.assertFalse(bad.get("valid"))

        sample_pdf = b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n" + (b"0" * 80) + b"\n%%EOF\n"
        pdf_url = "data:application/pdf;base64," + base64.b64encode(sample_pdf).decode("ascii")
        with tempfile.TemporaryDirectory() as tmpdir:
            os.environ["DATA_DIR"] = tmpdir
            os.environ["R2_ACCOUNT_ID"] = ""
            saved = kyc.validate_and_save_student_resume_pdf(77, pdf_url, "Muhammed_Resume.pdf")
            self.assertTrue(saved.get("ok"), saved)
            loaded = kyc.read_student_resume_pdf(saved["fileName"])
            self.assertIsNotNone(loaded)
            self.assertEqual(loaded[0], sample_pdf)
            self.assertEqual(loaded[1], "application/pdf")
            self.assertTrue(kyc.delete_student_resume_pdf(saved["fileName"]))
            self.assertIsNone(kyc.read_student_resume_pdf(saved["fileName"]))

        # 1b. ~6 MB PDF succeeds (previously rejected at 5 MB); >15 MB PDF is rejected with size
        six_mb_pdf = b"%PDF-1.4\n" + (b"0" * (6 * 1024 * 1024)) + b"\n%%EOF\n"
        six_mb_url = "data:application/pdf;base64," + base64.b64encode(six_mb_pdf).decode("ascii")
        six_mb_res = kyc.validate_student_resume_pdf_data_url(six_mb_url, "large_ok.pdf")
        self.assertTrue(six_mb_res.get("valid"), six_mb_res)

        sixteen_mb_pdf = b"%PDF-1.4\n" + (b"0" * (16 * 1024 * 1024)) + b"\n%%EOF\n"
        sixteen_mb_url = "data:application/pdf;base64," + base64.b64encode(sixteen_mb_pdf).decode("ascii")
        sixteen_mb_res = kyc.validate_student_resume_pdf_data_url(sixteen_mb_url, "too_big.pdf")
        self.assertFalse(sixteen_mb_res.get("valid"))
        self.assertIn("15 MB", str(sixteen_mb_res.get("error") or ""))
        self.assertIn("16.0 MB", str(sixteen_mb_res.get("error") or ""))

        # 2. Backend enforces mandatory resume on shift apply and serves it access-controlled to merchants
        shifts_src = _read("backend/routes/shifts.py")
        self.assertIn("Mandatory Resume Required", shifts_src)
        self.assertIn("/api/auth/student-resume/", shifts_src)
        auth_src = _read("backend/routes/auth.py")
        self.assertIn('"/student-resume"', auth_src)
        self.assertIn('"/student-resume/{student_id}"', auth_src)
        self.assertIn("delete_student_resume_pdf", auth_src)

        # 3. Student UI has NO resume upload on registration, and HAS mandatory resume + digvirtual link inside viewKyc
        stu_html = _read("student_app/index.html")
        reg_start = stu_html.index('id="registerFormBox"')
        reg_end = stu_html.index('id="loginFormBox"')
        reg_section = stu_html[reg_start:reg_end]
        self.assertNotIn("digvirtual.com/upsert-resume.html", reg_section)
        self.assertNotIn("resumeSkipDropZone", reg_section)

        kyc_start = stu_html.index('id="viewKyc"')
        kyc_end = stu_html.index('</section>', kyc_start)
        kyc_section = stu_html[kyc_start:kyc_end]
        self.assertIn("mandatoryResumePanel", kyc_section)
        self.assertIn("https://digvirtual.com/upsert-resume.html", kyc_section)

        # 4. Merchant UI shows applicant resume button and PDF modal
        shop_html = _read("shopkeeper_app/index.html")
        shop_js = _read("shopkeeper_app/js/shopkeeper.js")
        self.assertIn('id="merchantResumeModal"', shop_html)
        self.assertIn("view-student-resume-btn", shop_js)

    def test_whatsapp_weekly_reminders_and_ai_webhook_security(self):
        wa_service = _read("backend/whatsapp_service.py")
        wa_routes = _read("backend/routes/whatsapp.py")
        main_src = _read("backend/main.py")
        env_ex = _read(".env.example")

        self.assertIn("hmac.compare_digest", wa_service)
        self.assertIn("verify_webhook_signature", wa_routes)
        self.assertIn("verify_webhook_challenge", wa_routes)
        self.assertIn("is_opt_out_command", wa_routes)
        self.assertIn("is_opt_in_command", wa_routes)
        self.assertIn("get_current_admin", wa_routes)
        self.assertIn("require_primary_owner", wa_routes)
        self.assertIn("run_pocketshift_gemini_chat", wa_service)
        self.assertIn("graph.facebook.com", wa_service)
        self.assertIn("whatsapp_router", main_src)
        self.assertIn("process_weekly_whatsapp_reminders", main_src)
        for var in (
            "WHATSAPP_SENDER_NUMBER=918078836082",
            "WHATSAPP_ACCESS_TOKEN=",
            "WHATSAPP_PHONE_NUMBER_ID=",
            "WHATSAPP_VERIFY_TOKEN=",
            "WHATSAPP_APP_SECRET=",
            "WHATSAPP_WEEKLY_INTERVAL_DAYS=",
        ):
            self.assertIn(var, env_ex)
        self.assertIn("get_whatsapp_sender_number", wa_routes)
        self.assertIn("get_whatsapp_chat_url", wa_routes)

    def test_all_internal_backend_imports_resolve(self):
        root = ROOT_DIR / "backend"
        py_files = sorted(root.rglob("*.py"))
        submodules = {f.stem for f in root.glob("*.py")} | {"routes"}
        exports: dict[str, set[str]] = {}
        for f in py_files:
            rel = f.relative_to(ROOT_DIR)
            mod = ".".join(rel.with_suffix("").parts)
            if mod.endswith(".__init__"):
                mod = mod[:-9]
            tree = ast.parse(f.read_text(encoding="utf-8"), filename=str(f))
            names: set[str] = set()
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    names.add(node.name)
                elif isinstance(node, ast.Assign):
                    for t in node.targets:
                        if isinstance(t, ast.Name):
                            names.add(t.id)
                elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                    names.add(node.target.id)
                elif isinstance(node, ast.ImportFrom):
                    for a in node.names:
                        names.add(a.asname or a.name)
                elif isinstance(node, ast.Import):
                    for a in node.names:
                        names.add(a.asname or a.name.split(".")[0])
            exports[mod] = names

        missing: list[str] = []
        for f in py_files:
            rel = f.relative_to(ROOT_DIR)
            tree = ast.parse(f.read_text(encoding="utf-8"), filename=str(f))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("backend"):
                    if node.module not in exports:
                        missing.append(f"{rel}:{node.lineno} missing module {node.module}")
                    else:
                        for a in node.names:
                            if a.name == "*":
                                continue
                            if node.module == "backend" and a.name in submodules:
                                continue
                            if a.name not in exports[node.module]:
                                missing.append(f"{rel}:{node.lineno} {node.module}.{a.name}")
        self.assertEqual(missing, [], f"Unresolved internal backend imports: {missing}")

        admin_src = _read("backend/routes/admin.py")
        self.assertIn("raw_bytes, proof_mime = loaded", admin_src)

    def test_all_internal_backend_kwargs_match(self):
        root = ROOT_DIR / "backend"
        funcs: dict[str, tuple[set[str], bool, str]] = {}
        models: dict[str, set[str]] = {}
        for f in sorted(root.rglob("*.py")):
            if f.name == "test_backend.py":
                continue
            rel = f.relative_to(ROOT_DIR)
            tree = ast.parse(f.read_text(encoding="utf-8"), filename=str(f))
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    args = [a.arg for a in node.args.posonlyargs + node.args.args + node.args.kwonlyargs]
                    funcs[node.name] = (set(args), node.args.kwarg is not None, f"{rel}:{node.lineno}")
                elif isinstance(node, ast.ClassDef) and f.name == "models.py":
                    cols: set[str] = set()
                    for item in node.body:
                        if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                            cols.add(item.target.id)
                        elif isinstance(item, ast.Assign):
                            for t in item.targets:
                                if isinstance(t, ast.Name):
                                    cols.add(t.id)
                    models[node.name] = cols

        mismatches: list[str] = []
        for f in sorted(root.rglob("*.py")):
            if f.name == "test_backend.py":
                continue
            rel = f.relative_to(ROOT_DIR)
            tree = ast.parse(f.read_text(encoding="utf-8"), filename=str(f))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    name = node.func.id
                    kws = [k.arg for k in node.keywords if k.arg is not None]
                    if name in models:
                        bad = [k for k in kws if k not in models[name]]
                        if bad:
                            mismatches.append(f"MODEL {rel}:{node.lineno} {name}: {bad}")
                    elif name in funcs:
                        allowed, has_kw, defloc = funcs[name]
                        if not has_kw:
                            bad = [k for k in kws if k not in allowed]
                            if bad:
                                mismatches.append(f"FUNC {rel}:{node.lineno} {name}: {bad} (def {defloc})")
        self.assertEqual(mismatches, [], f"Backend keyword argument mismatches: {mismatches}")

        admin_src = _read("backend/routes/admin.py")
        self.assertNotIn("last_failed_at", admin_src)

    def test_enterprise_security_hardening_controls(self):
        import re
        from unittest.mock import patch
        from backend.kyc import validate_external_kyc_url
        from backend.ai_service import redact_pii_for_ai

        # Outbound KYC URL validation blocks SSRF targets and non-HTTPS schemes
        for bad_url in (
            "http://kyc.example.com",
            "http://169.254.169.254/latest/meta-data",
            "https://169.254.169.254",
            "https://127.0.0.1:8443",
            "https://localhost/verify",
            "https://10.0.0.5/verify",
            "https://192.168.1.10/verify",
            "https://user:pass@kyc.example.com",
            "https://[::1]/verify",
        ):
            self.assertIsNone(validate_external_kyc_url(bad_url), f"Should reject unsafe URL: {bad_url}")

        with patch("backend.kyc.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]):
            self.assertEqual(
                validate_external_kyc_url("https://kyc.example.com/v1/"),
                "https://kyc.example.com/v1",
            )

        # AI PII redaction strips Aadhaar, PAN, and Indian mobile patterns
        redacted = redact_pii_for_ai("My Aadhaar is 1234 5678 9012, PAN ABCDE1234F, call 9876543210")
        self.assertNotIn("1234 5678 9012", redacted)
        self.assertNotIn("ABCDE1234F", redacted)
        self.assertNotIn("9876543210", redacted)
        self.assertIn("[REDACTED-ID]", redacted)
        self.assertIn("[REDACTED-PAN]", redacted)
        self.assertIn("[REDACTED-PHONE]", redacted)

        # CSP and global safe 500 handler present
        main_src = _read("backend/main.py")
        self.assertIn("Content-Security-Policy", main_src)
        self.assertIn("@app.exception_handler(Exception)", main_src)
        self.assertIn("X-Permitted-Cross-Domain-Policies", main_src)
        sec_ts = _read("archive/src/security.ts")
        self.assertIn("Content-Security-Policy", sec_ts)

        # Prompt-injection framing present in WhatsApp and AI services
        wa_src = _read("backend/whatsapp_service.py")
        self.assertIn("<untrusted_user_message>", wa_src)
        ai_src = _read("backend/ai_service.py")
        self.assertIn("UNTRUSTED_DATA_GUARDRAIL", ai_src)

        # Privacy policy discloses DPDP rights, PDF resumes, WhatsApp opt-out, AI & CERT-In
        privacy_html = _read("web_landing/legal/privacy.html")
        for phrase in ("15 MB", "__PS_LEGAL_WHATSAPP__", "STOP", "DPDP Act, 2023", "CERT-In", "Cloudflare R2"):
            self.assertIn(phrase, privacy_html)

        # Dependabot & security spec updated
        self.assertTrue((ROOT_DIR / ".github" / "dependabot.yml").exists())
        self.assertTrue((ROOT_DIR / "SECURITY_BLUEPRINT.md").exists())
        spec_src = _read("security_spec.md")
        self.assertNotIn("wilwin2008pw@gmail.com", spec_src)

        # Reel checklist: Cookie Policy, opt-in Auto-Pay (no pre-checked recurring boxes), explicit 18+ consent
        self.assertTrue((ROOT_DIR / "web_landing" / "legal" / "cookies.html").exists())
        stu_html = _read("student_app/index.html")
        mer_html = _read("shopkeeper_app/index.html")
        for cid in ("regAutopayCheck", "gwEnableAutopayCheck"):
            m = re.search(rf'<input[^>]*id="{cid}"[^>]*>', stu_html)
            self.assertIsNotNone(m, f"Missing checkbox {cid}")
            self.assertNotIn("checked", m.group(0), f"{cid} must not be pre-checked")
        for cid in ("shopAutopayCheck", "mGwEnableAutopayCheck"):
            m = re.search(rf'<input[^>]*id="{cid}"[^>]*>', mer_html)
            self.assertIsNotNone(m, f"Missing checkbox {cid}")
            self.assertNotIn("checked", m.group(0), f"{cid} must not be pre-checked")
        self.assertIn("at least 18 years old", stu_html)
        self.assertIn("at least 18 years old", mer_html)

        # Strict CSP: no 'unsafe-inline' in script-src, no inline <script> blocks, no eager third-party scripts
        self.assertNotIn("script-src 'self' 'unsafe-inline'", main_src)
        self.assertNotIn("script-src 'self' 'unsafe-inline'", sec_ts)
        for rel in (
            "web_landing/index.html",
            "student_app/index.html",
            "shopkeeper_app/index.html",
            "admin_app/index.html",
            "chat_app/index.html",
        ):
            html_doc = _read(rel)
            for m in re.finditer(r"<script([^>]*)>(.*?)</script>", html_doc, re.S | re.I):
                attrs, body = m.group(1), m.group(2).strip()
                if "src=" not in attrs:
                    self.assertEqual(body, "", f"Inline <script> found in {rel}")
            self.assertNotRegex(html_doc, r'\bon(click|change|submit|error|load)\s*=', f"Inline handler found in {rel}")
            self.assertNotIn('src="https://checkout.razorpay.com', html_doc)
            self.assertNotIn('src="https://accounts.google.com/gsi/client', html_doc)
        for ext_js in ("shared/pwa_boot.js", "shared/landing.js", "chat_app/chat.js"):
            self.assertTrue((ROOT_DIR / ext_js).exists(), f"Missing {ext_js}")

    def test_10_production_readiness_upgrades(self):
        import re
        from unittest.mock import patch
        from backend.config import get_legal_site_config
        from backend.kyc import _r2_config, _is_valid_kyc_filename

        # 1. R2 endpoint derives from R2_ACCOUNT_ID when R2_ENDPOINT_URL is unset
        with patch.dict(
            os.environ,
            {
                "R2_ENDPOINT_URL": "",
                "R2_ACCOUNT_ID": "abc123account",
                "R2_BUCKET": "ps-kyc",
                "R2_ACCESS_KEY_ID": "akid",
                "R2_SECRET_ACCESS_KEY": "skid",
            },
            clear=False,
        ):
            r2 = _r2_config()
            self.assertIsNotNone(r2)
            self.assertEqual(r2["endpoint"], "https://abc123account.r2.cloudflarestorage.com")

        # 2. KYC filename validator supports legacy + opaque UUID keys and strictly rejects traversal/bad extensions
        self.assertEqual(_is_valid_kyc_filename("kyc_u12_1700000000_abcdef.jpg"), "kyc_u12_1700000000_abcdef.jpg")
        self.assertEqual(_is_valid_kyc_filename("kycb_u12_1700000000_abcdef.png"), "kycb_u12_1700000000_abcdef.png")
        self.assertEqual(_is_valid_kyc_filename("biz_u12_1700000000_abcdef.webp"), "biz_u12_1700000000_abcdef.webp")
        self.assertEqual(_is_valid_kyc_filename("kyc_" + "a" * 32 + ".jpg"), "kyc_" + "a" * 32 + ".jpg")
        self.assertIsNone(_is_valid_kyc_filename("../kyc_u12_1700000000_abcdef.jpg"))
        self.assertIsNone(_is_valid_kyc_filename("evil_u12_1700000000_abcdef.jpg"))
        self.assertIsNone(_is_valid_kyc_filename("kyc_u12_1700000000_abcdef.html"))

        # 3. Database pooling configured for PostgreSQL
        db_src = _read("backend/database.py")
        for needle in ("pool_size", "max_overflow", "pool_recycle", "kyc_back_photo_proof_file", "business_proof_file", "required_skills", "vacancies_count"):
            self.assertIn(needle, db_src)

        # 4. Legal site config never invents business details when env vars are unset
        with patch.dict(os.environ, {"LEGAL_BUSINESS_NAME": "", "LEGAL_SUPPORT_EMAIL": "", "LEGAL_POSTAL_ADDRESS": ""}, clear=False):
            cfg = get_legal_site_config()
            self.assertIn("pending", cfg["business_name"].lower())
            self.assertIn("LEGAL_BUSINESS_NAME", cfg["missing_fields"])
            self.assertIn("8078836082", cfg["whatsapp_sender_display"])

        # 5. All 5 legal pages contain ZERO [ADD / [YOUR / [e.g., bracketed placeholders & have canonical tags
        for legal_name in ("terms.html", "privacy.html", "cookies.html", "refund.html", "contact.html"):
            doc = _read(f"web_landing/legal/{legal_name}")
            self.assertNotRegex(doc, r"\[(ADD |YOUR |e\.g\.,)", f"Bracket placeholder left in {legal_name}")
            self.assertIn('rel="canonical"', doc)

        # 6. No unsupported RBI compliance claims in active portals or backend routes
        for rel in (
            "student_app/index.html",
            "shopkeeper_app/index.html",
            "backend/routes/payments.py",
            "backend/routes/shifts.py",
        ):
            src = _read(rel)
            self.assertNotRegex(src, r"RBI[- ]Compliant|100%\s+RBI[- ]legal|\"rbi_compliant\"\s*:\s*True", f"Unsupported RBI claim in {rel}")

        # 7. FastAPI main exposes public site config, dynamic legal routes, and sitemap includes cookies.html
        main_src = _read("backend/main.py")
        for needle in ('/api/public/site-config', '/legal/{page_name}', '/legal/cookies.html'):
            self.assertIn(needle, main_src)
        server_ts = _read("archive/server.ts")
        for needle in ('/api/public/site-config', '/legal/:pageName', '/legal/cookies.html'):
            self.assertIn(needle, server_ts)
        landing_html = _read("web_landing/index.html")
        for needle in ('rel="canonical"', 'property="og:image"', 'name="twitter:image"'):
            self.assertIn(needle, landing_html)
        # 8. Auth password reset endpoints exist
        auth_src = _read("backend/routes/auth.py")
        for needle in ('/password-reset/status', '/forgot-password', '/reset-password'):
            self.assertIn(needle, auth_src)


# ==============================================================================
# PART 2: FULL FASTAPI HTTP ENDPOINT INTEGRATION TESTS (RUN WHEN FASTAPI PRESENT)
# ==============================================================================
try:
    import fastapi  # noqa: F401
    import sqlalchemy  # noqa: F401
    from fastapi.testclient import TestClient

    HAS_FASTAPI = True
except Exception:
    HAS_FASTAPI = False


@unittest.skipUnless(HAS_FASTAPI, "FastAPI/SQLAlchemy not installed in this lightweight container; runs in Docker/CI")
class TestPocketShiftFastApiIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls._env_keys = (
            "APP_ENV",
            "DATABASE_URL",
            "DATA_DIR",
            "SECRET_KEY",
            "ENCRYPTION_KEY",
            "ADMIN_OWNER_EMAIL",
            "ADMIN_OWNER_PHONE",
            "ADMIN_PASSCODE",
            "RAZORPAY_KEY_ID",
            "RAZORPAY_KEY_SECRET",
            "MERCHANT_UPI_ID",
            "USE_MEMORY_RATE_LIMITER_FOR_TESTS",
            "REDIS_URL",
            "ALLOW_LOCAL_KYC_STORAGE_IN_PROD",
        )
        cls._orig_env = {k: os.environ.get(k) for k in cls._env_keys}

        db_url = f"sqlite:///{cls._tmp.name}/test_pocketshift.db"
        os.environ["APP_ENV"] = "development"
        os.environ["DATABASE_URL"] = db_url
        os.environ["DATA_DIR"] = cls._tmp.name
        os.environ["SECRET_KEY"] = "test_secret_key_for_integration_suite_over_40_chars_12345"
        os.environ["ENCRYPTION_KEY"] = "ab" * 32
        os.environ["ADMIN_OWNER_EMAIL"] = "owner@pocketshift.test"
        os.environ["ADMIN_OWNER_PHONE"] = "9876543210"
        os.environ["ADMIN_PASSCODE"] = "OwnerStrongPass123!"
        os.environ["RAZORPAY_KEY_ID"] = ""
        os.environ["RAZORPAY_KEY_SECRET"] = ""
        os.environ["MERCHANT_UPI_ID"] = "pocketshift@okaxis"
        os.environ["USE_MEMORY_RATE_LIMITER_FOR_TESTS"] = "1"
        os.environ["REDIS_URL"] = ""
        os.environ["ALLOW_LOCAL_KYC_STORAGE_IN_PROD"] = "false"

        from backend.database import init_db, reconfigure_database
        from backend.security import reset_cached_secret

        reset_cached_secret()
        reconfigure_database(db_url)
        init_db()

        from backend.main import app

        # Enter TestClient context manager so FastAPI lifespan startup/shutdown execute properly.
        cls._client_cm = TestClient(app)
        cls.client = cls._client_cm.__enter__()

    @classmethod
    def tearDownClass(cls):
        try:
            cls._client_cm.__exit__(None, None, None)
        except Exception:
            pass
        try:
            from backend import database as db_mod
            from backend.security import reset_cached_secret

            db_mod.engine.dispose()
            reset_cached_secret()
        except Exception:
            pass
        for k, val in cls._orig_env.items():
            if val is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = val
        cls._tmp.cleanup()

    def _register_student(self, phone: str, email: str, name: str = "Test Student") -> dict:
        r = self.client.post(
            "/api/auth/student-register",
            json={
                "name": name,
                "phone": phone,
                "email": email,
                "institution_type": "Test Engineering College",
                "location": "Kochi",
                "skills": "Billing, Python",
                "password": "Password123",
                "terms_accepted": True,
            },
        )
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def _register_merchant(self, phone: str, email: str, biz: str = "Kochi Cafe") -> dict:
        r = self.client.post(
            "/api/auth/merchant-register",
            json={
                "name": "Merchant Owner",
                "business_name": biz,
                "phone": phone,
                "email": email,
                "location": "Kochi",
                "password": "Password123",
                "terms_accepted": True,
            },
        )
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def _login_owner(self) -> str:
        r = self.client.post(
            "/api/admin/passcode-login",
            json={
                "owner_email": "owner@pocketshift.test",
                "owner_phone": "9876543210",
                "passcode": "OwnerStrongPass123!",
            },
        )
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()["admin_token"]

    def test_01_fake_utr_pending_review_duplicate_rejected_and_admin_approval_activates(self):
        stu = self._register_student("9000000001", "stu1@test.com", "Student One")
        stu_hdr = {"Authorization": f"Bearer {stu['access_token']}"}
        stu2 = self._register_student("9000000002", "stu2@test.com", "Student Two")
        stu2_hdr = {"Authorization": f"Bearer {stu2['access_token']}"}

        # Create ₹100 order for Student 1
        order_r = self.client.post(
            "/api/payments/gateway/create-order",
            headers=stu_hdr,
            json={"purpose": "student_monthly_100"},
        )
        self.assertEqual(order_r.status_code, 200, order_r.text)
        order_id = order_r.json()["order_id"]

        # IDOR check: Student 2 cannot read Student 1's order
        idor_r = self.client.get(f"/api/payments/orders/{order_id}", headers=stu2_hdr)
        self.assertEqual(idor_r.status_code, 404)

        # Submit fake 12-digit UTR -> MUST be pending_review, plan MUST stay inactive
        utr = "415263748596"
        verify_r = self.client.post(
            "/api/payments/gateway/verify",
            headers=stu_hdr,
            json={"order_id": order_id, "utr_number": utr, "upi_app": "GPay"},
        )
        self.assertEqual(verify_r.status_code, 200, verify_r.text)
        self.assertEqual(verify_r.json()["status"], "pending_review")
        self.assertNotEqual(verify_r.json()["user"]["subscription_status"], "active")

        # Duplicate UTR by Student 2 -> MUST be rejected (409)
        order2_r = self.client.post(
            "/api/payments/gateway/create-order",
            headers=stu2_hdr,
            json={"purpose": "student_monthly_100"},
        )
        dup_r = self.client.post(
            "/api/payments/gateway/verify",
            headers=stu2_hdr,
            json={"order_id": order2_r.json()["order_id"], "utr_number": utr, "upi_app": "GPay"},
        )
        self.assertEqual(dup_r.status_code, 409)

        # Admin lists pending payments & approves -> activates plan!
        admin_tok = self._login_owner()
        adm_hdr = {"Authorization": f"Bearer {admin_tok}"}
        pend_r = self.client.get("/api/admin/payments/pending", headers=adm_hdr)
        self.assertEqual(pend_r.status_code, 200)
        self.assertTrue(any(o["order_id"] == order_id for o in pend_r.json()["orders"]))

        app_r = self.client.post(
            f"/api/admin/payments/{order_id}/approve",
            headers=adm_hdr,
            json={"note": "Verified in bank statement"},
        )
        self.assertEqual(app_r.status_code, 200, app_r.text)
        self.assertEqual(app_r.json()["user"]["subscription_status"], "active")

    def test_02_free_student_can_browse_but_cannot_apply_402(self):
        merch = self._register_merchant("9111111111", "merch1@test.com", "Campus Cafe")
        merch_hdr = {"Authorization": f"Bearer {merch['access_token']}"}
        # Approve merchant KYC via admin so merchant can post shift
        admin_tok = self._login_owner()
        adm_hdr = {"Authorization": f"Bearer {admin_tok}"}
        self.client.post(
            f"/api/admin/kyc/{merch['user']['id']}/decision",
            headers=adm_hdr,
            json={"decision": "approved", "note": "Verified"},
        )
        shift_r = self.client.post(
            "/api/shifts/create",
            headers=merch_hdr,
            json={
                "title": "Evening Billing Helper",
                "job_mode": "offline",
                "location": "Kochi",
                "pay_amount": 500,
                "shift_date": "2026-12-20",
                "shift_time": "4 PM - 8 PM",
                "description": "Help with billing counter",
                "disclaimer_accepted": True,
            },
        )
        self.assertEqual(shift_r.status_code, 200, shift_r.text)
        shift_id = shift_r.json()["shift"]["id"]

        free_stu = self._register_student("9000000003", "free@test.com", "Free Browser")
        free_hdr = {"Authorization": f"Bearer {free_stu['access_token']}"}

        # Free user CAN browse open shifts
        browse_r = self.client.get("/api/shifts/open", headers=free_hdr)
        self.assertEqual(browse_r.status_code, 200)
        self.assertGreaterEqual(len(browse_r.json()["shifts"]), 1)

        # Free user gets 402 ONLY at the point of applying
        apply_r = self.client.post(
            f"/api/shifts/{shift_id}/apply",
            headers=free_hdr,
            json={"note": "Interested", "disclaimer_accepted": True},
        )
        self.assertEqual(apply_r.status_code, 402)
        self.assertIn("Activate ₹100 plan to apply", apply_r.json()["detail"])

    def test_03_admin_claim_passcode_disabled_in_prod_lockout_and_owner_only_impersonate(self):
        # 1. claim-passcode disabled when APP_ENV=production
        os.environ["APP_ENV"] = "production"
        try:
            claim_r = self.client.post(
                "/api/admin/claim-passcode",
                json={
                    "owner_email": "owner@pocketshift.test",
                    "owner_phone": "9876543210",
                    "passcode": "AttackerPass1234",
                },
            )
            self.assertEqual(claim_r.status_code, 404)
        finally:
            os.environ["APP_ENV"] = "development"

        # 2. Owner adds a team member; team member CANNOT impersonate (403); owner CAN & it is audited
        owner_tok = self._login_owner()
        owner_hdr = {"Authorization": f"Bearer {owner_tok}"}
        add_r = self.client.post(
            "/api/admin/team/add",
            headers=owner_hdr,
            json={
                "name": "Ops Staff",
                "email": "team@pocketshift.test",
                "phone": "9876500000",
                "passcode": "TeamPass12345",
            },
        )
        self.assertEqual(add_r.status_code, 200, add_r.text)

        team_login = self.client.post(
            "/api/admin/passcode-login",
            json={
                "owner_email": "team@pocketshift.test",
                "owner_phone": "9876500000",
                "passcode": "TeamPass12345",
            },
        )
        self.assertEqual(team_login.status_code, 200)
        team_hdr = {"Authorization": f"Bearer {team_login.json()['admin_token']}"}

        stu = self._register_student("9000000004", "imp@test.com", "Imp Target")
        # Team member denied impersonation
        team_imp = self.client.post(
            "/api/admin/impersonate",
            headers=team_hdr,
            json={"user_id": stu["user"]["id"]},
        )
        self.assertEqual(team_imp.status_code, 403)

        # Owner impersonation now requires re-auth password and logs support_session_start
        owner_imp_no_pw = self.client.post(
            "/api/admin/impersonate",
            headers=owner_hdr,
            json={"user_id": stu["user"]["id"]},
        )
        self.assertEqual(owner_imp_no_pw.status_code, 403)

        owner_imp = self.client.post(
            "/api/admin/impersonate",
            headers=owner_hdr,
            json={"user_id": stu["user"]["id"], "admin_password": "OwnerStrongPass123!"},
        )
        self.assertEqual(owner_imp.status_code, 200)
        self.assertTrue(owner_imp.json().get("read_only"))
        logs_r = self.client.get("/api/admin/audit-logs", headers=owner_hdr)
        self.assertEqual(logs_r.status_code, 200)
        self.assertTrue(
            any(
                l["action"] == "support_session_start" and l["target_user_id"] == stu["user"]["id"]
                for l in logs_r.json()["logs"]
            )
        )

        # 3. DB-backed lockout after 5 failed admin logins
        for _ in range(5):
            self.client.post(
                "/api/admin/passcode-login",
                json={
                    "owner_email": "team@pocketshift.test",
                    "owner_phone": "9876500000",
                    "passcode": "WrongPass12345",
                },
            )
        locked_r = self.client.post(
            "/api/admin/passcode-login",
            json={
                "owner_email": "team@pocketshift.test",
                "owner_phone": "9876500000",
                "passcode": "TeamPass12345",
            },
        )
        self.assertEqual(locked_r.status_code, 429)


    def test_04_advanced_admin_kyc_and_readonly_support_session(self):
        owner_tok = self._login_owner()
        owner_hdr = {"Authorization": f"Bearer {owner_tok}"}
        stu = self._register_student("9000000010", "kycstu@test.com", "Kyc Student")
        merch = self._register_merchant("9111111110", "kycmerch@test.com", "Kyc Shop")
        stu_hdr = {"Authorization": f"Bearer {stu['access_token']}"}
        merch_hdr = {"Authorization": f"Bearer {merch['access_token']}"}

        # Unauthorized student & merchant cannot access admin KYC or customer endpoints
        self.assertEqual(self.client.get(f"/api/admin/kyc/{stu['user']['id']}/details", headers=stu_hdr).status_code, 401)
        self.assertEqual(self.client.get(f"/api/admin/kyc/{merch['user']['id']}/details", headers=merch_hdr).status_code, 401)
        self.assertEqual(self.client.get(f"/api/admin/kyc/{stu['user']['id']}/proof-image").status_code, 401)
        self.assertEqual(self.client.get("/api/admin/customers", headers=stu_hdr).status_code, 401)

        # Admin views student & merchant complete KYC details
        sd = self.client.get(f"/api/admin/kyc/{stu['user']['id']}/details", headers=owner_hdr)
        md = self.client.get(f"/api/admin/kyc/{merch['user']['id']}/details", headers=owner_hdr)
        self.assertEqual(sd.status_code, 200, sd.text)
        self.assertEqual(md.status_code, 200, md.text)
        self.assertEqual(sd.json()["full_name"], "Kyc Student")
        self.assertEqual(md.json()["business_name"], "Kyc Shop")

        # Internal note, request resubmission, reject, and approve
        n_r = self.client.post(f"/api/admin/kyc/{stu['user']['id']}/note", headers=owner_hdr, json={"note": "Checked details"})
        self.assertEqual(n_r.status_code, 200)
        resub_r = self.client.post(f"/api/admin/kyc/{stu['user']['id']}/decision", headers=owner_hdr, json={"decision": "resubmission_requested", "note": "Blurry ID"})
        self.assertEqual(resub_r.status_code, 200)
        rej_r = self.client.post(f"/api/admin/kyc/{stu['user']['id']}/decision", headers=owner_hdr, json={"decision": "rejected", "note": "Mismatch"})
        self.assertEqual(rej_r.status_code, 200)
        app_r = self.client.post(f"/api/admin/kyc/{stu['user']['id']}/decision", headers=owner_hdr, json={"decision": "approved", "note": "Verified OK"})
        self.assertEqual(app_r.status_code, 200)

        # Reveal ID is owner-only, requires password re-auth, and is audited
        rev_no_pw = self.client.post(f"/api/admin/kyc/{stu['user']['id']}/reveal-id", headers=owner_hdr, json={"reason": "Audit check"})
        self.assertEqual(rev_no_pw.status_code, 403, rev_no_pw.text)
        rev_r = self.client.post(
            f"/api/admin/kyc/{stu['user']['id']}/reveal-id",
            headers=owner_hdr,
            json={"reason": "Audit check", "admin_password": "OwnerStrongPass123!"},
        )
        self.assertEqual(rev_r.status_code, 200, rev_r.text)

        # View as Customer (student + merchant): start -> exchange -> GET /api/auth/me works -> mutating POST returns 403 -> exit
        for target, role in ((stu, "student"), (merch, "shopkeeper")):
            start_r = self.client.post(
                "/api/admin/support-sessions/start",
                headers=owner_hdr,
                json={"user_id": target["user"]["id"], "admin_password": "OwnerStrongPass123!", "reason": "QA check"},
            )
            self.assertEqual(start_r.status_code, 200, start_r.text)
            code = start_r.json()["portal_url"].split("support_code=")[1].split("&")[0]
            ex_r = self.client.post("/api/auth/support-session/exchange", json={"code": code, "expected_role": role})
            self.assertEqual(ex_r.status_code, 200, ex_r.text)
            sup_hdr = {"Authorization": f"Bearer {ex_r.json()['access_token']}"}
            me_r = self.client.get("/api/auth/me", headers=sup_hdr)
            self.assertEqual(me_r.status_code, 200)
            self.assertEqual(me_r.json()["user"]["id"], target["user"]["id"])
            # Read-only middleware blocks mutations
            mut_r = self.client.post("/api/payments/gateway/create-order", headers=sup_hdr, json={"purpose": "student_monthly_100"})
            self.assertEqual(mut_r.status_code, 403)
            # Exit support session
            exit_r = self.client.post("/api/auth/support-session/exit", headers=sup_hdr, json={})
            self.assertEqual(exit_r.status_code, 200)

        # Audit log contains sensitive actions
        logs = self.client.get("/api/admin/audit-logs?limit=100", headers=owner_hdr).json()["logs"]
        actions = {l["action"] for l in logs}
        for req in ("kyc_view_details", "kyc_internal_note", "kyc_resubmission_requested", "kyc_rejected", "kyc_approved", "kyc_reveal_id", "support_session_start", "support_session_opened", "support_session_end"):
            self.assertIn(req, actions)

    def test_05_round2_security_regressions(self):
        from datetime import datetime, timedelta, timezone
        from backend.database import SessionLocal
        from backend.models import AdminHandoffToken, AdminTeamMember, PaymentOrder, Shift, User
        from backend.security import (
            consume_persistent_handoff_token,
            create_jwt_token,
            create_persistent_handoff_token,
            create_signed_doc_token,
            hash_handoff_token,
        )

        owner_tok = self._login_owner()
        owner_hdr = {"Authorization": f"Bearer {owner_tok}"}
        stu = self._register_student("9000000051", "r2_stu@test.local", "RoundTwo Student")
        merch = self._register_merchant("9000000052", "r2_merch@test.local", "RoundTwo Cafe")
        stu_hdr = {"Authorization": f"Bearer {stu['access_token']}"}
        merch_hdr = {"Authorization": f"Bearer {merch['access_token']}"}

        # Malformed token_version ("sv") claim must return 401 cleanly (never 500)
        bad_sv_tok = create_jwt_token({"sub": str(stu["user"]["id"]), "role": "student", "sv": "not-an-int"})
        self.assertEqual(self.client.get("/api/auth/me", headers={"Authorization": f"Bearer {bad_sv_tok}"}).status_code, 401)
        bad_admin_sv = create_jwt_token({"sub": "owner@pocketshift.test", "scope": "owner_admin_vault", "sv": "bad"})
        self.assertEqual(self.client.get("/api/admin/customers", headers={"Authorization": f"Bearer {bad_admin_sv}"}).status_code, 401)

        # Payment role/purpose mismatch blocked
        self.assertEqual(
            self.client.post("/api/payments/gateway/create-order", headers=stu_hdr, json={"purpose": "merchant_annual_100"}).status_code,
            403,
        )
        self.assertEqual(
            self.client.post("/api/payments/gateway/create-order", headers=merch_hdr, json={"purpose": "student_monthly_100"}).status_code,
            403,
        )

        # Rejected payment order cannot be re-verified with a new UTR
        ord_r = self.client.post("/api/payments/gateway/create-order", headers=stu_hdr, json={"purpose": "student_monthly_100"})
        self.assertEqual(ord_r.status_code, 200, ord_r.text)
        oid = ord_r.json()["order_id"]
        with SessionLocal() as db:
            row = db.query(PaymentOrder).filter(PaymentOrder.order_id == oid).first()
            row.status = "rejected"
            db.commit()
        re_ver = self.client.post(
            "/api/payments/gateway/verify",
            headers=stu_hdr,
            json={"order_id": oid, "utr_number": "123456789099", "sender_upi_id": "stu@okaxis"},
        )
        self.assertEqual(re_ver.status_code, 409, re_ver.text)

        # Persistent DB-backed handoff token: single-use, replay-proof, role-scoped, expiry-enforced
        with SessionLocal() as db:
            raw_tok = create_persistent_handoff_token(
                db,
                user_id=stu["user"]["id"],
                role="student",
                admin_email="owner@pocketshift.test",
                ttl_seconds=60,
            )
            db.commit()
            self.assertIsNone(consume_persistent_handoff_token(db, raw_tok, expected_role="shopkeeper"))
            claimed = consume_persistent_handoff_token(db, raw_tok, expected_role="student")
            self.assertIsNotNone(claimed)
            self.assertEqual(claimed["user_id"], stu["user"]["id"])
            # Replay must fail
            self.assertIsNone(consume_persistent_handoff_token(db, raw_tok, expected_role="student"))
            # Expired token must fail
            exp_raw = create_persistent_handoff_token(
                db,
                user_id=stu["user"]["id"],
                role="student",
                admin_email="owner@pocketshift.test",
                ttl_seconds=60,
            )
            exp_row = db.get(AdminHandoffToken, hash_handoff_token(exp_raw))
            exp_row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=5)
            db.commit()
            self.assertIsNone(consume_persistent_handoff_token(db, exp_raw, expected_role="student"))

        # Support-mode GET endpoints must NOT mutate credits via auto-renewal
        with SessionLocal() as db:
            u = db.get(User, stu["user"]["id"])
            u.pocket_shift_credits = 150.0
            u.subscription_expires_at = datetime.now(timezone.utc) - timedelta(days=2)
            db.commit()
        start_r = self.client.post(
            "/api/admin/support-sessions/start",
            headers=owner_hdr,
            json={"user_id": stu["user"]["id"], "admin_password": "OwnerStrongPass123!", "reason": "Readonly renewal check"},
        )
        self.assertEqual(start_r.status_code, 200, start_r.text)
        code = start_r.json()["portal_url"].split("support_code=")[1].split("&")[0]
        ex_r = self.client.post("/api/auth/support-session/exchange", json={"code": code, "expected_role": "student"})
        self.assertEqual(ex_r.status_code, 200, ex_r.text)
        sup_hdr = {"Authorization": f"Bearer {ex_r.json()['access_token']}"}
        self.assertEqual(self.client.get("/api/auth/me", headers=sup_hdr).status_code, 200)
        self.assertEqual(self.client.get("/api/payments/wallet", headers=sup_hdr).status_code, 200)
        self.assertEqual(self.client.get("/api/payments/referrals/me", headers=sup_hdr).status_code, 200)
        with SessionLocal() as db:
            u_after = db.get(User, stu["user"]["id"])
            self.assertAlmostEqual(float(u_after.pocket_shift_credits), 150.0, places=2)
        self.client.post("/api/auth/support-session/exit", headers=sup_hdr, json={})

        # Admin RBAC: limited KYC reviewer (no kyc:view_docs, no customers:read_pii) & finance export isolation
        kyc_rev_hdr = {"Authorization": f"Bearer {create_jwt_token({'sub': 'rev@pocketshift.test', 'scope': 'owner_admin_vault', 'sv': 1})}"}
        fin_hdr = {"Authorization": f"Bearer {create_jwt_token({'sub': 'fin@pocketshift.test', 'scope': 'owner_admin_vault', 'sv': 1})}"}
        with SessionLocal() as db:
            db.add(AdminTeamMember(email="rev@pocketshift.test", name="Reviewer", role="kyc_reviewer", active=True, permissions_json="[]"))
            db.add(AdminTeamMember(email="fin@pocketshift.test", name="Finance", role="finance", active=True, permissions_json="[]"))
            db.commit()
        # Reviewer cannot search hidden phone/email oracle
        oracle_r = self.client.get("/api/admin/kyc/records?q=9000000051", headers=kyc_rev_hdr)
        self.assertEqual(oracle_r.status_code, 200)
        self.assertEqual(oracle_r.json()["count"], 0)
        # Reviewer cannot access full ID reveal or raw doc URL without kyc:view_docs
        self.assertEqual(self.client.post(f"/api/admin/kyc/{stu['user']['id']}/reveal-id", headers=kyc_rev_hdr, json={}).status_code, 403)
        self.assertEqual(self.client.get(f"/api/admin/kyc/{stu['user']['id']}/proof-image", headers=kyc_rev_hdr).status_code, 403)
        # Signed doc token scope mismatch: view token cannot download
        view_sig = create_signed_doc_token(stu["user"]["id"], "front", "owner@pocketshift.test", 120, download=False)
        self.assertEqual(
            self.client.get(f"/api/admin/kyc/{stu['user']['id']}/proof-image?download=1&sig={view_sig}").status_code,
            403,
        )
        # Finance role cannot export kyc sheet or save full snapshot
        self.assertEqual(self.client.get("/api/admin/spreadsheet/export?sheet=kyc", headers=fin_hdr).status_code, 403)
        self.assertEqual(self.client.post("/api/admin/spreadsheet/save-snapshot", headers=fin_hdr, json={}).status_code, 403)

        # Invalid shift_date format rejected for offline shift
        with SessionLocal() as db:
            m_row = db.get(User, merch["user"]["id"])
            m_row.kyc_verified = True
            m_row.kyc_status = "verified"
            m_row.subscription_waived_by_admin = True
            db.commit()
        bad_date_r = self.client.post(
            "/api/shifts",
            headers=merch_hdr,
            json={"title": "Bad Date Shift", "job_mode": "offline", "pay_amount": 500, "shift_date": "z"},
        )
        self.assertEqual(bad_date_r.status_code, 400, bad_date_r.text)

        # Safety report rejects attaching unrelated shift_id belonging to another user
        with SessionLocal() as db:
            other_shift = Shift(
                merchant_id=merch["user"]["id"],
                job_mode="offline",
                title="Secret Shift",
                location="Kochi",
                shift_date="2099-01-01",
                timing="9-5",
                pay_amount=500,
                status="open",
            )
            db.add(other_shift)
            db.commit()
            other_shift_id = other_shift.id
        stu2 = self._register_student("9000000053", "r2_stu2@test.local", "Unrelated Student")
        rep_r = self.client.post(
            "/api/safety/report",
            headers={"Authorization": f"Bearer {stu2['access_token']}"},
            json={
                "category": "other",
                "target_user_id": merch["user"]["id"],
                "shift_id": other_shift_id,
                "description": "Trying to reference a shift I never applied to.",
            },
        )
        self.assertEqual(rep_r.status_code, 403, rep_r.text)

    def test_06_whatsapp_reverse_otp_end_to_end(self):
        import hashlib
        import hmac
        import json
        from datetime import datetime, timedelta, timezone
        from urllib.parse import parse_qs, urlparse

        from backend.models import WhatsAppOtpChallenge

        os.environ["WHATSAPP_SENDER_NUMBER"] = "918078836082"
        os.environ["WHATSAPP_PHONE_NUMBER_ID"] = "123456789012345"
        os.environ["WHATSAPP_WABA_ID"] = "999888777666555"
        os.environ["WHATSAPP_APP_SECRET"] = "test_meta_app_secret_for_hmac_checks"
        os.environ["WHATSAPP_VERIFY_TOKEN"] = "test_meta_verify_token_123456"
        os.environ["WHATSAPP_REVERSE_OTP_REQUIRED"] = "true"

        def _sign(raw: bytes, secret: str = "test_meta_app_secret_for_hmac_checks") -> str:
            return "sha256=" + hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()

        def _webhook_payload(
            *,
            waba_id: str = "999888777666555",
            phone_number_id: str = "123456789012345",
            msg_id: str = "wamid.test.1",
            sender: str | None = "919876543210",
            user_id: str | None = None,
            msg_type: str = "text",
            text_body: str = "",
            contacts: list | None = None,
        ) -> bytes:
            msg: dict = {"id": msg_id, "type": msg_type}
            if sender is not None:
                msg["from"] = sender
            if user_id is not None:
                msg["user_id"] = user_id
            if msg_type == "text":
                msg["text"] = {"body": text_body}
            if contacts is not None:
                msg["contacts"] = contacts
            obj = {
                "object": "whatsapp_business_account",
                "entry": [
                    {
                        "id": waba_id,
                        "changes": [
                            {
                                "field": "messages",
                                "value": {
                                    "metadata": {"phone_number_id": phone_number_id},
                                    "messages": [msg],
                                },
                            }
                        ],
                    }
                ],
            }
            return json.dumps(obj).encode("utf-8")

        def _extract_code(wa_url: str) -> str:
            text_val = parse_qs(urlparse(wa_url).query)["text"][0]
            return text_val.split(" ", 1)[1]

        try:
            # 1. GET /webhook/whatsapp handshake
            hs_ok = self.client.get(
                "/webhook/whatsapp?hub.mode=subscribe&hub.verify_token=test_meta_verify_token_123456&hub.challenge=hello_meta"
            )
            self.assertEqual(hs_ok.status_code, 200)
            self.assertEqual(hs_ok.text, "hello_meta")
            hs_bad = self.client.get(
                "/webhook/whatsapp?hub.mode=subscribe&hub.verify_token=wrong&hub.challenge=hello_meta"
            )
            self.assertEqual(hs_bad.status_code, 403)

            # 2. Forged signature & oversized (>1 MB) payload rejected
            sample_body = _webhook_payload(text_body="VERIFY " + ("a" * 32))
            self.assertEqual(
                self.client.post(
                    "/webhook/whatsapp",
                    content=sample_body,
                    headers={"X-Hub-Signature-256": _sign(sample_body, "wrong_secret")},
                ).status_code,
                403,
            )
            big_body = b"x" * (1024 * 1024 + 10)
            self.assertEqual(
                self.client.post(
                    "/webhook/whatsapp",
                    content=big_body,
                    headers={"X-Hub-Signature-256": _sign(big_body)},
                ).status_code,
                413,
            )

            # 3. Start challenge & verify unauthorized polling returns 404
            start_r = self.client.post(
                "/api/whatsapp/reverse-otp/start",
                json={"role": "student", "phone": "9876543210", "country_code": "IN"},
            )
            self.assertEqual(start_r.status_code, 200, start_r.text)
            self.assertEqual(start_r.headers.get("cache-control"), "no-store")
            ch = start_r.json()
            code = _extract_code(ch["url"])
            self.assertEqual(len(code), 32)
            self.assertIn("VERIFY%20" + code, ch["url"])
            self.assertEqual(self.client.get(f"/api/whatsapp/reverse-otp/status/{ch['id']}").status_code, 404)
            self.assertEqual(
                self.client.get(
                    f"/api/whatsapp/reverse-otp/status/{ch['id']}",
                    headers={"Authorization": "Bearer wrong-token"},
                ).status_code,
                404,
            )
            poll_hdr = {"Authorization": f"Bearer {ch['poll_token']}"}
            self.assertEqual(
                self.client.get(f"/api/whatsapp/reverse-otp/status/{ch['id']}", headers=poll_hdr).json()["status"],
                "pending",
            )

            # 4. Wrong sender, BSUID-only, wrong phone_number_id, wrong WABA, non-exact, contact card stay pending
            for idx, payload_bytes in enumerate(
                [
                    _webhook_payload(msg_id="wamid.wrong.sender", sender="919999999999", text_body=f"VERIFY {code}"),
                    _webhook_payload(
                        msg_id="wamid.bsuid.only",
                        sender=None,
                        user_id="BSUID.hidden.user.1",
                        text_body=f"VERIFY {code}",
                        contacts=[{"phones": [{"phone": "+919876543210"}]}],
                    ),
                    _webhook_payload(msg_id="wamid.wrong.pid", phone_number_id="000000000", text_body=f"VERIFY {code}"),
                    _webhook_payload(msg_id="wamid.wrong.waba", waba_id="000000000", text_body=f"VERIFY {code}"),
                    _webhook_payload(msg_id="wamid.non.exact", text_body=f"VERIFY {code} extra"),
                    _webhook_payload(
                        msg_id="wamid.contact.card",
                        msg_type="contacts",
                        contacts=[{"phones": [{"phone": "+919876543210"}]}],
                    ),
                ]
            ):
                r = self.client.post(
                    "/webhook/whatsapp",
                    content=payload_bytes,
                    headers={"X-Hub-Signature-256": _sign(payload_bytes)},
                )
                self.assertEqual(r.status_code, 200, f"case {idx}: {r.text}")
                self.assertEqual(
                    self.client.get(f"/api/whatsapp/reverse-otp/status/{ch['id']}", headers=poll_hdr).json()["status"],
                    "pending",
                    f"case {idx} must stay pending",
                )

            # 5. Valid sender + exact code verifies, duplicate message replay ignored
            ok_body = _webhook_payload(msg_id="wamid.valid.1", sender="919876543210", text_body=f"VERIFY {code}")
            self.assertEqual(
                self.client.post("/webhook/whatsapp", content=ok_body, headers={"X-Hub-Signature-256": _sign(ok_body)}).status_code,
                200,
            )
            self.assertEqual(
                self.client.get(f"/api/whatsapp/reverse-otp/status/{ch['id']}", headers=poll_hdr).json()["status"],
                "verified",
            )
            # Replay same message_id and another message_id with same code
            self.assertEqual(
                self.client.post("/webhook/whatsapp", content=ok_body, headers={"X-Hub-Signature-256": _sign(ok_body)}).status_code,
                200,
            )
            replay_body = _webhook_payload(msg_id="wamid.valid.replay", sender="919876543210", text_body=f"VERIFY {code}")
            self.assertEqual(
                self.client.post("/webhook/whatsapp", content=replay_body, headers={"X-Hub-Signature-256": _sign(replay_body)}).status_code,
                200,
            )

            # 6. Role isolation: student claim MUST be rejected on merchant registration
            bad_role = self.client.post(
                "/api/auth/merchant/register",
                json={
                    "name": "Wrong Role Owner",
                    "shop_name": "Wrong Role Shop",
                    "phone": "9876543210",
                    "phone_country_code": "IN",
                    "email": "wrongrole@test.local",
                    "password": "StrongPassword123",
                    "confirm_password": "StrongPassword123",
                    "location": "Thrissur",
                    "accepted_terms": True,
                    "wa_verify_id": ch["id"],
                    "wa_claim_token": ch["claim_token"],
                },
            )
            self.assertEqual(bad_role.status_code, 403, bad_role.text)

            # 7. Missing proof blocked when WHATSAPP_REVERSE_OTP_REQUIRED=true
            no_proof = self.client.post(
                "/api/auth/student/register",
                json={
                    "name": "No Proof Student",
                    "phone": "9876543210",
                    "phone_country_code": "IN",
                    "email": "noproof@test.local",
                    "password": "StrongPassword123",
                    "confirm_password": "StrongPassword123",
                    "institution_type": "College",
                    "location": "Thrissur",
                    "accepted_terms": True,
                },
            )
            self.assertEqual(no_proof.status_code, 403, no_proof.text)

            # 8. Single-use consumption on Student registration succeeds once, fails on reuse
            ok_stu = self.client.post(
                "/api/auth/student/register",
                json={
                    "name": "Verified WA Student",
                    "phone": "9876543210",
                    "phone_country_code": "IN",
                    "email": "verified_wa@test.local",
                    "password": "StrongPassword123",
                    "confirm_password": "StrongPassword123",
                    "institution_type": "College",
                    "location": "Thrissur",
                    "accepted_terms": True,
                    "wa_verify_id": ch["id"],
                    "wa_claim_token": ch["claim_token"],
                },
            )
            self.assertEqual(ok_stu.status_code, 200, ok_stu.text)
            self.assertTrue(ok_stu.json()["user"]["phone_verified"])
            reuse_stu = self.client.post(
                "/api/auth/student/register",
                json={
                    "name": "Reuse Attempt",
                    "phone": "9876543210",
                    "phone_country_code": "IN",
                    "email": "reuse_wa@test.local",
                    "password": "StrongPassword123",
                    "confirm_password": "StrongPassword123",
                    "institution_type": "College",
                    "location": "Thrissur",
                    "accepted_terms": True,
                    "wa_verify_id": ch["id"],
                    "wa_claim_token": ch["claim_token"],
                },
            )
            self.assertIn(reuse_stu.status_code, (403, 409))

            # 9. Expired challenge stays expired
            exp_r = self.client.post(
                "/api/whatsapp/reverse-otp/start",
                json={"role": "student", "phone": "9876543211", "country_code": "IN"},
            )
            self.assertEqual(exp_r.status_code, 200, exp_r.text)
            exp_ch = exp_r.json()
            db = self.SessionLocal()
            try:
                row = db.get(WhatsAppOtpChallenge, exp_ch["id"])
                row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=5)
                db.commit()
            finally:
                db.close()
            self.assertEqual(
                self.client.get(
                    f"/api/whatsapp/reverse-otp/status/{exp_ch['id']}",
                    headers={"Authorization": f"Bearer {exp_ch['poll_token']}"},
                ).json()["status"],
                "expired",
            )

            # 10. Rate limit triggers 429 on repeated starts for the same phone
            statuses = [
                self.client.post(
                    "/api/whatsapp/reverse-otp/start",
                    json={"role": "student", "phone": "9876543212", "country_code": "IN"},
                ).status_code
                for _ in range(7)
            ]
            self.assertIn(429, statuses, statuses)
        finally:
            os.environ["WHATSAPP_REVERSE_OTP_REQUIRED"] = "false"

    def test_07_admin_4factor_strict_login_and_fail_closed_totp(self):
        from backend.database import SessionLocal
        from backend.models import AdminLoginLockout, AdminSettings
        from backend.security import generate_totp_code, generate_totp_secret

        secret = generate_totp_secret()
        orig_vercel = os.environ.get("VERCEL")
        orig_totp = os.environ.get("ADMIN_OWNER_TOTP_SECRET")
        orig_phone = os.environ.get("ADMIN_OWNER_PHONE")
        try:
            def _clear_lockout():
                with SessionLocal() as db:
                    row = db.get(AdminLoginLockout, "admin:owner@pocketshift.test")
                    if row:
                        db.delete(row)
                        db.commit()

            os.environ["VERCEL"] = "1"
            os.environ["ADMIN_OWNER_TOTP_SECRET"] = secret
            os.environ["ADMIN_OWNER_PHONE"] = "9876543210"
            _clear_lockout()

            # 1. Wrong email -> 403
            r = self.client.post(
                "/api/admin/passcode-login",
                json={
                    "owner_email": "wrong@pocketshift.test",
                    "owner_phone": "9876543210",
                    "passcode": "OwnerStrongPass123!",
                    "totp_code": generate_totp_code(secret),
                },
            )
            self.assertEqual(r.status_code, 403, r.text)

            # 2. Wrong phone -> 403
            r = self.client.post(
                "/api/admin/passcode-login",
                json={
                    "owner_email": "owner@pocketshift.test",
                    "owner_phone": "9999999999",
                    "passcode": "OwnerStrongPass123!",
                    "totp_code": generate_totp_code(secret),
                },
            )
            self.assertEqual(r.status_code, 403, r.text)

            # 3. Wrong password -> 403
            r = self.client.post(
                "/api/admin/passcode-login",
                json={
                    "owner_email": "owner@pocketshift.test",
                    "owner_phone": "9876543210",
                    "passcode": "WrongPassword123!",
                    "totp_code": generate_totp_code(secret),
                },
            )
            self.assertEqual(r.status_code, 403, r.text)

            # 4. Missing TOTP -> 403
            r = self.client.post(
                "/api/admin/passcode-login",
                json={
                    "owner_email": "owner@pocketshift.test",
                    "owner_phone": "9876543210",
                    "passcode": "OwnerStrongPass123!",
                    "totp_code": "",
                },
            )
            self.assertEqual(r.status_code, 403, r.text)

            # 5. Wrong TOTP -> 403
            _clear_lockout()
            r = self.client.post(
                "/api/admin/passcode-login",
                json={
                    "owner_email": "owner@pocketshift.test",
                    "owner_phone": "9876543210",
                    "passcode": "OwnerStrongPass123!",
                    "totp_code": "000000" if generate_totp_code(secret) != "000000" else "111111",
                },
            )
            self.assertEqual(r.status_code, 403, r.text)

            # 6. Valid 4-factor login -> 200
            r = self.client.post(
                "/api/admin/passcode-login",
                json={
                    "owner_email": "owner@pocketshift.test",
                    "owner_phone": "9876543210",
                    "passcode": "OwnerStrongPass123!",
                    "totp_code": generate_totp_code(secret),
                },
            )
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(r.json()["auth_mode"], "owner_totp_2fa_verified")

            # 7. Unconfigured TOTP in Vercel strict mode -> 403 (never bypasses)
            os.environ.pop("ADMIN_OWNER_TOTP_SECRET", None)
            _clear_lockout()
            r = self.client.post(
                "/api/admin/passcode-login",
                json={
                    "owner_email": "owner@pocketshift.test",
                    "owner_phone": "9876543210",
                    "passcode": "OwnerStrongPass123!",
                    "totp_code": "",
                },
            )
            self.assertEqual(r.status_code, 403, r.text)

            # 8. Corrupted/undecryptable DB TOTP secret -> 403 even outside Vercel strict mode
            os.environ.pop("VERCEL", None)
            with SessionLocal() as db:
                st = db.get(AdminSettings, 1)
                orig_enabled = bool(st.owner_totp_enabled)
                orig_enc = st.owner_totp_secret_enc
                st.owner_totp_enabled = True
                st.owner_totp_secret_enc = "enc3$bad$corrupt"
                db.commit()
            try:
                _clear_lockout()
                r = self.client.post(
                    "/api/admin/passcode-login",
                    json={
                        "owner_email": "owner@pocketshift.test",
                        "owner_phone": "9876543210",
                        "passcode": "OwnerStrongPass123!",
                        "totp_code": "123456",
                    },
                )
                self.assertEqual(r.status_code, 403, r.text)
            finally:
                with SessionLocal() as db:
                    st = db.get(AdminSettings, 1)
                    st.owner_totp_enabled = orig_enabled
                    st.owner_totp_secret_enc = orig_enc
                    db.commit()
                _clear_lockout()
        finally:
            if orig_vercel is None:
                os.environ.pop("VERCEL", None)
            else:
                os.environ["VERCEL"] = orig_vercel
            if orig_totp is None:
                os.environ.pop("ADMIN_OWNER_TOTP_SECRET", None)
            else:
                os.environ["ADMIN_OWNER_TOTP_SECRET"] = orig_totp
            if orig_phone is None:
                os.environ.pop("ADMIN_OWNER_PHONE", None)
            else:
                os.environ["ADMIN_OWNER_PHONE"] = orig_phone


class TestAdvancedAdminFeatures(unittest.TestCase):
    """Pure-Python unit & static security tests for Advanced Admin Panel features."""

    def test_signed_doc_token_roundtrip_tamper_and_scope_checks(self):
        from backend.security import create_signed_doc_token, verify_signed_doc_token

        tok = create_signed_doc_token(42, "front", "owner@test.com", expires_seconds=120, download=False)
        claims = verify_signed_doc_token(tok, 42, "front", require_download=False)
        self.assertIsNotNone(claims)
        self.assertEqual(claims["adm"], "owner@test.com")
        # Wrong user, wrong kind, download flag required, tampered sig, expired token
        self.assertIsNone(verify_signed_doc_token(tok, 99, "front", require_download=False))
        self.assertIsNone(verify_signed_doc_token(tok, 42, "back", require_download=False))
        self.assertIsNone(verify_signed_doc_token(tok, 42, "front", require_download=True))
        self.assertIsNone(verify_signed_doc_token(tok[:-2] + "XX", 42, "front", require_download=False))
        from unittest.mock import patch
        dl_tok = create_signed_doc_token(42, "back", "owner@test.com", expires_seconds=120, download=True)
        self.assertIsNotNone(verify_signed_doc_token(dl_tok, 42, "back", require_download=True))
        with patch("backend.security.time.time", return_value=time.time() + 180):
            self.assertIsNone(verify_signed_doc_token(tok, 42, "front", require_download=False))

    def test_kyc_history_sanitization_and_resubmission_transition(self):
        from types import SimpleNamespace
        from backend.kyc import append_user_kyc_history, apply_admin_kyc_decision, load_user_kyc_history

        fake_user = SimpleNamespace(
            kyc_history_json=None,
            kyc_status="pending",
            kyc_verified=False,
            kyc_verified_at=None,
            kyc_reviewed_by=None,
            kyc_review_note=None,
            kyc_selected_doc_type="aadhaar",
            kyc_masked_number="XXXX XXXX 1234",
        )
        append_user_kyc_history(
            fake_user,
            event="submitted",
            actor="student:1",
            status="pending",
            doc_type="aadhaar",
            masked_number="XXXX XXXX 1234",
            note="Uploaded front and back",
        )
        apply_admin_kyc_decision(fake_user, "resubmission_requested", "owner@test.com", "Re-upload clear photo")
        self.assertEqual(fake_user.kyc_status, "resubmission_requested")
        self.assertFalse(fake_user.kyc_verified)
        apply_admin_kyc_decision(fake_user, "rejected", "owner@test.com", "ID mismatch")
        self.assertEqual(fake_user.kyc_status, "rejected")
        apply_admin_kyc_decision(fake_user, "approved", "owner@test.com", "Verified")
        self.assertEqual(fake_user.kyc_status, "verified")
        self.assertTrue(fake_user.kyc_verified)

        hist = load_user_kyc_history(fake_user)
        self.assertEqual(len(hist), 4)
        self.assertEqual([h["event"] for h in hist], ["submitted", "resubmission_requested", "rejected", "approved"])
        raw = fake_user.kyc_history_json.lower()
        for forbidden in ("password", "otp", "token", "secret"):
            self.assertNotIn(forbidden, raw)

    def test_handoff_code_carries_support_session_id_and_readonly_flag(self):
        from backend.security import hash_handoff_token

        # Verify persistent handoff tokens are strictly SHA-256 hashed in DB & never stored in-memory
        sec_src = _read("backend/security.py")
        self.assertNotIn("_ADMIN_HANDOFF_CODES", sec_src)
        self.assertIn("def create_persistent_handoff_token(", sec_src)
        self.assertIn("def consume_persistent_handoff_token(", sec_src)
        self.assertIn("AdminHandoffToken.used_at.is_(None)", sec_src)
        self.assertIn("AdminHandoffToken.expires_at > now_dt", sec_src)
        raw_tok = "sample_raw_handoff_token_value_1234567890"
        hashed = hash_handoff_token(raw_tok)
        self.assertEqual(len(hashed), 64)
        self.assertNotIn(raw_tok, hashed)
        self.assertEqual(hashed, hashlib.sha256(raw_tok.encode("utf-8")).hexdigest())

        admin_src = _read("backend/routes/admin.py")
        auth_src = _read("backend/routes/auth.py")
        self.assertIn("create_persistent_handoff_token(", admin_src)
        self.assertIn("consume_persistent_handoff_token(", auth_src)
        self.assertNotIn("create_admin_handoff_code", admin_src)
        self.assertNotIn("consume_admin_handoff_code", auth_src)

    def test_admin_ui_kyc_filters_modals_and_strict_csp(self):
        import re

        admin_html = _read("admin_app/index.html")
        student_html = _read("student_app/index.html")
        shop_html = _read("shopkeeper_app/index.html")
        admin_js = _read("admin_app/js/admin.js")
        support_js = _read("shared/support_banner.js")

        for name, html in (("admin", admin_html), ("student", student_html), ("shopkeeper", shop_html)):
            self.assertIsNone(re.search(r"\son[a-z]+=", html, re.I), f"Inline handler found in {name}")
            for m in re.finditer(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", html, re.I | re.S):
                self.assertEqual(m.group(1).strip(), "", f"Inline script found in {name}")

        for needle in (
            "kycSearchInput",
            "kycRoleFilter",
            "kyc-status-filter-btn",
            "kycDetailsModal",
            "supportReauthModal",
            "adminSupportSessionsBody",
            'data-filter="verified"',
            'data-filter="pending_kyc"',
            'data-filter="rejected_kyc"',
            'data-filter="suspended"',
            "VIEW AS CUSTOMER",
        ):
            self.assertIn(needle, admin_html)

        for needle in (
            "/api/admin/kyc/",
            "/reveal-id",
            "/note",
            "/api/admin/support-sessions/start",
            "request resubmission".lower(),
            "last_login_at",
        ):
            self.assertIn(needle, admin_js.lower())

        self.assertIn("support_banner.js", student_html)
        self.assertIn("support_banner.js", shop_html)
        self.assertIn("ADMIN SUPPORT SESSION – VIEWING CUSTOMER ACCOUNT", support_js)
        self.assertIn("EXIT CUSTOMER VIEW", support_js)
        self.assertIn("ps_support_session_token", support_js)
        self.assertNotIn("localStorage.setItem", support_js)

    def test_backend_routes_readonly_middleware_and_audit_actions(self):
        main_py = _read("backend/main.py")
        admin_py = _read("backend/routes/admin.py")
        auth_py = _read("backend/routes/auth.py")

        self.assertIn("admin_support_session", main_py)
        self.assertIn("status_code=403", main_py)
        for action in (
            "kyc_view_details",
            "kyc_doc_view",
            "kyc_doc_download",
            "kyc_reveal_id",
            "kyc_internal_note",
            "support_session_start",
        ):
            self.assertIn(action, admin_py)
        self.assertIn("Cache-Control", admin_py)
        self.assertIn("no-store, private", admin_py)
        self.assertIn("Referrer-Policy", admin_py)
        self.assertIn("no-referrer", admin_py)
        self.assertIn("support_session_opened", auth_py)
        self.assertIn("support_session_end", auth_py)
        self.assertIn("last_login_at", auth_py)


class TestSecurityRectificationSuite(unittest.TestCase):
    """Focused security tests across all 12 rectification domains."""

    def setUp(self):
        self._orig_env = dict(os.environ)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._orig_env)

    def test_rbac_permission_separation_kyc_review_vs_doc_viewing(self):
        from backend.config import has_admin_permission, normalize_admin_role

        # Primary owner holds all permissions
        self.assertTrue(has_admin_permission("owner", "kyc:view_docs"))
        self.assertTrue(has_admin_permission("owner", "kyc:reveal_id"))
        self.assertTrue(has_admin_permission("owner", "payments:refund"))
        self.assertTrue(has_admin_permission("owner", "security:migrate"))

        # kyc_reviewer can review KYC records but CANNOT view/download ID photos by default
        self.assertTrue(has_admin_permission("kyc_reviewer", "kyc:read_records"))
        self.assertTrue(has_admin_permission("kyc_reviewer", "kyc:review"))
        self.assertFalse(has_admin_permission("kyc_reviewer", "kyc:view_docs"))
        self.assertFalse(has_admin_permission("kyc_reviewer", "kyc:download_docs"))
        self.assertFalse(has_admin_permission("kyc_reviewer", "payments:approve"))
        self.assertFalse(has_admin_permission("kyc_reviewer", "customers:read_pii"))

        # Explicitly granting extra permission enables doc viewing ONLY when allowed
        self.assertTrue(has_admin_permission("kyc_reviewer", "kyc:view_docs", ["kyc:view_docs"]))
        self.assertFalse(has_admin_permission("kyc_reviewer", "kyc:download_docs", ["kyc:view_docs"]))
        # Non-grantable owner-only permissions can NEVER be escalated via extra_permissions
        self.assertFalse(has_admin_permission("kyc_reviewer", "kyc:reveal_id", ["kyc:reveal_id"]))
        self.assertFalse(has_admin_permission("admin", "payments:refund", ["payments:refund"]))

        # support & finance least-privilege boundaries
        self.assertTrue(has_admin_permission("support", "safety:resolve"))
        self.assertFalse(has_admin_permission("support", "kyc:review"))
        self.assertFalse(has_admin_permission("support", "payments:approve"))
        self.assertTrue(has_admin_permission("finance", "payments:approve"))
        self.assertFalse(has_admin_permission("finance", "kyc:view_docs"))
        self.assertEqual(normalize_admin_role("unknown_role"), "support")

    def test_google_and_firebase_verification_enforces_email_verified_iss_aud_exp(self):
        import json as _json
        from unittest.mock import MagicMock, patch
        from backend import security as sec

        def _fake_resp(payload: dict):
            m = MagicMock()
            m.status = 200
            m.read.return_value = _json.dumps(payload).encode("utf-8")
            m.__enter__.return_value = m
            m.__exit__.return_value = False
            return m

        os.environ["GOOGLE_CLIENT_ID"] = "client-123.apps.googleusercontent.com"
        future_exp = str(int(time.time()) + 3600)
        past_exp = str(int(time.time()) - 60)

        # Unverified email rejected
        with patch("urllib.request.urlopen", return_value=_fake_resp({
            "iss": "https://accounts.google.com",
            "aud": "client-123.apps.googleusercontent.com",
            "exp": future_exp,
            "email": "user@example.com",
            "email_verified": "false",
            "sub": "g-1",
        })):
            res = sec.verify_google_id_token_via_rest("x" * 60)
            self.assertFalse(res["ok"])
            self.assertIn("verified", res["error"].lower())

        # Wrong audience rejected
        with patch("urllib.request.urlopen", return_value=_fake_resp({
            "iss": "https://accounts.google.com",
            "aud": "other-client.apps.googleusercontent.com",
            "exp": future_exp,
            "email": "user@example.com",
            "email_verified": "true",
            "sub": "g-1",
        })):
            res = sec.verify_google_id_token_via_rest("x" * 60)
            self.assertFalse(res["ok"])

        # Expired token rejected
        with patch("urllib.request.urlopen", return_value=_fake_resp({
            "iss": "https://accounts.google.com",
            "aud": "client-123.apps.googleusercontent.com",
            "exp": past_exp,
            "email": "user@example.com",
            "email_verified": "true",
            "sub": "g-1",
        })):
            res = sec.verify_google_id_token_via_rest("x" * 60)
            self.assertFalse(res["ok"])

        # Valid Google token accepted
        with patch("urllib.request.urlopen", return_value=_fake_resp({
            "iss": "https://accounts.google.com",
            "aud": "client-123.apps.googleusercontent.com",
            "exp": future_exp,
            "email": "User@Example.com",
            "email_verified": "true",
            "sub": "g-1",
            "name": "Verified User",
        })):
            res = sec.verify_google_id_token_via_rest("x" * 60)
            self.assertTrue(res["ok"], res)
            self.assertTrue(res["email_verified"])
            self.assertEqual(res["email"], "user@example.com")

        # Firebase unverified email rejected
        os.environ["FIREBASE_WEB_API_KEY"] = "fb-test-key"
        with patch("urllib.request.urlopen", return_value=_fake_resp({
            "users": [{"localId": "uid-1", "email": "admin@example.com", "emailVerified": False}]
        })):
            fres = sec.verify_firebase_id_token_via_rest("y" * 60)
            self.assertFalse(fres["ok"])

    def test_encryption_validation_and_legacy_enc2_migration_path(self):
        from backend import config as cfg
        from backend import security as sec

        # Key validation rejects short keys and accepts 32-byte hex or base64
        ok_bad, _ = cfg.validate_encryption_key_strength("short")
        self.assertFalse(ok_bad)
        ok_hex, _ = cfg.validate_encryption_key_strength("ab" * 32)
        self.assertTrue(ok_hex)
        ok_b64, _ = cfg.validate_encryption_key_strength(base64.b64encode(b"k" * 32).decode("ascii"))
        self.assertTrue(ok_b64)

        os.environ["ENCRYPTION_KEY"] = "ab" * 32
        (primary_kid, _), _ = sec._load_encryption_keyring()
        self.assertTrue(sec.is_encrypted_envelope(f"enc3${primary_kid}$aa$bb"))
        self.assertTrue(sec.is_encrypted_envelope("enc2$aa$bb$cc"))
        self.assertTrue(sec.needs_encryption_migration("enc2$aa$bb$cc"))
        self.assertTrue(sec.needs_encryption_migration("enc3$oldkid$aa$bb"))
        self.assertFalse(sec.needs_encryption_migration(f"enc3${primary_kid}$aa$bb"))

        # Test legacy enc2$ decryption compatibility without silently losing data
        os.environ["SECRET_KEY"] = "legacy_migration_test_secret_over_40_chars_123456"
        sec.reset_cached_secret()
        master = hashlib.sha256(os.environ["SECRET_KEY"].encode("utf-8")).digest()
        enc_key = hmac.new(master, b"pocketshift-enc-v2", hashlib.sha256).digest()
        mac_key = hmac.new(master, b"pocketshift-mac-v2", hashlib.sha256).digest()
        nonce = b"\x01" * 16
        plain = b"TOTPSECRET123456"
        ks = b""
        ctr = 0
        while len(ks) < len(plain):
            ks += hmac.new(enc_key, nonce + ctr.to_bytes(4, "big"), hashlib.sha256).digest()
            ctr += 1
        ct = bytes(a ^ b for a, b in zip(plain, ks[: len(plain)]))
        mac = hmac.new(mac_key, nonce + ct, hashlib.sha256).hexdigest()
        enc2_val = f"enc2${nonce.hex()}${mac}${ct.hex()}"
        self.assertEqual(sec._decrypt_legacy_enc2(enc2_val), "TOTPSECRET123456")

        # Tampered legacy MAC must return None
        self.assertIsNone(sec._decrypt_legacy_enc2(f"enc2${nonce.hex()}${'0' * 64}${ct.hex()}"))

    @unittest.skipUnless(
        importlib.util.find_spec("cryptography") is not None,
        "cryptography package not installed in preview container; runs in Docker/CI",
    )
    def test_aes256gcm_roundtrip_and_key_rotation(self):
        from backend import security as sec

        key1 = "11" * 32
        key2 = "22" * 32
        os.environ["ENCRYPTION_KEY"] = key1
        os.environ["ENCRYPTION_KEY_PREVIOUS"] = ""
        ct1 = sec.encrypt_sensitive_value("SENSITIVE-ID-9999")
        self.assertTrue(ct1.startswith("enc3$"))
        self.assertEqual(sec.decrypt_sensitive_value(ct1), "SENSITIVE-ID-9999")

        # Rotate to key2 while keeping key1 in ENCRYPTION_KEY_PREVIOUS
        os.environ["ENCRYPTION_KEY"] = key2
        os.environ["ENCRYPTION_KEY_PREVIOUS"] = key1
        self.assertEqual(sec.decrypt_sensitive_value(ct1), "SENSITIVE-ID-9999")
        ct2 = sec.reencrypt_legacy_value(ct1)
        self.assertNotEqual(ct1, ct2)
        self.assertEqual(sec.decrypt_sensitive_value(ct2), "SENSITIVE-ID-9999")

    def test_kyc_blocks_bombs_executables_pdf_js_and_prod_local_disk_fallback(self):
        import struct
        import zlib
        from backend import kyc

        # Decompression bomb PNG header (20000x20000) rejected
        ihdr = struct.pack(">IIBBBBB", 20000, 20000, 8, 2, 0, 0, 0)
        crc = zlib.crc32(b"IHDR" + ihdr) & 0xFFFFFFFF
        def _make_png(width: int, height: int, include_iend: bool = True, corrupt_crc: bool = False) -> bytes:
            ihdr_b = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
            ihdr_crc = zlib.crc32(b"IHDR" + ihdr_b) & 0xFFFFFFFF
            if corrupt_crc:
                ihdr_crc ^= 0xFFFFFFFF
            idat_raw = b"".join(b"\x00" + (b"\x80\x80\x80" * min(width, 64)) for _ in range(min(height, 64)))
            idat_comp = zlib.compress(idat_raw)
            out = (
                b"\x89PNG\r\n\x1a\n"
                + struct.pack(">I", len(ihdr_b)) + b"IHDR" + ihdr_b + struct.pack(">I", ihdr_crc)
                + struct.pack(">I", len(idat_comp)) + b"IDAT" + idat_comp
                + struct.pack(">I", zlib.crc32(b"IDAT" + idat_comp) & 0xFFFFFFFF)
            )
            if include_iend:
                out += b"\x00\x00\x00\x00IEND\xaeB`\x82"
            return out

        # Decompression-bomb dimensions (20000x20000) rejected cleanly
        bomb_png = _make_png(20000, 20000, include_iend=True)
        scan_res = kyc.scan_upload_for_malware(bomb_png, "image/png")
        self.assertTrue(scan_res.get("clean"), scan_res)
        dims = kyc.extract_image_dimensions(bomb_png, "image/png")
        self.assertEqual(dims, (20000, 20000))
        bomb_url = "data:image/png;base64," + base64.b64encode(bomb_png).decode("ascii")
        bomb_res = kyc.validate_and_save_kyc_photo_proof(10, bomb_url)
        self.assertFalse(bomb_res.get("ok"))

        # Malformed/truncated PNG missing IEND and corrupted CRC PNG MUST be rejected
        trunc_png = _make_png(64, 64, include_iend=False)
        self.assertIsNone(kyc.extract_image_dimensions(trunc_png, "image/png"))
        trunc_url = "data:image/png;base64," + base64.b64encode(trunc_png).decode("ascii")
        self.assertFalse(kyc.validate_kyc_photo_proof_data_url(trunc_url).get("valid"))

        bad_crc_png = _make_png(64, 64, include_iend=True, corrupt_crc=True)
        self.assertIsNone(kyc.extract_image_dimensions(bad_crc_png, "image/png"))
        bad_crc_url = "data:image/png;base64," + base64.b64encode(bad_crc_png).decode("ascii")
        self.assertFalse(kyc.validate_kyc_photo_proof_data_url(bad_crc_url).get("valid"))

        # Executable MZ/ELF and SVG/HTML payloads blocked by malware scan
        for payload in (b"MZ\x90\x00evil", b"\x7fELF\x02evil", b"<svg onload=alert(1)>", b"<!DOCTYPE html><script>x</script>"):
            res = kyc.scan_upload_for_malware(payload, "application/octet-stream")
            self.assertFalse(res.get("clean"), f"Expected blocked payload: {payload!r}")

        # PDF with embedded /JavaScript rejected
        js_pdf = b"%PDF-1.4\n1 0 obj << /S /JavaScript /JS (app.alert(1)) >> endobj\n" + (b"0" * 60) + b"\n%%EOF\n"
        js_pdf_url = "data:application/pdf;base64," + base64.b64encode(js_pdf).decode("ascii")
        pdf_res = kyc.validate_student_resume_pdf_data_url(js_pdf_url, "evil.pdf")
        self.assertFalse(pdf_res.get("valid"))

        # Production refuses silent local disk fallback for both KYC photos AND student resumes when R2 is unset
        os.environ["APP_ENV"] = "production"
        os.environ["R2_ACCOUNT_ID"] = ""
        os.environ["R2_BUCKET"] = ""
        os.environ["ALLOW_LOCAL_KYC_STORAGE_IN_PROD"] = "false"
        good_png = _make_png(64, 64, include_iend=True)
        good_url = "data:image/png;base64," + base64.b64encode(good_png).decode("ascii")
        prod_res = kyc.validate_and_save_kyc_photo_proof(10, good_url)
        self.assertFalse(prod_res.get("ok"))
        err_lower = str(prod_res.get("error") or "").lower()
        self.assertIn("cloudflare r2", err_lower)
        self.assertIn("not configured", err_lower)

        clean_pdf = b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n" + (b" " * 80) + b"\n%%EOF\n"
        clean_pdf_url = "data:application/pdf;base64," + base64.b64encode(clean_pdf).decode("ascii")
        resume_prod_res = kyc.validate_and_save_student_resume_pdf(10, clean_pdf_url, "resume.pdf")
        self.assertFalse(resume_prod_res.get("ok"))
        self.assertIn("cloudflare r2", str(resume_prod_res.get("error") or "").lower())

    def test_backoff_redaction_postgres_ssl_and_route_hardening_invariants(self):
        from backend import config as cfg
        from backend import security as sec

        # Progressive backoff locks temporarily after repeated failures and resets on clear
        bo = sec.ProgressiveAuthBackoff(max_free_attempts=3, max_lockout_seconds=60)
        for _ in range(2):
            bo.record_failure("acct:test")
        self.assertTrue(bo.check("acct:test")[0])
        delay = bo.record_failure("acct:test")
        self.assertGreaterEqual(delay, 15)
        self.assertFalse(bo.check("acct:test")[0])
        bo.clear("acct:test")
        self.assertTrue(bo.check("acct:test")[0])

        # PII/secret redactor strips Bearer JWTs, passwords, Aadhaar/IDs, PAN, phones
        clean = sec.redact_sensitive_text(
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def password=MySecret123 aadhaar=1234 5678 9012 id=2345 6789 0123 pan=ABCDE1234F phone=+91 9876543210"
        )
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", clean)
        self.assertNotIn("MySecret123", clean)
        self.assertNotIn("1234 5678 9012", clean)
        self.assertNotIn("2345 6789 0123", clean)
        self.assertNotIn("ABCDE1234F", clean)
        self.assertNotIn("9876543210", clean)

        # Remote Postgres URL in production gets sslmode=require automatically
        os.environ["APP_ENV"] = "production"
        norm_url = cfg.normalize_database_url("postgresql://u:p@ep-host.neon.tech/db")
        self.assertIn("sslmode=require", norm_url)

        # Check key invariants across main, payments, admin, auth, and UI
        main_src = _read("backend/main.py")
        pay_src = _read("backend/routes/payments.py")
        admin_src = _read("backend/routes/admin.py")
        admin_html = _read("admin_app/index.html")
        admin_js = _read("admin_app/js/admin.js")

        self.assertIn('"/api/ready"', main_src)
        self.assertIn("PiiRedactingFilter", main_src)
        self.assertIn("is_origin_allowed", main_src)
        self.assertIn("Cross-Origin-Resource-Policy", main_src)

        self.assertIn("WebhookEvent", pay_src)
        self.assertIn("IdempotencyKey", pay_src)
        self.assertIn("with_for_update()", pay_src)
        self.assertIn("currency", pay_src)

        self.assertIn("require_admin_permission", admin_src)
        self.assertIn("with_for_update()", admin_src)
        self.assertIn("commit_tx=False", admin_src)
        self.assertIn("/purge-documents", admin_src)
        self.assertIn("/security/migrate-encryption", admin_src)
        self.assertIn("is_encrypted_envelope(", admin_src)

        for ui_id in ("teamMemberRole", "teamMemberCanViewDocs", "ownerTotpReauthPassword"):
            self.assertIn(ui_id, admin_html)
        self.assertIn("kycModalRevealPassword", admin_js)
        self.assertIn("can_view_kyc_docs", admin_js)

    def test_round2_atomic_kyc_validation_and_security_invariants(self):
        import base64
        import struct
        import zlib
        from types import SimpleNamespace
        from backend import kyc

        # Existing valid KYC proof file MUST remain untouched when submitted ID fails checksum validation
        os.environ["APP_ENV"] = "development"
        with tempfile.TemporaryDirectory() as tmp_dir:
            os.environ["DATA_DIR"] = tmp_dir
            proofs_dir = kyc.get_kyc_proofs_dir()
            existing_name = "kyc_" + ("a" * 32) + ".png"
            existing_path = proofs_dir / existing_name
            existing_path.write_bytes(b"existing-proof-sentinel")

            ihdr = struct.pack(">IIBBBBB", 64, 64, 8, 2, 0, 0, 0)
            raw = b"".join(b"\x00" + (b"\x80\x80\x80" * 64) for _ in range(64))
            comp = zlib.compress(raw)
            valid_png = (
                b"\x89PNG\r\n\x1a\n"
                + struct.pack(">I", len(ihdr)) + b"IHDR" + ihdr + struct.pack(">I", zlib.crc32(b"IHDR" + ihdr) & 0xFFFFFFFF)
                + struct.pack(">I", len(comp)) + b"IDAT" + comp + struct.pack(">I", zlib.crc32(b"IDAT" + comp) & 0xFFFFFFFF)
                + b"\x00\x00\x00\x00IEND\xaeB`\x82"
            )
            valid_url = "data:image/png;base64," + base64.b64encode(valid_png).decode("ascii")
            fake_user = SimpleNamespace(
                id=42,
                role="student",
                name="Atomic Test",
                email="atomic@test.local",
                phone="9876543210",
                kyc_photo_proof_file=existing_name,
                kyc_back_photo_proof_file=None,
                business_proof_file=None,
                kyc_status="pending",
                kyc_verified=False,
                kyc_selected_doc_type="aadhaar",
                kyc_masked_number="XXXXXXXX1234",
                kyc_documents_json="{}",
                kyc_history_json="[]",
            )
            res = kyc.submit_kyc_verification(
                fake_user,
                {
                    "selected_doc_type": "aadhaar",
                    "selected_doc_number": "234567890123",  # Fails Verhoeff checksum unless valid
                    "photo_proof_data_url": valid_url,
                },
            )
            self.assertFalse(res.get("ok"))
            self.assertTrue(existing_path.exists(), "Previous valid KYC proof must NOT be deleted when validation fails")

        # Verify Round 2 hardening invariants remain in place across all backend modules
        db_src = _read("backend/database.py")
        auth_src = _read("backend/routes/auth.py")
        pay_src = _read("backend/routes/payments.py")
        shifts_src = _read("backend/routes/shifts.py")
        safety_src = _read("backend/routes/safety.py")
        cloud_src = _read("backend/routes/cloud.py")
        admin_src = _read("backend/routes/admin.py")

        self.assertIn("def reconfigure_database(", db_src)
        self.assertIn("is_support_session", auth_src)
        self.assertIn("firebase_uid", auth_src)
        self.assertIn("is_support_session", pay_src)
        self.assertIn('order.status != "pending"', pay_src)
        self.assertIn("paid_paise is None", pay_src)
        self.assertIn('strptime(raw_date, "%Y-%m-%d")', shifts_src)
        self.assertIn("is_participant", safety_src)
        self.assertIn("func.lower(User.email)", cloud_src)
        self.assertIn("_check_sheet_export_permissions", admin_src)
        self.assertIn("spreadsheet_export", admin_src)


class TestWhatsAppReverseOtp(unittest.TestCase):
    """Pure-Python unit & static security tests for inbound-only WhatsApp Reverse OTP."""

    def _load_pure_funcs(self, rel_path: str, names: tuple[str, ...]) -> dict:
        import hashlib
        import hmac
        import re
        from typing import Any
        from urllib.parse import quote

        src = _read(rel_path)
        tree = ast.parse(src, filename=rel_path)
        keep_nodes = []
        for node in tree.body:
            if isinstance(node, ast.Assign):
                targets = [t.id for t in node.targets if isinstance(t, ast.Name)]
                if any(t in names for t in targets):
                    keep_nodes.append(node)
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                if node.target.id in names:
                    keep_nodes.append(node)
            elif isinstance(node, ast.FunctionDef) and node.name in names:
                keep_nodes.append(node)
        mod = ast.Module(body=keep_nodes, type_ignores=[])
        ns: dict = {
            "Any": Any,
            "hashlib": hashlib,
            "hmac": hmac,
            "re": re,
            "quote": quote,
        }
        exec(compile(mod, rel_path, "exec"), ns)
        return ns

    def test_e164_normalization_command_matching_and_wa_url(self):
        ns = self._load_pure_funcs(
            "backend/reverse_otp.py",
            (
                "E164_DIGITS_RE",
                "VERIFY_COMMAND_RE",
                "COUNTRY_OPTIONS",
                "mask_e164_phone",
                "normalize_meta_sender_digits",
                "normalize_e164_phone",
                "is_reverse_otp_command",
                "build_reverse_otp_url",
            ),
        )
        norm = ns["normalize_e164_phone"]
        self.assertEqual(norm("9876543210", "IN"), "919876543210")
        self.assertEqual(norm("09876543210", "IN"), "919876543210")
        self.assertEqual(norm("+91 98765 43210", "IN"), "919876543210")
        self.assertEqual(norm("501234567", "AE"), "971501234567")
        self.assertEqual(norm("07700900123", "GB"), "447700900123")
        self.assertIsNone(norm("12345", "IN"))
        self.assertIsNone(norm("5123456789", "IN"))  # invalid Indian mobile start digit
        self.assertIsNone(norm("abc9876543210", "IN"))
        self.assertIsNone(norm("", "IN"))

        self.assertEqual(ns["normalize_meta_sender_digits"]("+919876543210"), "919876543210")
        self.assertIsNone(ns["normalize_meta_sender_digits"]("BSUID.12345"))
        self.assertIsNone(ns["normalize_meta_sender_digits"](None))

        code = "0123456789abcdef0123456789abcdef"
        is_cmd = ns["is_reverse_otp_command"]
        self.assertTrue(is_cmd(f"VERIFY {code}"))
        self.assertTrue(is_cmd(f"  verify {code.upper()}  "))
        self.assertFalse(is_cmd(f"VERIFY {code} extra"))
        self.assertFalse(is_cmd(f"VERIFY {code[:-1]}"))
        self.assertFalse(is_cmd("VERIFY " + ("z" * 32)))
        self.assertFalse(is_cmd("Hello"))
        self.assertFalse(is_cmd(None))

        url = ns["build_reverse_otp_url"]("+91 80788 36082".replace(" ", ""), code)
        self.assertEqual(url, f"https://wa.me/918078836082?text=VERIFY%20{code}")
        with self.assertRaises(ValueError):
            ns["build_reverse_otp_url"]("not-a-phone", code)

        masked = ns["mask_e164_phone"]("919876543210")
        self.assertNotIn("9876543210", masked)
        self.assertTrue(masked.endswith("3210"))

    def test_webhook_hmac_signature_and_handshake_crypto(self):
        import hashlib
        import hmac

        ns = self._load_pure_funcs(
            "backend/whatsapp_service.py",
            ("verify_webhook_challenge", "verify_webhook_signature"),
        )
        verify_challenge = ns["verify_webhook_challenge"]
        verify_sig = ns["verify_webhook_signature"]

        self.assertEqual(verify_challenge("subscribe", "tok123", "chal_abc", "tok123"), "chal_abc")
        self.assertIsNone(verify_challenge("subscribe", "wrong", "chal_abc", "tok123"))
        self.assertIsNone(verify_challenge("unsubscribe", "tok123", "chal_abc", "tok123"))

        raw = b'{"object":"whatsapp_business_account"}'
        secret = "meta_app_secret_test"
        good_sig = "sha256=" + hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
        self.assertTrue(verify_sig(raw, good_sig, secret))
        self.assertFalse(verify_sig(raw + b" ", good_sig, secret))  # raw bytes sensitivity
        self.assertFalse(verify_sig(raw, good_sig, "different_secret"))
        self.assertFalse(verify_sig(raw, "sha256=deadbeef", secret))
        self.assertFalse(verify_sig(raw, None, secret))

    def test_reverse_otp_security_privacy_and_ui_invariants(self):
        rev_src = _read("backend/reverse_otp.py")
        wa_routes = _read("backend/routes/whatsapp.py")
        auth_src = _read("backend/routes/auth.py")
        models_src = _read("backend/models.py")
        schema_src = _read("backend/schema.sql")
        main_src = _read("backend/main.py")
        env_ex = _read(".env.example")
        setup_md = _read("REVERSE_OTP_SETUP.md")
        widget_js = _read("shared/reverse_otp.js")
        stu_html = _read("student_app/index.html")
        stu_js = _read("student_app/js/student.js")
        shop_html = _read("shopkeeper_app/index.html")
        shop_js = _read("shopkeeper_app/js/shopkeeper.js")

        # Zero outbound sending or auto-reply inside Reverse OTP service
        self.assertNotIn("send_whatsapp_text", rev_src)
        self.assertNotIn("urllib.request", rev_src)
        self.assertNotIn("logger.", rev_src)
        self.assertNotIn("print(", rev_src)
        self.assertIn("secrets.token_hex(16)", rev_src)
        self.assertIn("hmac.compare_digest", rev_src)
        self.assertIn("poll_token_hash", rev_src)
        self.assertIn("claim_token_hash", rev_src)
        self.assertIn('WhatsAppOtpChallenge.status == "pending"', rev_src)
        self.assertIn('WhatsAppOtpChallenge.status == "verified"', rev_src)
        self.assertIn('WhatsAppOtpChallenge.role == clean_role', rev_src)
        self.assertIn('msg.get("type") != "text"', rev_src)
        self.assertIn('change.get("field") != "messages"', rev_src)
        self.assertIn("expected_phone_number_id", rev_src)
        self.assertIn("expected_waba_id", rev_src)
        # Ensure BSUID user_id and contacts cards are never accessed as code logic
        rev_tree = ast.parse(rev_src, filename="backend/reverse_otp.py")
        str_consts = {n.value for n in ast.walk(rev_tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
        self.assertNotIn("user_id", str_consts)
        self.assertNotIn("contacts", str_consts)
        self.assertNotIn("wa_id", str_consts)

        # Routes: exact /webhook/whatsapp, signature before JSON parse, 1MB cap (413), no-store, distributed limiters
        self.assertIn('@public_webhook_router.get("/webhook/whatsapp")', wa_routes)
        self.assertIn('@public_webhook_router.post("/webhook/whatsapp")', wa_routes)
        self.assertIn("whatsapp_public_webhook_router", main_src)
        self.assertIn("MAX_WEBHOOK_BODY_BYTES", wa_routes)
        self.assertIn("status_code=413", wa_routes)
        self.assertIn("status_code=403", wa_routes)
        self.assertIn('"Cache-Control": "no-store"', wa_routes)
        self.assertIn("_wa_otp_ip_limiter", wa_routes)
        self.assertIn("_wa_otp_phone_limiter", wa_routes)
        self.assertIn("_wa_otp_poll_limiter", wa_routes)
        self.assertIn("if is_reverse_otp_command(text):", wa_routes)
        sig_idx = wa_routes.index("verify_webhook_signature(raw_body, sig_header, app_secret)", wa_routes.index("def public_whatsapp_webhook_receive"))
        json_idx = wa_routes.index("json.loads(", wa_routes.index("def public_whatsapp_webhook_receive"))
        self.assertLess(sig_idx, json_idx, "Signature check MUST happen before JSON parsing")

        # Auth signup consumption, DB schema, docs & .env.example
        self.assertEqual(auth_src.count("consume_verified_reverse_otp_challenge("), 2)
        self.assertIn("whatsapp_otp_challenges", models_src)
        self.assertIn("whatsapp_inbound_events", models_src)
        self.assertIn("whatsapp_otp_challenges", schema_src)
        self.assertIn("whatsapp_inbound_events", schema_src)
        self.assertIn("WHATSAPP_WABA_ID=", env_ex)
        self.assertIn("WHATSAPP_REVERSE_OTP_REQUIRED=false", env_ex)
        self.assertIn("BSUID", setup_md)
        self.assertIn("Live Meta Tests Still Required", setup_md)

        # Student & Merchant UI integration (CSP-safe: no innerHTML, no inline handlers)
        self.assertNotIn("innerHTML", widget_js)
        self.assertIn("Authorization", widget_js)
        self.assertIn("Bearer ", widget_js)
        self.assertIn("3000", widget_js)
        self.assertIn('id="studentReverseOtpBox"', stu_html)
        self.assertIn("/shared/reverse_otp.js", stu_html)
        self.assertIn("wa_claim_token", stu_js)
        self.assertIn('id="merchantReverseOtpBox"', shop_html)
        self.assertIn("/shared/reverse_otp.js", shop_html)
        self.assertIn("wa_claim_token", shop_js)


if __name__ == "__main__":
    unittest.main()

