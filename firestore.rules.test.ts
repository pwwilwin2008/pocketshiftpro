import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

test("firestore.rules enforces default-deny, custom admin claims without hardcoded emails, and immutable financial ledger", () => {
  const rulesPath = path.resolve(process.cwd(), "firestore.rules");
  assert.equal(fs.existsSync(rulesPath), true, "firestore.rules must exist");
  const src = fs.readFileSync(rulesPath, "utf8");

  // Default deny catch-all
  assert.match(src, /match\s+\/\{document=\*\*\}\s*\{\s*allow\s+read,\s*write:\s*if\s+false;\s*\}/);

  // Strict admin check via Firebase custom claim or server-managed admins/{uid} collection (no hardcoded personal emails)
  assert.equal(src.includes("wilwin2008pw@gmail.com"), false, "no hardcoded personal email in firestore.rules");
  assert.equal(src.includes("wilwin2008@gmail.com"), false);
  assert.match(src, /request\.auth\.token\.admin\s*==\s*true/);
  assert.match(src, /request\.auth\.token\.email_verified\s*==\s*true/);

  // Financial ledger immutability (no client update or delete)
  assert.match(src, /match\s+\/financial_ledger\/\{txId\}/);
  assert.match(src, /allow\s+update,\s*delete:\s*if\s+false;/);

  // Admin allowlist write-protected
  assert.match(src, /match\s+\/admins\/\{uid\}/);
  assert.match(src, /allow\s+write:\s*if\s+false;/);

  // Rating fields completely deleted
  assert.equal(src.includes("'rating'"), false, "rating must not exist in firestore.rules");
  assert.equal(src.includes("'merchantRating'"), false, "merchantRating must not exist in firestore.rules");
});
