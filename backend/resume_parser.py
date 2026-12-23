"""Pure zero-cost deterministic PDF text/JPEG extractor and student resume parser.

1:1 Python port of src/resume_parser.ts — requires ZERO paid AI API keys.
Supports both text-based PDFs (FlateDecode / raw PDF text streams) and
browser-OCR text extracted from image-based PDFs (such as https://digvirtual.com/upsert-resume.html).
"""

from __future__ import annotations

import re
import zlib
from typing import Any

INSTITUTION_KEYWORDS_RE = re.compile(
    r"\b(?:college|university|institute|institution|polytechnic|academy|school|vidyalaya|campus|iit|nit|iiit|iim|cusat|ktu)\b",
    re.I,
)

SECTION_HEADINGS_RE = re.compile(
    r"^(?:[|│lI•·\-–—\[\]]+\s*)?(?:about\s*me|summary|profile|objective|projects?|experience|work\s*experience|education|academics?|qualifications?|skills?|skins|skils|technical\s*skills|key\s*skills|languages?|certifications?|achievements?|hobbies|interests?|contact)\b",
    re.I,
)

SKILL_CANONICAL_MAP: dict[str, str] = {
    "html": "HTML",
    "html5": "HTML5",
    "css": "CSS",
    "css3": "CSS3",
    "js": "JavaScript",
    "javascript": "JavaScript",
    "ts": "TypeScript",
    "typescript": "TypeScript",
    "python": "Python",
    "java": "Java",
    "c": "C",
    "c++": "C++",
    "c#": "C#",
    "react": "React",
    "reactjs": "React",
    "nextjs": "Next.js",
    "node": "Node.js",
    "nodejs": "Node.js",
    "sql": "SQL",
    "mysql": "MySQL",
    "postgresql": "PostgreSQL",
    "postgres": "PostgreSQL",
    "mongodb": "MongoDB",
    "firebase": "Firebase",
    "docker": "Docker",
    "git": "Git",
    "github": "GitHub",
    "figma": "Figma",
    "canva": "Canva",
    "excel": "Excel",
    "tally": "Tally",
    "photoshop": "Photoshop",
    "flutter": "Flutter",
    "dart": "Dart",
    "kotlin": "Kotlin",
    "swift": "Swift",
    "php": "PHP",
    "django": "Django",
    "fastapi": "FastAPI",
    "express": "Express",
    "tailwind": "Tailwind CSS",
    "bootstrap": "Bootstrap",
    "linux": "Linux",
    "aws": "AWS",
}

UPI_HANDLES_RE = re.compile(
    r"@(?:okaxis|okhdfcbank|okicici|oksbi|ybl|ibl|axl|paytm|ptyes|ptaxis|pthdfc|ptsbi|upi|apl|fbl|icici|hdfcbank|sbi|kotak|barodampay|federal|indus|idbi|uboi|unionbank|cnrb|pnb|jupiteraxis|sliceaxis|naviaxis|airtel|jio|waaxis|wahdfcbank|waicici|wasbi|postbank|rbl|yesbank|hsbc|citi|sc|dbs|idfcfirst|equitas|au|bandhan|csbpay|dlb|esaf|kbl|kvb|mahb|sib|tmb|uco|vijb)\b",
    re.I,
)

KNOWN_SKILL_STOPWORDS = {
    "of",
    "the",
    "and",
    "or",
    "in",
    "to",
    "for",
    "with",
    "using",
    "skills",
    "skins",
    "skils",
    "languages",
    "language",
    "education",
    "projects",
    "about",
    "me",
    "english",
    "malayalam",
    "hindi",
    "tamil",
    "telugu",
    "kannada",
    "insert",
    "your",
    "tools",
    "e.g.",
    "eg",
}


def _title_case_institution(raw: str) -> str:
    minor = {"of", "and", "in", "for", "the", "at", "on", "to", "&"}
    words = re.sub(r"\s+", " ", raw.strip()).split(" ")
    out: list[str] = []
    for idx, word in enumerate(words):
        if not word:
            continue
        if re.fullmatch(r"[A-Z0-9&.]{2,6}", word):
            out.append(word)
            continue
        lower = word.lower()
        if idx > 0 and lower in minor:
            out.append(lower)
        else:
            out.append(lower[:1].upper() + lower[1:])
    return " ".join(out)


def _normalize_skill_token(token: str) -> str:
    cleaned = re.sub(r"^[^A-Za-z0-9+#]+|[^A-Za-z0-9+#.]+$", "", token).strip()
    if not cleaned:
        return ""
    lower = cleaned.lower()
    if lower in KNOWN_SKILL_STOPWORDS:
        return ""
    if lower in SKILL_CANONICAL_MAP:
        return SKILL_CANONICAL_MAP[lower]
    if len(cleaned) == 1 and not re.fullmatch(r"[CR]", cleaned, re.I):
        return ""
    if len(cleaned) > 32 or cleaned.isdigit():
        return ""
    if cleaned[0].islower():
        return cleaned[0].upper() + cleaned[1:]
    return cleaned


def _unescape_pdf_literal(s: str) -> str:
    s = s.replace("\\n", "\n").replace("\\r", "\r").replace("\\t", "\t")
    s = re.sub(r"\\([()\\])", r"\1", s)
    s = re.sub(r"\\([0-7]{1,3})", lambda m: chr(int(m.group(1), 8)), s)
    return s


def _extract_text_from_pdf_stream(content: str) -> str:
    chunks: list[str] = []
    for block in re.findall(r"BT[\s\S]*?ET", content):
        for arr in re.findall(r"\[[\s\S]*?\]\s*TJ", block):
            parts = [_unescape_pdf_literal(m) for m in re.findall(r"\(([^()\\]*(?:\\.[^()\\]*)*)\)", arr)]
            if parts:
                chunks.append("".join(parts))
        stripped = re.sub(r"\[[\s\S]*?\]\s*TJ", "", block)
        for m in re.findall(r"\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*(?:Tj|'|\" )", stripped):
            chunks.append(_unescape_pdf_literal(m))
        for m in re.findall(r"\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*(?:Tj|'|\")", stripped):
            if m:
                val = _unescape_pdf_literal(m)
                if not chunks or chunks[-1] != val:
                    chunks.append(val)
    joined = "\n".join(chunks)
    joined = re.sub(r"[^\x09\x0A\x0D\x20-\x7E]", " ", joined)
    joined = re.sub(r"[ \t]+", " ", joined)
    joined = re.sub(r"\n{3,}", "\n\n", joined)
    return joined.strip()


def extract_text_from_pdf_bytes(pdf_bytes: bytes) -> str:
    pieces: list[str] = []
    for match in re.finditer(rb"stream\r?\n([\s\S]*?)\r?\nendstream", pdf_bytes):
        raw_stream = match.group(1)
        if raw_stream[:2] == b"\xff\xd8" or raw_stream[:2] == b"\x89P":
            continue
        try:
            decoded = zlib.decompress(raw_stream).decode("latin1", errors="ignore")
        except Exception:
            decoded = raw_stream.decode("latin1", errors="ignore")
        if "BT" in decoded and ("Tj" in decoded or "TJ" in decoded):
            txt = _extract_text_from_pdf_stream(decoded)
            if txt:
                pieces.append(txt)
    return "\n".join(pieces).strip()


def has_embedded_image_in_pdf(pdf_bytes: bytes) -> bool:
    start = pdf_bytes.find(b"\xff\xd8\xff")
    end = pdf_bytes.rfind(b"\xff\xd9")
    return start >= 0 and end > start + 100


def _clean_name_candidate(raw_line: str) -> str:
    line = re.sub(r"[|│\\/\[\](){}<>•©®°~_—–=]+", " ", raw_line)
    line = re.sub(r"\s+", " ", line).strip()
    line = re.sub(r"^(?:[a-z0-9]|Ro|Q|O)\s+(?=[A-Z][a-z]{1,})", "", line).strip()
    line = re.sub(r"\s+[0-9]+$", "", line).strip()
    if len(line) < 3 or len(line) > 70:
        return ""
    if re.search(r"@|\d{5,}", line):
        return ""
    if SECTION_HEADINGS_RE.search(line):
        return ""
    words = [w for w in line.split() if w]
    if not (1 <= len(words) <= 6):
        return ""
    alpha_count = len(re.findall(r"[A-Za-z]", line))
    compact_len = len(re.sub(r"\s+", "", line))
    if alpha_count < 3 or (compact_len > 0 and alpha_count / compact_len < 0.75):
        return ""
    return line


def _derive_name_from_filename(file_name: str = "") -> str:
    if not file_name:
        return ""
    base = re.sub(r"\.pdf$", "", file_name, flags=re.I)
    base = re.sub(r"\(\d+\)", "", base)
    base = re.sub(
        r"\b(?:resume|cv|curriculum|vitae|profile|pocketshift|final|updated|new|v\d+)\b",
        " ",
        base,
        flags=re.I,
    )
    base = re.sub(r"[_\-]+", " ", base)
    base = re.sub(r"\d+", " ", base)
    base = re.sub(r"\s+", " ", base).strip()
    return base if 3 <= len(base) <= 60 else ""


def _extract_phone(text: str) -> str:
    for cand in re.findall(r"(?:\+?91[\s-]?)?[6-9]\d{9}\b", text):
        digits = re.sub(r"\D", "", cand)
        ten = digits[-10:] if len(digits) >= 10 else digits
        if re.fullmatch(r"[6-9]\d{9}", ten):
            return ten
    return ""


def _extract_email(text: str) -> str:
    m = re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text)
    return m.group(0).strip().lower() if m else ""


def _extract_upi(text: str, email: str) -> str:
    for cand in re.findall(r"[A-Za-z0-9._-]{2,64}@[A-Za-z]{2,32}\b", text):
        lower = cand.lower()
        if lower == email:
            continue
        if re.search(r"\.(?:com|in|org|net|edu|co|io|gov|ac)$", lower, re.I):
            continue
        if UPI_HANDLES_RE.search(lower):
            return lower
    return ""


def _extract_location(lines: list[str], email: str, phone: str) -> str:
    for line in lines[:12]:
        has_email = bool(email and email in line.lower())
        has_phone = bool(phone and phone in re.sub(r"\D", "", line))
        if has_email or has_phone:
            after = line
            if has_email:
                idx = line.lower().find(email)
                after = line[idx + len(email) :]
            elif has_phone:
                m = re.search(r"[6-9]\d{9}", line)
                if m:
                    after = line[m.end() :]
            cleaned = re.sub(r"^[\s|│•·©®°§&@,\-–—/\\()\[\]{}<>0-9]+", "", after)
            cleaned = re.sub(r"^(?:[a-zA-Z0-9])\s+(?=[A-Z][a-z]{2,})", "", cleaned)
            cleaned = re.sub(r"[|│•·©®°§]+.*$", "", cleaned).strip()
            if 2 <= len(cleaned) <= 60 and re.search(r"[A-Za-z]{2,}", cleaned):
                return cleaned

    for line in lines:
        m = re.match(r"^(?:location|city|town|district|address)\s*[:\-]\s*(.+)$", line, re.I)
        if m and len(m.group(1).strip()) >= 2:
            return m.group(1).strip()[:80]
    return ""


def _extract_section_lines(lines: list[str], heading_re: re.Pattern[str]) -> list[str]:
    collected: list[str] = []
    in_section = False
    for raw in lines:
        clean = re.sub(r"^[|│lI•·\-–—]+\s*", "", raw).strip()
        if not clean:
            continue
        if not in_section:
            if heading_re.search(clean):
                in_section = True
                same_line = re.sub(r"^[:\-\s]+", "", heading_re.sub("", clean, count=1)).strip()
                if same_line:
                    collected.append(same_line)
            continue
        if SECTION_HEADINGS_RE.search(clean):
            break
        collected.append(clean)
    return collected


def _extract_institution(lines: list[str], about_lines: list[str], edu_lines: list[str]) -> str:
    def find_named(block_text: str) -> str:
        prep = re.search(
            r"\b(?:in|at|from|studying\s+at|student\s+(?:at|in|of))\s+"
            r"([A-Za-z][A-Za-z0-9&.,'\-\s]{2,100}?(?:College|University|Institute|Institution|Polytechnic|Academy|School|Vidyalaya|Campus)"
            r"(?:\s+of\s+[A-Za-z0-9&.,'\-\s]{2,65}?)?)"
            r"(?=\s+(?:and\s+(?:know|am|i|have|learning|trying|working|passionate|seeking|looking|currently|doing|interested)|with\b|where\b|who\b|pursuing\b|studying\b|currently\b)|[.,;\n]|$)",
            block_text,
            re.I,
        )
        if prep and prep.group(1):
            return _title_case_institution(prep.group(1))

        direct = re.search(
            r"\b([A-Za-z][A-Za-z0-9&.,'\-\s]{2,100}?(?:College|University|Institute|Institution|Polytechnic|Academy|School|Vidyalaya|Campus)"
            r"(?:\s+of\s+[A-Za-z0-9&.,'\-\s]{2,65}?)?)"
            r"(?=\s+(?:and\s+(?:know|am|i|have|learning|trying|working)|with\b|where\b|pursuing\b)|[.,;\n]|$)",
            block_text,
            re.I,
        )
        if direct and direct.group(1):
            trimmed = re.sub(
                r"^(?:i\s+am\s+a?\s+|a\s+|an\s+|the\s+|.*?student\s+(?:in|at|of)\s+)",
                "",
                direct.group(1),
                flags=re.I,
            ).strip()
            if len(trimmed) >= 4 and INSTITUTION_KEYWORDS_RE.search(trimmed):
                return _title_case_institution(trimmed)
        return ""

    edu_joined = " ".join(edu_lines)
    if edu_joined and INSTITUTION_KEYWORDS_RE.search(edu_joined):
        found = find_named(edu_joined)
        if found:
            return found

    about_joined = " ".join(about_lines)
    if about_joined:
        found = find_named(about_joined)
        if found:
            return found

    found_any = find_named("\n".join(lines))
    if found_any:
        return found_any

    if edu_lines and len(edu_lines[0]) >= 2:
        return edu_lines[0][:120]
    return ""


def _extract_skills(skills_lines: list[str], project_lines: list[str]) -> str:
    seen: set[str] = set()
    ordered: list[str] = []

    def add_tok(raw_tok: str) -> None:
        norm = _normalize_skill_token(raw_tok)
        if not norm:
            return
        key = norm.lower()
        if key not in seen:
            seen.add(key)
            ordered.append(norm)

    for line in skills_lines:
        fixed = re.sub(r"\bC\+\+\s+\(?(?:of|o|0|c|¢)\)?\s+(?=[A-Z])", "C++ C ", line, flags=re.I)
        fixed = re.sub(r"[•·|│]", ",", fixed)
        raw_tokens = re.split(r"[,;/]+", fixed) if "," in fixed else fixed.split()
        for tok in raw_tokens:
            add_tok(tok)

    for line in project_lines:
        if re.search(r"insert your tools|problem\s*&\s*solution|core features|workflow", line, re.I):
            continue
        if "," in line and len(line) <= 80 and ":" not in line:
            for tok in re.split(r"[,;/]+", line):
                clean = tok.strip()
                if len(clean.split()) <= 2:
                    add_tok(clean)

    return ", ".join(ordered[:14])


def parse_student_resume_text(raw_text: str, file_name: str = "") -> dict[str, Any]:
    normalized = str(raw_text or "").replace("\r\n", "\n").replace("\r", "\n")
    lines = [ln.strip() for ln in normalized.split("\n") if ln.strip()]

    phone = _extract_phone(normalized)
    email = _extract_email(normalized)
    bank_upi_id = _extract_upi(normalized, email)
    location = _extract_location(lines, email, phone)

    name = ""
    for line in lines[:6]:
        if phone and phone in re.sub(r"\D", "", line):
            break
        if email and email in line.lower():
            break
        if SECTION_HEADINGS_RE.search(line):
            break
        cand = _clean_name_candidate(line)
        if cand:
            name = cand
            break
    if not name:
        name = _derive_name_from_filename(file_name)

    about_lines = _extract_section_lines(lines, re.compile(r"^(?:about\s*me|summary|profile|objective)\b", re.I))
    edu_lines = _extract_section_lines(lines, re.compile(r"^(?:education|academics?|qualifications?)\b", re.I))
    skills_lines = _extract_section_lines(
        lines, re.compile(r"^(?:skills?|skins|skils|technical\s*skills|key\s*skills)\b", re.I)
    )
    project_lines = _extract_section_lines(lines, re.compile(r"^(?:projects?)\b", re.I))

    institution_type = _extract_institution(lines, about_lines, edu_lines)
    skills = _extract_skills(skills_lines, project_lines)

    missing_required_fields: list[str] = []
    if len(name) < 2:
        missing_required_fields.append("name")
    if not phone:
        missing_required_fields.append("phone")
    if len(institution_type) < 2:
        missing_required_fields.append("institution_type")
    if len(location) < 2:
        missing_required_fields.append("location")
    if len(skills) < 2:
        missing_required_fields.append("skills")

    detected_summary = (
        f"Automatically read profile details for {name} from your PDF resume."
        if name
        else "Automatically scanned your PDF resume and filled the available registration fields."
    )

    return {
        "name": name[:100],
        "phone": phone,
        "email": email[:120],
        "institution_type": institution_type[:160],
        "location": location[:120],
        "skills": skills[:240],
        "bank_upi_id": bank_upi_id[:80],
        "detected_summary": detected_summary,
        "missing_required_fields": missing_required_fields,
    }
