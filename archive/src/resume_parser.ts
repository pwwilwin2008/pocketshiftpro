import zlib from "node:zlib";
import type { ExtractedStudentResume, ExtractedPosterVacancy } from "./anthropic_chat.ts";

const INSTITUTION_KEYWORDS_RE =
  /\b(?:college|university|institute|institution|polytechnic|academy|school|vidyalaya|campus|iit|nit|iiit|iim|cusat|ktu)\b/i;

const SECTION_HEADINGS_RE =
  /^(?:[|│lI•·\-–—\[\]]+\s*)?(?:about\s*me|summary|profile|objective|projects?|experience|work\s*experience|education|academics?|qualifications?|skills?|skins|skils|technical\s*skills|key\s*skills|languages?|certifications?|achievements?|hobbies|interests?|contact)\b/i;

const SKILL_CANONICAL_MAP: Record<string, string> = {
  html: "HTML",
  html5: "HTML5",
  css: "CSS",
  css3: "CSS3",
  js: "JavaScript",
  javascript: "JavaScript",
  ts: "TypeScript",
  typescript: "TypeScript",
  python: "Python",
  java: "Java",
  c: "C",
  "c++": "C++",
  "c#": "C#",
  react: "React",
  reactjs: "React",
  nextjs: "Next.js",
  node: "Node.js",
  nodejs: "Node.js",
  sql: "SQL",
  mysql: "MySQL",
  postgresql: "PostgreSQL",
  postgres: "PostgreSQL",
  mongodb: "MongoDB",
  firebase: "Firebase",
  docker: "Docker",
  git: "Git",
  github: "GitHub",
  figma: "Figma",
  canva: "Canva",
  excel: "Excel",
  tally: "Tally",
  photoshop: "Photoshop",
  flutter: "Flutter",
  dart: "Dart",
  kotlin: "Kotlin",
  swift: "Swift",
  php: "PHP",
  django: "Django",
  fastapi: "FastAPI",
  express: "Express",
  tailwind: "Tailwind CSS",
  bootstrap: "Bootstrap",
  linux: "Linux",
  aws: "AWS",
};

const UPI_HANDLES_RE =
  /@(?:okaxis|okhdfcbank|okicici|oksbi|ybl|ibl|axl|paytm|ptyes|ptaxis|pthdfc|ptsbi|upi|apl|fbl|icici|hdfcbank|sbi|kotak|barodampay|federal|indus|idbi|uboi|unionbank|cnrb|pnb|jupiteraxis|sliceaxis|naviaxis|airtel|jio|waaxis|wahdfcbank|waicici|wasbi|postbank|rbl|yesbank|hsbc|citi|sc|dbs|idfcfirst|equitas|au|bandhan|csbpay|dlb|esaf|kbl|kvb|mahb|sib|tmb|uco|vijb)\b/i;

const KNOWN_SKILL_STOPWORDS = new Set([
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
]);

function titleCaseInstitution(raw: string): string {
  const minor = new Set(["of", "and", "in", "for", "the", "at", "on", "to", "&"]);
  return raw
    .trim()
    .replace(/\s+/g, " ")
    .split(" ")
    .map((word, idx) => {
      if (!word) return "";
      if (/^[A-Z0-9&.]{2,6}$/.test(word)) return word; // preserve IIT, NIT, KTU, etc.
      const lower = word.toLowerCase();
      if (idx > 0 && minor.has(lower)) return lower;
      return lower.charAt(0).toUpperCase() + lower.slice(1);
    })
    .filter(Boolean)
    .join(" ");
}

function normalizeSkillToken(token: string): string {
  const cleaned = token
    .replace(/^[^A-Za-z0-9+#]+|[^A-Za-z0-9+#.]+$/g, "")
    .trim();
  if (!cleaned) return "";
  const lower = cleaned.toLowerCase();
  if (KNOWN_SKILL_STOPWORDS.has(lower)) return "";
  if (SKILL_CANONICAL_MAP[lower]) return SKILL_CANONICAL_MAP[lower];
  if (cleaned.length === 1 && !/^[CR]$/i.test(cleaned)) return "";
  if (cleaned.length > 32) return "";
  if (/^\d+$/.test(cleaned)) return "";
  if (/^[a-z]/.test(cleaned)) {
    return cleaned.charAt(0).toUpperCase() + cleaned.slice(1);
  }
  return cleaned;
}

function unescapePdfLiteral(str: string): string {
  return str
    .replace(/\\n/g, "\n")
    .replace(/\\r/g, "\r")
    .replace(/\\t/g, "\t")
    .replace(/\\([()\\])/g, "$1")
    .replace(/\\([0-7]{1,3})/g, (_, oct) => String.fromCharCode(parseInt(oct, 8)));
}

function extractTextFromPdfContentStream(content: string): string {
  const chunks: string[] = [];
  const btBlocks = content.match(/BT[\s\S]*?ET/g) || [];
  for (const block of btBlocks) {
    // Handle TJ arrays: [(Hello) -20 ( World)] TJ
    const tjArrays = block.match(/\[[\s\S]*?\]\s*TJ/g) || [];
    for (const arr of tjArrays) {
      const parts: string[] = [];
      const litRe = /\(([^()\\]*(?:\\.[^()\\]*)*)\)/g;
      let m: RegExpExecArray | null;
      while ((m = litRe.exec(arr)) !== null) {
        parts.push(unescapePdfLiteral(m[1]));
      }
      if (parts.length) chunks.push(parts.join(""));
    }
    // Handle Tj / ' / " literal strings
    const stripped = block.replace(/\[[\s\S]*?\]\s*TJ/g, "");
    const singleRe = /\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*(?:Tj|'|")/g;
    let sm: RegExpExecArray | null;
    while ((sm = singleRe.exec(stripped)) !== null) {
      chunks.push(unescapePdfLiteral(sm[1]));
    }
  }
  return chunks
    .join("\n")
    .replace(/[^\x09\x0A\x0D\x20-\x7E]/g, " ")
    .replace(/[ \t]+/g, " ")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

/**
 * Pure zero-dependency PDF text stream extractor (supports uncompressed and FlateDecode streams).
 */
export function extractTextFromPdfBuffer(pdfBuf: Buffer): string {
  const binary = pdfBuf.toString("latin1");
  const pieces: string[] = [];
  const streamRe = /stream\r?\n([\s\S]*?)\r?\nendstream/g;
  let match: RegExpExecArray | null;
  while ((match = streamRe.exec(binary)) !== null) {
    const streamRaw = Buffer.from(match[1], "latin1");
    // Skip JPEG/PNG binary image streams
    if (
      (streamRaw[0] === 0xff && streamRaw[1] === 0xd8) ||
      (streamRaw[0] === 0x89 && streamRaw[1] === 0x50)
    ) {
      continue;
    }
    let decoded = "";
    try {
      decoded = zlib.inflateSync(streamRaw).toString("latin1");
    } catch {
      decoded = streamRaw.toString("latin1");
    }
    if (decoded.includes("BT") && (decoded.includes("Tj") || decoded.includes("TJ"))) {
      const text = extractTextFromPdfContentStream(decoded);
      if (text) pieces.push(text);
    }
  }
  return pieces.join("\n").trim();
}

/**
 * Extracts embedded JPEG image bytes from image-based PDFs (such as jsPDF / html2canvas exports
 * from https://digvirtual.com/upsert-resume.html).
 */
export function extractEmbeddedJpegFromPdfBuffer(pdfBuf: Buffer): Buffer | null {
  const soi = Buffer.from([0xff, 0xd8, 0xff]);
  const eoi = Buffer.from([0xff, 0xd9]);
  const start = pdfBuf.indexOf(soi);
  if (start < 0) return null;
  const end = pdfBuf.lastIndexOf(eoi);
  if (end <= start + 16) return null;
  const slice = pdfBuf.subarray(start, end + 2);
  return slice.length >= 100 ? slice : null;
}

function cleanNameCandidate(rawLine: string): string {
  let line = rawLine
    .replace(/[|│\\/\[\](){}<>•©®°~_—–=]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  // Strip stray leading 1-char OCR icon artifacts like "a Muhammed Muhsin A" or "0 Muhammed..."
  line = line.replace(/^(?:[a-z0-9]|Ro|Q|O)\s+(?=[A-Z][a-z]{1,})/, "").trim();
  // Strip trailing stray digits/symbols from icon edges
  line = line.replace(/\s+[0-9]+$/, "").trim();
  if (line.length < 3 || line.length > 70) return "";
  if (/@|\d{5,}/.test(line)) return "";
  if (SECTION_HEADINGS_RE.test(line)) return "";
  const words = line.split(/\s+/).filter(Boolean);
  if (words.length < 1 || words.length > 6) return "";
  // Must look primarily alphabetic
  const alphaCount = (line.match(/[A-Za-z]/g) || []).length;
  if (alphaCount < 3 || alphaCount / line.replace(/\s+/g, "").length < 0.75) return "";
  return line;
}

function deriveNameFromFileName(fileName?: string): string {
  if (!fileName) return "";
  const base = fileName
    .replace(/\.pdf$/i, "")
    .replace(/\(\d+\)/g, "")
    .replace(/\b(?:resume|cv|curriculum|vitae|profile|pocketshift|final|updated|new|v\d+)\b/gi, " ")
    .replace(/[_\-]+/g, " ")
    .replace(/\d+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (base.length < 3 || base.length > 60) return "";
  return base;
}

function extractPhoneFromText(text: string): string {
  const candidates = text.match(/(?:\+?91[\s-]?)?[6-9]\d{9}\b/g) || [];
  for (const c of candidates) {
    const digits = c.replace(/\D/g, "");
    const ten = digits.length >= 10 ? digits.slice(-10) : digits;
    if (/^[6-9]\d{9}$/.test(ten)) return ten;
  }
  return "";
}

function extractEmailFromText(text: string): string {
  const m = text.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/);
  return m ? m[0].trim().toLowerCase() : "";
}

function extractUpiFromText(text: string, email: string): string {
  const matches = text.match(/[A-Za-z0-9._-]{2,64}@[A-Za-z]{2,32}\b/g) || [];
  for (const cand of matches) {
    const lower = cand.toLowerCase();
    if (lower === email) continue;
    if (/\.(?:com|in|org|net|edu|co|io|gov|ac)$/i.test(lower)) continue;
    if (UPI_HANDLES_RE.test(lower)) return lower;
  }
  return "";
}

function extractLocationFromLines(lines: string[], email: string, phone: string): string {
  // 1) Look on the contact bar line containing email or phone (standard digvirtual.com layout:
  //    "8590160800   muhsiii@gmail.com   Malappuram")
  for (const line of lines.slice(0, 12)) {
    const hasEmail = email && line.toLowerCase().includes(email);
    const hasPhone = phone && line.replace(/\D/g, "").includes(phone);
    if (hasEmail || hasPhone) {
      let after = line;
      if (hasEmail) {
        const idx = line.toLowerCase().indexOf(email);
        after = line.slice(idx + email.length);
      } else if (hasPhone) {
        const m = line.match(/[6-9]\d{9}/);
        if (m && typeof m.index === "number") {
          after = line.slice(m.index + m[0].length);
        }
      }
      // Strip icon glyphs like ©, ®, •, 📍, &, |, single stray OCR icon char
      const cleaned = after
        .replace(/^[\s|│•·©®°§&@,\-–—/\\()\[\]{}<>0-9]+/, "")
        .replace(/^(?:[a-zA-Z0-9])\s+(?=[A-Z][a-z]{2,})/, "")
        .replace(/[|│•·©®°§]+.*$/, "")
        .trim();
      if (cleaned.length >= 2 && cleaned.length <= 60 && /[A-Za-z]{2,}/.test(cleaned)) {
        return cleaned;
      }
    }
  }

  // 2) Explicit "Location:" / "City:" / "Address:" label fallback
  for (const line of lines) {
    const m = line.match(/^(?:location|city|town|district|address)\s*[:\-]\s*(.+)$/i);
    if (m && m[1].trim().length >= 2) {
      return m[1].trim().slice(0, 80);
    }
  }
  return "";
}

function extractSectionLines(lines: string[], headingPattern: RegExp): string[] {
  const collected: string[] = [];
  let inSection = false;
  for (const raw of lines) {
    const clean = raw.replace(/^[|│lI•·\-–—]+\s*/, "").trim();
    if (!clean) continue;
    if (!inSection) {
      if (headingPattern.test(clean)) {
        inSection = true;
        // Check if content follows on the same line after a colon
        const sameLine = clean.replace(headingPattern, "").replace(/^[:\-\s]+/, "").trim();
        if (sameLine) collected.push(sameLine);
      }
      continue;
    }
    if (SECTION_HEADINGS_RE.test(clean)) {
      break;
    }
    collected.push(clean);
  }
  return collected;
}

function extractInstitutionFromText(lines: string[], aboutLines: string[], eduLines: string[]): string {
  const extractNamedInstitution = (blockText: string): string => {
    // Pattern A: "in/at/from Royal College of Engineering and Technology"
    const prepRe =
      /\b(?:in|at|from|studying\s+at|student\s+(?:at|in|of))\s+([A-Za-z][A-Za-z0-9&.,'\-\s]{2,100}?(?:College|University|Institute|Institution|Polytechnic|Academy|School|Vidyalaya|Campus)(?:\s+of\s+[A-Za-z0-9&.,'\-\s]{2,65}?)?)(?=\s+(?:and\s+(?:know|am|i|have|learning|trying|working|passionate|seeking|looking|currently|doing|interested)|with\b|where\b|who\b|pursuing\b|studying\b|currently\b)|[.,;\n]|$)/i;
    const m1 = blockText.match(prepRe);
    if (m1 && m1[1]) {
      return titleCaseInstitution(m1[1]);
    }

    // Pattern B: standalone institution line in Education or anywhere
    const directRe =
      /\b([A-Za-z][A-Za-z0-9&.,'\-\s]{2,100}?(?:College|University|Institute|Institution|Polytechnic|Academy|School|Vidyalaya|Campus)(?:\s+of\s+[A-Za-z0-9&.,'\-\s]{2,65}?)?)(?=\s+(?:and\s+(?:know|am|i|have|learning|trying|working)|with\b|where\b|pursuing\b)|[.,;\n]|$)/i;
    const m2 = blockText.match(directRe);
    if (m2 && m2[1]) {
      // Strip leading filler words like "Engineering student in "
      const trimmed = m2[1]
        .replace(/^(?:i\s+am\s+a?\s+|a\s+|an\s+|the\s+|.*?student\s+(?:in|at|of)\s+)/i, "")
        .trim();
      if (trimmed.length >= 4 && INSTITUTION_KEYWORDS_RE.test(trimmed)) {
        return titleCaseInstitution(trimmed);
      }
    }
    return "";
  };

  // 1) Prefer explicit institution name in Education section
  const eduJoined = eduLines.join(" ");
  if (eduJoined && INSTITUTION_KEYWORDS_RE.test(eduJoined)) {
    const found = extractNamedInstitution(eduJoined);
    if (found) return found;
  }

  // 2) Check About Me section (handles digvirtual.com resumes where Education says "Engineering student"
  //    while About Me names the actual college, e.g., "royal College of engineering and technology")
  const aboutJoined = aboutLines.join(" ");
  if (aboutJoined) {
    const found = extractNamedInstitution(aboutJoined);
    if (found) return found;
  }

  // 3) Scan entire document for any institution keyword
  const fullJoined = lines.join("\n");
  const foundAnywhere = extractNamedInstitution(fullJoined);
  if (foundAnywhere) return foundAnywhere;

  // 4) Fallback to first non-empty Education line (e.g., "Engineering student")
  if (eduLines.length > 0 && eduLines[0].length >= 2) {
    return eduLines[0].slice(0, 120);
  }
  return "";
}

function extractSkillsFromSections(skillsLines: string[], projectLines: string[]): string {
  const seen = new Set<string>();
  const ordered: string[] = [];

  const addToken = (rawTok: string) => {
    const norm = normalizeSkillToken(rawTok);
    if (!norm) return;
    const key = norm.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      ordered.push(norm);
    }
  };

  // Parse Skills section tokens (handles comma-separated OR space-separated green pill chips)
  for (const line of skillsLines) {
    // Handle common OCR distortion of single-letter "C" pill chip between C++ and another skill: "(of", "(c", "C)"
    const fixedLine = line
      .replace(/\bC\+\+\s+\(?(?:of|o|0|c|¢)\)?\s+(?=[A-Z])/gi, "C++ C ")
      .replace(/[•·|│]/g, ",");
    const rawTokens = fixedLine.includes(",")
      ? fixedLine.split(/[,;/]+/)
      : fixedLine.split(/\s+/);
    for (const tok of rawTokens) {
      addToken(tok);
    }
  }

  // Also grab explicit short tech-tag lines under Projects (e.g., "Html, css, docker")
  // Avoid template placeholder lines like "[insert your tools, e.g., ...]"
  for (const line of projectLines) {
    if (/insert your tools|problem\s*&\s*solution|core features|workflow/i.test(line)) continue;
    if (line.includes(",") && line.length <= 80 && !line.includes(":")) {
      for (const tok of line.split(/[,;/]+/)) {
        const clean = tok.trim();
        if (clean.split(/\s+/).length <= 2) {
          addToken(clean);
        }
      }
    }
  }

  return ordered.slice(0, 14).join(", ");
}

/**
 * Deterministic, 100% free (zero AI API cost) parser for standard student PDF resumes
 * (especially https://digvirtual.com/upsert-resume.html format and general student resumes).
 */
export function parseStudentResumeText(rawText: string, fileName?: string): ExtractedStudentResume {
  const normalizedText = String(rawText || "")
    .replace(/\r\n/g, "\n")
    .replace(/\r/g, "\n");
  const lines = normalizedText
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);

  const phone = extractPhoneFromText(normalizedText);
  const email = extractEmailFromText(normalizedText);
  const bank_upi_id = extractUpiFromText(normalizedText, email);
  const location = extractLocationFromLines(lines, email, phone);

  // Extract Full Name from the header lines appearing before the contact bar / About Me
  let name = "";
  for (const line of lines.slice(0, 6)) {
    if (phone && line.replace(/\D/g, "").includes(phone)) break;
    if (email && line.toLowerCase().includes(email)) break;
    if (SECTION_HEADINGS_RE.test(line)) break;
    const candidate = cleanNameCandidate(line);
    if (candidate) {
      name = candidate;
      break;
    }
  }
  if (!name) {
    name = deriveNameFromFileName(fileName);
  }

  const aboutLines = extractSectionLines(lines, /^(?:about\s*me|summary|profile|objective)\b/i);
  const eduLines = extractSectionLines(lines, /^(?:education|academics?|qualifications?)\b/i);
  const skillsLines = extractSectionLines(lines, /^(?:skills?|skins|skils|technical\s*skills|key\s*skills)\b/i);
  const projectLines = extractSectionLines(lines, /^(?:projects?)\b/i);

  const institution_type = extractInstitutionFromText(lines, aboutLines, eduLines);
  const skills = extractSkillsFromSections(skillsLines, projectLines);

  const missing_required_fields: string[] = [];
  if (name.length < 2) missing_required_fields.push("name");
  if (!phone) missing_required_fields.push("phone");
  if (institution_type.length < 2) missing_required_fields.push("institution_type");
  if (location.length < 2) missing_required_fields.push("location");
  if (skills.length < 2) missing_required_fields.push("skills");

  const detected_summary = name
    ? `Automatically read profile details for ${name} from your PDF resume.`
    : "Automatically scanned your PDF resume and filled the available registration fields.";

  return {
    name: name.slice(0, 100),
    phone,
    email: email.slice(0, 120),
    institution_type: institution_type.slice(0, 160),
    location: location.slice(0, 120),
    skills: skills.slice(0, 240),
    bank_upi_id: bank_upi_id.slice(0, 80),
    detected_summary,
    missing_required_fields,
  };
}

/**
 * Deterministic, 100% free (zero AI API cost) parser for OCR text extracted from a merchant job poster.
 */
export function parseVacancyPosterText(
  rawText: string,
  options?: { preferredMode?: "offline" | "online"; defaultLocation?: string; todayIso?: string }
): ExtractedPosterVacancy {
  const todayIso = options?.todayIso || new Date().toISOString().split("T")[0];
  const text = String(rawText || "").replace(/\r\n/g, "\n").trim();
  const lines = text
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l.length >= 2);

  const isOnline = /\b(?:work\s*from\s*home|wfh|remote|online\s*(?:job|work|task|shift|intern))\b/i.test(text);
  const job_mode: "offline" | "online" = isOnline
    ? "online"
    : options?.preferredMode === "online"
      ? "online"
      : "offline";

  // Pay amount (₹500, Rs. 600, INR 750, 500/day, etc.)
  let pay_amount: number | null = null;
  const payMatch =
    text.match(/(?:₹|rs\.?|inr)\s*([1-9]\d{1,5}(?:,\d{3})*)/i) ||
    text.match(/\b([1-9]\d{2,4})\s*(?:\/-|\s*per\s*(?:day|shift|hour|hr|month|week)|\/(?:day|hr|shift|month))/i);
  if (payMatch && payMatch[1]) {
    const num = Number(payMatch[1].replace(/,/g, ""));
    if (Number.isFinite(num) && num >= 50 && num <= 200000) {
      pay_amount = Math.round(num);
    }
  }

  // Timing (e.g., 10 AM - 6 PM, 10:00 AM to 5:30 PM)
  const timeMatch = text.match(
    /\b(\d{1,2}(?::\d{2})?\s*(?:am|pm)\s*(?:-|to|–|—)\s*\d{1,2}(?::\d{2})?\s*(?:am|pm))\b/i
  );
  const shift_time = timeMatch
    ? timeMatch[1].replace(/\s+/g, " ").trim()
    : job_mode === "online"
      ? "Flexible 48-Hour Delivery"
      : "10:00 AM - 5:00 PM";

  // Location
  let location = "";
  const locMatch = text.match(/(?:location|venue|place|address|at)\s*[:\-]\s*([^\n]{2,80})/i);
  if (locMatch && locMatch[1]) {
    location = locMatch[1].trim().slice(0, 120);
  }
  if (!location) {
    location =
      job_mode === "online"
        ? "Remote / Online"
        : String(options?.defaultLocation || "").trim().slice(0, 120);
  }

  // Urgency
  const is_urgent_sos = /\b(?:urgent|immediate|walk[\s-]?in\s*today|needed\s*today|hiring\s*now|asap)\b/i.test(text);

  // Title: pick the best short role line (not generic "WE ARE HIRING" if a role follows)
  const roleLine =
    lines.find((l) =>
      /\b(?:staff|helper|cashier|billing|barista|delivery|designer|editor|developer|sales|assistant|intern|tutor|promoter|packer|waiter|receptionist|operator|clerk|exec|executive|crew|part[\s-]?time)\b/i.test(
        l
      )
    ) ||
    lines.find((l) => !/^(?:we\s+are\s+hiring|hiring!?|wanted!?|urgent!?)$/i.test(l) && l.length <= 75) ||
    lines[0] ||
    "Part-Time Student Shift";

  const title = roleLine.replace(/[|•*_]+/g, " ").replace(/\s+/g, " ").trim().slice(0, 120);
  const description = lines.join(" · ").replace(/\s+/g, " ").trim().slice(0, 900);

  return {
    job_mode,
    title,
    description: description || `Part-time ${title} vacancy extracted automatically from uploaded poster.`,
    location,
    pay_amount,
    shift_date: todayIso,
    shift_time,
    is_urgent_sos,
    detected_summary: `Automatically read "${title}" from your uploaded poster.`,
  };
}
