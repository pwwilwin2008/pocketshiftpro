import Anthropic from "@anthropic-ai/sdk";
import { GoogleGenAI, ThinkingLevel, Type } from "@google/genai";
import { resolveGeminiApiKey } from "./ai.ts";

export interface AnthropicChatMessage {
  role: "user" | "assistant";
  content: string;
}

export interface ExtractedPosterVacancy {
  job_mode: "offline" | "online";
  title: string;
  description: string;
  location: string;
  pay_amount: number | null;
  shift_date: string;
  shift_time: string;
  is_urgent_sos: boolean;
  detected_summary: string;
}

export interface ExtractedStudentResume {
  name: string;
  phone: string;
  email: string;
  institution_type: string;
  location: string;
  skills: string;
  bank_upi_id: string;
  detected_summary: string;
  missing_required_fields: string[];
}

export const POCKETSHIFT_ANTHROPIC_DEFAULT_MODEL = "claude-sonnet-5-5";
export const POCKETSHIFT_ANTHROPIC_SYSTEM_PROMPT =
  "You are PocketShift AI, a friendly, helpful assistant. Keep answers clear and concise.";

const MAX_POSTER_SCAN_BYTES = 4 * 1024 * 1024;
const MAX_STORED_POSTER_BYTES = 950 * 1024;
const MAX_RESUME_SCAN_BYTES = 5 * 1024 * 1024;

export function resolveAnthropicApiKey(env: Record<string, string | undefined> = process.env): string {
  const candidates = [env.ANTHROPIC_API_KEY, env.anthropic_api_key];
  for (const raw of candidates) {
    const clean = String(raw || "").trim();
    if (clean && clean !== "your-key-here" && clean !== "your_anthropic_api_key_here") {
      return clean;
    }
  }
  return "";
}

export function sanitizeAnthropicChatMessages(raw: unknown): AnthropicChatMessage[] {
  if (!Array.isArray(raw)) return [];
  const cleaned: AnthropicChatMessage[] = [];
  for (const item of raw.slice(-30)) {
    if (!item || typeof item !== "object") continue;
    const rec = item as { role?: unknown; content?: unknown };
    const role = rec.role === "assistant" ? "assistant" : rec.role === "user" ? "user" : null;
    if (!role) continue;
    const content = typeof rec.content === "string" ? rec.content.trim().slice(0, 8000) : "";
    if (!content) continue;
    cleaned.push({ role, content });
  }
  return cleaned;
}

export function validateAndParsePosterDataUrl(
  dataUrl: unknown,
  options?: { maxBytes?: number }
): {
  valid: boolean;
  mimeType?: "image/jpeg" | "image/png" | "image/webp";
  base64Data?: string;
  normalizedDataUrl?: string;
  error?: string;
} {
  if (typeof dataUrl !== "string" || !dataUrl.trim()) {
    return { valid: false, error: "Please upload a poster image (JPEG, PNG, or WebP)." };
  }
  const match = dataUrl
    .trim()
    .match(/^data:(image\/(?:jpeg|jpg|png|webp));base64,([A-Za-z0-9+/=\s]+)$/i);
  if (!match) {
    return { valid: false, error: "Only JPEG, PNG, or WebP poster images are supported." };
  }
  const rawMime = match[1].toLowerCase();
  const mimeType: "image/jpeg" | "image/png" | "image/webp" =
    rawMime === "image/jpg" ? "image/jpeg" : (rawMime as "image/jpeg" | "image/png" | "image/webp");
  const base64Data = match[2].replace(/\s+/g, "");
  let buf: Buffer;
  try {
    buf = Buffer.from(base64Data, "base64");
  } catch {
    return { valid: false, error: "Invalid base64 image data." };
  }
  const maxBytes = options?.maxBytes ?? MAX_POSTER_SCAN_BYTES;
  if (buf.length < 16) {
    return { valid: false, error: "Uploaded image appears empty or corrupted." };
  }
  if (buf.length > maxBytes) {
    return {
      valid: false,
      error: `Poster image is too large (max ${Math.round(maxBytes / (1024 * 1024) * 10) / 10} MB).`,
    };
  }
  const isJpeg = buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
  const isPng =
    buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47;
  const isWebp =
    buf.length >= 12 &&
    buf.subarray(0, 4).toString("ascii") === "RIFF" &&
    buf.subarray(8, 12).toString("ascii") === "WEBP";

  if (!isJpeg && !isPng && !isWebp) {
    return { valid: false, error: "Uploaded file is not a valid JPEG, PNG, or WebP image." };
  }
  const detectedMime: "image/jpeg" | "image/png" | "image/webp" = isPng
    ? "image/png"
    : isWebp
      ? "image/webp"
      : "image/jpeg";
  return {
    valid: true,
    mimeType: detectedMime,
    base64Data,
    normalizedDataUrl: `data:${detectedMime};base64,${base64Data}`,
  };
}

export function sanitizeStoredPosterImage(dataUrl: unknown): string | null {
  if (!dataUrl || typeof dataUrl !== "string" || !dataUrl.trim()) return null;
  const parsed = validateAndParsePosterDataUrl(dataUrl, { maxBytes: MAX_STORED_POSTER_BYTES });
  return parsed.valid && parsed.normalizedDataUrl ? parsed.normalizedDataUrl : null;
}

function parsePayAmount(val: unknown): number | null {
  if (typeof val === "number" && Number.isFinite(val) && val > 0) {
    return Math.round(val);
  }
  if (typeof val === "string") {
    const cleaned = val.replace(/,/g, "");
    const m = cleaned.match(/\d+(?:\.\d+)?/);
    if (m) {
      const n = Number(m[0]);
      if (Number.isFinite(n) && n > 0) return Math.round(n);
    }
  }
  return null;
}

export function normalizeExtractedPosterVacancy(
  raw: Record<string, unknown>,
  options?: {
    preferredMode?: "offline" | "online";
    defaultLocation?: string;
    todayIso?: string;
  }
): ExtractedPosterVacancy {
  const todayIso = options?.todayIso || new Date().toISOString().split("T")[0];
  const rawMode = String(raw.job_mode || options?.preferredMode || "offline")
    .trim()
    .toLowerCase();
  const job_mode: "offline" | "online" = rawMode === "online" ? "online" : "offline";

  const title = String(raw.title || "").trim().slice(0, 140);
  const description = String(raw.description || "").trim().slice(0, 1500);
  const rawLoc = String(raw.location || "").trim().slice(0, 140);
  const location =
    rawLoc ||
    (job_mode === "online"
      ? "Remote / Online"
      : String(options?.defaultLocation || "").trim().slice(0, 140));

  const pay_amount = parsePayAmount(raw.pay_amount);

  const rawDate = String(raw.shift_date || "").trim();
  const isIsoDate = /^\d{4}-\d{2}-\d{2}$/.test(rawDate);
  const shift_date = isIsoDate && rawDate >= todayIso ? rawDate : todayIso;

  const rawTime = String(raw.shift_time || "").trim().slice(0, 120);
  const shift_time =
    rawTime || (job_mode === "online" ? "Flexible 48-Hour Delivery" : "10:00 AM - 5:00 PM");

  const is_urgent_sos = Boolean(raw.is_urgent_sos);
  const detected_summary =
    String(raw.detected_summary || "").trim().slice(0, 260) ||
    (title
      ? `Detected ${job_mode} vacancy "${title}" from your poster.`
      : "Poster scanned and fields filled.");

  return {
    job_mode,
    title,
    description,
    location,
    pay_amount,
    shift_date,
    shift_time,
    is_urgent_sos,
    detected_summary,
  };
}

function stripJsonCodeFences(raw: string): string {
  return String(raw || "")
    .trim()
    .replace(/^```(?:json)?\s*/i, "")
    .replace(/\s*```$/i, "")
    .trim();
}

export async function extractVacancyFromPoster(params: {
  imageDataUrl: string;
  preferredMode?: "offline" | "online";
  defaultLocation?: string;
  language?: string;
}): Promise<{ provider: "anthropic" | "gemini"; vacancy: ExtractedPosterVacancy }> {
  const parsed = validateAndParsePosterDataUrl(params.imageDataUrl);
  if (!parsed.valid || !parsed.mimeType || !parsed.base64Data) {
    const err = new Error(parsed.error || "Invalid poster image.") as Error & { statusCode?: number };
    err.statusCode = 400;
    throw err;
  }

  const todayIso = new Date().toISOString().split("T")[0];
  const promptText =
    `You are an expert OCR & hiring assistant for PocketShift (an Indian student part-time shift platform).\n` +
    `Read ALL text, numbers, shop name, role, salary/wage, shift timings, location/address, dates, and urgency in this uploaded job poster / flyer / photo.\n` +
    `Today's date is ${todayIso}. Preferred form mode: ${params.preferredMode || "offline"}. Merchant default location: ${params.defaultLocation || "not set"}.\n` +
    `Return ONLY a valid JSON object (no markdown fences) with these exact keys:\n` +
    `{\n` +
    `  "job_mode": "offline" or "online" (use "online" ONLY if the poster clearly says Work From Home / Remote / Online),\n` +
    `  "title": "concise job role title (e.g., Cafe Helper & Billing Staff)",\n` +
    `  "description": "clear 2-3 sentence summary of duties, requirements, perks, or pay unit (per day/hour/month) mentioned on the poster",\n` +
    `  "location": "shop area / town / city from the poster (or Remote / Online if online)",\n` +
    `  "pay_amount": number in INR (numeric only, e.g. 600, or null if no pay figure appears on the poster),\n` +
    `  "shift_date": "YYYY-MM-DD on or after ${todayIso} if a specific date is shown, else ${todayIso}",\n` +
    `  "shift_time": "shift hours or delivery timeline from the poster (e.g., 10:00 AM - 6:00 PM)",\n` +
    `  "is_urgent_sos": true if the poster says Urgent / Immediate Hiring / Walk-in Today / Needed Today, else false,\n` +
    `  "detected_summary": "1 short friendly sentence confirming what was read from the poster"\n` +
    `}`;

  const anthropicKey = resolveAnthropicApiKey();
  const geminiKey = resolveGeminiApiKey();

  if (!anthropicKey && !geminiKey) {
    const err = new Error(
      "AI poster scan needs ANTHROPIC_API_KEY or GEMINI_API_KEY in Settings > Secrets (or your hosting environment variables). Your poster image is still attached if you want to fill the fields manually."
    ) as Error & { statusCode?: number };
    err.statusCode = 503;
    throw err;
  }

  let lastError: unknown = null;

  // 1) Try Anthropic Claude Vision first when configured
  if (anthropicKey) {
    try {
      const model =
        String(process.env.ANTHROPIC_MODEL || "").trim() || POCKETSHIFT_ANTHROPIC_DEFAULT_MODEL;
      const client = new Anthropic({ apiKey: anthropicKey });
      const resp = await client.messages.create({
        model,
        max_tokens: 900,
        messages: [
          {
            role: "user",
            content: [
              {
                type: "image",
                source: {
                  type: "base64",
                  media_type: parsed.mimeType,
                  data: parsed.base64Data,
                },
              },
              { type: "text", text: promptText },
            ],
          },
        ],
      });
      const rawText = resp.content
        .filter((b): b is Anthropic.TextBlock => b.type === "text")
        .map((b) => b.text)
        .join("");
      const parsedJson = JSON.parse(stripJsonCodeFences(rawText)) as Record<string, unknown>;
      return {
        provider: "anthropic",
        vacancy: normalizeExtractedPosterVacancy(parsedJson, {
          preferredMode: params.preferredMode,
          defaultLocation: params.defaultLocation,
          todayIso,
        }),
      };
    } catch (err) {
      lastError = err;
    }
  }

  // 2) Fallback to Gemini 4 Hydrogen Vision when configured
  if (geminiKey) {
    try {
      const ai = new GoogleGenAI({
        apiKey: geminiKey,
        httpOptions: { headers: { "User-Agent": "aistudio-build" } },
      });
      const response = await ai.models.generateContent({
        model: "gemini-4-hydrogen",
        contents: {
          parts: [
            {
              inlineData: {
                mimeType: parsed.mimeType,
                data: parsed.base64Data,
              },
            },
            { text: promptText },
          ],
        },
        config: {
          thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
          responseMimeType: "application/json",
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              job_mode: { type: Type.STRING },
              title: { type: Type.STRING },
              description: { type: Type.STRING },
              location: { type: Type.STRING },
              pay_amount: { type: Type.NUMBER, nullable: true },
              shift_date: { type: Type.STRING },
              shift_time: { type: Type.STRING },
              is_urgent_sos: { type: Type.BOOLEAN },
              detected_summary: { type: Type.STRING },
            },
            required: ["job_mode", "title", "description", "location", "shift_time", "is_urgent_sos"],
          },
        },
      });
      const parsedJson = JSON.parse(stripJsonCodeFences(response.text ?? "{}")) as Record<string, unknown>;
      return {
        provider: "gemini",
        vacancy: normalizeExtractedPosterVacancy(parsedJson, {
          preferredMode: params.preferredMode,
          defaultLocation: params.defaultLocation,
          todayIso,
        }),
      };
    } catch (err) {
      lastError = err;
    }
  }

  const msg =
    lastError instanceof Error ? lastError.message : "Could not read poster details with AI.";
  const failErr = new Error(msg) as Error & { statusCode?: number };
  failErr.statusCode = 502;
  throw failErr;
}

export async function runPocketShiftAnthropicChat(messagesInput: unknown): Promise<{ text: string }> {
  const apiKey = resolveAnthropicApiKey();
  if (!apiKey) {
    const err = new Error(
      "ANTHROPIC_API_KEY is not configured. Add ANTHROPIC_API_KEY in your environment variables to use PocketShift AI."
    ) as Error & { statusCode?: number };
    err.statusCode = 503;
    throw err;
  }

  const messages = sanitizeAnthropicChatMessages(messagesInput);
  if (messages.length === 0) {
    const err = new Error("Please enter a message.") as Error & { statusCode?: number };
    err.statusCode = 400;
    throw err;
  }

  const model =
    String(process.env.ANTHROPIC_MODEL || "").trim() || POCKETSHIFT_ANTHROPIC_DEFAULT_MODEL;
  const client = new Anthropic({ apiKey });
  const r = await client.messages.create({
    model,
    max_tokens: 1000,
    system: POCKETSHIFT_ANTHROPIC_SYSTEM_PROMPT,
    messages,
  });

  const text = r.content
    .filter((b): b is Anthropic.TextBlock => b.type === "text")
    .map((b) => b.text)
    .join("");
  return { text };
}

export function validateAndParseResumeUpload(
  dataUrl: unknown,
  fileName?: string
): {
  valid: boolean;
  kind?: "pdf";
  mimeType?: "application/pdf";
  base64Data?: string;
  error?: string;
} {
  if (typeof dataUrl !== "string" || !dataUrl.trim()) {
    return { valid: false, error: "Please upload your resume in PDF format (.pdf)." };
  }
  const match = dataUrl.trim().match(/^data:([^;]+);base64,([A-Za-z0-9+/=\s]+)$/i);
  if (!match) {
    return { valid: false, error: "Only PDF resumes (.pdf) are accepted." };
  }
  const declaredMime = match[1].toLowerCase().trim();
  const lowerName = String(fileName || "").toLowerCase();
  if (
    declaredMime !== "application/pdf" &&
    !(declaredMime === "application/octet-stream" && lowerName.endsWith(".pdf"))
  ) {
    return { valid: false, error: "Only PDF resumes (.pdf) are accepted." };
  }
  const base64Data = match[2].replace(/\s+/g, "");
  let buf: Buffer;
  try {
    buf = Buffer.from(base64Data, "base64");
  } catch {
    return { valid: false, error: "Invalid base64 PDF resume file." };
  }
  if (buf.length < 16) {
    return { valid: false, error: "Uploaded PDF resume appears empty." };
  }
  if (buf.length > MAX_RESUME_SCAN_BYTES) {
    return { valid: false, error: "Resume PDF is too large (max 5 MB)." };
  }

  const isPdf = buf.subarray(0, 4).toString("ascii") === "%PDF";
  if (!isPdf) {
    return { valid: false, error: "Only valid PDF resumes (.pdf) are accepted." };
  }

  return { valid: true, kind: "pdf", mimeType: "application/pdf", base64Data };
}

function normalizeIndianPhone(raw: unknown): string {
  const digits = String(raw || "").replace(/\D/g, "");
  if (digits.length === 10 && /^[6-9]\d{9}$/.test(digits)) {
    return digits;
  }
  if (digits.length === 12 && digits.startsWith("91") && /^[6-9]\d{9}$/.test(digits.slice(2))) {
    return digits.slice(2);
  }
  if (digits.length === 11 && digits.startsWith("0") && /^[6-9]\d{9}$/.test(digits.slice(1))) {
    return digits.slice(1);
  }
  if (digits.length >= 10) {
    const tail = digits.slice(-10);
    if (/^[6-9]\d{9}$/.test(tail)) return tail;
  }
  return "";
}

export function normalizeExtractedStudentResume(raw: Record<string, unknown>): ExtractedStudentResume {
  const name = String(raw.name || "").trim().replace(/\s+/g, " ").slice(0, 100);
  const phone = normalizeIndianPhone(raw.phone);
  const rawEmail = String(raw.email || "").trim().toLowerCase().slice(0, 120);
  const email = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(rawEmail) ? rawEmail : "";
  const institution_type = String(raw.institution_type || raw.college || raw.institution || "")
    .trim()
    .replace(/\s+/g, " ")
    .slice(0, 160);
  const location = String(raw.location || raw.city || "").trim().replace(/\s+/g, " ").slice(0, 120);

  let skills = "";
  if (Array.isArray(raw.skills)) {
    skills = raw.skills
      .map((s) => String(s || "").trim())
      .filter(Boolean)
      .slice(0, 12)
      .join(", ");
  } else {
    skills = String(raw.skills || "").trim().replace(/\s+/g, " ");
  }
  skills = skills.slice(0, 240);

  const rawUpi = String(raw.bank_upi_id || raw.upi_id || "").trim().toLowerCase();
  const bank_upi_id =
    rawUpi.includes("@") && rawUpi.length >= 5 && !/\s/.test(rawUpi) ? rawUpi.slice(0, 80) : "";

  const missing_required_fields: string[] = [];
  if (name.length < 2) missing_required_fields.push("name");
  if (!phone) missing_required_fields.push("phone");
  if (institution_type.length < 2) missing_required_fields.push("institution_type");
  if (location.length < 2) missing_required_fields.push("location");
  if (skills.length < 2) missing_required_fields.push("skills");

  const detected_summary =
    String(raw.detected_summary || "").trim().slice(0, 260) ||
    (name
      ? `AI extracted profile details for ${name} from your PDF resume.`
      : "AI scanned your PDF resume and populated the available registration fields.");

  return {
    name,
    phone,
    email,
    institution_type,
    location,
    skills,
    bank_upi_id,
    detected_summary,
    missing_required_fields,
  };
}

export async function extractStudentRegistrationFromResume(params: {
  fileDataUrl: string;
  fileName?: string;
  language?: string;
}): Promise<{ provider: "anthropic" | "gemini"; profile: ExtractedStudentResume }> {
  const parsed = validateAndParseResumeUpload(params.fileDataUrl, params.fileName);
  if (!parsed.valid || !parsed.base64Data) {
    const err = new Error(parsed.error || "Only PDF resumes (.pdf) are accepted.") as Error & {
      statusCode?: number;
    };
    err.statusCode = 400;
    throw err;
  }

  const promptText =
    `You are an AI onboarding assistant for PocketShift (an Indian student part-time shift platform).\n` +
    `Read this student's PDF resume (expecting the standard PocketShift student resume format: top header with Full Name, contact bar with Phone / Email / Location, About Me, Projects, Education, Skills chips, and Languages) and decide ALL required registration fields automatically.\n` +
    `Return ONLY a valid JSON object (no markdown fences) with these exact keys:\n` +
    `{\n` +
    `  "name": "student's full name from the header",\n` +
    `  "phone": "10-digit Indian mobile number from the contact bar (digits only, strip +91; empty string if not on resume)",\n` +
    `  "email": "student email address from the contact bar (empty string if not on resume)",\n` +
    `  "institution_type": "exact college, university, school, or institution name — check BOTH the About Me summary AND the Education section (capitalize properly, e.g. Royal College of Engineering and Technology)",\n` +
    `  "location": "town / city / district from the contact bar or address (e.g., Malappuram, Thrissur, Kochi)",\n` +
    `  "skills": "clean comma-separated list of skills from the Skills section and Projects (e.g., HTML, Java, Python, CSS, C++, C, JavaScript)",\n` +
    `  "bank_upi_id": "UPI ID only if explicitly written on the resume, else empty string",\n` +
    `  "detected_summary": "1 short friendly sentence confirming the profile details extracted from the PDF resume"\n` +
    `}\n` +
    `Rules: Never invent fake phone numbers or fake emails. If the institution name appears inside About Me while Education only lists a degree/role (e.g., 'Engineering student'), ALWAYS extract the actual college/institution name from About Me.`;

  const anthropicKey = resolveAnthropicApiKey();
  const geminiKey = resolveGeminiApiKey();

  if (!anthropicKey && !geminiKey) {
    const err = new Error(
      "AI resume scan needs ANTHROPIC_API_KEY or GEMINI_API_KEY in Settings > Secrets (or your hosting environment variables)."
    ) as Error & { statusCode?: number };
    err.statusCode = 503;
    throw err;
  }

  let lastError: unknown = null;

  if (anthropicKey) {
    try {
      const model =
        String(process.env.ANTHROPIC_MODEL || "").trim() || POCKETSHIFT_ANTHROPIC_DEFAULT_MODEL;
      const client = new Anthropic({ apiKey: anthropicKey });
      const contentBlocks: Array<Record<string, unknown>> = [
        {
          type: "document",
          source: {
            type: "base64",
            media_type: "application/pdf",
            data: parsed.base64Data,
          },
        },
        { type: "text", text: promptText },
      ];

      const resp = await client.messages.create({
        model,
        max_tokens: 900,
        messages: [
          {
            role: "user",
            content: contentBlocks as unknown as Anthropic.MessageParam["content"],
          },
        ],
      });
      const rawText = resp.content
        .filter((b): b is Anthropic.TextBlock => b.type === "text")
        .map((b) => b.text)
        .join("");
      const parsedJson = JSON.parse(stripJsonCodeFences(rawText)) as Record<string, unknown>;
      return {
        provider: "anthropic",
        profile: normalizeExtractedStudentResume(parsedJson),
      };
    } catch (err) {
      lastError = err;
    }
  }

  if (geminiKey) {
    try {
      const ai = new GoogleGenAI({
        apiKey: geminiKey,
        httpOptions: { headers: { "User-Agent": "aistudio-build" } },
      });
      const response = await ai.models.generateContent({
        model: "gemini-4-hydrogen",
        contents: {
          parts: [
            {
              inlineData: {
                mimeType: "application/pdf",
                data: parsed.base64Data,
              },
            },
            { text: promptText },
          ],
        },
        config: {
          thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
          responseMimeType: "application/json",
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              name: { type: Type.STRING },
              phone: { type: Type.STRING },
              email: { type: Type.STRING },
              institution_type: { type: Type.STRING },
              location: { type: Type.STRING },
              skills: { type: Type.STRING },
              bank_upi_id: { type: Type.STRING },
              detected_summary: { type: Type.STRING },
            },
            required: ["name", "phone", "institution_type", "location", "skills"],
          },
        },
      });
      const parsedJson = JSON.parse(stripJsonCodeFences(response.text ?? "{}")) as Record<string, unknown>;
      return {
        provider: "gemini",
        profile: normalizeExtractedStudentResume(parsedJson),
      };
    } catch (err) {
      lastError = err;
    }
  }

  const msg =
    lastError instanceof Error ? lastError.message : "Could not extract resume details with AI.";
  const failErr = new Error(msg) as Error & { statusCode?: number };
  failErr.statusCode = 502;
  throw failErr;
}

