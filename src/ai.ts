import { GoogleGenAI, ThinkingLevel, Type } from "@google/genai";
import {
  evaluateShopRatingAndComplaint,
  type ShopComplaintEvaluationInput,
  type ShopComplaintEvaluationResult,
} from "./domain.ts";

export const SUPPORTED_26_LANGUAGES: Record<string, string> = {
  en: "English",
  ml: "Malayalam (മലയാളം)",
  hi: "Hindi (हिन्दी)",
  ta: "Tamil (தமிழ்)",
  te: "Telugu (తెలుగు)",
  kn: "Kannada (ಕನ್ನಡ)",
  mr: "Marathi (मराठी)",
  bn: "Bengali (বাংলা)",
  gu: "Gujarati (ગુજરાતી)",
  pa: "Punjabi (ਪੰਜਾਬੀ)",
  or: "Odia (ଓଡ଼ିଆ)",
  as: "Assamese (অসমীয়া)",
  ur: "Urdu (اردو)",
  ar: "Arabic (العربية)",
  es: "Spanish (Español)",
  fr: "French (Français)",
  de: "German (Deutsch)",
  pt: "Portuguese (Português)",
  ru: "Russian (Русский)",
  ja: "Japanese (日本語)",
  ko: "Korean (한국어)",
  zh: "Chinese (中文)",
  it: "Italian (Italiano)",
  tr: "Turkish (Türkçe)",
  vi: "Vietnamese (Tiếng Việt)",
  th: "Thai (ไทย)",
};

const GOOGLE_TRANSLATE_CODE_MAP: Record<string, string> = {
  zh: "zh-CN",
};

const MODEL_FAST = "gemini-4-hydrogen";

export function resolveGeminiApiKey(
  env: Record<string, string | undefined> = process.env
): string {
  const candidates = [
    env.GEMINI_API_KEY,
    env.gemini_api_key,
    env.GOOGLE_API_KEY,
    env.google_api_key,
    env.API_KEY,
  ];
  for (const raw of candidates) {
    const clean = String(raw || "").trim();
    if (clean && clean !== "your_gemini_api_key_here") {
      return clean;
    }
  }
  return "";
}

export function formatGeminiError(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err || "");
  if (/API_KEY_INVALID|PERMISSION_DENIED|401|403|API key not valid/i.test(raw)) {
    return "Your Gemini API key was rejected. Please check or update GEMINI_API_KEY in Settings > Secrets (or your hosting environment variables).";
  }
  if (/RESOURCE_EXHAUSTED|429|quota/i.test(raw)) {
    return "Gemini API rate limit or quota reached. Please wait a moment and try again, or check your API key quota in Settings > Secrets.";
  }
  if (/NOT_FOUND|404/i.test(raw)) {
    return "The configured Gemini model could not be reached. Please try again in a moment.";
  }
  return raw || "PocketShift AI failed to generate a response. Please try again.";
}

function getGeminiClient(): GoogleGenAI | null {
  const apiKey = resolveGeminiApiKey();
  if (!apiKey) {
    return null;
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        "User-Agent": "aistudio-build",
      },
    },
  });
}

// Instant starter dictionary for high-frequency navigation items
const NATIVE_CACHE_PACKS: Record<string, Record<string, string>> = {
  ml: {
    Platform: "പ്ലാറ്റ്‌ഫോം",
    Pricing: "നിരക്കുകൾ",
    "Work Reports": "വർക്ക് റിപ്പോർട്ടുകൾ",
    "KYC & Safety": "KYC & സുരക്ഷ",
    "Student Portal": "സ്റ്റുഡന്റ് പോർട്ടൽ",
    "Merchant Console": "മർച്ചന്റ് കൺസോൾ",
    "Offline Vacancies": "ഓഫ്‌ലൈൻ വേക്കൻസികൾ",
    "Online Vacancies": "ഓൺലൈൻ വേക്കൻസികൾ",
    "Pocket UPI Wallet": "പോക്കറ്റ് UPI വാലറ്റ്",
    "Work Progress": "വർക്ക് പ്രോഗ്രസ്",
    "My Applications": "എന്റെ അപേക്ഷകൾ",
    "KYC Verification": "KYC പരിശോധന",
    Logout: "ലോഗൗട്ട്",
  },
  hi: {
    Platform: "प्लेटफ़ॉर्म",
    Pricing: "मूल्य निर्धारण",
    "Work Reports": "कार्य रिपोर्ट",
    "KYC & Safety": "KYC और सुरक्षा",
    "Student Portal": "छात्र पोर्टल",
    "Merchant Console": "व्यापारी कंसोल",
    "Offline Vacancies": "ऑफ़लाइन रिक्तियां",
    "Online Vacancies": "ऑनलाइन रिक्तियां",
    "Pocket UPI Wallet": "पॉकेट UPI वॉलेट",
    "Work Progress": "कार्य प्रगति",
    "My Applications": "मेरे आवेदन",
    "KYC Verification": "KYC सत्यापन",
    Logout: "लॉग आउट",
  },
  ta: {
    Platform: "தளம்",
    Pricing: "விலை விவரம்",
    "Work Reports": "பணி அறிக்கைகள்",
    "KYC & Safety": "KYC மற்றும் பாதுகாப்பு",
    "Student Portal": "மாணவர் தளம்",
    "Merchant Console": "வணிகர் தளம்",
    "Offline Vacancies": "ஆஃப்லைன் பணியிடங்கள்",
    "Online Vacancies": "ஆன்லைன் பணியிடங்கள்",
    "Work Progress": "பணி முன்னேற்றம்",
    "KYC Verification": "KYC சரிபார்ப்பு",
    Logout: "வெளியேறு",
  },
};

const serverTranslationCache = new Map<string, Map<string, string>>();

function getLangCache(lang: string): Map<string, string> {
  let map = serverTranslationCache.get(lang);
  if (!map) {
    map = new Map<string, string>();
    const pack = NATIVE_CACHE_PACKS[lang];
    if (pack) {
      for (const [k, v] of Object.entries(pack)) {
        map.set(k, v);
      }
    }
    serverTranslationCache.set(lang, map);
  }
  return map;
}

function decodeHtmlEntities(str: string): string {
  return str
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&apos;/g, "'");
}

function normalizeForLookup(str: string): string {
  return String(str || "").replace(/\s+/g, " ").trim();
}

async function fetchMyMemoryTranslation(queryText: string, tl: string): Promise<string | null> {
  try {
    const url = `https://api.mymemory.translated.net/get?q=${encodeURIComponent(
      queryText
    )}&langpair=en|${encodeURIComponent(tl)}`;
    const resp = await fetch(url, {
      headers: { "User-Agent": "PocketShift/26.0" },
      signal: AbortSignal.timeout(8000),
    });
    if (!resp.ok) return null;
    const data = (await resp.json()) as {
      responseStatus?: number | string;
      responseData?: { translatedText?: string };
    };
    const statusNum = Number(data.responseStatus || 200);
    const translated = decodeHtmlEntities(String(data.responseData?.translatedText || "")).trim();
    if (statusNum !== 200 || !translated || /MYMEMORY WARNING/i.test(translated)) {
      return null;
    }
    return translated;
  } catch {
    return null;
  }
}

async function fetchGoogleGtxTranslation(queryText: string, tl: string): Promise<string | null> {
  try {
    const url = `https://translate.googleapis.com/translate_a/single?client=gtx&sl=en&tl=${encodeURIComponent(
      tl
    )}&dt=t&q=${encodeURIComponent(queryText)}`;
    const resp = await fetch(url, {
      headers: { "User-Agent": "Mozilla/5.0" },
      signal: AbortSignal.timeout(7000),
    });
    if (!resp.ok) return null;
    const data = (await resp.json()) as unknown[];
    const segments = Array.isArray(data[0]) ? (data[0] as unknown[][]) : [];
    const full = segments
      .map((seg) => String(seg[0] || ""))
      .join("")
      .trim();
    return full || null;
  } catch {
    return null;
  }
}

async function translateChunkViaCloudEndpoint(
  batch: string[],
  targetLang: string
): Promise<Map<string, string>> {
  const tl = GOOGLE_TRANSLATE_CODE_MAP[targetLang] || targetLang;
  const output = new Map<string, string>();

  // Build character-bounded batches (<= 380 chars, <= 8 items) for fast MyMemory newline batching
  const groups: Array<Array<{ orig: string; clean: string }>> = [];
  let currentGroup: Array<{ orig: string; clean: string }> = [];
  let currentChars = 0;

  for (const orig of batch) {
    const clean = normalizeForLookup(orig);
    if (!clean) continue;
    if (clean.length > 360) {
      if (currentGroup.length > 0) {
        groups.push(currentGroup);
        currentGroup = [];
        currentChars = 0;
      }
      groups.push([{ orig, clean: clean.slice(0, 450) }]);
      continue;
    }
    if (currentGroup.length >= 8 || (currentGroup.length > 0 && currentChars + clean.length + 1 > 380)) {
      groups.push(currentGroup);
      currentGroup = [];
      currentChars = 0;
    }
    currentGroup.push({ orig, clean });
    currentChars += clean.length + 1;
  }
  if (currentGroup.length > 0) {
    groups.push(currentGroup);
  }

  // Run with bounded concurrency of 6 so pages translate rapidly without hitting rate limits
  const concurrency = 6;
  let nextIdx = 0;

  async function processGroup(group: Array<{ orig: string; clean: string }>): Promise<void> {
    if (group.length > 1) {
      const joined = group.map((g) => g.clean).join("\n");
      const batchTranslated =
        (await fetchGoogleGtxTranslation(joined, tl)) || (await fetchMyMemoryTranslation(joined, tl));
      if (batchTranslated) {
        const lines = batchTranslated
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter((l) => l.length > 0);
        if (lines.length === group.length) {
          for (let i = 0; i < group.length; i++) {
            output.set(group[i].orig, lines[i]);
          }
          return;
        }
      }
    }

    // Parallel individual item translation via Google GTX with MyMemory fallback
    await Promise.all(
      group.map(async (item) => {
        let translated = await fetchGoogleGtxTranslation(item.clean, tl);
        if (!translated || translated === item.clean) {
          translated = await fetchMyMemoryTranslation(item.clean, tl);
        }
        if (translated) {
          output.set(item.orig, translated);
        }
      })
    );
  }

  const workers = Array.from({ length: Math.min(concurrency, groups.length) }, async () => {
    while (nextIdx < groups.length) {
      const idx = nextIdx++;
      await processGroup(groups[idx]);
    }
  });
  await Promise.all(workers);

  return output;
}

export interface TranslationResult {
  target_lang: string;
  language_name: string;
  translations: Record<string, string>;
  ai_powered: boolean;
  engine: "gemini_ai" | "cloud_neural_translate" | "cache" | "identity";
  error?: string;
}

export async function translateBatchWithAi(
  texts: string[],
  targetLang: string
): Promise<TranslationResult> {
  const uniqueTexts = Array.from(
    new Set((texts || []).map((t) => normalizeForLookup(String(t || ""))).filter(Boolean))
  ).slice(0, 240);

  if (targetLang === "en" || !(targetLang in SUPPORTED_26_LANGUAGES) || uniqueTexts.length === 0) {
    const identity: Record<string, string> = {};
    for (const t of uniqueTexts) identity[t] = t;
    return {
      target_lang: targetLang,
      language_name: SUPPORTED_26_LANGUAGES[targetLang] || "English",
      translations: identity,
      ai_powered: true,
      engine: "identity",
    };
  }

  const langName = SUPPORTED_26_LANGUAGES[targetLang];
  const langCache = getLangCache(targetLang);
  const result: Record<string, string> = {};
  const missing: string[] = [];

  for (const t of uniqueTexts) {
    const hit = langCache.get(t);
    if (hit) {
      result[t] = hit;
    } else {
      missing.push(t);
    }
  }

  if (missing.length === 0) {
    return {
      target_lang: targetLang,
      language_name: langName,
      translations: result,
      ai_powered: true,
      engine: "cache",
    };
  }

  const ai = getGeminiClient();
  let usedGemini = false;

  if (ai) {
    const chunkSize = 45;
    let geminiFailed = false;
    for (let i = 0; i < missing.length; i += chunkSize) {
      const batch = missing.slice(i, i + chunkSize);
      const indexedInput = batch.map((text, idx) => ({ id: idx, text }));

      try {
        const response = await ai.models.generateContent({
          model: MODEL_FAST,
          contents: JSON.stringify(indexedInput),
          config: {
            thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
            systemInstruction:
              `You are a professional localization translator for PocketShift, a student shift hiring, work progress tracking, and UPI wallet platform. ` +
              `Translate every item's "text" into natural, idiomatic ${langName}. ` +
              `Keep brand & financial tokens intact: "PocketShift", "UPI", "QR", "KYC", "PAN", "Aadhaar", "OTP", "UTR", "₹100", "₹0". ` +
              `Preserve punctuation and conciseness suitable for UI buttons, headings, and labels.`,
            responseMimeType: "application/json",
            responseSchema: {
              type: Type.ARRAY,
              items: {
                type: Type.OBJECT,
                properties: {
                  id: { type: Type.INTEGER },
                  translated: { type: Type.STRING },
                },
                required: ["id", "translated"],
              },
            },
          },
        });

        const parsed = JSON.parse((response.text ?? "[]").trim()) as Array<{
          id: number;
          translated: string;
        }>;
        for (const item of parsed) {
          const orig = batch[item.id];
          if (orig && item.translated && item.translated.trim()) {
            const clean = item.translated.trim();
            result[orig] = clean;
            langCache.set(orig, clean);
          }
        }
        usedGemini = true;
      } catch {
        geminiFailed = true;
        break;
      }
    }

    if (!geminiFailed && usedGemini) {
      for (const orig of missing) {
        if (!result[orig]) result[orig] = orig;
      }
      return {
        target_lang: targetLang,
        language_name: langName,
        translations: result,
        ai_powered: true,
        engine: "gemini_ai",
      };
    }
  }

  // Real live cloud neural translation fallback so all 26 languages work out of the box immediately
  const stillMissing = missing.filter((t) => !result[t]);
  if (stillMissing.length > 0) {
    const cloudMap = await translateChunkViaCloudEndpoint(stillMissing, targetLang);
    for (const orig of stillMissing) {
      const translated = cloudMap.get(orig);
      if (translated && translated !== orig) {
        result[orig] = translated;
        langCache.set(orig, translated);
      } else {
        result[orig] = orig;
      }
    }
  }

  const translatedCount = missing.filter((t) => result[t] && result[t] !== t).length;
  return {
    target_lang: targetLang,
    language_name: langName,
    translations: result,
    ai_powered: translatedCount > 0,
    engine: usedGemini ? "gemini_ai" : "cloud_neural_translate",
  };
}

export async function draftVacancyWithAi(params: {
  jobMode: "offline" | "online";
  title: string;
  location?: string;
  payAmount?: number;
  language?: string;
}): Promise<{
  title: string;
  description: string;
  suggested_pay: number;
  suggested_timing: string;
  checklist: string[];
}> {
  const ai = getGeminiClient();
  if (!ai) {
    // Intelligent deterministic drafting fallback when GEMINI_API_KEY is not configured
    const cleanTitle = params.title.trim();
    const isOnline = params.jobMode === "online";
    return {
      title: cleanTitle,
      description: isOnline
        ? `Seeking a verified college student for remote ${cleanTitle}. Submit clear milestone progress reports and deliverables inside PocketShift for prompt UPI settlement.`
        : `Hiring a punctual, KYC-verified student for on-site ${cleanTitle} in ${params.location || "our store"}. Check in via 4-digit shift OTP and log work progress milestones for instant Pocket UPI payout.`,
      suggested_pay: params.payAmount && params.payAmount > 0 ? params.payAmount : isOnline ? 800 : 500,
      suggested_timing: isOnline ? "Flexible 48-Hour Delivery" : "10:00 AM - 5:00 PM",
      checklist: isOnline
        ? ["Submit initial draft milestone", "Share deliverable link", "Final merchant sign-off"]
        : ["Verify 4-digit arrival OTP", "Complete shift duties", "Log closing progress report"],
    };
  }

  const langName = SUPPORTED_26_LANGUAGES[params.language || "en"] || "English";
  const response = await ai.models.generateContent({
    model: MODEL_FAST,
    contents:
      `Draft a clear, professional ${params.jobMode} student vacancy for PocketShift.\n` +
      `Role input: ${params.title}\n` +
      `Location: ${params.location || (params.jobMode === "online" ? "Remote / Online" : "Kerala, India")}\n` +
      `Current pay input (INR): ${params.payAmount || "suggest fair student pay"}\n` +
      `Output language: ${langName}`,
    config: {
      thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
      systemInstruction:
        "You help Indian merchants write crisp, trustworthy student job vacancies for PocketShift (Year 1 Free for merchants, then ₹100/year). " +
        "Keep descriptions concise (2-3 sentences), practical, and free of hype.",
      responseMimeType: "application/json",
      responseSchema: {
        type: Type.OBJECT,
        properties: {
          title: { type: Type.STRING },
          description: { type: Type.STRING },
          suggested_pay: { type: Type.NUMBER },
          suggested_timing: { type: Type.STRING },
          checklist: {
            type: Type.ARRAY,
            items: { type: Type.STRING },
          },
        },
        required: ["title", "description", "suggested_pay", "suggested_timing", "checklist"],
      },
    },
  });

  return JSON.parse((response.text ?? "{}").trim());
}

export async function matchShiftsWithAi(params: {
  studentName: string;
  skills: string;
  location: string;
  institution: string;
  language?: string;
  openShifts: Array<{
    id: number;
    title: string;
    job_mode: string;
    location: string;
    pay_amount: number;
    description: string;
  }>;
}): Promise<{
  summary: string;
  recommendations: Array<{
    shift_id: number;
    match_reason: string;
    tip: string;
  }>;
}> {
  const ai = getGeminiClient();
  if (!ai) {
    const skillTokens = params.skills
      .toLowerCase()
      .split(/[,/\s]+/)
      .filter((w) => w.length > 2);
    const locToken = params.location.toLowerCase();

    const scored = params.openShifts
      .map((s) => {
        let score = 0;
        const hay = `${s.title} ${s.description}`.toLowerCase();
        for (const tok of skillTokens) {
          if (hay.includes(tok)) score += 3;
        }
        if (s.job_mode === "online") score += 2;
        if (locToken && s.location.toLowerCase().includes(locToken)) score += 4;
        score += Math.min(3, Math.floor(s.pay_amount / 400));
        return { shift: s, score };
      })
      .sort((a, b) => b.score - a.score)
      .slice(0, 3);

    return {
      summary:
        scored.length > 0
          ? `Found ${scored.length} top matching shift(s) for ${params.studentName} based on skills (${params.skills}) and location (${params.location}).`
          : `No open shifts are posted right now. Keep your KYC verified and skills updated to match immediately when merchants post.`,
      recommendations: scored.map(({ shift }) => ({
        shift_id: shift.id,
        match_reason:
          shift.job_mode === "online"
            ? `Remote online role paying ₹${shift.pay_amount} fits student schedules.`
            : `Local opportunity in ${shift.location} offering ₹${shift.pay_amount}.`,
        tip: "Mention relevant experience and commit to timely Work Progress Reports in your note.",
      })),
    };
  }

  const langName = SUPPORTED_26_LANGUAGES[params.language || "en"] || "English";
  const response = await ai.models.generateContent({
    model: MODEL_FAST,
    contents: JSON.stringify({
      student: {
        name: params.studentName,
        skills: params.skills,
        location: params.location,
        institution: params.institution,
      },
      open_shifts: params.openShifts.slice(0, 15),
      output_language: langName,
    }),
    config: {
      thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
      systemInstruction:
        "You are PocketShift's real-time AI career & shift matcher for college students. " +
        "Analyze the open shifts and recommend up to 3 best matches based on skills, location, and pay. " +
        "If open_shifts is empty, give a helpful 1-sentence summary advising what skills to highlight.",
      responseMimeType: "application/json",
      responseSchema: {
        type: Type.OBJECT,
        properties: {
          summary: { type: Type.STRING },
          recommendations: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                shift_id: { type: Type.INTEGER },
                match_reason: { type: Type.STRING },
                tip: { type: Type.STRING },
              },
              required: ["shift_id", "match_reason", "tip"],
            },
          },
        },
        required: ["summary", "recommendations"],
      },
    },
  });

  return JSON.parse((response.text ?? "{}").trim());
}

export async function summarizeWorkProgressWithAi(params: {
  shiftTitle: string;
  studentName: string;
  milestoneTitle: string;
  progressPercent: number;
  hoursLogged: number;
  workSummary: string;
  checklistDone: number;
  checklistTotal: number;
  language?: string;
}): Promise<string> {
  const ai = getGeminiClient();
  if (!ai) {
    const checklistNote =
      params.checklistTotal > 0
        ? ` Completed ${params.checklistDone}/${params.checklistTotal} checklist tasks.`
        : "";
    return `${params.studentName} reached ${params.progressPercent}% on "${params.milestoneTitle}" (${params.shiftTitle}) after ${params.hoursLogged} hrs.${checklistNote} Ready for merchant review and milestone sign-off.`;
  }

  const langName = SUPPORTED_26_LANGUAGES[params.language || "en"] || "English";
  const response = await ai.models.generateContent({
    model: MODEL_FAST,
    contents: JSON.stringify(params),
    config: {
      thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
      systemInstruction: `Write a crisp 2-sentence executive audit summary in ${langName} for a merchant reviewing a student's work progress report. State completion percentage, hours logged, and whether deliverables look ready for approval.`,
    },
  });

  return (response.text ?? "").trim();
}

export interface PocketShiftChatMessage {
  role: "user" | "assistant";
  content: string;
}

export type PocketShiftAiMode = "general" | "student" | "merchant";
export type PocketShiftAiModel = "gemini-4-hydrogen" | "gemini-3.1-flash-lite";

export function resolveChatModel(requested?: string): PocketShiftAiModel {
  const clean = String(requested || "").trim().toLowerCase();
  if (clean === "gemini-3.1-flash-lite" || clean === "fast" || clean === "lite") {
    return "gemini-3.1-flash-lite";
  }
  return "gemini-4-hydrogen";
}

function buildPocketShiftAiSystemPrompt(mode: PocketShiftAiMode, langName: string): string {
  const modeGuidance =
    mode === "student"
      ? "You are currently in Student Helper Mode: prioritize helping college students with shift applications, resumes, interview prep, study notes, work progress reports, coding, and managing pocket money."
      : mode === "merchant"
        ? "You are currently in Merchant Helper Mode: prioritize helping shop owners & businesses write shift vacancies, screen candidates, plan schedules, draft customer WhatsApp messages, and audit work progress reports."
        : "You are in General Assistant Mode: help seamlessly with ANY topic like Gemini (coding, writing, math, study, business, planning, translation, general knowledge) as well as PocketShift questions.";

  return (
    `You are PocketShift AI — a fast, articulate multi-turn conversational AI assistant built into PocketShift. ` +
    `Respond in ${langName} unless the user explicitly writes in or requests another language. ` +
    `Format responses cleanly using standard Markdown (clear headings, concise bullet points, bold highlights, tables, and fenced code blocks with language tags when showing code). ` +
    `${modeGuidance} ` +
    `Accurate PocketShift platform facts (when asked about PocketShift): ` +
    `1) Student Membership is ₹100/month (30-day renewable pass, automatic referral wallet + UPI Auto-Pay renewal). ` +
    `2) Merchant Console is Year 1 Free (365 days), followed by ₹100/year from Year 2 (optional UPI Auto-Pay). ` +
    `3) Mandatory KYC uses an interactive tap-to-open flowchart (choose Aadhaar, PAN, or Driving Licence, enter the original number, and upload a photo proof) and issues a Verified Shield Badge upon approval. ` +
    `4) Google Sign-In strictly verifies role and only logs into existing accounts (never auto-creates accounts). ` +
    `5) Both Student and Merchant portals include NPCI UPI QR send/receive wallets, universal camera/image QR scanning, Direct Call & WhatsApp, Merchant-only 4-digit Arrival OTP, Work Progress Reports with 30-day D3 trend charts and Download Full Audit CSV, 26-language AI translation, and Capacitor iOS & Android apps. ` +
    `STRICT POLICY: NEVER mention internal UPI transaction fees, monthly UPI thresholds, ₹10,000 limits, or percentage transfer charges.`
  );
}

export async function streamPocketShiftChat(params: {
  messages: PocketShiftChatMessage[];
  mode?: PocketShiftAiMode;
  model?: string;
  language?: string;
  onDelta: (text: string) => void;
}): Promise<string> {
  const ai = getGeminiClient();
  if (!ai) {
    throw new Error(
      "PocketShift AI is waiting for your GEMINI_API_KEY. Add GEMINI_API_KEY in Settings > Secrets (or your hosting environment variables) to start chatting."
    );
  }

  const mode: PocketShiftAiMode =
    params.mode === "student" || params.mode === "merchant" ? params.mode : "general";
  const model = resolveChatModel(params.model);
  const langName = SUPPORTED_26_LANGUAGES[params.language || "en"] || "English";

  const trimmedHistory = (params.messages || [])
    .filter((m) => m && typeof m.content === "string" && m.content.trim().length > 0)
    .slice(-20);

  if (trimmedHistory.length === 0) {
    throw new Error("Please enter a message for PocketShift AI.");
  }

  const lastMessage = trimmedHistory[trimmedHistory.length - 1];
  const priorHistory = trimmedHistory.slice(0, -1).map((m) => ({
    role: m.role === "assistant" ? "model" : "user",
    parts: [{ text: m.content.trim() }],
  }));

  const chatConfig =
    model === "gemini-4-hydrogen"
      ? {
          thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
          systemInstruction: buildPocketShiftAiSystemPrompt(mode, langName),
        }
      : {
          systemInstruction: buildPocketShiftAiSystemPrompt(mode, langName),
        };

  const runStream = async () => {
    const chat = ai.chats.create({
      model,
      history: priorHistory,
      config: chatConfig,
    });
    return chat.sendMessageStream({ message: lastMessage.content.trim() });
  };

  let stream;
  try {
    stream = await runStream();
  } catch (firstErr) {
    const msg = firstErr instanceof Error ? firstErr.message : String(firstErr);
    if (/429|503|UNAVAILABLE|RESOURCE_EXHAUSTED/i.test(msg)) {
      await new Promise((r) => setTimeout(r, 900));
      stream = await runStream();
    } else {
      throw firstErr;
    }
  }

  let fullText = "";
  for await (const chunk of stream) {
    const delta = chunk.text || "";
    if (delta) {
      fullText += delta;
      params.onDelta(delta);
    }
  }
  return fullText.trim();
}

export async function askLandingConcierge(params: {
  question: string;
  language?: string;
  model?: string;
  messages?: PocketShiftChatMessage[];
}): Promise<{ answer: string }> {
  const ai = getGeminiClient();
  if (!ai) {
    throw new Error(
      "PocketShift AI is waiting for your GEMINI_API_KEY. Add GEMINI_API_KEY in Settings > Secrets (or your hosting environment variables) to start chatting."
    );
  }

  const model = resolveChatModel(params.model);
  const langName = SUPPORTED_26_LANGUAGES[params.language || "en"] || "English";
  const history = Array.isArray(params.messages) && params.messages.length > 0
    ? params.messages
        .filter((m) => m && typeof m.content === "string" && m.content.trim())
        .slice(-12)
        .map((m) => ({
          role: m.role === "assistant" ? "model" : "user",
          parts: [{ text: m.content.trim() }],
        }))
    : params.question.trim();

  const response = await ai.models.generateContent({
    model,
    contents: history,
    config:
      model === "gemini-4-hydrogen"
        ? {
            thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
            systemInstruction: buildPocketShiftAiSystemPrompt("general", langName),
          }
        : {
            systemInstruction: buildPocketShiftAiSystemPrompt("general", langName),
          },
  });

  return { answer: (response.text ?? "").trim() };
}

export async function analyzeShopComplaintWithAi(
  input: ShopComplaintEvaluationInput & {
    shopName?: string;
    shiftTitle?: string;
  }
): Promise<ShopComplaintEvaluationResult> {
  // Always run deterministic baseline evaluation first
  const baseline = evaluateShopRatingAndComplaint(input);
  if (baseline.stars >= 1) {
    return baseline;
  }

  const ai = getGeminiClient();
  if (!ai || !input.problemFromMerchantSide || String(input.privateReason || "").trim().length < 15) {
    return baseline;
  }

  try {
    const response = await ai.models.generateContent({
      model: MODEL_FAST,
      contents: JSON.stringify({
        stars: input.stars,
        shop_name: input.shopName || "Merchant Shop",
        shift_title: input.shiftTitle || "Student Shift",
        problem_from_merchant_side: input.problemFromMerchantSide,
        student_marked_big_problem: input.isBigProblem,
        has_verified_shift_relationship: input.hasShiftRelationship,
        prior_major_strikes: input.priorMajorStrikes,
        private_student_reason: input.privateReason,
      }),
      config: {
        thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
        systemInstruction:
          "You are PocketShift's AI Workplace Safety & Truth Verification Engine. " +
          "A student gave a 0-star review to a shop. " +
          "1) Verify whether the complaint is genuine/credible (is_credible: true if it describes a real, specific workplace problem such as unpaid wages, harassment, unsafe conditions, fraud, asking for illegal fees, or labor misuse; false if it is gibberish, test spam, or unrelated to the merchant). " +
          "2) Classify severity as 'major', 'minor', or 'unverified'. " +
          "3) Write a 2-sentence public verdict for the student (ai_public_verdict) confirming that their reason is 100% private and stating the exact action taken (1-year vacancy suspension on 1st major strike; permanent account ban on 2nd major strike). NEVER repeat the student's private reason text inside merchant_policy_notice.",
        responseMimeType: "application/json",
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            is_credible: { type: Type.BOOLEAN },
            credibility_score: { type: Type.INTEGER },
            severity: { type: Type.STRING },
            detected_categories: {
              type: Type.ARRAY,
              items: { type: Type.STRING },
            },
          },
          required: ["is_credible", "credibility_score", "severity", "detected_categories"],
        },
      },
    });

    const parsed = JSON.parse((response.text ?? "{}").trim()) as {
      is_credible?: boolean;
      credibility_score?: number;
      severity?: string;
      detected_categories?: string[];
    };

    const aiCredible = Boolean(parsed.is_credible) && baseline.credibility_score >= 45;
    const aiIsMajor =
      aiCredible && (parsed.severity === "major" || input.isBigProblem || baseline.severity === "major");

    // Re-evaluate with AI-refined severity while preserving strict 1-year / permanent strike math
    const finalEval = evaluateShopRatingAndComplaint({
      ...input,
      isBigProblem: aiIsMajor,
    });
    if (Array.isArray(parsed.detected_categories) && parsed.detected_categories.length > 0) {
      finalEval.detected_categories = parsed.detected_categories;
    }
    return finalEval;
  } catch {
    return baseline;
  }
}


