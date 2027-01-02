/**
 * Shared Cloudflare Pages Functions reverse-proxy helper.
 * Keeps all browser /api/*, /webhook/*, /legal/*, /.well-known/*, /robots.txt, and /sitemap.xml
 * requests same-origin under the Cloudflare domain while preserving exact raw request bytes
 * (required for Meta X-Hub-Signature-256 and Razorpay webhook HMAC verification).
 */

export interface ProxyEnv {
  BACKEND_ORIGIN?: string;
}

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailers",
  "transfer-encoding",
  "upgrade",
  "host",
  "cf-ray",
  "cf-visitor",
  "cf-ipcountry",
  "cf-ew-via",
  "cf-worker",
]);

function resolveBackendOrigin(raw: string | undefined): string | null {
  const value = (raw || "").trim().replace(/\/+$/, "");
  if (!value) return null;
  try {
    const parsed = new URL(value);
    if (parsed.protocol !== "https:") return null;
    if (parsed.pathname !== "/" && parsed.pathname !== "") return null;
    return parsed.origin;
  } catch {
    return null;
  }
}

export async function proxyToBackend(context: {
  request: Request;
  env: ProxyEnv;
}): Promise<Response> {
  const backendOrigin = resolveBackendOrigin(context.env.BACKEND_ORIGIN);
  if (!backendOrigin) {
    return new Response(
      JSON.stringify({
        detail: "BACKEND_ORIGIN is not configured on Cloudflare Pages (expected https://your-api.vercel.app).",
      }),
      {
        status: 503,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
        },
      },
    );
  }

  const incomingUrl = new URL(context.request.url);
  const targetUrl = new URL(incomingUrl.pathname + incomingUrl.search, backendOrigin);

  const outHeaders = new Headers();
  context.request.headers.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(lower)) return;
    if (lower.startsWith("cf-")) return;
    outHeaders.set(key, value);
  });

  const clientIp = context.request.headers.get("cf-connecting-ip");
  if (clientIp) {
    outHeaders.set("x-forwarded-for", clientIp);
  }
  outHeaders.set("x-forwarded-proto", "https");
  outHeaders.set("x-forwarded-host", incomingUrl.host);

  const method = context.request.method.toUpperCase();
  const hasBody = method !== "GET" && method !== "HEAD";
  const bodyBuffer = hasBody ? await context.request.arrayBuffer() : undefined;

  const upstreamRes = await fetch(targetUrl.toString(), {
    method,
    headers: outHeaders,
    body: bodyBuffer,
    redirect: "manual",
  });

  const resHeaders = new Headers();
  upstreamRes.headers.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(lower)) return;
    resHeaders.set(key, value);
  });

  // Preserve Set-Cookie headers when present (Cloudflare fetch supports getSetCookie()).
  const getSetCookie = (upstreamRes.headers as unknown as { getSetCookie?: () => string[] }).getSetCookie;
  if (typeof getSetCookie === "function") {
    resHeaders.delete("set-cookie");
    for (const cookie of getSetCookie.call(upstreamRes.headers)) {
      resHeaders.append("set-cookie", cookie);
    }
  }

  return new Response(upstreamRes.body, {
    status: upstreamRes.status,
    statusText: upstreamRes.statusText,
    headers: resHeaders,
  });
}
