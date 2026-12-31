import { Container } from "@cloudflare/containers";

const FORWARDED_ENV_KEYS = [
  "APP_ENV",
  "PORT",
  "TRUST_PROXY",
  "DATA_DIR",
  "DATABASE_URL",
  "SECRET_KEY",
  "ENCRYPTION_KEY",
  "ENCRYPTION_KEY_PREVIOUS",
  "ENCRYPTION_KEYRING",
  "REDIS_URL",
  "ALLOW_LOCAL_KYC_STORAGE_IN_PROD",
  "ALLOWED_ORIGINS",
  "APP_PUBLIC_URL",
  "ADMIN_OWNER_EMAIL",
  "ADMIN_OWNER_PHONE",
  "ADMIN_PASSCODE",
  "ADMIN_OWNER_TOTP_SECRET",
  "MERCHANT_UPI_ID",
  "RAZORPAY_KEY_ID",
  "RAZORPAY_KEY_SECRET",
  "RAZORPAY_WEBHOOK_SECRET",
  "RAZORPAY_VERIFY_PROVIDER_API",
  "R2_ACCOUNT_ID",
  "R2_ENDPOINT_URL",
  "R2_REGION",
  "R2_ACCESS_KEY_ID",
  "R2_SECRET_ACCESS_KEY",
  "R2_BUCKET",
  "CLAMAV_HOST",
  "CLAMAV_PORT",
  "MALWARE_SCAN_WEBHOOK_URL",
  "MALWARE_SCAN_WEBHOOK_TOKEN",
  "MALWARE_SCAN_FAIL_CLOSED",
  "GOOGLE_CLIENT_ID",
  "FIREBASE_WEB_API_KEY",
  "FIREBASE_PROJECT_ID",
  "GEMINI_API_KEY",
  "ANTHROPIC_API_KEY",
  "ANTHROPIC_MODEL",
  "AI_GLOBAL_DAILY_LIMIT",
  "AI_USER_DAILY_LIMIT",
  "SMTP_HOST",
  "SMTP_PORT",
  "SMTP_USER",
  "SMTP_PASSWORD",
  "SMTP_FROM",
  "SMTP_USE_TLS",
  "LEGAL_BUSINESS_NAME",
  "LEGAL_LAUNCH_DATE",
  "LEGAL_SUPPORT_EMAIL",
  "LEGAL_SUPPORT_PHONE",
  "LEGAL_POSTAL_ADDRESS",
  "LEGAL_CITY_STATE",
  "LEGAL_GRIEVANCE_OFFICER",
  "LEGAL_GRIEVANCE_EMAIL",
  "LEGAL_GRIEVANCE_HOURS",
  "WHATSAPP_ACCESS_TOKEN",
  "WHATSAPP_API_VERSION",
  "WHATSAPP_APP_SECRET",
  "WHATSAPP_PHONE_NUMBER_ID",
  "WHATSAPP_REMINDER_TEMPLATE",
  "WHATSAPP_SENDER_NUMBER",
  "WHATSAPP_VERIFY_TOKEN",
  "WHATSAPP_WEEKLY_INTERVAL_DAYS",
  "KYC_API_KEY",
  "KYC_API_URL",
  "ANDROID_MERCHANT_SHA256",
  "ANDROID_STUDENT_SHA256",
  "APPLE_TEAM_ID",
] as const;

type WorkerEnv = {
  POCKETSHIFT_CONTAINER: DurableObjectNamespace<PocketShiftContainer>;
} & Partial<Record<(typeof FORWARDED_ENV_KEYS)[number], string>>;

export class PocketShiftContainer extends Container<WorkerEnv> {
  defaultPort = 8000;
  // Keep container warm for 10 minutes after last request before sleeping
  sleepAfter = "10m";

  private buildEnvVars(): Record<string, string> {
    const vars: Record<string, string> = {
      APP_ENV: "production",
      PORT: "8000",
      TRUST_PROXY: "true",
    };
    for (const key of FORWARDED_ENV_KEYS) {
      const value = this.env[key];
      if (typeof value === "string" && value.length > 0) {
        vars[key] = value;
      }
    }
    return vars;
  }

  override async fetch(request: Request): Promise<Response> {
    await this.startAndWaitForPorts({
      startOptions: { envVars: this.buildEnvVars() },
      ports: [8000],
    });
    return super.fetch(request);
  }
}

export default {
  async fetch(request: Request, env: WorkerEnv): Promise<Response> {
    const headers = new Headers(request.headers);
    const incomingUrl = new URL(request.url);
    headers.set("x-forwarded-proto", incomingUrl.protocol.replace(":", "") || "https");
    if (!headers.get("host")) {
      headers.set("host", incomingUrl.host);
    }

    const forwardedRequest = new Request(request, { headers });
    const id = env.POCKETSHIFT_CONTAINER.idFromName("pocketshift-primary");
    const stub = env.POCKETSHIFT_CONTAINER.get(id);
    return stub.fetch(forwardedRequest);
  },
};
