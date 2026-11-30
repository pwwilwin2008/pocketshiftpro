export const GOOGLE_CHAT_USER_SCOPES: readonly string[] = [
  "https://www.googleapis.com/auth/chat.spaces",
  "https://www.googleapis.com/auth/chat.spaces.create",
  "https://www.googleapis.com/auth/chat.spaces.readonly",
  "https://www.googleapis.com/auth/chat.messages",
  "https://www.googleapis.com/auth/chat.messages.create",
  "https://www.googleapis.com/auth/chat.messages.readonly",
  "https://www.googleapis.com/auth/chat.messages.reactions",
  "https://www.googleapis.com/auth/chat.messages.reactions.create",
  "https://www.googleapis.com/auth/chat.messages.reactions.readonly",
  "https://www.googleapis.com/auth/chat.memberships",
  "https://www.googleapis.com/auth/chat.memberships.readonly",
  "https://www.googleapis.com/auth/chat.delete",
  "https://www.googleapis.com/auth/chat.users.readstate",
  "https://www.googleapis.com/auth/chat.users.readstate.readonly",
  "https://www.googleapis.com/auth/chat.users.spacesettings",
];

export interface GoogleChatErrorDiagnostic {
  kind: "app_not_configured" | "workspace_required" | "auth_expired" | "permission_denied" | "api_error";
  title: string;
  message: string;
  consoleUrl: string | null;
}

export function buildGoogleChatConsoleUrl(projectId: string | null | undefined): string {
  const clean = String(projectId || "").trim();
  const base = "https://console.cloud.google.com/apis/api/chat.googleapis.com/hangouts-chat";
  return clean ? `${base}?project=${encodeURIComponent(clean)}` : base;
}

export function classifyGoogleChatApiError(
  status: number,
  rawMessage: string,
  projectId: string | null | undefined
): GoogleChatErrorDiagnostic {
  const msg = String(rawMessage || "").trim();
  const lower = msg.toLowerCase();
  const consoleUrl = buildGoogleChatConsoleUrl(projectId);

  if (
    status === 404 &&
    (lower.includes("chat app not found") ||
      lower.includes("configure the app") ||
      lower.includes("turn on the chat api") ||
      lower.includes("hangouts-chat"))
  ) {
    return {
      kind: "app_not_configured",
      title: "One-Time Google Chat App Setup Required",
      message:
        msg ||
        "Google Chat app not found. Turn on the Chat API and fill out Application info (App name, Avatar URL, Description) in Google Cloud Console.",
      consoleUrl,
    };
  }

  if (status === 401) {
    return {
      kind: "auth_expired",
      title: "Google Chat Session Expired",
      message: "Your in-memory Google OAuth access token expired. Click Sign in with Google to reconnect.",
      consoleUrl: null,
    };
  }

  if (
    status === 403 &&
    (lower.includes("workspace") ||
      lower.includes("gmail.com") ||
      lower.includes("consumer") ||
      lower.includes("organization") ||
      lower.includes("not supported") ||
      lower.includes("not enabled"))
  ) {
    return {
      kind: "workspace_required",
      title: "Google Workspace Business or Enterprise Account Required",
      message:
        "Google Chat API user authentication requires a Business or Enterprise Google Workspace account. Consumer @gmail.com accounts are not supported by Google Chat API.",
      consoleUrl,
    };
  }

  if (status === 403) {
    return {
      kind: "permission_denied",
      title: "Google Chat Permission Denied",
      message:
        msg ||
        "Your Google Workspace account or organization policy does not permit this Google Chat action.",
      consoleUrl,
    };
  }

  return {
    kind: "api_error",
    title: `Google Chat API Error (${status || "Network"})`,
    message: msg || "Unable to reach Google Chat API. Check your connection and try again.",
    consoleUrl: status === 404 ? consoleUrl : null,
  };
}

export function formatChatSpaceLabel(space: {
  displayName?: string | null;
  spaceType?: string | null;
  name?: string | null;
}): { title: string; badge: string } {
  const display = String(space.displayName || "").trim();
  const type = String(space.spaceType || "SPACE").toUpperCase();
  const idPart = String(space.name || "").replace(/^spaces\//, "") || "space";

  if (type === "DIRECT_MESSAGE") {
    return { title: display || `Direct Message (${idPart.slice(0, 8)})`, badge: "DM" };
  }
  if (type === "GROUP_CHAT") {
    return { title: display || `Group Chat (${idPart.slice(0, 8)})`, badge: "Group" };
  }
  return { title: display || `Space (${idPart.slice(0, 8)})`, badge: "Space" };
}
