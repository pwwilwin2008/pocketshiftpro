import type { Request, Response, NextFunction } from "express";
import jwt from "jsonwebtoken";
import { SERVER_SIGNING_KEY } from "./security.ts";
import { store, type UserRecord } from "./store.ts";

const ACCESS_TOKEN_EXPIRE_DAYS = "30d";

export interface AuthenticatedRequest extends Request {
  currentUser?: UserRecord;
}

export function createAccessToken(payload: { sub: string; role: string }): string {
  return jwt.sign(payload, SERVER_SIGNING_KEY, {
    algorithm: "HS256",
    expiresIn: ACCESS_TOKEN_EXPIRE_DAYS,
  });
}

export function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization || "";
  if (!authHeader.startsWith("Bearer ")) {
    res.status(401).json({ detail: "Not authenticated" });
    return;
  }

  const token = authHeader.slice(7).trim();
  let userId: number;
  try {
    const decoded = jwt.verify(token, SERVER_SIGNING_KEY, { algorithms: ["HS256"] }) as {
      sub?: string;
    };
    userId = Number.parseInt(String(decoded.sub), 10);
    if (Number.isNaN(userId)) {
      throw new Error("Invalid subject");
    }
  } catch {
    res.status(401).json({ detail: "Invalid or expired session" });
    return;
  }

  const user = store.users.get(userId);
  if (!user) {
    res.status(401).json({ detail: "User not found" });
    return;
  }
  if (user.permanently_banned || user.account_suspended) {
    res.status(403).json({
      detail: user.permanently_banned
        ? "This account has been permanently blocked and suspended from PocketShift due to repeated verified safety/policy violations."
        : "This account has been suspended by the administrator. Please contact support.",
    });
    return;
  }

  req.currentUser = user;
  next();
}
