import { desc, eq, or } from "drizzle-orm";
import { db } from "./index.ts";
import { ledgerTransactions, shifts, users } from "./schema.ts";

export async function getOrCreateFirebaseUser(
  uid: string,
  email: string,
  displayName?: string
) {
  try {
    const cleanEmail = String(email || "").trim().slice(0, 160);
    const cleanName = String(displayName || cleanEmail.split("@")[0] || "PocketShift User")
      .trim()
      .slice(0, 120);

    const result = await db
      .insert(users)
      .values({
        uid,
        email: cleanEmail,
        displayName: cleanName,
        updatedAt: new Date(),
      })
      .onConflictDoUpdate({
        target: users.uid,
        set: {
          email: cleanEmail,
          displayName: cleanName,
          updatedAt: new Date(),
        },
      })
      .returning();

    return result[0];
  } catch (error) {
    console.error("Database user sync failed:", error);
    throw new Error("Unable to sync user profile right now. Please try again later.", {
      cause: error,
    });
  }
}

export async function getUserByFirebaseUid(uid: string) {
  try {
    const rows = await db.select().from(users).where(eq(users.uid, uid)).limit(1);
    return rows[0] ?? null;
  } catch (error) {
    console.error("Database user lookup failed:", error);
    throw new Error("Unable to load user profile right now. Please try again later.", {
      cause: error,
    });
  }
}

export async function listShiftsForUser(uid: string) {
  try {
    const user = await getUserByFirebaseUid(uid);
    if (!user) return [];
    return await db
      .select()
      .from(shifts)
      .where(
        or(
          eq(shifts.merchantUserId, user.id),
          eq(shifts.assignedStudentId, user.id),
          eq(shifts.status, "open")
        )
      )
      .orderBy(desc(shifts.createdAt))
      .limit(50);
  } catch (error) {
    console.error("Database shift listing failed:", error);
    throw new Error("Unable to load shifts right now. Please try again later.", {
      cause: error,
    });
  }
}

export async function createShiftForFirebaseUser(params: {
  uid: string;
  email: string;
  displayName?: string;
  title: string;
  jobMode: "offline" | "online";
  category?: string;
  description?: string;
  location?: string;
  shiftTime?: string;
  payAmountInr: number;
}) {
  try {
    const merchant = await getOrCreateFirebaseUser(params.uid, params.email, params.displayName);
    const result = await db
      .insert(shifts)
      .values({
        merchantUserId: merchant.id,
        title: params.title.trim().slice(0, 160),
        jobMode: params.jobMode === "online" ? "online" : "offline",
        category: String(params.category || "General").trim().slice(0, 80),
        description: String(params.description || "").trim().slice(0, 1000),
        location: String(params.location || "").trim().slice(0, 140),
        shiftTime: String(params.shiftTime || "").trim().slice(0, 100),
        payAmountInr: Math.max(0, Math.round(params.payAmountInr)),
        status: "open",
        updatedAt: new Date(),
      })
      .returning();

    return result[0];
  } catch (error) {
    console.error("Database shift creation failed:", error);
    throw new Error("Unable to save shift right now. Please try again later.", {
      cause: error,
    });
  }
}

export async function listLedgerForFirebaseUser(uid: string) {
  try {
    return await db
      .select({
        id: ledgerTransactions.id,
        txRef: ledgerTransactions.txRef,
        txType: ledgerTransactions.txType,
        title: ledgerTransactions.title,
        amountInr: ledgerTransactions.amountInr,
        upiHandle: ledgerTransactions.upiHandle,
        utrNumber: ledgerTransactions.utrNumber,
        status: ledgerTransactions.status,
        createdAt: ledgerTransactions.createdAt,
      })
      .from(ledgerTransactions)
      .innerJoin(users, eq(ledgerTransactions.userId, users.id))
      .where(eq(users.uid, uid))
      .orderBy(desc(ledgerTransactions.createdAt))
      .limit(100);
  } catch (error) {
    console.error("Database ledger query failed:", error);
    throw new Error("Unable to load ledger entries right now. Please try again later.", {
      cause: error,
    });
  }
}
