import { Router, type Response } from "express";
import { requireFirebaseAuth, type FirebaseAuthRequest } from "../middleware/firebase-auth.ts";
import {
  createShiftForFirebaseUser,
  getOrCreateFirebaseUser,
  listLedgerForFirebaseUser,
  listShiftsForUser,
} from "../db/users.ts";

export const cloudRouter = Router();

cloudRouter.get("/me", requireFirebaseAuth, async (req: FirebaseAuthRequest, res: Response) => {
  try {
    const firebaseUser = req.firebaseUser!;
    const profile = await getOrCreateFirebaseUser(
      firebaseUser.uid,
      firebaseUser.email || "",
      firebaseUser.name
    );
    res.json({ user: profile });
  } catch (error) {
    const message = error instanceof Error ? error.message : "Failed to load user profile.";
    console.error("Failed to fetch Cloud SQL user profile:", error);
    res.status(500).json({ error: message });
  }
});

cloudRouter.get("/shifts", requireFirebaseAuth, async (req: FirebaseAuthRequest, res: Response) => {
  try {
    const firebaseUser = req.firebaseUser!;
    await getOrCreateFirebaseUser(firebaseUser.uid, firebaseUser.email || "", firebaseUser.name);
    const items = await listShiftsForUser(firebaseUser.uid);
    res.json({ shifts: items });
  } catch (error) {
    const message = error instanceof Error ? error.message : "Failed to fetch shifts.";
    console.error("Failed to fetch Cloud SQL shifts:", error);
    res.status(500).json({ error: message });
  }
});

cloudRouter.post("/shifts", requireFirebaseAuth, async (req: FirebaseAuthRequest, res: Response) => {
  try {
    const firebaseUser = req.firebaseUser!;
    const body = (req.body || {}) as {
      title?: string;
      jobMode?: string;
      category?: string;
      description?: string;
      location?: string;
      shiftTime?: string;
      payAmountInr?: number;
    };

    const title = String(body.title || "").trim();
    const payAmountInr = Number(body.payAmountInr);
    if (!title || title.length > 160) {
      res.status(400).json({ error: "A valid shift title is required." });
      return;
    }
    if (!Number.isFinite(payAmountInr) || payAmountInr < 0) {
      res.status(400).json({ error: "A valid shift pay amount is required." });
      return;
    }

    const created = await createShiftForFirebaseUser({
      uid: firebaseUser.uid,
      email: firebaseUser.email || "",
      displayName: firebaseUser.name,
      title,
      jobMode: body.jobMode === "online" ? "online" : "offline",
      category: body.category,
      description: body.description,
      location: body.location,
      shiftTime: body.shiftTime,
      payAmountInr,
    });
    res.status(201).json({ shift: created });
  } catch (error) {
    const message = error instanceof Error ? error.message : "Failed to save shift.";
    console.error("Failed to create Cloud SQL shift:", error);
    res.status(500).json({ error: message });
  }
});

cloudRouter.get("/ledger", requireFirebaseAuth, async (req: FirebaseAuthRequest, res: Response) => {
  try {
    const firebaseUser = req.firebaseUser!;
    await getOrCreateFirebaseUser(firebaseUser.uid, firebaseUser.email || "", firebaseUser.name);
    const entries = await listLedgerForFirebaseUser(firebaseUser.uid);
    res.json({ entries });
  } catch (error) {
    const message = error instanceof Error ? error.message : "Failed to fetch ledger entries.";
    console.error("Failed to fetch Cloud SQL ledger:", error);
    res.status(500).json({ error: message });
  }
});
