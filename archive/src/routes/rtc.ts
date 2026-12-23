import crypto from "node:crypto";
import { Router, type Response } from "express";
import { requireAuth, type AuthenticatedRequest } from "../auth.ts";
import { maskPhone, store, type MaskedCallLogRecord } from "../store.ts";

export const rtcRouter = Router();

rtcRouter.post("/masked-call/:app_id", requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const user = req.currentUser!;
  if (user.role !== "shopkeeper") {
    res.status(403).json({ detail: "Only shops can initiate applicant screening calls." });
    return;
  }
  if (!user.kyc_verified || user.kyc_status !== "verified") {
    res.status(403).json({
      detail: "KYC Verification Required: Masked screening calls are blocked until merchant KYC succeeds.",
    });
    return;
  }

  const appId = Number.parseInt(String(req.params.app_id), 10);
  const app = store.applications.get(appId);
  const shift = app ? store.shifts.get(app.shift_id) : undefined;
  const student = app ? store.users.get(app.student_id) : undefined;

  if (!app || !shift || !student || shift.shopkeeper_id !== user.id) {
    res.status(403).json({ detail: "Access denied: This applicant belongs to another shop." });
    return;
  }

  const bridgeCode = `PS-BRIDGE-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;
  const virtualNum = `+91-80-4719-${1000 + (app.id % 8999)}`;

  const id = store.nextIds.maskedCall++;
  const log: MaskedCallLogRecord = {
    id,
    application_id: app.id,
    shopkeeper_id: user.id,
    student_id: app.student_id,
    bridge_code: bridgeCode,
    virtual_number: virtualNum,
    status: "BRIDGE_CONNECTED",
    created_at: new Date(),
  };
  store.maskedCalls.set(id, log);

  const masked = maskPhone(student.phone);
  res.json({
    status: "connected",
    bridge_code: bridgeCode,
    virtual_bridge_number: virtualNum,
    masked_student_phone: masked,
    student_name: student.name,
    message: `Masked Call Bridge (${bridgeCode}) connected to ${student.name} (${masked}) via Virtual Relay ${virtualNum}.`,
  });
});
