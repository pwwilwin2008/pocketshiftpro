import { initializeApp } from "firebase/app";
import {
  getAuth,
  GoogleAuthProvider,
  onAuthStateChanged,
  signInWithPopup,
  signOut,
  type User as FirebaseUser,
} from "firebase/auth";
import {
  collection,
  doc,
  getDoc,
  getDocFromServer,
  getDocs,
  getFirestore,
  setDoc,
} from "firebase/firestore";
import firebaseConfig from "../../firebase-applet-config.json" with { type: "json" };
import {
  buildGoogleChatConsoleUrl,
  GOOGLE_CHAT_USER_SCOPES,
} from "./google-chat-helpers.ts";

export enum OperationType {
  CREATE = "create",
  UPDATE = "update",
  DELETE = "delete",
  LIST = "list",
  GET = "get",
  WRITE = "write",
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId: string | undefined;
    email: string | null | undefined;
    emailVerified: boolean | undefined;
    isAnonymous: boolean | undefined;
    tenantId: string | null | undefined;
    providerInfo: {
      providerId: string;
      displayName: string | null;
      email: string | null;
      photoUrl: string | null;
    }[];
  };
}

const app = initializeApp(firebaseConfig);
const configuredDatabaseId = (firebaseConfig as { firestoreDatabaseId?: string }).firestoreDatabaseId;
const db = configuredDatabaseId ? getFirestore(app, configuredDatabaseId) : getFirestore(app);
const auth = getAuth(app);

// Dedicated provider for Owner Admin Firebase Auth (basic profile sign-in)
const googleProvider = new GoogleAuthProvider();
googleProvider.setCustomParameters({ prompt: "select_account" });

// Dedicated provider for Google Chat Workspace OAuth (all configured user Chat scopes)
const googleChatProvider = new GoogleAuthProvider();
for (const scope of GOOGLE_CHAT_USER_SCOPES) {
  googleChatProvider.addScope(scope);
}
googleChatProvider.setCustomParameters({ prompt: "select_account" });

// Strictly in-memory OAuth access token (never stored in localStorage or sessionStorage)
let cachedChatAccessToken: string | null = null;
let isChatSigningIn = false;

export function getGoogleChatAccessToken(): string | null {
  return cachedChatAccessToken;
}

export function clearGoogleChatAccessToken(): void {
  cachedChatAccessToken = null;
}

export async function signInGoogleChat(): Promise<{
  user: {
    uid: string;
    email: string;
    displayName: string;
    photoURL: string;
  };
  accessToken: string;
}> {
  if (isChatSigningIn) {
    throw new Error("Google sign-in popup is already open. Please finish signing in.");
  }
  isChatSigningIn = true;
  try {
    const result = await signInWithPopup(auth, googleChatProvider);
    const credential = GoogleAuthProvider.credentialFromResult(result);
    const accessToken = credential?.accessToken || "";
    if (!accessToken) {
      throw new Error(
        "Google sign-in succeeded, but no Google Chat OAuth access token was returned. Please grant Google Chat permissions and try again."
      );
    }
    cachedChatAccessToken = accessToken;
    const u = result.user;
    return {
      user: {
        uid: u.uid,
        email: u.email || "",
        displayName: u.displayName || u.email || "Workspace User",
        photoURL: u.photoURL || "",
      },
      accessToken,
    };
  } finally {
    isChatSigningIn = false;
  }
}

export function initGoogleChatAuth(
  onAuthSuccess: (
    user: { uid: string; email: string; displayName: string; photoURL: string },
    accessToken: string
  ) => void,
  onAuthFailure: (reason: string) => void
): () => void {
  return onAuthStateChanged(auth, (user) => {
    if (!user) {
      cachedChatAccessToken = null;
      onAuthFailure("Signed out.");
      return;
    }
    if (cachedChatAccessToken) {
      onAuthSuccess(
        {
          uid: user.uid,
          email: user.email || "",
          displayName: user.displayName || user.email || "Workspace User",
          photoURL: user.photoURL || "",
        },
        cachedChatAccessToken
      );
    } else {
      onAuthFailure("Please click Sign in with Google to authorize Google Chat for this session.");
    }
  });
}

export async function signOutGoogleChat(): Promise<void> {
  cachedChatAccessToken = null;
  await signOut(auth);
}

export function handleFirestoreError(
  error: unknown,
  operationType: OperationType,
  path: string | null
): never {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth.currentUser?.uid,
      email: auth.currentUser?.email,
      emailVerified: auth.currentUser?.emailVerified,
      isAnonymous: auth.currentUser?.isAnonymous,
      tenantId: auth.currentUser?.tenantId,
      providerInfo:
        auth.currentUser?.providerData.map((provider) => ({
          providerId: provider.providerId,
          displayName: provider.displayName,
          email: provider.email,
          photoUrl: provider.photoURL,
        })) || [],
    },
    operationType,
    path,
  };
  console.error("Firestore Error:", JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

export async function testConnection(): Promise<{ ok: boolean; offline: boolean }> {
  try {
    await getDocFromServer(doc(db, "test", "connection"));
    return { ok: true, offline: false };
  } catch (error) {
    if (error instanceof Error && error.message.includes("the client is offline")) {
      console.error("Please check your Firebase configuration.");
      return { ok: false, offline: true };
    }
    return { ok: true, offline: false };
  }
}

async function signInOwnerWithGoogle(): Promise<{
  email: string;
  idToken: string;
  uid: string;
  displayName: string;
}> {
  const result = await signInWithPopup(auth, googleProvider);
  const user = result.user;
  const idToken = await user.getIdToken(true);
  return {
    email: user.email || "",
    idToken,
    uid: user.uid,
    displayName: user.displayName || user.email || "Owner",
  };
}

async function signOutFirebase(): Promise<void> {
  await signOut(auth);
}

interface AdminOverviewPayload {
  users?: Array<{
    id: number;
    role: "student" | "shopkeeper";
    name: string;
    business_name?: string | null;
    phone: string;
    email?: string | null;
    location?: string;
    upi_id?: string | null;
    kyc_status: string;
    kyc_selected_doc_type?: string | null;
    kyc_masked_number?: string | null;
    kyc_provider_ref?: string | null;
    kyc_verified: boolean;
    subscription_plan?: string;
    subscription_status?: string;
    terms_accepted_at?: string | null;
    autopay_enabled?: boolean;
    wallet_balance: number;
    upi_outgoing_volume?: number;
    account_suspended?: boolean;
    created_at?: string;
  }>;
  kyc_queue?: Array<{
    user_id: number;
    user_name: string;
    role: "student" | "shopkeeper";
    doc_type: string;
    masked_number: string;
    has_photo_proof?: boolean;
    provider_ref?: string | null;
    status: string;
    reviewed_by?: string | null;
    review_note?: string | null;
    submitted_at?: string | null;
  }>;
  shifts?: Array<{
    id: number;
    shopkeeper_id: number;
    merchant_name: string;
    title: string;
    job_mode: "offline" | "online";
    location?: string;
    pay_amount: number;
    status: string;
    assigned_student_id?: number | null;
    assigned_student_name?: string | null;
    created_at?: string;
  }>;
  work_reports?: Array<{
    id: number;
    shift_id: number;
    student_id: number;
    shopkeeper_id: number;
    milestone_title: string;
    progress_percent: number;
    hours_logged: number;
    status: string;
    created_at?: string;
  }>;
  money_transfers?: Array<{
    id: number;
    tx_ref: string;
    user_id: number;
    user_name: string;
    role: "student" | "shopkeeper";
    tx_type: "credit" | "debit";
    title: string;
    amount: number;
    upi_handle?: string | null;
    utr_number?: string | null;
    status: string;
    created_at?: string;
  }>;
}

async function syncOverviewToFirestore(overview: AdminOverviewPayload): Promise<{
  syncedUsers: number;
  syncedLedger: number;
  syncedShifts: number;
  syncedKyc: number;
  syncedReports: number;
}> {
  if (!auth.currentUser) {
    throw new Error("Sign in with your owner Google account first to sync permanent cloud storage.");
  }

  const nowIso = new Date().toISOString();
  let syncedUsers = 0;
  let syncedKyc = 0;
  let syncedShifts = 0;
  let syncedReports = 0;
  let syncedLedger = 0;

  for (const u of overview.users || []) {
    const uid = `u_${u.id}`;
    const userPath = `users/${uid}`;
    try {
      await setDoc(doc(db, "users", uid), {
        userId: uid,
        role: u.role === "shopkeeper" ? "shopkeeper" : "student",
        name: String(u.name || "User").slice(0, 120),
        businessName: String(u.business_name || "").slice(0, 140),
        location: String(u.location || "").slice(0, 120),
        kycStatus: ["not_submitted", "pending", "verified", "rejected"].includes(u.kyc_status)
          ? u.kyc_status
          : "not_submitted",
        kycDocType: String(u.kyc_selected_doc_type || "").slice(0, 40),
        kycVerified: Boolean(u.kyc_verified),
        subscriptionPlan: String(u.subscription_plan || "").slice(0, 40),
        subscriptionStatus: String(u.subscription_status || "").slice(0, 40),
        termsAcceptedAt: String(u.terms_accepted_at || "").slice(0, 64),
        autopayEnabled: Boolean(u.autopay_enabled),
        walletBalance: Math.max(0, Number(u.wallet_balance) || 0),
        upiOutgoingVolume: Math.max(0, Number(u.upi_outgoing_volume) || 0),
        accountSuspended: Boolean(u.account_suspended),
        createdAt: String(u.created_at || nowIso).slice(0, 64),
        updatedAt: nowIso,
      });

      await setDoc(doc(db, "users", uid, "private", "contact"), {
        phone: String(u.phone || "N/A").slice(0, 32),
        email: String(u.email || "").slice(0, 160),
        upiId: String(u.upi_id || "").slice(0, 120),
        kycDocType: String(u.kyc_selected_doc_type || "").slice(0, 40),
        kycMaskedNumber: String(u.kyc_masked_number || "").slice(0, 64),
        kycProviderRef: String(u.kyc_provider_ref || "").slice(0, 80),
        updatedAt: nowIso,
      });
      syncedUsers++;
    } catch (err) {
      handleFirestoreError(err, OperationType.WRITE, userPath);
    }
  }

  for (const k of overview.kyc_queue || []) {
    if (!["aadhaar", "pan", "driving_license"].includes(k.doc_type)) continue;
    const subId = `kyc_u_${k.user_id}_${k.doc_type}`;
    const kycPath = `kyc_submissions/${subId}`;
    try {
      await setDoc(doc(db, "kyc_submissions", subId), {
        submissionId: subId,
        userId: `u_${k.user_id}`,
        userName: String(k.user_name || "User").slice(0, 120),
        role: k.role === "shopkeeper" ? "shopkeeper" : "student",
        docType: k.doc_type,
        maskedNumber: String(k.masked_number || "MASKED").slice(0, 64),
        hasPhotoProof: Boolean(k.has_photo_proof),
        providerRef: String(k.provider_ref || "").slice(0, 80),
        status: ["pending", "verified", "rejected"].includes(k.status) ? k.status : "pending",
        reviewedBy: String(k.reviewed_by || "").slice(0, 120),
        reviewNote: String(k.review_note || "").slice(0, 300),
        submittedAt: String(k.submitted_at || nowIso).slice(0, 64),
        updatedAt: nowIso,
      });
      syncedKyc++;
    } catch (err) {
      handleFirestoreError(err, OperationType.WRITE, kycPath);
    }
  }

  for (const s of overview.shifts || []) {
    const sid = `s_${s.id}`;
    const shiftPath = `shifts/${sid}`;
    try {
      await setDoc(doc(db, "shifts", sid), {
        shiftId: sid,
        merchantId: `u_${s.shopkeeper_id}`,
        merchantName: String(s.merchant_name || "Merchant").slice(0, 140),
        title: String(s.title || "Shift").slice(0, 160),
        jobMode: s.job_mode === "online" ? "online" : "offline",
        location: String(s.location || "").slice(0, 120),
        payAmount: Math.max(0, Number(s.pay_amount) || 0),
        status: ["open", "assigned", "in_progress", "completed", "expired"].includes(s.status)
          ? s.status
          : "open",
        assignedStudentId: s.assigned_student_id ? `u_${s.assigned_student_id}` : "",
        assignedStudentName: String(s.assigned_student_name || "").slice(0, 120),
        createdAt: String(s.created_at || nowIso).slice(0, 64),
      });
      syncedShifts++;
    } catch (err) {
      handleFirestoreError(err, OperationType.WRITE, shiftPath);
    }
  }

  for (const r of overview.work_reports || []) {
    const rid = `r_${r.id}`;
    const repPath = `work_reports/${rid}`;
    try {
      await setDoc(doc(db, "work_reports", rid), {
        reportId: rid,
        shiftId: `s_${r.shift_id}`,
        studentId: `u_${r.student_id}`,
        merchantId: `u_${r.shopkeeper_id}`,
        milestoneTitle: String(r.milestone_title || "Milestone").slice(0, 160),
        progressPercent: Math.min(100, Math.max(0, Number(r.progress_percent) || 0)),
        hoursLogged: Math.min(200, Math.max(0, Number(r.hours_logged) || 0)),
        status: ["in_progress", "milestone_submitted", "approved", "revision_requested"].includes(
          r.status
        )
          ? r.status
          : "in_progress",
        createdAt: String(r.created_at || nowIso).slice(0, 64),
      });
      syncedReports++;
    } catch (err) {
      handleFirestoreError(err, OperationType.WRITE, repPath);
    }
  }

  // Immutable append-only Financial Ledger: ONLY create if missing! Never overwrite!
  for (const tx of overview.money_transfers || []) {
    const txId = `tx_${tx.id}`;
    const txPath = `financial_ledger/${txId}`;
    try {
      const ref = doc(db, "financial_ledger", txId);
      const existing = await getDoc(ref);
      if (!existing.exists()) {
        await setDoc(ref, {
          txId,
          txRef: String(tx.tx_ref || txId).slice(0, 64),
          userId: `u_${tx.user_id}`,
          userName: String(tx.user_name || "User").slice(0, 120),
          role: tx.role === "shopkeeper" ? "shopkeeper" : "student",
          txType: tx.tx_type === "credit" ? "credit" : "debit",
          title: String(tx.title || "Transfer").slice(0, 200),
          amount: Math.max(0, Number(tx.amount) || 0),
          upiHandle: String(tx.upi_handle || "").slice(0, 120),
          utrNumber: String(tx.utr_number || "").slice(0, 64),
          status: String(tx.status || "SUCCESS").slice(0, 32),
          createdAt: String(tx.created_at || nowIso).slice(0, 64),
        });
      }
      syncedLedger++;
    } catch (err) {
      handleFirestoreError(err, OperationType.CREATE, txPath);
    }
  }

  return { syncedUsers, syncedLedger, syncedShifts, syncedKyc, syncedReports };
}

async function getCloudCounts(): Promise<{
  users: number;
  ledger: number;
  kyc: number;
  shifts: number;
}> {
  if (!auth.currentUser) {
    return { users: 0, ledger: 0, kyc: 0, shifts: 0 };
  }
  try {
    const [uSnap, lSnap, kSnap, sSnap] = await Promise.all([
      getDocs(collection(db, "users")),
      getDocs(collection(db, "financial_ledger")),
      getDocs(collection(db, "kyc_submissions")),
      getDocs(collection(db, "shifts")),
    ]);
    return {
      users: uSnap.size,
      ledger: lSnap.size,
      kyc: kSnap.size,
      shifts: sSnap.size,
    };
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, "financial_ledger");
  }
}

if (configuredDatabaseId) {
  testConnection();
}

(window as unknown as Record<string, unknown>).psFirebase = {
  OperationType,
  testConnection,
  handleFirestoreError,
  signInOwnerWithGoogle,
  signOutFirebase,
  syncOverviewToFirestore,
  getCloudCounts,
  GOOGLE_CHAT_USER_SCOPES,
  signInGoogleChat,
  signOutGoogleChat,
  initGoogleChatAuth,
  getGoogleChatAccessToken,
  clearGoogleChatAccessToken,
  getGoogleChatConfigUrl: () => buildGoogleChatConsoleUrl(firebaseConfig.projectId),
  onAuthStateChanged: (cb: (user: FirebaseUser | null) => void) => onAuthStateChanged(auth, cb),
  getCurrentUser: () => auth.currentUser,
  getIdToken: async (forceRefresh = false): Promise<string | null> => {
    if (!auth.currentUser) return null;
    return await auth.currentUser.getIdToken(forceRefresh);
  },
  getProjectId: () => firebaseConfig.projectId,
  getDatabaseId: () => configuredDatabaseId || "(default)",
};
