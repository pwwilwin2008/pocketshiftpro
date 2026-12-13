import { relations } from "drizzle-orm";
import { integer, numeric, pgTable, serial, text, timestamp } from "drizzle-orm/pg-core";

export const users = pgTable("users", {
  id: serial("id").primaryKey(),
  uid: text("uid").notNull().unique(),
  email: text("email").notNull(),
  displayName: text("display_name").default("").notNull(),
  role: text("role").default("student").notNull(),
  phone: text("phone").default("").notNull(),
  location: text("location").default("").notNull(),
  businessName: text("business_name").default("").notNull(),
  kycStatus: text("kyc_status").default("not_submitted").notNull(),
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().notNull(),
});

export const shifts = pgTable("shifts", {
  id: serial("id").primaryKey(),
  merchantUserId: integer("merchant_user_id")
    .references(() => users.id)
    .notNull(),
  assignedStudentId: integer("assigned_student_id").references(() => users.id),
  title: text("title").notNull(),
  jobMode: text("job_mode").default("offline").notNull(),
  category: text("category").default("General").notNull(),
  description: text("description").default("").notNull(),
  location: text("location").default("").notNull(),
  shiftTime: text("shift_time").default("").notNull(),
  payAmountInr: integer("pay_amount_inr").notNull(),
  status: text("status").default("open").notNull(),
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().notNull(),
});

export const shiftApplications = pgTable("shift_applications", {
  id: serial("id").primaryKey(),
  shiftId: integer("shift_id")
    .references(() => shifts.id)
    .notNull(),
  studentUserId: integer("student_user_id")
    .references(() => users.id)
    .notNull(),
  status: text("status").default("applied").notNull(),
  note: text("note").default("").notNull(),
  createdAt: timestamp("created_at").defaultNow().notNull(),
});

export const workReports = pgTable("work_reports", {
  id: serial("id").primaryKey(),
  shiftId: integer("shift_id")
    .references(() => shifts.id)
    .notNull(),
  studentUserId: integer("student_user_id")
    .references(() => users.id)
    .notNull(),
  merchantUserId: integer("merchant_user_id")
    .references(() => users.id)
    .notNull(),
  milestoneTitle: text("milestone_title").notNull(),
  progressPercent: integer("progress_percent").default(0).notNull(),
  hoursLogged: numeric("hours_logged", { precision: 6, scale: 2 }).default("0").notNull(),
  status: text("status").default("in_progress").notNull(),
  createdAt: timestamp("created_at").defaultNow().notNull(),
});

export const ledgerTransactions = pgTable("ledger_transactions", {
  id: serial("id").primaryKey(),
  userId: integer("user_id")
    .references(() => users.id)
    .notNull(),
  txRef: text("tx_ref").notNull().unique(),
  txType: text("tx_type").notNull(),
  title: text("title").notNull(),
  amountInr: integer("amount_inr").notNull(),
  upiHandle: text("upi_handle").default("").notNull(),
  utrNumber: text("utr_number").default("").notNull(),
  status: text("status").default("SUCCESS").notNull(),
  createdAt: timestamp("created_at").defaultNow().notNull(),
});

export const appStoreState = pgTable("app_store_state", {
  id: text("id").primaryKey(),
  payload: text("payload").notNull(),
  updatedAt: timestamp("updated_at").defaultNow().notNull(),
});

export const usersRelations = relations(users, ({ many }) => ({
  merchantShifts: many(shifts, { relationName: "merchantShifts" }),
  assignedShifts: many(shifts, { relationName: "assignedShifts" }),
  applications: many(shiftApplications),
  studentWorkReports: many(workReports, { relationName: "studentWorkReports" }),
  merchantWorkReports: many(workReports, { relationName: "merchantWorkReports" }),
  ledgerTransactions: many(ledgerTransactions),
}));

export const shiftsRelations = relations(shifts, ({ one, many }) => ({
  merchant: one(users, {
    fields: [shifts.merchantUserId],
    references: [users.id],
    relationName: "merchantShifts",
  }),
  assignedStudent: one(users, {
    fields: [shifts.assignedStudentId],
    references: [users.id],
    relationName: "assignedShifts",
  }),
  applications: many(shiftApplications),
  workReports: many(workReports),
}));

export const shiftApplicationsRelations = relations(shiftApplications, ({ one }) => ({
  shift: one(shifts, {
    fields: [shiftApplications.shiftId],
    references: [shifts.id],
  }),
  student: one(users, {
    fields: [shiftApplications.studentUserId],
    references: [users.id],
  }),
}));

export const workReportsRelations = relations(workReports, ({ one }) => ({
  shift: one(shifts, {
    fields: [workReports.shiftId],
    references: [shifts.id],
  }),
  student: one(users, {
    fields: [workReports.studentUserId],
    references: [users.id],
    relationName: "studentWorkReports",
  }),
  merchant: one(users, {
    fields: [workReports.merchantUserId],
    references: [users.id],
    relationName: "merchantWorkReports",
  }),
}));

export const ledgerTransactionsRelations = relations(ledgerTransactions, ({ one }) => ({
  user: one(users, {
    fields: [ledgerTransactions.userId],
    references: [users.id],
  }),
}));
