import {
  pgTable,
  text,
  real,
  boolean,
  timestamp,
  date,
  jsonb,
  integer,
  uuid,
  uniqueIndex,
  index,
  inet,
} from "drizzle-orm/pg-core";

export interface CveReference {
  url: string;
  source?: string;
  tags?: string[];
}

export interface CpeMatch {
  criteria: string;
  vendor: string;
  product: string;
  version?: string;
}

export const users = pgTable(
  "users",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    name: text("name").notNull(),
    email: text("email").notNull(),
    contact: text("contact"),
    jobTitle: text("job_title"),
    passwordHash: text("password_hash").notNull(),
    role: text("role").notNull().default("analyst"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [uniqueIndex("users_email_uq").on(table.email)]
);

export const passwordResetTokens = pgTable(
  "password_reset_tokens",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    tokenHash: text("token_hash").notNull(),
    expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
    usedAt: timestamp("used_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    uniqueIndex("password_reset_tokens_hash_uq").on(table.tokenHash),
    index("password_reset_tokens_user_idx").on(table.userId),
  ]
);

export const userApiKeys = pgTable(
  "user_api_keys",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    provider: text("provider").notNull(),
    encryptedKey: text("encrypted_key").notNull(),
    keyHint: text("key_hint").notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [uniqueIndex("user_api_keys_user_provider_uq").on(table.userId, table.provider)]
);

export const cves = pgTable(
  "cves",
  {
    cveId: text("cve_id").primaryKey(),
    publishedAt: timestamp("published_at", { withTimezone: true }).notNull(),
    lastModifiedAt: timestamp("last_modified_at", { withTimezone: true }).notNull(),
    severity: text("severity").notNull().default("UNKNOWN"),
    cvssV3Score: real("cvss_v3_score"),
    cvssV4Score: real("cvss_v4_score"),
    cvssVector: text("cvss_vector"),
    description: text("description").notNull(),
    cwes: jsonb("cwes").$type<string[]>().notNull().default([]),
    cpes: jsonb("cpes").$type<CpeMatch[]>().notNull().default([]),
    vendors: jsonb("vendors").$type<string[]>().notNull().default([]),
    products: jsonb("products").$type<string[]>().notNull().default([]),
    references: jsonb("references").$type<CveReference[]>().notNull().default([]),
    isKev: boolean("is_kev").notNull().default(false),
    kevDateAdded: date("kev_date_added"),
    kevDueDate: date("kev_due_date"),
    kevRansomware: boolean("kev_ransomware").notNull().default(false),
    kevNotes: text("kev_notes"),
    epssScore: real("epss_score"),
    epssPercentile: real("epss_percentile"),
    priorityScore: real("priority_score").notNull().default(0),
    triageStatus: text("triage_status").notNull().default("new"),
    triageNotes: text("triage_notes"),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    index("cves_published_idx").on(table.publishedAt),
    index("cves_priority_idx").on(table.priorityScore),
    index("cves_severity_idx").on(table.severity),
    index("cves_kev_idx").on(table.isKev),
  ]
);

export const watchlists = pgTable(
  "watchlists",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    userId: uuid("user_id").references(() => users.id, { onDelete: "cascade" }),
    name: text("name").notNull(),
    matchType: text("match_type").notNull(),
    pattern: text("pattern").notNull(),
    minCvss: real("min_cvss").notNull().default(7.0),
    kevOnly: boolean("kev_only").notNull().default(false),
    notifyEmail: boolean("notify_email").notNull().default(true),
    enabled: boolean("enabled").notNull().default(true),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [index("watchlists_user_idx").on(table.userId)]
);

export const cveAlerts = pgTable(
  "cve_alerts",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    cveId: text("cve_id")
      .notNull()
      .references(() => cves.cveId, { onDelete: "cascade" }),
    watchlistId: uuid("watchlist_id")
      .notNull()
      .references(() => watchlists.id, { onDelete: "cascade" }),
    status: text("status").notNull().default("new"),
    notifiedAt: timestamp("notified_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    uniqueIndex("cve_alerts_cve_watchlist_uq").on(table.cveId, table.watchlistId),
  ]
);

export interface IocMetadata {
  md5?: string | null;
  sha1?: string | null;
  sha256?: string | null;
  fileName?: string | null;
  fileType?: string | null;
  description?: string | null;
}

export const iocs = pgTable(
  "iocs",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    iocType: text("ioc_type").notNull(),
    value: text("value").notNull(),
    rawValue: text("raw_value"),
    port: integer("port"),
    ipNet: inet("ip_net"),
    source: text("source").notNull(),
    threatType: text("threat_type").notNull().default("malicious"),
    malwareFamily: text("malware_family"),
    confidence: integer("confidence").notNull().default(50),
    tags: jsonb("tags").$type<string[]>().notNull().default([]),
    referenceUrl: text("reference_url"),
    metadata: jsonb("metadata").$type<IocMetadata>().notNull().default({}),
    firstSeen: timestamp("first_seen", { withTimezone: true }).notNull().defaultNow(),
    lastSeen: timestamp("last_seen", { withTimezone: true }),
    expiresAt: timestamp("expires_at", { withTimezone: true }),
    isActive: boolean("is_active").notNull().default(true),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    uniqueIndex("iocs_type_value_source_uq").on(table.iocType, table.value, table.source),
    index("iocs_value_idx").on(table.value),
    index("iocs_source_idx").on(table.source),
    index("iocs_active_idx").on(table.isActive),
  ]
);

export const ipEnrichments = pgTable(
  "ip_enrichments",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    userId: uuid("user_id").references(() => users.id, { onDelete: "cascade" }),
    ip: text("ip").notNull(),
    riskScore: integer("risk_score").notNull().default(0),
    verdict: text("verdict").notNull().default("unknown"),
    summary: jsonb("summary").$type<Record<string, unknown>>().notNull().default({}),
    tier1Data: jsonb("tier1_data").$type<Record<string, unknown>>().notNull().default({}),
    tier2Data: jsonb("tier2_data").$type<Record<string, unknown>>(),
    matchedIocs: jsonb("matched_iocs").$type<Array<Record<string, unknown>>>().notNull().default([]),
    matchedCves: jsonb("matched_cves").$type<Array<Record<string, unknown>>>().notNull().default([]),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    uniqueIndex("ip_enrichments_user_ip_uq").on(table.userId, table.ip),
    index("ip_enrichments_updated_idx").on(table.updatedAt),
  ]
);

export const syncRuns = pgTable(
  "sync_runs",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    jobName: text("job_name").notNull(),
    status: text("status").notNull().default("running"),
    cursorState: jsonb("cursor_state").$type<Record<string, unknown>>().notNull().default({}),
    recordsFetched: integer("records_fetched").notNull().default(0),
    recordsUpserted: integer("records_upserted").notNull().default(0),
    errorSummary: text("error_summary"),
    startedAt: timestamp("started_at", { withTimezone: true }).notNull().defaultNow(),
    finishedAt: timestamp("finished_at", { withTimezone: true }),
  },
  (table) => [index("sync_runs_job_started_idx").on(table.jobName, table.startedAt)]
);

export const auditLogs = pgTable(
  "audit_logs",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    userId: uuid("user_id").references(() => users.id, { onDelete: "set null" }),
    actor: text("actor").notNull(),
    action: text("action").notNull(),
    target: text("target"),
    details: jsonb("details").$type<Record<string, unknown>>().notNull().default({}),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [index("audit_logs_created_idx").on(table.createdAt)]
);
