import "server-only";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { and, eq, gt, isNull, ne } from "drizzle-orm";
import {
  getDb,
  isDatabaseConfigured,
  passwordResetTokens,
  userApiKeys,
  users,
} from "@/db";
import {
  decryptApiKey,
  encryptApiKey,
  generateResetToken,
  hashPassword,
  hashResetToken,
  maskApiKey,
  verifyPassword,
} from "@/lib/security/crypto";

export const API_PROVIDERS = [
  "nvd",
  "abuseipdb",
  "abusech",
  "virustotal",
  "greynoise",
  "shodan",
  "otx",
  "ipinfo",
  "resend",
] as const;

export type ApiProvider = (typeof API_PROVIDERS)[number];

export interface UserRecord {
  id: string;
  name: string;
  email: string;
  contact: string | null;
  jobTitle?: string | null;
  role: string;
  createdAt: string;
}

export interface ProviderKeySummary {
  provider: ApiProvider;
  configured: boolean;
  source: "user" | "env" | "none";
  hint: string | null;
  updatedAt: string | null;
}

interface LocalDevStore {
  users: Array<{
    id: string;
    name: string;
    email: string;
    contact: string | null;
    jobTitle?: string | null;
    passwordHash: string;
    role: string;
    createdAt: string;
  }>;
  apiKeys: Array<{
    userId: string;
    provider: ApiProvider;
    encryptedKey: string;
    keyHint: string;
    updatedAt: string;
  }>;
  resetTokens: Array<{
    id: string;
    userId: string;
    tokenHash: string;
    expiresAt: string;
    usedAt: string | null;
  }>;
}

const DEV_STORE_PATH = path.join(process.cwd(), ".godseye-dev.json");

function canUseLocalDevStore(): boolean {
  return !isDatabaseConfigured() && process.env.NODE_ENV !== "production";
}

function readDevStore(): LocalDevStore {
  try {
    if (!fs.existsSync(DEV_STORE_PATH)) {
      return { users: [], apiKeys: [], resetTokens: [] };
    }
    const raw = fs.readFileSync(DEV_STORE_PATH, "utf8");
    const parsed = JSON.parse(raw) as Partial<LocalDevStore>;
    return {
      users: parsed.users ?? [],
      apiKeys: parsed.apiKeys ?? [],
      resetTokens: parsed.resetTokens ?? [],
    };
  } catch {
    return { users: [], apiKeys: [], resetTokens: [] };
  }
}

function writeDevStore(store: LocalDevStore): void {
  fs.writeFileSync(DEV_STORE_PATH, JSON.stringify(store, null, 2), "utf8");
}

function getEnvKeyForProvider(provider: ApiProvider): string | null {
  const map: Record<ApiProvider, string | undefined> = {
    nvd: process.env.NVD_API_KEY,
    abuseipdb: process.env.ABUSEIPDB_API_KEY,
    abusech: process.env.ABUSECH_AUTH_KEY,
    virustotal: process.env.VIRUSTOTAL_API_KEY,
    greynoise: process.env.GREYNOISE_API_KEY,
    shodan: process.env.SHODAN_API_KEY,
    otx: process.env.OTX_API_KEY,
    ipinfo: process.env.IPINFO_TOKEN,
    resend: process.env.RESEND_API_KEY,
  };
  const val = map[provider]?.trim();
  if (!val || val.startsWith("your-")) return null;
  return val;
}

export async function userExistsByEmail(rawEmail: string): Promise<boolean> {
  const email = rawEmail.trim().toLowerCase();
  if (!email) return false;

  if (isDatabaseConfigured()) {
    const db = getDb();
    const existing = await db
      .select({ id: users.id })
      .from(users)
      .where(eq(users.email, email))
      .limit(1);
    return existing.length > 0;
  }

  if (canUseLocalDevStore()) {
    const store = readDevStore();
    return store.users.some((u) => u.email.toLowerCase() === email);
  }

  return false;
}

export function isConfiguredAdminEmail(rawEmail: string | null | undefined): boolean {
  const email = rawEmail?.trim().toLowerCase();
  if (!email) return false;
  const configured = new Set<string>();
  const addList = (val: string | undefined) => {
    if (!val) return;
    for (const part of val.split(",")) {
      const cleaned = part.trim().replace(/^["']+|["']+$/g, "").toLowerCase();
      if (cleaned && cleaned.includes("@") && !cleaned.endsWith("yourdomain.com")) {
        configured.add(cleaned);
      }
    }
  };
  addList(process.env.ADMIN_EMAILS);
  addList(process.env.ADMIN_ALERT_EMAIL);
  addList(process.env.GMAIL_USER);
  return configured.has(email);
}

export async function createUserAccount(input: {
  name: string;
  email: string;
  contact?: string | null;
  jobTitle?: string | null;
  password: string;
}): Promise<UserRecord> {
  const email = input.email.trim().toLowerCase();
  const name = input.name.trim();
  const contact = input.contact?.trim() || null;
  const jobTitle = input.jobTitle?.trim() || null;
  const passwordHash = hashPassword(input.password);
  const initialRole = isConfiguredAdminEmail(email) ? "admin" : "analyst";

  if (isDatabaseConfigured()) {
    const db = getDb();
    const existing = await db
      .select({ id: users.id })
      .from(users)
      .where(eq(users.email, email))
      .limit(1);

    if (existing.length > 0) {
      throw new Error("An account with this email already exists.");
    }

    const [created] = await db
      .insert(users)
      .values({
        name,
        email,
        contact,
        jobTitle,
        passwordHash,
        role: initialRole,
      })
      .returning();

    return {
      id: created.id,
      name: created.name,
      email: created.email,
      contact: created.contact,
      jobTitle: created.jobTitle,
      role: created.role,
      createdAt: created.createdAt.toISOString(),
    };
  }

  if (!canUseLocalDevStore()) {
    throw new Error("DATABASE_URL is required in production to create accounts.");
  }

  const store = readDevStore();
  if (store.users.some((u) => u.email === email)) {
    throw new Error("An account with this email already exists.");
  }

  const user = {
    id: crypto.randomUUID(),
    name,
    email,
    contact,
    jobTitle,
    passwordHash,
    role: initialRole,
    createdAt: new Date().toISOString(),
  };
  store.users.push(user);
  writeDevStore(store);

  return {
    id: user.id,
    name: user.name,
    email: user.email,
    contact: user.contact,
    jobTitle: user.jobTitle,
    role: user.role,
    createdAt: user.createdAt,
  };
}

export async function authenticateUser(
  emailInput: string,
  password: string
): Promise<UserRecord | null> {
  const email = emailInput.trim().toLowerCase();
  if (!email || !password) return null;

  if (isDatabaseConfigured()) {
    const db = getDb();
    const [row] = await db
      .select()
      .from(users)
      .where(eq(users.email, email))
      .limit(1);
    if (!row) return null;
    if (!verifyPassword(password, row.passwordHash)) return null;
    let role = row.role;
    if (role !== "admin" && isConfiguredAdminEmail(row.email)) {
      role = "admin";
      await db.update(users).set({ role: "admin" }).where(eq(users.id, row.id)).catch(() => {});
    }
    return {
      id: row.id,
      name: row.name,
      email: row.email,
      contact: row.contact,
      jobTitle: row.jobTitle,
      role,
      createdAt: row.createdAt.toISOString(),
    };
  }

  if (!canUseLocalDevStore()) return null;

  const store = readDevStore();
  const found = store.users.find((u) => u.email === email);
  if (!found) return null;
  if (!verifyPassword(password, found.passwordHash)) return null;
  let role = found.role;
  if (role !== "admin" && isConfiguredAdminEmail(found.email)) {
    role = "admin";
    found.role = "admin";
    writeDevStore(store);
  }
  return {
    id: found.id,
    name: found.name,
    email: found.email,
    contact: found.contact ?? null,
    jobTitle: found.jobTitle ?? null,
    role,
    createdAt: found.createdAt,
  };
}

export async function getUserProfile(userId: string): Promise<UserRecord | null> {
  if (isDatabaseConfigured()) {
    const db = getDb();
    const [row] = await db
      .select()
      .from(users)
      .where(eq(users.id, userId))
      .limit(1);
    if (!row) return null;
    return {
      id: row.id,
      name: row.name,
      email: row.email,
      contact: row.contact,
      jobTitle: row.jobTitle,
      role: row.role,
      createdAt: row.createdAt.toISOString(),
    };
  }

  if (!canUseLocalDevStore()) return null;
  const store = readDevStore();
  const found = store.users.find((u) => u.id === userId);
  if (!found) return null;
  return {
    id: found.id,
    name: found.name,
    email: found.email,
    contact: found.contact ?? null,
    jobTitle: found.jobTitle ?? null,
    role: found.role,
    createdAt: found.createdAt,
  };
}

export async function updateUserProfile(
  userId: string,
  input: { name: string; email: string; contact?: string | null; jobTitle?: string | null }
): Promise<UserRecord> {
  const name = input.name.trim();
  const email = input.email.trim().toLowerCase();
  const contact = input.contact?.trim() || null;
  const jobTitle = input.jobTitle === undefined ? undefined : input.jobTitle?.trim() || null;

  if (isDatabaseConfigured()) {
    const db = getDb();
    const clash = await db
      .select({ id: users.id })
      .from(users)
      .where(and(eq(users.email, email), ne(users.id, userId)))
      .limit(1);
    if (clash.length > 0) {
      throw new Error("That email is already in use by another account.");
    }

    const [updated] = await db
      .update(users)
      .set({
        name,
        email,
        contact,
        ...(jobTitle !== undefined ? { jobTitle } : {}),
      })
      .where(eq(users.id, userId))
      .returning();

    if (!updated) throw new Error("User account not found.");
    return {
      id: updated.id,
      name: updated.name,
      email: updated.email,
      contact: updated.contact,
      jobTitle: updated.jobTitle,
      role: updated.role,
      createdAt: updated.createdAt.toISOString(),
    };
  }

  if (!canUseLocalDevStore()) {
    throw new Error("DATABASE_URL is required in production.");
  }

  const store = readDevStore();
  if (store.users.some((u) => u.email === email && u.id !== userId)) {
    throw new Error("That email is already in use by another account.");
  }
  const found = store.users.find((u) => u.id === userId);
  if (!found) throw new Error("User account not found.");

  found.name = name;
  found.email = email;
  found.contact = contact;
  if (jobTitle !== undefined) {
    found.jobTitle = jobTitle;
  }
  writeDevStore(store);

  return {
    id: found.id,
    name: found.name,
    email: found.email,
    contact: found.contact,
    jobTitle: found.jobTitle ?? null,
    role: found.role,
    createdAt: found.createdAt,
  };
}

export async function changeUserPassword(
  userId: string,
  currentPassword: string,
  newPassword: string
): Promise<void> {
  const newHash = hashPassword(newPassword);

  if (isDatabaseConfigured()) {
    const db = getDb();
    const [row] = await db.select().from(users).where(eq(users.id, userId)).limit(1);
    if (!row) throw new Error("User account not found.");
    if (!verifyPassword(currentPassword, row.passwordHash)) {
      throw new Error("Current password is incorrect.");
    }
    await db.update(users).set({ passwordHash: newHash }).where(eq(users.id, userId));
    return;
  }

  if (!canUseLocalDevStore()) {
    throw new Error("DATABASE_URL is required in production.");
  }

  const store = readDevStore();
  const found = store.users.find((u) => u.id === userId);
  if (!found) throw new Error("User account not found.");
  if (!verifyPassword(currentPassword, found.passwordHash)) {
    throw new Error("Current password is incorrect.");
  }
  found.passwordHash = newHash;
  writeDevStore(store);
}

export async function createPasswordResetToken(emailInput: string): Promise<{
  rawToken: string;
  user: UserRecord;
} | null> {
  const email = emailInput.trim().toLowerCase();
  const { rawToken, tokenHash } = generateResetToken();
  const expiresAt = new Date(Date.now() + 30 * 60 * 1000);

  if (isDatabaseConfigured()) {
    const db = getDb();
    const [row] = await db.select().from(users).where(eq(users.email, email)).limit(1);
    if (!row) return null;

    await db.insert(passwordResetTokens).values({
      userId: row.id,
      tokenHash,
      expiresAt,
    });

    return {
      rawToken,
      user: {
        id: row.id,
        name: row.name,
        email: row.email,
        contact: row.contact,
        role: row.role,
        createdAt: row.createdAt.toISOString(),
      },
    };
  }

  if (!canUseLocalDevStore()) return null;

  const store = readDevStore();
  const found = store.users.find((u) => u.email === email);
  if (!found) return null;

  store.resetTokens.push({
    id: crypto.randomUUID(),
    userId: found.id,
    tokenHash,
    expiresAt: expiresAt.toISOString(),
    usedAt: null,
  });
  writeDevStore(store);

  return {
    rawToken,
    user: {
      id: found.id,
      name: found.name,
      email: found.email,
      contact: found.contact ?? null,
      role: found.role,
      createdAt: found.createdAt,
    },
  };
}

export async function consumePasswordResetToken(
  rawToken: string,
  newPassword: string
): Promise<void> {
  const tokenHash = hashResetToken(rawToken);
  const newHash = hashPassword(newPassword);
  const now = new Date();

  if (isDatabaseConfigured()) {
    const db = getDb();
    const [tokenRow] = await db
      .select()
      .from(passwordResetTokens)
      .where(
        and(
          eq(passwordResetTokens.tokenHash, tokenHash),
          isNull(passwordResetTokens.usedAt),
          gt(passwordResetTokens.expiresAt, now)
        )
      )
      .limit(1);

    if (!tokenRow) {
      throw new Error("Reset link is invalid or has expired.");
    }

    await db
      .update(users)
      .set({ passwordHash: newHash })
      .where(eq(users.id, tokenRow.userId));
    await db
      .update(passwordResetTokens)
      .set({ usedAt: now })
      .where(eq(passwordResetTokens.id, tokenRow.id));
    return;
  }

  if (!canUseLocalDevStore()) {
    throw new Error("DATABASE_URL is required in production.");
  }

  const store = readDevStore();
  const tokenRow = store.resetTokens.find(
    (t) =>
      t.tokenHash === tokenHash &&
      t.usedAt === null &&
      new Date(t.expiresAt).getTime() > now.getTime()
  );

  if (!tokenRow) {
    throw new Error("Reset link is invalid or has expired.");
  }

  const user = store.users.find((u) => u.id === tokenRow.userId);
  if (!user) throw new Error("User account not found.");

  user.passwordHash = newHash;
  tokenRow.usedAt = now.toISOString();
  writeDevStore(store);
}

export async function saveUserApiKey(
  userId: string,
  provider: ApiProvider,
  rawKey: string
): Promise<ProviderKeySummary> {
  const trimmed = rawKey.trim();
  const encryptedKey = encryptApiKey(trimmed);
  const keyHint = maskApiKey(trimmed);
  const now = new Date();

  if (isDatabaseConfigured()) {
    const db = getDb();
    await db
      .insert(userApiKeys)
      .values({
        userId,
        provider,
        encryptedKey,
        keyHint,
        updatedAt: now,
      })
      .onConflictDoUpdate({
        target: [userApiKeys.userId, userApiKeys.provider],
        set: {
          encryptedKey,
          keyHint,
          updatedAt: now,
        },
      });
  } else if (canUseLocalDevStore()) {
    const store = readDevStore();
    const idx = store.apiKeys.findIndex(
      (k) => k.userId === userId && k.provider === provider
    );
    const entry = {
      userId,
      provider,
      encryptedKey,
      keyHint,
      updatedAt: now.toISOString(),
    };
    if (idx >= 0) store.apiKeys[idx] = entry;
    else store.apiKeys.push(entry);
    writeDevStore(store);
  } else {
    throw new Error("DATABASE_URL must be configured to store API keys.");
  }

  return {
    provider,
    configured: true,
    source: "user",
    hint: keyHint,
    updatedAt: now.toISOString(),
  };
}

export async function deleteUserApiKey(
  userId: string,
  provider: ApiProvider
): Promise<void> {
  if (isDatabaseConfigured()) {
    const db = getDb();
    await db
      .delete(userApiKeys)
      .where(and(eq(userApiKeys.userId, userId), eq(userApiKeys.provider, provider)));
    return;
  }

  if (canUseLocalDevStore()) {
    const store = readDevStore();
    store.apiKeys = store.apiKeys.filter(
      (k) => !(k.userId === userId && k.provider === provider)
    );
    writeDevStore(store);
  }
}

export async function listUserApiKeySummaries(
  userId: string
): Promise<ProviderKeySummary[]> {
  const userRows = new Map<string, { keyHint: string; updatedAt: string }>();

  if (isDatabaseConfigured()) {
    const db = getDb();
    const rows = await db
      .select({
        provider: userApiKeys.provider,
        keyHint: userApiKeys.keyHint,
        updatedAt: userApiKeys.updatedAt,
      })
      .from(userApiKeys)
      .where(eq(userApiKeys.userId, userId));

    for (const r of rows) {
      userRows.set(r.provider, {
        keyHint: r.keyHint,
        updatedAt: r.updatedAt.toISOString(),
      });
    }
  } else if (canUseLocalDevStore()) {
    const store = readDevStore();
    for (const r of store.apiKeys) {
      if (r.userId === userId) {
        userRows.set(r.provider, {
          keyHint: r.keyHint,
          updatedAt: r.updatedAt,
        });
      }
    }
  }

  return API_PROVIDERS.map((provider) => {
    const userHit = userRows.get(provider);
    if (userHit) {
      return {
        provider,
        configured: true,
        source: "user",
        hint: userHit.keyHint,
        updatedAt: userHit.updatedAt,
      };
    }
    const envVal = getEnvKeyForProvider(provider);
    if (envVal) {
      return {
        provider,
        configured: true,
        source: "env",
        hint: maskApiKey(envVal),
        updatedAt: null,
      };
    }
    return {
      provider,
      configured: false,
      source: "none",
      hint: null,
      updatedAt: null,
    };
  });
}

export async function resolveUserProviderKey(
  userId: string | undefined | null,
  provider: ApiProvider
): Promise<string | null> {
  if (userId) {
    if (isDatabaseConfigured()) {
      const db = getDb();
      const [row] = await db
        .select({ encryptedKey: userApiKeys.encryptedKey })
        .from(userApiKeys)
        .where(and(eq(userApiKeys.userId, userId), eq(userApiKeys.provider, provider)))
        .limit(1);
      if (row) {
        try {
          return decryptApiKey(row.encryptedKey);
        } catch {
          return null;
        }
      }
    } else if (canUseLocalDevStore()) {
      const store = readDevStore();
      const row = store.apiKeys.find(
        (k) => k.userId === userId && k.provider === provider
      );
      if (row) {
        try {
          return decryptApiKey(row.encryptedKey);
        } catch {
          return null;
        }
      }
    }
  }

  return getEnvKeyForProvider(provider);
}

export async function resolveAllKeysForUser(
  userId: string | undefined | null
): Promise<Record<ApiProvider, string | null>> {
  const entries = await Promise.all(
    API_PROVIDERS.map(async (p) => [p, await resolveUserProviderKey(userId, p)] as const)
  );
  return Object.fromEntries(entries) as Record<ApiProvider, string | null>;
}
