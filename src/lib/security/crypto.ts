import crypto from "node:crypto";

function getAesKey(): Buffer {
  const secret =
    process.env.KEY_ENCRYPTION_SECRET?.trim() ||
    process.env.AUTH_SECRET?.trim() ||
    "gods-eye-local-dev-ephemeral-key-change-in-prod";
  return crypto.createHash("sha256").update(secret).digest();
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, salt, 64).toString("hex");
  return `scrypt:${salt}:${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(":");
  if (parts.length !== 3 || parts[0] !== "scrypt") return false;
  const [, salt, hexDigest] = parts;
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(hexDigest, "hex");
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

export function encryptApiKey(plaintext: string): string {
  const key = getAesKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString("base64")}.${tag.toString("base64")}.${encrypted.toString("base64")}`;
}

export function decryptApiKey(payload: string): string {
  const parts = payload.split(".");
  if (parts.length !== 3) {
    throw new Error("Invalid encrypted key format");
  }
  const [ivB64, tagB64, dataB64] = parts;
  const key = getAesKey();
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    key,
    Buffer.from(ivB64, "base64")
  );
  decipher.setAuthTag(Buffer.from(tagB64, "base64"));
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(dataB64, "base64")),
    decipher.final(),
  ]);
  return decrypted.toString("utf8");
}

export function maskApiKey(rawKey: string): string {
  const trimmed = rawKey.trim();
  if (trimmed.length <= 4) return "••••";
  return `••••${trimmed.slice(-4)}`;
}

export function generateResetToken(): { rawToken: string; tokenHash: string } {
  const rawToken = crypto.randomBytes(32).toString("hex");
  const tokenHash = hashResetToken(rawToken);
  return { rawToken, tokenHash };
}

export function hashResetToken(rawToken: string): string {
  return crypto.createHash("sha256").update(rawToken.trim()).digest("hex");
}

interface SignupTokenPayload {
  typ: "signup_invite";
  email: string;
  exp: number;
  jti: string;
}

export function createSignupToken(email: string, ttlMinutes = 30): string {
  const payload: SignupTokenPayload = {
    typ: "signup_invite",
    email: email.trim().toLowerCase(),
    exp: Date.now() + ttlMinutes * 60_000,
    jti: crypto.randomBytes(8).toString("hex"),
  };
  const encrypted = encryptApiKey(JSON.stringify(payload));
  return Buffer.from(encrypted, "utf8").toString("base64url");
}

export function verifySignupToken(
  rawToken: string
): { valid: true; email: string } | { valid: false; reason: string } {
  try {
    const trimmed = rawToken.trim();
    if (!trimmed) {
      return { valid: false, reason: "Missing account verification token." };
    }
    const encrypted = Buffer.from(trimmed, "base64url").toString("utf8");
    const decrypted = decryptApiKey(encrypted);
    const parsed = JSON.parse(decrypted) as Partial<SignupTokenPayload>;
    if (
      parsed.typ !== "signup_invite" ||
      typeof parsed.email !== "string" ||
      !parsed.email.includes("@") ||
      typeof parsed.exp !== "number"
    ) {
      return { valid: false, reason: "Invalid account verification link." };
    }
    if (Date.now() > parsed.exp) {
      return {
        valid: false,
        reason: "This account creation link has expired. Request a new link on Sign Up.",
      };
    }
    return { valid: true, email: parsed.email.trim().toLowerCase() };
  } catch {
    return { valid: false, reason: "Invalid or corrupted account creation link." };
  }
}
