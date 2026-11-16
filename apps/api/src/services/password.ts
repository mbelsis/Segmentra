import bcrypt from 'bcrypt';
import { randomBytes } from 'node:crypto';
import { z } from 'zod';

/**
 * bcrypt cost for every local password hash. packages/db/scripts/seed-roles.js uses the same value
 * (it cannot import this module): keep the two in sync. The dummy hash below uses it too, so an unknown
 * username costs the same as a real password check.
 */
export const SALT_ROUNDS = 12;

/** bcrypt only uses the first 72 bytes of a password: longer ones are refused instead of silently truncated. */
export const PASSWORD_MAX_BYTES = 72;

/** Minimum password length: 12 characters in production, 8 otherwise (labs and local development). */
export function passwordMinLength(nodeEnv: string | undefined = process.env.NODE_ENV): number {
  return nodeEnv === 'production' ? 12 : 8;
}

/**
 * The one password policy for every way a local password is set (admin create and reset, change-password,
 * bootstrap). The seed checks SEGMENTRA_ADMIN_PASSWORD with the same production minimum.
 */
export function passwordSchema(nodeEnv: string | undefined = process.env.NODE_ENV) {
  const min = passwordMinLength(nodeEnv);
  return z
    .string()
    .min(min, `Password must be at least ${min} characters.`)
    .refine((value) => Buffer.byteLength(value, 'utf8') <= PASSWORD_MAX_BYTES, `Password must be at most ${PASSWORD_MAX_BYTES} bytes (UTF-8).`);
}

/** First human-readable message of a failed zod parse (for the 400 response body). */
export function firstIssueMessage(error: z.ZodError, fallback = 'Invalid request body.'): string {
  return error.issues[0]?.message || fallback;
}

export async function hashPassword(password: string): Promise<string> {
  return bcrypt.hash(password, SALT_ROUNDS);
}

export async function verifyPassword(password: string, hash: string): Promise<boolean> {
  return bcrypt.compare(password, hash);
}

/** True when a stored hash was made with another cost than SALT_ROUNDS (rehash it after a successful login). */
export function needsRehash(hash: string): boolean {
  try {
    return bcrypt.getRounds(hash) !== SALT_ROUNDS;
  } catch {
    return false;
  }
}

// Hash of a random secret at the configured cost, computed once on first use. Comparing against it
// costs the same as checking a real password and can never succeed.
let dummyHash: Promise<string> | null = null;
function getDummyHash(): Promise<string> {
  dummyHash ??= bcrypt.hash(randomBytes(32).toString('hex'), SALT_ROUNDS).catch((e) => {
    dummyHash = null;
    throw e;
  });
  return dummyHash;
}

/**
 * Spend one bcrypt comparison without a real hash (unknown user, or a user without a local password), so
 * that login response times do not reveal which usernames exist. Always resolves to false.
 */
export async function burnPasswordCheck(password: string): Promise<false> {
  try {
    await bcrypt.compare(password, await getDummyHash());
  } catch {
    // timing equalisation only; never fail the request because of it
  }
  return false;
}
