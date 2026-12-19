import { hashPassword, needsRehash, verifyPassword } from '../src/auth/index.js';
import { createError } from '../src/shared/index.js';

const SCRYPT_PREFIX = '$scrypt$';

/**
 * Checks a password against a stored hash that may still be in the app's
 * previous format (bcrypt in Open-Tax-Break, argon2 in Legacy) and returns the
 * scrypt hash to store when the account should be upgraded.
 *
 * The app supplies `verifyLegacyHash(password, hash)`, a dummy hash using the
 * legacy algorithm, and a time budget measured to exceed the slowest legacy
 * verification under production load. Check that budget as load and legacy
 * hash costs change: a verification exceeding it can still reveal an account.
 * Once every account is migrated, the app can drop the old library.
 *
 * @param {string} password
 * @param {string|null|undefined} storedHash `undefined` for unknown accounts; scrypt still runs.
 * @param {{verifyLegacyHash?: (password: string, hash: string) => boolean|Promise<boolean>, legacyDummyHash?: string, legacyVerificationBudgetMs?: number, passwordOptions?: import('../src/auth/password.js').PasswordHashOptions}} [options]
 * @returns {Promise<{valid: boolean, upgradedHash?: string}>}
 */
export async function verifyAndUpgradePassword(password, storedHash, { verifyLegacyHash, legacyDummyHash, legacyVerificationBudgetMs, passwordOptions } = {}) {
  if (typeof password !== 'string') {
    throw createError('AUTH_INVALID_PASSWORD', 'Password must be a string', { status: 400 });
  }
  if (verifyLegacyHash !== undefined && (typeof verifyLegacyHash !== 'function' || typeof legacyDummyHash !== 'string' || !legacyDummyHash || !Number.isFinite(legacyVerificationBudgetMs) || legacyVerificationBudgetMs <= 0 || legacyVerificationBudgetMs > 2_147_483_647)) {
    throw createError('AUTH_INVALID_PASSWORD_OPTIONS', 'Legacy verification requires a dummy hash and a time budget between 0 and 2147483647 ms', { status: 500 });
  }
  if (password.length === 0 || password.length > 1024) {
    return { valid: false };
  }

  const isLegacy = typeof storedHash === 'string' && !storedHash.startsWith(SCRYPT_PREFIX);
  let legacyValid = false;
  if (verifyLegacyHash) {
    const start = performance.now();
    const result = await verifyLegacyHash(password, isLegacy ? storedHash : legacyDummyHash);
    const remaining = legacyVerificationBudgetMs - (performance.now() - start);
    if (remaining > 0) {
      await new Promise((resolve) => setTimeout(resolve, Math.ceil(remaining)));
    }
    legacyValid = isLegacy && result;
  }
  if (legacyValid) {
    return { valid: true, upgradedHash: await hashPassword(password, passwordOptions) };
  }

  if (!(await verifyPassword(password, isLegacy ? undefined : storedHash, passwordOptions))) {
    return { valid: false };
  }
  return {
    valid: true,
    upgradedHash: needsRehash(/** @type {string} */ (storedHash), passwordOptions) ? await hashPassword(password, passwordOptions) : undefined
  };
}
