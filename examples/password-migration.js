import { hashPassword, needsRehash, verifyPassword } from '../src/auth/index.js';
import { createError } from '../src/shared/index.js';

const SCRYPT_PREFIX = '$scrypt$';

/**
 * Checks a password against a stored hash that may still be in the app's
 * previous format (bcrypt in Open-Tax-Break, argon2 in Legacy) and returns the
 * scrypt hash to store when the account should be upgraded.
 *
 * The app supplies `verifyLegacyHash(password, hash)` (e.g. `bcrypt.compare` or
 * `(password, hash) => argon2.verify(hash, password)`), so this package stays
 * free of runtime dependencies. Once every account has signed in at least once,
 * the app can drop the old library.
 *
 * @param {string} password
 * @param {string|null|undefined} storedHash `undefined` for unknown accounts; scrypt still runs.
 * @param {{verifyLegacyHash?: (password: string, hash: string) => boolean|Promise<boolean>, passwordOptions?: import('../src/auth/password.js').PasswordHashOptions}} [options]
 * @returns {Promise<{valid: boolean, upgradedHash?: string}>}
 */
export async function verifyAndUpgradePassword(password, storedHash, { verifyLegacyHash, passwordOptions } = {}) {
  if (typeof password !== 'string') {
    throw createError('AUTH_INVALID_PASSWORD', 'Password must be a string', { status: 400 });
  }
  if (typeof storedHash === 'string' && !storedHash.startsWith(SCRYPT_PREFIX)) {
    if (typeof verifyLegacyHash !== 'function' || !(await verifyLegacyHash(password, storedHash))) {
      return { valid: false };
    }
    return { valid: true, upgradedHash: await hashPassword(password, passwordOptions) };
  }

  if (!(await verifyPassword(password, storedHash, passwordOptions))) {
    return { valid: false };
  }
  return {
    valid: true,
    upgradedHash: needsRehash(/** @type {string} */ (storedHash), passwordOptions) ? await hashPassword(password, passwordOptions) : undefined
  };
}
