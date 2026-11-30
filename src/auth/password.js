import { randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { createError } from '../shared/errors.js';

const scryptAsync = promisify(scrypt);

// OWASP Password Storage Cheat Sheet baseline: N = 2^17, r = 8, p = 1 (~128 MiB per hash).
const DEFAULT_OPTIONS = Object.freeze({ cost: 2 ** 17, blockSize: 8, parallelization: 1 });
const SALT_BYTES = 16;
const KEY_BYTES = 32;
const MAX_PASSWORD_LENGTH = 1024;
const HASH_PATTERN = /^\$scrypt\$ln=(\d{1,2}),r=(\d{1,2}),p=(\d{1,2})\$([A-Za-z0-9+/]{22,86})\$([A-Za-z0-9+/]{22,86})$/;

/**
 * scrypt work factors: `cost` (N, a power of two from 2^10 to 2^20, at most
 * 2^15 when `blockSize` is 1), `blockSize` (r, 1-16), and `parallelization` (p, 1-16).
 * @typedef {{cost?: number, blockSize?: number, parallelization?: number}} PasswordHashOptions
 */

function resolveOptions(options) {
  const {
    cost = DEFAULT_OPTIONS.cost,
    blockSize = DEFAULT_OPTIONS.blockSize,
    parallelization = DEFAULT_OPTIONS.parallelization
  } = options ?? {};
  const validCost = Number.isInteger(cost) && cost >= 2 ** 10 && cost <= 2 ** 20 && (cost & (cost - 1)) === 0;
  // OpenSSL also requires N < 2^(16r), which only limits blockSize 1.
  if (!validCost || !isIntegerBetween(blockSize, 1, 16) || !isIntegerBetween(parallelization, 1, 16) || cost >= 2 ** (16 * blockSize)) {
    throw createError('AUTH_INVALID_PASSWORD_OPTIONS', 'Password hash options need cost as a power of two from 2^10 to 2^20 (at most 2^15 when blockSize is 1), and blockSize and parallelization from 1 to 16', { status: 500 });
  }
  return { cost, blockSize, parallelization };
}

function isIntegerBetween(value, min, max) {
  return Number.isInteger(value) && value >= min && value <= max;
}

function assertPasswordString(password) {
  if (typeof password !== 'string') {
    throw createError('AUTH_INVALID_PASSWORD', 'Password must be a string', { status: 400 });
  }
}

function hasAcceptableLength(password) {
  return password.length > 0 && password.length <= MAX_PASSWORD_LENGTH;
}

function invalidHash() {
  return createError('AUTH_INVALID_PASSWORD_HASH', 'Stored password hash is not a supported scrypt hash', { status: 500 });
}

function parseHash(hash) {
  const match = typeof hash === 'string' ? HASH_PATTERN.exec(hash) : null;
  if (!match) {
    throw invalidHash();
  }

  const [, logCost, blockSize, parallelization, salt, key] = match;
  let params;
  try {
    params = resolveOptions({ cost: 2 ** Number(logCost), blockSize: Number(blockSize), parallelization: Number(parallelization) });
  } catch {
    throw invalidHash();
  }

  const saltBytes = Buffer.from(salt, 'base64');
  const keyBytes = Buffer.from(key, 'base64');
  if (saltBytes.length < 16 || saltBytes.length > 64 || keyBytes.length < 16 || keyBytes.length > 64) {
    throw invalidHash();
  }
  return { ...params, salt: saltBytes, key: keyBytes };
}

/**
 * Passwords are NFKC-normalized (NIST SP 800-63B) so equivalent Unicode input
 * verifies. maxmem matches OpenSSL's scrypt allocation, 128 * r * (N + p + 2).
 */
function derive(password, salt, keyLength, { cost, blockSize, parallelization }) {
  return scryptAsync(password.normalize('NFKC'), salt, keyLength, {
    cost,
    blockSize,
    parallelization,
    maxmem: 128 * blockSize * (cost + parallelization + 2)
  });
}

/**
 * After a failed check against a hash stored with cheaper settings, runs extra
 * scrypt work so the check costs about as much as `target` (work grows with
 * N * r * p). Runs use power-of-two costs at the target's r and p, so none
 * needs more memory than `target`. Without this, raising the cost would make
 * accounts not yet rehashed fail faster than unknown ones, revealing which exist.
 */
async function padToTargetWork(password, salt, stored, target) {
  let missing = target.cost - (stored.cost * stored.blockSize * stored.parallelization) / (target.blockSize * target.parallelization);
  for (let cost = target.cost / 2; cost >= 2; cost /= 2) {
    if (missing >= cost) {
      missing -= cost;
      await derive(password, salt, KEY_BYTES, { ...target, cost });
    }
  }
}

function toBase64(buffer) {
  return buffer.toString('base64').replace(/=+$/, '');
}

/**
 * Hashes a password with scrypt on the libuv threadpool. The result is a PHC
 * string (`$scrypt$ln=17,r=8,p=1$<salt>$<hash>`) that records its own work
 * factors, so stored hashes keep verifying after the options change.
 *
 * @param {string} password 1 to 1024 characters.
 * @param {PasswordHashOptions} [options]
 * @returns {Promise<string>}
 */
export async function hashPassword(password, options) {
  const params = resolveOptions(options);
  assertPasswordString(password);
  if (!hasAcceptableLength(password)) {
    throw createError('AUTH_INVALID_PASSWORD', `Password must be 1 to ${MAX_PASSWORD_LENGTH} characters`, { status: 400 });
  }

  const salt = randomBytes(SALT_BYTES);
  const key = await derive(password, salt, KEY_BYTES, params);
  return `$scrypt$ln=${Math.log2(params.cost)},r=${params.blockSize},p=${params.parallelization}$${toBase64(salt)}$${toBase64(key)}`;
}

/**
 * Checks a password against a `hashPassword()` result in constant time.
 *
 * Pass `undefined` or `null` as the hash when the account does not exist:
 * scrypt still runs with `options` before returning false. A wrong password
 * for a hash stored with cheaper settings gets extra scrypt work up to
 * `options`, so failed checks take about the same time whether or not the
 * account exists, even after the cost is raised. Hashes stored with costlier
 * settings than `options` are not padded, so raise the cost but do not lower it.
 *
 * @param {string} password
 * @param {string|null|undefined} hash
 * @param {PasswordHashOptions} [options] Target work factors for unknown accounts and padding; match `hashPassword()`.
 * @returns {Promise<boolean>}
 */
export async function verifyPassword(password, hash, options) {
  const params = resolveOptions(options);
  assertPasswordString(password);
  const stored = hash === undefined || hash === null ? undefined : parseHash(hash);
  if (!hasAcceptableLength(password)) {
    return false;
  }

  if (stored === undefined) {
    await derive(password, randomBytes(SALT_BYTES), KEY_BYTES, params);
    return false;
  }

  const key = await derive(password, stored.salt, stored.key.length, stored);
  if (timingSafeEqual(key, stored.key)) {
    return true;
  }
  await padToTargetWork(password, stored.salt, stored, params);
  return false;
}

/**
 * Reports whether a stored hash was made with different work factors than
 * `options` (default: the OWASP baseline). Rehash after a successful
 * `verifyPassword()` to upgrade stored hashes.
 *
 * @param {string} hash
 * @param {PasswordHashOptions} [options]
 * @returns {boolean}
 */
export function needsRehash(hash, options) {
  const target = resolveOptions(options);
  const stored = parseHash(hash);
  return stored.cost !== target.cost
    || stored.blockSize !== target.blockSize
    || stored.parallelization !== target.parallelization
    || stored.key.length !== KEY_BYTES;
}
