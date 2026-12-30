import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { createAuditor } from '../shared/audit.js';
import { decryptJSON, encryptJSON } from '../shared/crypto.js';
import { createError } from '../shared/errors.js';
import { assertRecordStore, hashKey, updateRecord } from '../shared/record-store.js';

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const RECOVERY_CODE_COUNT = 10;

function base32Encode(bytes) {
  let bits = '';
  for (const byte of bytes) {
    bits += byte.toString(2).padStart(8, '0');
  }
  return (bits.match(/.{1,5}/g) ?? []).map((chunk) => BASE32[Number.parseInt(chunk.padEnd(5, '0'), 2)]).join('');
}

function base32Decode(text) {
  const bits = [...text.toUpperCase().replace(/[\s=]/g, '')].map((character) => {
    const value = BASE32.indexOf(character);
    if (value < 0) {
      throw createError('AUTH_INVALID_TOTP_SECRET', 'TOTP secrets must be base32', { status: 400 });
    }
    return value.toString(2).padStart(5, '0');
  }).join('');
  return Buffer.from((bits.match(/.{8}/g) ?? []).map((byte) => Number.parseInt(byte, 2)));
}

/** 160-bit base32 secret, the size RFC 4226 recommends. */
export function generateTotpSecret() {
  return base32Encode(randomBytes(20));
}

/**
 * RFC 6238 code (HMAC-SHA-1, 30-second steps), the variant every authenticator
 * app supports.
 * @param {string} secret
 * @param {{time?: number, digits?: number}} [options] `time` in epoch milliseconds.
 * @returns {string}
 */
export function totpCode(secret, { time = Date.now(), digits = 6 } = {}) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(time / 30_000)));
  const digest = createHmac('sha1', base32Decode(secret)).update(counter).digest();
  const offset = digest[digest.length - 1] & 0xf;
  return String((digest.readUInt32BE(offset) & 0x7fffffff) % 10 ** digits).padStart(digits, '0');
}

/** `otpauth://` URI to show as a QR code. @param {{secret: string, issuer: string, accountName: string}} options @returns {string} */
export function totpUri({ secret, issuer, accountName }) {
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(accountName)}`;
  return `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
}

function equalStrings(a, b) {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}

const hashRecoveryCode = (code) => createHash('sha256').update(code).digest('base64url');
const normalizeRecoveryCode = (code) => (typeof code === 'string' ? code.slice(0, 64).toUpperCase().replace(/[\s-]/g, '') : '');

// 80 random bits per code: too many to guess offline from a plain SHA-256.
const generateRecoveryCodes = () => Array.from({ length: RECOVERY_CODE_COUNT }, () => base32Encode(randomBytes(10)).match(/.{4}/g).join('-'));

/**
 * TOTP second factor with recovery codes.
 *
 * - Secrets are encrypted with `encryptionKey` whatever the store does, since
 *   verifying needs them back; recovery codes are only stored hashed.
 * - Each code works once: the last accepted time step is recorded, so a code
 *   seen over someone's shoulder cannot be replayed within its window.
 * - `maxAttempts` wrong codes in a row lock the factor for `lockoutSeconds`.
 *   Every attempt is a versioned write, so parallel guesses cannot dodge it.
 *
 * Call `verify()` only after the first factor succeeded, then put the result's
 * method in the token with `createAuthenticationClaims()`.
 *
 * @param {{store: import('../shared/record-store.js').RecordStore, encryptionKey: string, issuer: string, maxAttempts?: number, lockoutSeconds?: number, enrolmentTtlSeconds?: number, audit?: import('../shared/audit.js').AuditSinkLike, now?: () => number}} options
 */
export function createTotpService({ store, encryptionKey, issuer, maxAttempts = 5, lockoutSeconds = 900, enrolmentTtlSeconds = 600, audit, now = () => Date.now() }) {
  if (![maxAttempts, lockoutSeconds, enrolmentTtlSeconds].every((value) => Number.isSafeInteger(value) && value > 0)) {
    throw createError('AUTH_INVALID_TOTP_CONFIG', 'maxAttempts, lockoutSeconds and enrolmentTtlSeconds must be positive whole numbers', { status: 500 });
  }
  assertRecordStore(store);
  if (typeof issuer !== 'string' || issuer.length === 0) {
    throw createError('AUTH_INVALID_TOTP_CONFIG', 'TOTP needs an issuer name', { status: 500 });
  }
  // Fails now rather than on the first enrolment when the key is unusable.
  encryptJSON('', encryptionKey);
  const auditor = createAuditor(audit);
  const activeKey = (subject) => `totp:${hashKey(subject)}`;
  const pendingKey = (subject) => `totp-pending:${hashKey(subject)}`;

  const invalidCode = () => createError('AUTH_INVALID_MFA_CODE', 'The code is incorrect or was already used', { status: 401 });
  const notEnrolled = () => createError('AUTH_MFA_NOT_ENROLLED', 'No authenticator app is set up', { status: 409 });

  /** Time step matching `code`, allowing one step of clock drift each way. */
  function matchingStep(secret, code) {
    let matched;
    for (const drift of [-1, 0, 1]) {
      const time = now() + drift * 30_000;
      if (equalStrings(totpCode(secret, { time }), typeof code === 'string' ? code : '')) {
        matched = Math.floor(time / 30_000);
      }
    }
    return matched;
  }

  /**
   * Runs one attempt under the lockout. `check` returns the state to store on
   * success, or undefined for a wrong code.
   */
  async function attempt(subject, check) {
    let error;
    await updateRecord(store, activeKey(subject), (record) => {
      error = undefined;
      if (!record) {
        throw notEnrolled();
      }
      const state = record.value;
      if (state.lockedUntil > now()) {
        throw createError('AUTH_MFA_LOCKED', 'Too many incorrect codes; try again later', {
          status: 429,
          details: { retryAfterSeconds: Math.ceil((state.lockedUntil - now()) / 1000) }
        });
      }
      const accepted = check(state);
      if (accepted) {
        return { value: { ...accepted, failures: 0, lockedUntil: 0 } };
      }
      error = invalidCode();
      const failures = state.failures + 1;
      return { value: failures >= maxAttempts ? { ...state, failures: 0, lockedUntil: now() + lockoutSeconds * 1000 } : { ...state, failures } };
    });
    if (error) {
      throw error;
    }
  }

  return {
    /**
     * Starts enrolment. Nothing changes until `confirmEnrolment()`.
     * @param {{subject: string, accountName: string}} input
     * @returns {Promise<{secret: string, uri: string}>}
     */
    async beginEnrolment({ subject, accountName }) {
      if (await store.get(activeKey(subject))) {
        throw createError('AUTH_MFA_ALREADY_ENROLLED', 'Disable the current authenticator app first', { status: 409 });
      }
      const secret = generateTotpSecret();
      await updateRecord(store, pendingKey(subject), () => ({
        value: { secret: encryptJSON(secret, encryptionKey) },
        expiresAt: now() + enrolmentTtlSeconds * 1000
      }));
      return { secret, uri: totpUri({ secret, issuer, accountName }) };
    },

    /**
     * Proves the app works, turns the factor on and returns the recovery
     * codes, which cannot be shown again.
     * @param {{subject: string, code: any}} input
     * @returns {Promise<{recoveryCodes: string[]}>}
     */
    async confirmEnrolment({ subject, code }) {
      return auditor.run({ action: 'auth.totp.enrol', actor: subject, target: subject }, async () => {
        const pending = await store.get(pendingKey(subject));
        if (!pending) {
          throw notEnrolled();
        }
        const step = matchingStep(decryptJSON(pending.value.secret, encryptionKey), code);
        if (step === undefined) {
          throw invalidCode();
        }
        const recoveryCodes = generateRecoveryCodes();
        const value = {
          secret: pending.value.secret,
          lastStep: step,
          recoveryHashes: recoveryCodes.map((recoveryCode) => hashRecoveryCode(normalizeRecoveryCode(recoveryCode))),
          failures: 0,
          lockedUntil: 0
        };
        if (!(await store.insert(activeKey(subject), value))) {
          throw createError('AUTH_MFA_ALREADY_ENROLLED', 'Disable the current authenticator app first', { status: 409 });
        }
        await store.delete(pendingKey(subject));
        return { recoveryCodes };
      });
    },

    /** @param {{subject: string, code: any}} input @returns {Promise<{method: 'otp'}>} */
    async verify({ subject, code }) {
      await auditor.run({ action: 'auth.totp.verify', actor: subject, target: subject }, () => attempt(subject, (state) => {
        const step = matchingStep(decryptJSON(state.secret, encryptionKey), code);
        return step === undefined || step <= state.lastStep ? undefined : { ...state, lastStep: step };
      }));
      return { method: 'otp' };
    },

    /**
     * Uses up one recovery code.
     * @param {{subject: string, code: any}} input
     * @returns {Promise<{method: 'recovery', remaining: number}>}
     */
    async verifyRecoveryCode({ subject, code }) {
      let remaining = 0;
      const provided = hashRecoveryCode(normalizeRecoveryCode(code));
      await auditor.run({ action: 'auth.recovery-code.verify', actor: subject, target: subject }, () => attempt(subject, (state) => {
        const recoveryHashes = state.recoveryHashes.filter((hash) => !equalStrings(hash, provided));
        remaining = recoveryHashes.length;
        return remaining === state.recoveryHashes.length ? undefined : { ...state, recoveryHashes };
      }));
      return { method: 'recovery', remaining };
    },

    /** Replaces every recovery code. @param {{subject: string}} input @returns {Promise<{recoveryCodes: string[]}>} */
    async regenerateRecoveryCodes({ subject }) {
      const recoveryCodes = generateRecoveryCodes();
      const recoveryHashes = recoveryCodes.map((code) => hashRecoveryCode(normalizeRecoveryCode(code)));
      await auditor.run({ action: 'auth.recovery-code.regenerate', actor: subject, target: subject }, () => updateRecord(store, activeKey(subject), (record) => {
        if (!record) {
          throw notEnrolled();
        }
        return { value: { ...record.value, recoveryHashes } };
      }));
      return { recoveryCodes };
    },

    /** @param {{subject: string}} input @returns {Promise<{enrolled: boolean, recoveryCodesRemaining: number}>} */
    async status({ subject }) {
      const record = await store.get(activeKey(subject));
      return { enrolled: record !== undefined, recoveryCodesRemaining: record?.value.recoveryHashes.length ?? 0 };
    },

    /** Turns the factor off. Guard this with a recent step-up. @param {{subject: string}} input @returns {Promise<boolean>} */
    async disable({ subject }) {
      const disabled = await store.delete(activeKey(subject));
      auditor.record({ action: 'auth.totp.disable', actor: subject, target: subject, details: { disabled } });
      return disabled;
    }
  };
}

const FACTORS = { pwd: 'knowledge', pin: 'knowledge', otp: 'possession', sms: 'possession', hwk: 'possession', swk: 'possession', passkey: 'possession', recovery: 'possession' };

/**
 * Builds the `amr`, `acr` and `auth_time` claims for `issueTokenPair()`.
 * Methods from two different factor categories add `mfa` (RFC 8176), which is
 * what guards should require: `{ amr: ['mfa'], maxAuthAgeSeconds: 300 }`. Pass
 * `mfa: true` for a user-verified passkey, which is two factors on its own.
 *
 * @param {{methods: string[], mfa?: boolean, acr?: string, authenticatedAt?: Date}} options
 * @returns {{amr: string[], acr?: string, auth_time: number}}
 */
export function createAuthenticationClaims({ methods, mfa = false, acr, authenticatedAt = new Date() }) {
  if (!Array.isArray(methods) || methods.length === 0) {
    throw createError('AUTH_INVALID_AUTHENTICATION', 'At least one authentication method is required', { status: 500 });
  }
  const factors = new Set(methods.map((method) => Object.hasOwn(FACTORS, method) ? FACTORS[method] : undefined).filter(Boolean));
  const amr = [...new Set([...methods, ...(mfa || factors.size > 1 ? ['mfa'] : [])])];
  return { amr, ...(acr === undefined ? {} : { acr }), auth_time: Math.floor(authenticatedAt.getTime() / 1000) };
}
