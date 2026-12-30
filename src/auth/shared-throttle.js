import { randomUUID } from 'node:crypto';
import { createError } from '../shared/errors.js';
import { assertRecordStore, hashKey, updateRecord } from '../shared/record-store.js';

/**
 * @typedef {{allowed: boolean, failures: number, remaining: number, retryAfterMs: number, lockedUntil?: string}} SharedThrottleState
 * @typedef {SharedThrottleState & {attemptId: string}} SharedThrottleAttempt
 */

/**
 * `createLoginThrottle()` for apps with several instances. Because the store is
 * remote, checking and counting are one atomic step: call `await attempt(key)`
 * before verifying the password and pass that result to `recordSuccess(key,
 * attempt)` after it matched. This prevents a slow success from clearing a
 * later failure. Keys (emails, IPs) are only stored hashed.
 *
 * @param {{store: import('../shared/record-store.js').RecordStore, maxAttempts?: number, windowMs?: number, lockoutMs?: number, now?: () => number}} options
 */
export function createSharedLoginThrottle({ store, maxAttempts = 5, windowMs = 15 * 60_000, lockoutMs = 15 * 60_000, now = () => Date.now() }) {
  assertRecordStore(store);
  if (![maxAttempts, windowMs, lockoutMs].every((value) => Number.isInteger(value) && value > 0)) {
    throw createError('AUTH_INVALID_THROTTLE_CONFIG', 'maxAttempts, windowMs and lockoutMs must be positive integers', { status: 500 });
  }
  const keyFor = (key) => `throttle:${hashKey(key)}`;

  /** @returns {SharedThrottleState} */
  function stateOf(value) {
    const locked = value?.lockedUntil > now();
    const failures = value?.failures ?? 0;
    return {
      allowed: !locked,
      failures,
      remaining: locked ? 0 : Math.max(0, maxAttempts - failures),
      retryAfterMs: locked ? value.lockedUntil - now() : 0,
      lockedUntil: locked ? new Date(value.lockedUntil).toISOString() : undefined
    };
  }

  return {
    /** @param {string} key @returns {Promise<SharedThrottleState>} */
    async check(key) {
      return stateOf((await store.get(keyFor(key)))?.value);
    },

    /**
     * Counts one attempt, or throws `AUTH_LOGIN_LOCKED` (429) while locked. The
     * attempt that reaches `maxAttempts` may still proceed.
     * @param {string} key
     * @returns {Promise<SharedThrottleAttempt>}
     */
    async attempt(key) {
      const attemptId = randomUUID();
      const value = await updateRecord(store, keyFor(key), (record) => {
        const { allowed, retryAfterMs } = stateOf(record?.value);
        if (!allowed) {
          throw createError('AUTH_LOGIN_LOCKED', 'Too many failed login attempts; try again later', {
            status: 429,
            details: { retryAfterSeconds: Math.ceil(retryAfterMs / 1000) }
          });
        }
        const failures = (record?.value.failures ?? 0) + 1;
        return failures >= maxAttempts
          ? { value: { failures, attemptId, lockedUntil: now() + lockoutMs }, expiresAt: now() + lockoutMs }
          : { value: { failures, attemptId }, expiresAt: record?.expiresAt ?? now() + windowMs };
      });
      return { ...stateOf(value), attemptId };
    },

    /**
     * Clears the count only if no newer attempt has replaced this attempt.
     * @param {string} key
     * @param {SharedThrottleAttempt} attempt The value returned by `attempt()`.
     * @returns {Promise<boolean>}
     */
    async recordSuccess(key, attempt) {
      const storageKey = keyFor(key);
      if (typeof attempt?.attemptId !== 'string' || attempt.attemptId.length === 0) {
        return false;
      }
      const record = await store.get(storageKey);
      if (!record || record.value.attemptId !== attempt.attemptId) {
        return false;
      }
      return store.delete(storageKey, { version: record.version });
    },

    /** Lifts a lockout, for support staff. @param {string} key @returns {Promise<boolean>} */
    async reset(key) {
      return store.delete(keyFor(key));
    }
  };
}
