import { createHash, randomUUID } from 'node:crypto';
import { createError, normalizeError } from '../shared/errors.js';
import { noopLogger } from '../shared/logger.js';
import { assertRecordStore, hashKey, updateRecord } from '../shared/record-store.js';

/**
 * @typedef {{run: <T>(input: {key: string, scope: string, request: unknown}, operation: (recordKey: string) => Promise<T>, options?: {shouldKeep?: (result: T) => boolean}) => Promise<{result: T, replayed: boolean}>}} NotificationIdempotency
 */

/**
 * Remembers the outcome of keyed `send()`/`schedule()` calls so a caller can
 * retry safely. The same key with a different request is refused, and a key
 * whose first call is still running is reported as in progress.
 *
 * `lockSeconds` bounds how long a crashed call blocks its key; it must exceed
 * the slowest send, because afterwards a retry runs the operation again.
 *
 * @param {{store: import('../shared/record-store.js').RecordStore, ttlSeconds?: number, lockSeconds?: number, logger?: {warn?: Function}, now?: () => number}} options
 * @returns {NotificationIdempotency}
 */
export function createNotificationIdempotency({ store, ttlSeconds = 86_400, lockSeconds = 300, logger = noopLogger, now = () => Date.now() }) {
  assertRecordStore(store);
  if (![ttlSeconds, lockSeconds].every((value) => Number.isInteger(value) && value > 0)) {
    throw createError('NOTIFICATION_INVALID_IDEMPOTENCY_CONFIG', 'ttlSeconds and lockSeconds must be positive integers', { status: 500 });
  }

  return {
    async run({ key, scope, request }, operation, { shouldKeep = () => true } = {}) {
      if (typeof key !== 'string' || key.length === 0 || key.length > 256) {
        throw createError('NOTIFICATION_INVALID_IDEMPOTENCY_KEY', 'idempotencyKey must be a string of 1 to 256 characters', { status: 400 });
      }
      const id = hashKey(scope, key);
      const recordKey = `idem:${id}`;
      const fingerprint = createHash('sha256').update(canonicalJson(request)).digest('base64url');
      const owner = randomUUID();

      // A live record means the key is taken: completed, or still running.
      const claimed = await store.insert(recordKey, { fingerprint, owner }, { expiresAt: now() + lockSeconds * 1_000 });
      if (!claimed) {
        const existing = (await store.get(recordKey))?.value;
        if (existing && existing.fingerprint !== fingerprint) {
          throw createError('NOTIFICATION_IDEMPOTENCY_CONFLICT', 'This idempotency key was used for a different request', { status: 409 });
        }
        if (!existing?.completed) {
          throw createError('NOTIFICATION_IDEMPOTENCY_IN_PROGRESS', 'A request with this idempotency key is still running', { status: 409 });
        }
        return { result: existing.result, replayed: true };
      }

      let result;
      try {
        result = await operation(id);
      } catch (error) {
        await settle(undefined);
        throw error;
      }
      await settle(shouldKeep(result) ? { fingerprint, owner, completed: true, result } : undefined);
      return { result, replayed: false };

      /** Stores the outcome, or frees the key. The send already happened, so problems are logged only. */
      async function settle(value) {
        try {
          if (value) {
            await updateRecord(store, recordKey, (record) => (record && record.value.owner !== owner ? undefined : { value, expiresAt: now() + ttlSeconds * 1_000 }));
            return;
          }
          const record = await store.get(recordKey);
          if (record?.value.owner === owner) {
            await store.delete(recordKey, { version: record.version });
          }
        } catch (error) {
          logger.warn?.('Notification idempotency record could not be updated', { error: normalizeError(error) });
        }
      }
    }
  };
}

/** JSON with sorted object keys, so property order does not change a fingerprint. */
function canonicalJson(value) {
  return JSON.stringify(value, (_key, item) => (item !== null && typeof item === 'object' && !Array.isArray(item)
    ? Object.fromEntries(Object.entries(item).sort(([a], [b]) => (a < b ? -1 : 1)))
    : item)) ?? 'undefined';
}
