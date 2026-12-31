import { createAuditor } from '../shared/audit.js';
import { createError } from '../shared/errors.js';
import { assertRecordStore, hashKey, iterateRecords, updateRecord } from '../shared/record-store.js';

/**
 * @typedef {{id: string, subject: string, createdAt: string, lastSeenAt: string, expiresAt: string, device: Record<string, any>, current?: boolean}} Session
 */

/**
 * Lists a user's signed-in devices and signs out one or all of them, on top of
 * the `sid` claim shared by a token pair.
 *
 * Call `track()` at sign-in and `touch()` after each refresh. Rotate with
 * `sessionId: payload.sid`, otherwise every refresh starts a new session. The
 * list is for people to read; `revocationStore` is what makes tokens stop
 * working, so guards must use the same one.
 *
 * @param {{store: import('../shared/record-store.js').RecordStore, revocationStore: {revokeSession: Function, flush?: () => Promise<unknown>}, clockToleranceSeconds?: number, audit?: import('../shared/audit.js').AuditSinkLike, now?: () => number}} options
 *   Set `clockToleranceSeconds` to the verifier's tolerance so session records
 *   remain available while otherwise-valid tokens are within that grace period.
 */
export function createSessionService({ store, revocationStore, clockToleranceSeconds = 0, audit, now = () => Date.now() }) {
  assertRecordStore(store);
  if (typeof revocationStore?.revokeSession !== 'function') {
    throw createError('AUTH_INVALID_REVOCATION_STORE', 'Sessions need a revocationStore with revokeSession()', { status: 500 });
  }
  if (!Number.isFinite(clockToleranceSeconds) || clockToleranceSeconds < 0) {
    throw createError('AUTH_INVALID_CLOCK_TOLERANCE', 'clockToleranceSeconds must be a finite, non-negative number', { status: 400 });
  }
  const auditor = createAuditor(audit);
  const keyFor = (sessionId) => `session:${hashKey(sessionId)}`;
  const groupFor = (subject) => `session:${hashKey(subject)}`;

  function assertRefreshPayload(payload) {
    if (typeof payload?.sid !== 'string' || typeof payload.sub !== 'string' || !Number.isFinite(payload.exp) || payload.token_use !== 'refresh') {
      throw createError('AUTH_INVALID_TOKEN', 'Sessions are tracked from a verified refresh token payload', { status: 401 });
    }
  }

  function expiryFor(payload, accessPayload) {
    if (typeof accessPayload?.sid !== 'string' || accessPayload.sid !== payload.sid
      || typeof accessPayload.sub !== 'string' || accessPayload.sub !== payload.sub
      || !Number.isFinite(accessPayload.exp) || accessPayload.token_use !== 'access') {
      throw createError('AUTH_INVALID_TOKEN', 'Session access payload must be a verified access token for the same session', { status: 401 });
    }
    return Math.max(payload.exp, accessPayload.exp) * 1000 + clockToleranceSeconds * 1000;
  }

  const toSession = (record) => ({ ...record.value, expiresAt: new Date(record.expiresAt).toISOString() });

  // Tokens first: if deleting the entry fails, the device is signed out anyway.
  // No expiry is passed because the entry may not know about the latest refresh.
  async function end(record) {
    revocationStore.revokeSession(record.value.id);
    await revocationStore.flush?.();
    await store.delete(record.key);
  }

  return {
    /**
     * @param {import('./jwt.js').TokenPayload} payload The new pair's verified refresh payload.
     * @param {{device?: Record<string, any>, accessPayload: import('./jwt.js').TokenPayload}} options Text to show, such as a name, browser or IP, and the verified access payload from the same token pair.
     * @returns {Promise<void>}
     */
    async track(payload, { device = {}, accessPayload } = {}) {
      assertRefreshPayload(payload);
      const at = new Date(now()).toISOString();
      const value = { id: payload.sid, subject: payload.sub, createdAt: at, lastSeenAt: at, device };
      if (!(await store.insert(keyFor(value.id), value, { group: groupFor(value.subject), order: now(), expiresAt: expiryFor(payload, accessPayload) }))) {
        throw createError('AUTH_SESSION_EXISTS', 'This session is already tracked', { status: 409 });
      }
    },

    /** Records activity. False when the session is unknown or was ended. @param {import('./jwt.js').TokenPayload} payload @param {{accessPayload: import('./jwt.js').TokenPayload}} options @returns {Promise<boolean>} */
    async touch(payload, { accessPayload } = {}) {
      assertRefreshPayload(payload);
      const tokenExpiry = expiryFor(payload, accessPayload);
      const updated = await updateRecord(store, keyFor(payload.sid), (record) => (record?.value.subject === payload.sub
        ? { value: { ...record.value, lastSeenAt: new Date(now()).toISOString() }, group: record.group, order: record.order, expiresAt: Math.max(record.expiresAt, tokenExpiry) }
        : undefined));
      return updated !== undefined;
    },

    /** @param {string} subject @param {{currentSessionId?: string}} [options] @returns {Promise<Session[]>} Newest first. */
    async list(subject, { currentSessionId } = {}) {
      const sessions = [];
      for await (const record of iterateRecords(store, { group: groupFor(subject), descending: true })) {
        sessions.push({ ...toSession(record), current: record.value.id === currentSessionId });
      }
      return sessions;
    },

    /**
     * Signs out one device. The session must belong to `subject`, so a user
     * cannot end someone else's session by guessing its id.
     * @param {{subject: string, sessionId: string, actor?: string}} input `actor` defaults to the subject.
     * @returns {Promise<void>}
     */
    async revoke({ subject, sessionId, actor = subject }) {
      await auditor.run({ action: 'auth.session.revoke', actor, target: subject }, async () => {
        const record = await store.get(keyFor(sessionId));
        if (record?.value.subject !== subject) {
          throw createError('AUTH_SESSION_NOT_FOUND', 'Session was not found', { status: 404 });
        }
        await end(record);
      });
    },

    /**
     * Signs out every tracked device, for example after a password change.
     * @param {{subject: string, exceptSessionId?: string, actor?: string}} input
     * @returns {Promise<number>} How many sessions ended.
     */
    async revokeAll({ subject, exceptSessionId, actor = subject }) {
      return auditor.run({ action: 'auth.session.revoke-all', actor, target: subject }, async () => {
        let ended = 0;
        for await (const record of iterateRecords(store, { group: groupFor(subject) })) {
          if (record.value.id !== exceptSessionId) {
            await end(record);
            ended += 1;
          }
        }
        return ended;
      }, { describe: (ended) => ({ details: { ended } }) });
    }
  };
}
