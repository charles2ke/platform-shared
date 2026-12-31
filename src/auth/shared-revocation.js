import { createError, normalizeError } from '../shared/errors.js';
import { noopLogger } from '../shared/logger.js';
import { assertRecordStore, hashKey, iterateRecords, updateRecord } from '../shared/record-store.js';
import { rotateTokenPair, verifyToken } from './jwt.js';
import { InMemoryTokenRevocationStore } from './revocation.js';

const GROUP = 'revocation';
const CLAIM_GROUP = 'revocation:claims';

/**
 * Revocation shared by every instance of an app. `isRevoked()` stays
 * synchronous by answering from memory; revocations are written through to
 * the store, and each instance pulls the others' every `refreshMs`.
 *
 * So another instance may accept a revoked access token for up to `refreshMs`,
 * and longer while the store is down (see `lastRefreshedAt` for a readiness
 * check). Refresh-token reuse is claimed atomically by
 * `rotateSharedTokenPair()`, but a rotation already in progress can race a
 * session logout on another instance because the store cannot update both
 * records atomically.
 *
 * Call `refresh()` before serving traffic, then `start()`. Await `flush()`
 * after revoking when the response must only be sent once it is durable.
 * Rotation reads the canonical records for the presented token directly;
 * it does not refresh the rest of the cache. Record-store reads must observe
 * completed revocation writes, and writers must use this store's key format.
 * Rotation claims use a separate group: they are checked by token ID during
 * rotation rather than pulled into every instance's access-token cache.
 */
export class SharedTokenRevocationStore extends InMemoryTokenRevocationStore {
  #store;
  #logger;
  #refreshMs;
  #retentionMs;
  #overlapMs;
  #now;
  /** @type {Map<string, number|undefined>} */
  #sessions = new Map();
  /** @type {Map<string, Map<number, number|undefined>>} */
  #subjects = new Map();
  /** @type {Map<string, () => Promise<unknown>>} Writes not yet confirmed. */
  #unsaved = new Map();
  /** @type {Map<string, {write: () => Promise<unknown>, promise: Promise<unknown>}>} */
  #inFlightWrites = new Map();
  /** @type {Map<string, number>} */
  #activeWrites = new Map();
  /** @type {Promise<void>|undefined} */
  #refreshing;
  /** @type {Promise<void>|undefined} */
  #nextRefresh;
  #refreshedAt = -Infinity;
  /** @type {any} */
  #timer;

  /**
   * @param {{store: import('../shared/record-store.js').RecordStore, refreshMs?: number, retentionSeconds?: number, clockSkewMs?: number, clockToleranceSeconds?: number, logger?: {warn?: Function}, now?: () => number}} options
   *   `retentionSeconds` must be at least the longest access- or refresh-token lifetime (default 90 days).
   *   `clockSkewMs` is how far apart the clocks of instances may be.
   *   `clockToleranceSeconds` must be at least the largest tolerance passed to `verifyToken()`.
   */
  constructor({ store, refreshMs = 5_000, retentionSeconds = 7_776_000, clockSkewMs = 60_000, clockToleranceSeconds = 0, logger = noopLogger, now = () => Date.now() }) {
    super();
    if (!Number.isFinite(clockToleranceSeconds) || clockToleranceSeconds < 0) {
      throw createError('AUTH_INVALID_CLOCK_TOLERANCE', 'clockToleranceSeconds must be a finite, non-negative number', { status: 400 });
    }
    if (!Number.isSafeInteger(refreshMs) || refreshMs < 1 || refreshMs > 2_147_483_647
      || !Number.isFinite(retentionSeconds) || retentionSeconds <= 0
      || !Number.isFinite(clockSkewMs) || clockSkewMs < 0) {
      throw createError('AUTH_INVALID_REVOCATION_TIMING', 'Invalid shared revocation timing configuration', { status: 400 });
    }
    const retentionMs = retentionSeconds * 1000;
    const overlapMs = clockSkewMs + refreshMs + clockToleranceSeconds * 1000;
    if (retentionMs === 0
      || !Number.isFinite(retentionMs) || !Number.isFinite(overlapMs)
      || retentionMs + overlapMs > 8_640_000_000_000_000) {
      throw createError('AUTH_INVALID_REVOCATION_TIMING', 'Invalid shared revocation timing configuration', { status: 400 });
    }
    this.#store = assertRecordStore(store);
    this.#refreshMs = refreshMs;
    this.#retentionMs = retentionMs;
    this.#overlapMs = overlapMs;
    this.#logger = logger;
    this.#now = now;
  }

  /** Time of the last complete refresh in epoch milliseconds, or undefined. @returns {number|undefined} */
  get lastRefreshedAt() {
    return Number.isFinite(this.#refreshedAt) ? this.#refreshedAt : undefined;
  }

  #save(key, write) {
    this.#unsaved.set(key, write);
    void this.flush().catch((error) => {
      this.#logger.warn?.('Shared revocation write failed; it will be retried', { error: normalizeError(error) });
    });
  }

  #options(expiresAt) {
    return { group: GROUP, order: this.#now(), expiresAt: expiresAt ?? this.#now() + this.#retentionMs };
  }

  #tokenKey(tokenId) {
    return `revocation:token:${hashKey(tokenId)}`;
  }

  #tokenExpiresAt(exp) {
    return typeof exp === 'number' ? Math.max(exp * 1000 + this.#overlapMs, this.#now() + this.#overlapMs) : undefined;
  }

  #insertToken(payload, group = GROUP) {
    return this.#store.insert(this.#tokenKey(payload.jti), { type: 'token', id: payload.jti, exp: payload.exp }, { ...this.#options(this.#tokenExpiresAt(payload.exp)), group });
  }

  async #writeTokenRevocation(payload) {
    const tokenId = payload.jti;
    const key = this.#tokenKey(tokenId);
    await updateRecord(this.#store, key, (record) => {
      if (!record) {
        return {
          value: { type: 'token', id: tokenId, exp: payload.exp },
          ...this.#options(this.#tokenExpiresAt(payload.exp))
        };
      }
      if (record.group === CLAIM_GROUP && record.value?.type === 'token' && record.value.id === tokenId) {
        return {
          value: record.value,
          group: GROUP,
          order: record.order,
          expiresAt: record.expiresAt
        };
      }
      return undefined;
    });
  }

  /** @param {any} payload */
  revokeToken(payload) {
    const tokenId = super.revokeToken(payload);
    this.#save(this.#tokenKey(tokenId), () => this.#writeTokenRevocation(payload));
    return tokenId;
  }

  /** @param {string} sessionId @param {{expiresAt?: number}} [options] */
  revokeSession(sessionId, options) {
    if (typeof sessionId !== 'string' || sessionId.length === 0) {
      throw createError('AUTH_SESSION_NOT_REVOCABLE', 'A session id is required to revoke a session', { status: 400 });
    }
    const key = `revocation:session:${hashKey(sessionId)}`;
    this.#cache({ value: { type: 'session', id: sessionId }, expiresAt: this.#now() + this.#retentionMs + this.#overlapMs });
    // A later rotation may outlive the caller's expiresAt.
    this.#save(key, async () => {
      let cached;
      await updateRecord(this.#store, key, (record) => {
        const expiresAt = this.#now() + this.#retentionMs + this.#overlapMs;
        cached = record && (record.expiresAt === undefined || record.expiresAt >= expiresAt)
          ? record : { value: { type: 'session', id: sessionId }, ...this.#options(expiresAt) };
        return cached === record ? undefined : cached;
      });
      this.#cache(cached);
    });
    return sessionId;
  }

  /** @param {string} subject @param {{issuedBefore?: Date|string|number}} [options] */
  revokeSubject(subject, { issuedBefore = new Date() } = {}) {
    if (typeof subject !== 'string' || subject.length === 0) {
      throw createError('AUTH_MISSING_SUBJECT', 'Token subject is required', { status: 400 });
    }
    const time = new Date(issuedBefore).getTime();
    if (Number.isNaN(time)) {
      throw createError('AUTH_INVALID_REVOCATION_TIME', 'Revocation time must be a valid date value', { status: 400 });
    }
    const cutoff = Math.floor(time / 1000);
    const key = `revocation:subject:${hashKey(subject)}`;
    this.#cache({ value: { type: 'subject', id: subject, cutoff }, expiresAt: Math.max(this.#now(), cutoff * 1000) + this.#retentionMs + this.#overlapMs });
    // One slot per cutoff, so a queued later cutoff is never replaced by an earlier one.
    this.#save(`${key}:${cutoff}`, async () => {
      let cached;
      await updateRecord(this.#store, key, (record) => {
        const latestCutoff = Math.max(record?.value.cutoff ?? cutoff, cutoff);
        const expiresAt = Math.max(this.#now(), latestCutoff * 1000) + this.#retentionMs + this.#overlapMs;
        cached = record && record.value.cutoff >= cutoff
          && (record.expiresAt === undefined || record.expiresAt >= expiresAt) ? record : {
            value: { type: 'subject', id: subject, cutoff: latestCutoff },
            group: GROUP,
            order: this.#now(),
            expiresAt: record && record.expiresAt === undefined ? undefined : Math.max(record?.expiresAt ?? 0, expiresAt)
          };
        return cached === record ? undefined : cached;
      });
      this.#cache(cached);
    });
    return cutoff;
  }

  isRevoked(payload) {
    if (super.isRevoked(payload)) return true;
    if (!payload || typeof payload !== 'object') return false;
    if (typeof payload.sid === 'string' && this.#sessions.has(payload.sid)) return true;
    const cutoffs = this.#subjects.get(payload.sub);
    if (typeof payload.iat === 'number' && cutoffs) {
      for (const cutoff of cutoffs.keys()) {
        if (payload.iat <= cutoff) return true;
      }
    }
    return false;
  }

  /** Keeps revoked tokens cached until their verifier clock tolerance has elapsed. */
  prune(now = new Date()) {
    const time = now instanceof Date ? now.getTime() : new Date(now).getTime();
    let pruned = super.prune(new Date(time - this.#overlapMs));
    const pending = new Set([...this.#unsaved.keys(), ...this.#activeWrites.keys()]
      .map((key) => key.startsWith('revocation:subject:') ? key.slice(0, key.lastIndexOf(':')) : key));
    for (const [id, expiresAt] of this.#sessions) {
      if (expiresAt !== undefined && expiresAt <= time && !pending.has(`revocation:session:${hashKey(id)}`)) {
        this.#sessions.delete(id);
        pruned += 1;
      }
    }
    for (const [id, cutoffs] of this.#subjects) {
      if (pending.has(`revocation:subject:${hashKey(id)}`)) continue;
      for (const [cutoff, expiresAt] of cutoffs) {
        if (expiresAt !== undefined && expiresAt <= time) {
          cutoffs.delete(cutoff);
          pruned += 1;
        }
      }
      if (cutoffs.size === 0) this.#subjects.delete(id);
    }
    return pruned;
  }

  /**
   * Atomically marks a refresh token as used across all instances. True for
   * exactly one caller.
   * @param {any} payload
   * @returns {Promise<boolean>}
   */
  async claimToken(payload) {
    if (typeof payload?.jti !== 'string' || payload.jti.length === 0) {
      throw createError('AUTH_TOKEN_NOT_REVOCABLE', 'Token payload must include a jti claim to be revoked', { status: 400 });
    }
    const claimed = await this.#insertToken(payload, CLAIM_GROUP);
    if (claimed) {
      super.revokeToken(payload);
    }
    return claimed;
  }

  /**
   * Loads the records relevant to one verified token without a full refresh.
   * Local pending revocations remain in the cache. This does not update
   * `lastRefreshedAt` or synchronize revocations for other tokens.
   * @param {any} payload
   * @returns {Promise<void>}
   */
  async refreshToken(payload) {
    const keys = [];
    if (typeof payload?.jti === 'string' && payload.jti.length > 0) keys.push(this.#tokenKey(payload.jti));
    if (typeof payload?.sid === 'string' && payload.sid.length > 0) keys.push(`revocation:session:${hashKey(payload.sid)}`);
    if (typeof payload?.sub === 'string' && payload.sub.length > 0) keys.push(`revocation:subject:${hashKey(payload.sub)}`);
    const records = await Promise.all(keys.map((key) => this.#store.get(key)));
    for (const record of records) {
      if (record) this.#cache(record);
    }
  }

  /** Waits for local revocations to be stored. Throws, and keeps them queued, when that fails. @returns {Promise<void>} */
  async flush() {
    const results = await Promise.allSettled([...this.#unsaved].map(([key, write]) => {
      const inFlight = this.#inFlightWrites.get(key);
      if (inFlight?.write === write) {
        return inFlight.promise;
      }

      this.#activeWrites.set(key, (this.#activeWrites.get(key) ?? 0) + 1);
      const promise = Promise.resolve().then(write).then(() => {
        if (this.#unsaved.get(key) === write) {
          this.#unsaved.delete(key);
        }
      });
      const tracked = promise.finally(() => {
        const remaining = this.#activeWrites.get(key) - 1;
        if (remaining === 0) this.#activeWrites.delete(key);
        else this.#activeWrites.set(key, remaining);
        if (this.#inFlightWrites.get(key)?.promise === tracked) {
          this.#inFlightWrites.delete(key);
        }
      });
      this.#inFlightWrites.set(key, { write, promise: tracked });
      return tracked;
    }));
    const failure = results.find((result) => result.status === 'rejected');
    if (failure) {
      throw /** @type {PromiseRejectedResult} */ (failure).reason;
    }
  }

  /**
   * Pulls revocations made by other instances. Everything stored before the
   * call is included, so a pull already under way is followed by one more.
   * @returns {Promise<void>}
   */
  refresh() {
    if (this.#refreshing === undefined) {
      this.#refreshing = this.#pull().finally(() => { this.#refreshing = undefined; });
      return this.#refreshing;
    }
    this.#nextRefresh ??= this.#refreshing.catch(() => undefined).then(() => {
      this.#nextRefresh = undefined;
      return this.refresh();
    });
    return this.#nextRefresh;
  }

  async #pull() {
    const startedAt = this.#now();
    // Reconcile the full retained set: an entry inserted behind a paging
    // cursor while a pull is in progress must still be found on a later pull.
    for await (const record of iterateRecords(this.#store, { group: GROUP, limit: 1_000 })) {
      this.#cache(record);
    }
    this.#refreshedAt = startedAt;
  }

  #cache({ value, expiresAt }) {
    if (value.type === 'token') {
      super.revokeToken({ jti: value.id, exp: value.exp });
    } else if (value.type === 'session') {
      const existing = this.#sessions.get(value.id);
      this.#sessions.set(value.id, this.#sessions.has(value.id) && (existing === undefined || expiresAt === undefined)
        ? undefined : expiresAt === undefined ? undefined : Math.max(existing ?? expiresAt, expiresAt));
    } else {
      let cutoffs = this.#subjects.get(value.id);
      if (!cutoffs) this.#subjects.set(value.id, cutoffs = new Map());
      const existing = cutoffs.get(value.cutoff);
      cutoffs.set(value.cutoff, cutoffs.has(value.cutoff) && (existing === undefined || expiresAt === undefined)
        ? undefined : expiresAt === undefined ? undefined : Math.max(existing ?? expiresAt, expiresAt));
    }
  }

  /** Refreshes on an interval, retrying unsaved writes, until `stop()`. */
  start() {
    this.#timer ??= setInterval(() => {
      void Promise.allSettled([this.flush(), this.refresh()]).then((results) => {
        for (const result of results) {
          if (result.status === 'rejected') {
            this.#logger.warn?.('Shared revocation sync failed', { error: normalizeError(result.reason) });
          }
        }
      });
      this.prune(new Date(this.#now()));
    }, this.#refreshMs);
    this.#timer.unref?.();
  }

  stop() {
    clearInterval(this.#timer);
    this.#timer = undefined;
  }
}

/**
 * `rotateTokenPair()` for apps with several instances: a refresh token can be
 * used once across all of them, and presenting it twice triggers the same
 * reuse handling. A successful rotation resolves after its claim is stored;
 * reuse handling resolves only after its revocations are stored.
 *
 * @param {string} refreshToken
 * @param {Parameters<typeof rotateTokenPair>[1] & {revocationStore: SharedTokenRevocationStore}} options
 * @returns {Promise<ReturnType<typeof rotateTokenPair>>}
 */
export async function rotateSharedTokenPair(refreshToken, options) {
  const { revocationStore } = options;
  if (typeof revocationStore?.claimToken !== 'function') {
    throw createError('AUTH_INVALID_REVOCATION_STORE', 'rotateSharedTokenPair() needs a SharedTokenRevocationStore', { status: 500 });
  }
  const payload = verifyToken(refreshToken, { .../** @type {any} */ (options), revocationStore: undefined, expectedUse: 'refresh' });
  if (typeof revocationStore.refreshToken === 'function') {
    await revocationStore.refreshToken(payload);
  } else {
    await revocationStore.refresh();
  }
  // Only the claim says whether this token was used before. The in-memory
  // state may already contain this very claim, pulled by a background refresh.
  const claimed = !revocationStore.isRevoked(payload) && await revocationStore.claimToken(payload);
  try {
    const pair = rotateTokenPair(refreshToken, {
      .../** @type {any} */ (options),
      revocationStore: {
        isRevoked: (candidate) => !claimed || revocationStore.isRevoked({ ...candidate, jti: undefined }),
        // The atomic claim already persisted and cached this token.
        revokeToken: () => payload.jti,
        revokeSession: (sessionId, sessionOptions) => revocationStore.revokeSession(sessionId, sessionOptions),
        revokeSubject: (subject, subjectOptions) => revocationStore.revokeSubject(subject, subjectOptions)
      }
    });
    return pair;
  } catch (error) {
    if (error?.code === 'AUTH_REFRESH_TOKEN_REUSED') {
      await revocationStore.flush();
    }
    throw error;
  }
}
