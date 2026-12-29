import { randomBytes } from 'node:crypto';
import { createAuditor } from '../shared/audit.js';
import { createError } from '../shared/errors.js';
import { assertRecordStore, hashKey, iterateRecords } from '../shared/record-store.js';

export const ONE_TIME_TOKEN_PURPOSE = Object.freeze({
  EMAIL_VERIFICATION: 'email-verification',
  PASSWORD_RESET: 'password-reset',
  INVITATION: 'invitation'
});

const DEFAULT_TTL_SECONDS = {
  [ONE_TIME_TOKEN_PURPOSE.EMAIL_VERIFICATION]: 86_400,
  [ONE_TIME_TOKEN_PURPOSE.PASSWORD_RESET]: 1_800,
  [ONE_TIME_TOKEN_PURPOSE.INVITATION]: 604_800
};

/**
 * @typedef {{subject: string, purpose: string, data?: any, expiresAt: string}} OneTimeTokenGrant
 * @typedef {ReturnType<typeof createOneTimeTokenService>} OneTimeTokenService
 */

/**
 * Single-use, expiring tokens for emailed links: address verification,
 * password reset and invitations.
 *
 * Tokens are 256 random bits. Only a SHA-256 hash bound to the purpose is
 * stored, so a database leak yields no usable link, a token for one purpose is
 * worthless for another, and lookups leak nothing through timing. `consume()`
 * deletes the record atomically, so of any number of concurrent uses one wins.
 * Unknown, expired, used and wrong-purpose tokens all fail identically.
 *
 * Issuing a token invalidates the subject's earlier ones for that purpose.
 *
 * @param {{store: import('../shared/record-store.js').RecordStore, ttlSeconds?: Record<string, number>, audit?: import('../shared/audit.js').AuditSinkLike, now?: () => number}} options
 *   `ttlSeconds` overrides lifetimes per purpose; other purposes default to one hour.
 */
export function createOneTimeTokenService({ store, ttlSeconds = {}, audit, now = () => Date.now() }) {
  assertRecordStore(store);
  const auditor = createAuditor(audit);
  const keyFor = (purpose, token) => `ott:${hashKey(purpose, token)}`;
  const groupFor = (purpose, subject) => `ott:${hashKey(purpose, subject)}`;

  /** @returns {OneTimeTokenGrant} */
  function toGrant(record) {
    if (!record || record.expiresAt <= now()) {
      throw createError('AUTH_INVALID_ONE_TIME_TOKEN', 'This link is invalid, expired or already used', { status: 400 });
    }
    return { ...record.value, expiresAt: new Date(record.expiresAt).toISOString() };
  }

  function assertToken(token) {
    return typeof token === 'string' && token.length > 0 && token.length <= 256 ? token : 'malformed';
  }

  /** Invalidates every outstanding token of a subject for one purpose. @param {{purpose: string, subject: string}} input @returns {Promise<number>} */
  async function revoke({ purpose, subject }) {
    let revoked = 0;
    for await (const record of iterateRecords(store, { group: groupFor(purpose, subject) })) {
      revoked += Number(await store.delete(record.key));
    }
    return revoked;
  }

  return {
    /**
     * `data` is returned by `consume()`. Put the email address being verified
     * in it, so the link proves control of that address and no later one.
     * @param {{purpose: string, subject: string, data?: any}} input
     * @returns {Promise<{token: string, expiresAt: string}>} The token is not recoverable later.
     */
    async issue({ purpose, subject, data }) {
      const lifetime = ttlSeconds[purpose] ?? DEFAULT_TTL_SECONDS[purpose] ?? 3_600;
      if (!Number.isInteger(lifetime) || lifetime < 1) {
        throw createError('AUTH_INVALID_TOKEN_TTL', 'One-time token lifetimes must be positive whole seconds', { status: 500 });
      }
      const token = randomBytes(32).toString('base64url');
      const expiresAt = now() + lifetime * 1000;
      const group = groupFor(purpose, subject);
      await revoke({ purpose, subject });
      await store.insert(keyFor(purpose, token), { subject, purpose, data }, { group, order: now(), expiresAt });
      auditor.record({ action: 'auth.one-time-token.issue', target: subject, details: { purpose } });
      return { token, expiresAt: new Date(expiresAt).toISOString() };
    },

    /**
     * Checks a token without using it up, for rendering a form. Never act on
     * the result: only `consume()` proves the token was still unused.
     * @param {{purpose: string, token: any}} input
     * @returns {Promise<OneTimeTokenGrant>}
     */
    async inspect({ purpose, token }) {
      return toGrant(await store.get(keyFor(purpose, assertToken(token))));
    },

    /** Uses the token up. @param {{purpose: string, token: any}} input @returns {Promise<OneTimeTokenGrant>} */
    async consume({ purpose, token }) {
      return auditor.run({ action: 'auth.one-time-token.consume', details: { purpose } }, async () => toGrant(await store.take(keyFor(purpose, assertToken(token)))), { describe: ({ subject }) => ({ target: subject }) });
    },

    revoke
  };
}
