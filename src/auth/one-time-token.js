import { randomBytes } from 'node:crypto';
import { createAuditor } from '../shared/audit.js';
import { createError } from '../shared/errors.js';
import { assertRecordStore, hashKey, updateRecord } from '../shared/record-store.js';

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
 * worthless for another. `consume()` deletes the current grant atomically, so
 * of any number of concurrent uses one wins.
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
  const currentFor = (purpose, subject) => `ott:current:${hashKey(purpose, subject)}`;

  /** @returns {OneTimeTokenGrant} */
  function toGrant(record) {
    if (!record || record.expiresAt <= now()) {
      throw createError('AUTH_INVALID_ONE_TIME_TOKEN', 'This link is invalid, expired or already used', { status: 400 });
    }
    const { subject, purpose, data } = record.value;
    return { subject, purpose, data, expiresAt: new Date(record.expiresAt).toISOString() };
  }

  function assertToken(token) {
    return typeof token === 'string' && token.length > 0 && token.length <= 256 ? token : 'malformed';
  }

  /** Invalidates every outstanding token of a subject for one purpose. @param {{purpose: string, subject: string}} input @returns {Promise<number>} */
  async function revoke({ purpose, subject }) {
    return Number(Boolean(await store.take(currentFor(purpose, subject))));
  }

  async function currentGrant(purpose, token) {
    const key = keyFor(purpose, assertToken(token));
    const lookup = await store.get(key);
    if (!lookup?.value?.subject) {
      return undefined;
    }
    const current = await store.get(currentFor(purpose, lookup.value.subject));
    return current?.value?.tokenKey === key ? current : undefined;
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
      const tokenKey = keyFor(purpose, token);
      if (!await store.insert(tokenKey, { subject }, { expiresAt })) {
        throw createError('AUTH_TOKEN_GENERATION_FAILED', 'Could not issue a unique one-time token', { status: 500 });
      }
      await updateRecord(store, currentFor(purpose, subject), () => ({
        value: { tokenKey, subject, purpose, data },
        expiresAt
      }));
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
      const record = await currentGrant(purpose, token);
      return toGrant(record);
    },

    /** Uses the token up. @param {{purpose: string, token: any}} input @returns {Promise<OneTimeTokenGrant>} */
    async consume({ purpose, token }) {
      return auditor.run({ action: 'auth.one-time-token.consume', details: { purpose } }, async () => {
        const record = await currentGrant(purpose, token);
        toGrant(record);
        if (!await store.delete(record.key, { version: record.version })) {
          return toGrant(undefined);
        }
        return toGrant(record);
      }, { describe: ({ subject }) => ({ target: subject }) });
    },

    revoke
  };
}
