import { createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import { createError } from '../shared/errors.js';

const textEncoder = new TextEncoder();

// Bounds the work an unauthenticated caller can force per verification.
const MAX_TOKEN_LENGTH = 8192;

/**
 * @typedef {Date|string|number} DateInput
 * @typedef {Record<string, any>} TokenClaims
 * @typedef {TokenClaims & {sub?: string, roles?: string[], permissions?: string[], iss?: string, aud?: string, iat?: number, exp?: number, nbf?: number, jti?: string, sid?: string, token_use?: string}} TokenPayload
 * @typedef {{isRevoked?: (payload: TokenPayload) => boolean, revokeToken?: (payload: TokenPayload) => string, revokeSession?: (sessionId: string, options?: {expiresAt?: number}) => unknown, revokeSubject?: (subject: string, options?: {issuedBefore?: DateInput}) => unknown}} TokenRevocationLike
 * @typedef {{id: string, secret: string}} JwtKey
 * @typedef {{secret: string, keyring?: undefined} | {keyring: JwtKeyring, secret?: undefined}} SigningKeyOptions
 */

// Lets this module read keyring secrets, which stay private to JwtKeyring
// instances; assigned once by the class's static block.
let readKeyring;

/**
 * HS256 signing keys identified by key id (`kid`). New tokens are signed with
 * the active key and carry its id in the JWT header; verification picks the
 * key named by that id, so retired keys keep verifying outstanding tokens until
 * they are removed. Secrets are held in private fields and never exposed.
 */
export class JwtKeyring {
  /** @type {Map<string, string>} */
  #secrets = new Map();
  /** @type {string} */
  #activeKeyId;

  static {
    readKeyring = (value) => (value !== null && typeof value === 'object' && #secrets in value
      ? { activeKeyId: value.#activeKeyId, secrets: value.#secrets }
      : undefined);
  }

  /**
   * @param {{keys: JwtKey[], activeKeyId?: string}} options `activeKeyId` defaults to the first key.
   */
  constructor(options) {
    const { keys, activeKeyId } = options ?? {};
    if (!Array.isArray(keys) || keys.length === 0) {
      throw keyringError('A JWT keyring needs at least one { id, secret } key');
    }
    for (const key of keys) {
      const id = key?.id;
      if (typeof id !== 'string' || id.length === 0) {
        throw keyringError('Every JWT keyring key needs a non-empty string id');
      }
      if (this.#secrets.has(id)) {
        throw keyringError(`JWT keyring key id "${id}" is duplicated`);
      }
      if (typeof key.secret !== 'string' || key.secret.length < 32) {
        throw keyringError(`JWT keyring key "${id}" needs a secret of at least 32 characters`);
      }
      this.#secrets.set(id, key.secret);
    }

    const active = activeKeyId ?? keys[0].id;
    if (!this.#secrets.has(active)) {
      throw keyringError('activeKeyId must match a JWT keyring key id');
    }
    this.#activeKeyId = active;
  }

  /** Key id stamped as `kid` on newly issued tokens. @returns {string} */
  get activeKeyId() {
    return this.#activeKeyId;
  }

  /** Key ids accepted during verification, in configuration order. @returns {string[]} */
  get keyIds() {
    return [...this.#secrets.keys()];
  }
}

/**
 * @param {{keys: JwtKey[], activeKeyId?: string}} options
 * @returns {JwtKeyring}
 */
export function createJwtKeyring(options) {
  return new JwtKeyring(options);
}

function keyringError(message) {
  return createError('AUTH_INVALID_KEYRING', message, { status: 500 });
}

/**
 * Validates the key options. Returns the keyring's internals, or undefined when
 * a plain secret is used.
 */
function resolveKeyring({ secret, keyring }) {
  if (keyring === undefined || keyring === null) {
    assertSecret(secret);
    return undefined;
  }
  if (secret !== undefined && secret !== null) {
    throw keyringError('Pass either secret or keyring, not both');
  }
  const internals = readKeyring(keyring);
  if (internals === undefined) {
    throw keyringError('keyring must be created with createJwtKeyring()');
  }
  return internals;
}

/**
 * Picks the keyring secrets that may have signed a token. A `kid` must name a
 * known key; tokens without one (signed with a plain secret before the keyring
 * was adopted) are checked against every key.
 */
function secretsForHeader(secrets, header) {
  if (header.kid === undefined) {
    return [...secrets.values()];
  }
  if (typeof header.kid !== 'string') {
    throw createError('AUTH_INVALID_TOKEN', 'Token key id must be a string', { status: 401 });
  }
  const secret = secrets.get(header.kid);
  if (secret === undefined) {
    throw createError('AUTH_UNKNOWN_KEY_ID', 'Token signing key is not recognized', { status: 401 });
  }
  return [secret];
}

function base64UrlEncode(value) {
  const buffer = typeof value === 'string' ? Buffer.from(value) : Buffer.from(JSON.stringify(value));
  return buffer.toString('base64url');
}

function base64UrlJson(value) {
  try {
    return JSON.parse(Buffer.from(value, 'base64url').toString('utf8'));
  } catch (cause) {
    throw createError('AUTH_INVALID_TOKEN', 'Token segment is not valid JSON', { status: 401, cause });
  }
}

function sign(input, secret) {
  return createHmac('sha256', secret).update(input).digest('base64url');
}

function signatureMatches(signingInput, secret, providedBytes) {
  const expectedBytes = textEncoder.encode(sign(signingInput, secret));
  return expectedBytes.length === providedBytes.length && timingSafeEqual(expectedBytes, providedBytes);
}

function assertSecret(secret) {
  if (!secret || typeof secret !== 'string' || secret.length < 32) {
    throw createError('AUTH_MISSING_SECRET', 'A JWT secret is required', { status: 500 });
  }
}

function assertTokenShape(token) {
  if (typeof token !== 'string') {
    throw createError('AUTH_INVALID_TOKEN', 'Token must be a string', { status: 401 });
  }
  if (token.length > MAX_TOKEN_LENGTH) {
    throw createError('AUTH_TOKEN_TOO_LARGE', `Token must be at most ${MAX_TOKEN_LENGTH} characters`, { status: 401 });
  }
}

function secondsNow(now = new Date()) {
  return Math.floor(now.getTime() / 1000);
}

/**
 * Signs with `secret`, or with the active key of `keyring` (stamping its id as
 * the `kid` header). Pass exactly one of them.
 *
 * @param {SigningKeyOptions & {subject: string, roles?: string[], permissions?: string[], claims?: TokenClaims, issuer?: string, audience?: string, ttlSeconds?: number, now?: Date, tokenUse?: string}} options
 * @returns {string}
 */
export function issueToken({ subject, roles = [], permissions = [], claims = {}, secret, keyring, issuer, audience, ttlSeconds = 900, now = new Date(), tokenUse = 'access' }) {
  const ring = resolveKeyring({ secret, keyring });
  if (!subject) {
    throw createError('AUTH_MISSING_SUBJECT', 'Token subject is required', { status: 400 });
  }

  const iat = secondsNow(now);
  const payload = Object.fromEntries(Object.entries({
    ...claims,
    sub: subject,
    roles: [...new Set(roles)],
    permissions: [...new Set(permissions)],
    iss: issuer,
    aud: audience,
    iat,
    exp: iat + ttlSeconds,
    jti: claims.jti ?? randomUUID(),
    token_use: tokenUse
  }).filter(([, value]) => value !== undefined));

  const encodedHeader = base64UrlEncode(ring === undefined
    ? { alg: 'HS256', typ: 'JWT' }
    : { alg: 'HS256', typ: 'JWT', kid: ring.activeKeyId });
  const encodedPayload = base64UrlEncode(payload);
  const signingInput = `${encodedHeader}.${encodedPayload}`;
  const signingSecret = ring === undefined ? secret : ring.secrets.get(ring.activeKeyId);
  return `${signingInput}.${sign(signingInput, signingSecret)}`;
}

/**
 * Verifies with `secret`, or with the `keyring` key named by the token's `kid`
 * header (tokens without a `kid` are checked against every keyring key).
 *
 * @param {any} token
 * @param {SigningKeyOptions & {issuer?: string, audience?: string, now?: Date, clockToleranceSeconds?: number, expectedUse?: string, revocationStore?: TokenRevocationLike}} options
 * @returns {TokenPayload}
 */
export function verifyToken(token, { secret, keyring, issuer, audience, now = new Date(), clockToleranceSeconds = 0, expectedUse, revocationStore } = {}) {
  const ring = resolveKeyring({ secret, keyring });
  assertTokenShape(token);

  const parts = token.split('.');
  if (parts.length !== 3) {
    throw createError('AUTH_INVALID_TOKEN', 'Token must have three segments', { status: 401 });
  }

  const [encodedHeader, encodedPayload, providedSignature] = parts;
  const header = base64UrlJson(encodedHeader);
  if (header?.alg !== 'HS256') {
    throw createError('AUTH_UNSUPPORTED_ALGORITHM', 'Only HS256 JWTs are supported', { status: 401 });
  }

  const signingInput = `${encodedHeader}.${encodedPayload}`;
  const providedBytes = textEncoder.encode(providedSignature);
  const candidates = ring === undefined ? [secret] : secretsForHeader(ring.secrets, header);
  if (!candidates.some((candidate) => signatureMatches(signingInput, candidate, providedBytes))) {
    throw createError('AUTH_INVALID_SIGNATURE', 'Token signature is invalid', { status: 401 });
  }

  const payload = base64UrlJson(encodedPayload);
  const currentTime = secondsNow(now);
  if (payload.exp !== undefined && currentTime - clockToleranceSeconds >= payload.exp) {
    throw createError('AUTH_TOKEN_EXPIRED', 'Token has expired', { status: 401 });
  }
  if (payload.nbf !== undefined && currentTime + clockToleranceSeconds < payload.nbf) {
    throw createError('AUTH_TOKEN_NOT_ACTIVE', 'Token is not active yet', { status: 401 });
  }
  if (issuer !== undefined && payload.iss !== issuer) {
    throw createError('AUTH_INVALID_ISSUER', 'Token issuer is invalid', { status: 401 });
  }
  if (audience !== undefined && payload.aud !== audience) {
    throw createError('AUTH_INVALID_AUDIENCE', 'Token audience is invalid', { status: 401 });
  }
  if (expectedUse !== undefined && payload.token_use !== expectedUse) {
    throw createError('AUTH_INVALID_TOKEN_USE', 'Token use is invalid', { status: 401 });
  }
  if (revocationStore !== undefined) {
    if (typeof revocationStore.isRevoked !== 'function') {
      throw createError('AUTH_INVALID_REVOCATION_STORE', 'revocationStore must implement a synchronous isRevoked()', { status: 500 });
    }
    if (revocationStore.isRevoked(payload)) {
      throw createError('AUTH_TOKEN_REVOKED', 'Token has been revoked', { status: 401 });
    }
  }

  return payload;
}

/**
 * Decodes a token without verifying its signature. Use only for logging,
 * debugging, or routing decisions; never for authorization.
 */
/**
 * @param {any} token
 * @returns {{header: Record<string, any>, payload: TokenPayload}}
 */
export function decodeToken(token) {
  assertTokenShape(token);

  const parts = token.split('.');
  if (parts.length !== 3) {
    throw createError('AUTH_INVALID_TOKEN', 'Token must have three segments', { status: 401 });
  }

  return { header: base64UrlJson(parts[0]), payload: base64UrlJson(parts[1]) };
}

/**
 * Summarizes a verified token payload for session/introspection endpoints.
 */
/**
 * @param {TokenPayload} payload
 * @param {{now?: DateInput}} [options]
 * @returns {{subject?: string, tokenId?: string, sessionId?: string, tokenUse?: string, roles: string[], permissions: string[], issuer?: string, audience?: string, issuedAt?: string, expiresAt?: string, expiresInSeconds?: number, expired: boolean}}
 */
export function describeToken(payload, { now = new Date() } = {}) {
  if (!payload || typeof payload !== 'object') {
    throw createError('AUTH_INVALID_TOKEN', 'Token payload must be an object', { status: 401 });
  }

  const currentDate = now instanceof Date ? now : new Date(now);
  if (!(currentDate instanceof Date) || Number.isNaN(currentDate.getTime())) {
    throw createError('AUTH_INVALID_TOKEN', 'now must be a valid date', { status: 401 });
  }

  const currentTime = secondsNow(currentDate);
  const expiresInSeconds = typeof payload.exp === 'number' ? payload.exp - currentTime : undefined;
  return {
    subject: payload.sub,
    tokenId: payload.jti,
    sessionId: payload.sid,
    tokenUse: payload.token_use,
    roles: payload.roles ?? [],
    permissions: payload.permissions ?? [],
    issuer: payload.iss,
    audience: payload.aud,
    issuedAt: typeof payload.iat === 'number' ? new Date(payload.iat * 1000).toISOString() : undefined,
    expiresAt: typeof payload.exp === 'number' ? new Date(payload.exp * 1000).toISOString() : undefined,
    expiresInSeconds,
    expired: expiresInSeconds !== undefined && expiresInSeconds <= 0
  };
}

/**
 * Issues an access/refresh pair that share a session id (`sid`) claim so both
 * tokens can be revoked together on logout or refresh-token replay.
 */
/**
 * @param {SigningKeyOptions & {subject: string, roles?: string[], permissions?: string[], claims?: TokenClaims, issuer?: string, audience?: string, accessTokenTtlSeconds?: number, refreshTokenTtlSeconds?: number, now?: Date, sessionId?: string}} options
 * @returns {{sessionId: string, accessToken: string, refreshToken: string}}
 */
export function issueTokenPair({ subject, roles = [], permissions = [], claims = {}, secret, keyring, issuer, audience, accessTokenTtlSeconds = 900, refreshTokenTtlSeconds = 2_592_000, now = new Date(), sessionId }) {
  const session = sessionId ?? claims.sid ?? randomUUID();
  const sharedClaims = { ...claims, sid: session };
  return {
    sessionId: session,
    accessToken: issueToken({ subject, roles, permissions, claims: { ...sharedClaims, jti: undefined }, secret, keyring, issuer, audience, ttlSeconds: accessTokenTtlSeconds, now, tokenUse: 'access' }),
    refreshToken: issueToken({ subject, roles, permissions, claims: { ...sharedClaims, jti: undefined }, secret, keyring, issuer, audience, ttlSeconds: refreshTokenTtlSeconds, now, tokenUse: 'refresh' })
  };
}

/**
 * @param {string} refreshToken
 * @param {SigningKeyOptions & {issuer?: string, audience?: string, accessTokenTtlSeconds?: number, now?: Date, clockToleranceSeconds?: number, revocationStore?: TokenRevocationLike}} options
 * @returns {string}
 */
export function refreshAccessToken(refreshToken, options = {}) {
  const payload = verifyToken(refreshToken, { ...options, expectedUse: 'refresh' });
  return issueAccessTokenFromRefreshPayload(payload, options);
}

/**
 * Verifies a refresh token, revokes it when a revocation store is provided, and
 * issues a brand new access/refresh pair. Use this to implement refresh token
 * rotation so a leaked refresh token cannot be replayed after rotation.
 *
 * Each rotation starts a new session id (`sid`) unless `sessionId` is supplied,
 * so the newly issued access/refresh pair can be revoked as one unit.
 *
 * When an already-rotated (revoked) refresh token is presented again, this is
 * treated as replay: the replayed session is revoked so its access token stops
 * verifying, every session for the subject is revoked (unless
 * `revokeSubjectOnReuse` is false), the optional `onReuseDetected` hook runs,
 * and an `AUTH_REFRESH_TOKEN_REUSED` error is thrown.
 *
 * With a `keyring`, the new pair is signed with the active key, so rotation
 * moves sessions off retired keys.
 */
/**
 * @param {string} refreshToken
 * @param {SigningKeyOptions & {issuer?: string, audience?: string, accessTokenTtlSeconds?: number, refreshTokenTtlSeconds?: number, now?: DateInput, clockToleranceSeconds?: number, revocationStore?: TokenRevocationLike, roles?: string[], permissions?: string[], claims?: TokenClaims, sessionId?: string, onReuseDetected?: (event: {subject?: string, sessionId?: string, payload: TokenPayload}) => unknown, revokeSubjectOnReuse?: boolean}} options
 * @returns {{sessionId: string, accessToken: string, refreshToken: string, rotatedFrom: TokenPayload}}
 */
export function rotateTokenPair(refreshToken, options = {}) {
  const { revocationStore, roles, permissions, claims, onReuseDetected, revokeSubjectOnReuse = true } = options;
  const payload = verifyToken(refreshToken, { ...options, revocationStore: undefined, expectedUse: 'refresh' });
  if (revocationStore !== undefined) {
    if (typeof revocationStore.revokeToken !== 'function' || typeof revocationStore.isRevoked !== 'function') {
      throw createError('AUTH_INVALID_REVOCATION_STORE', 'revocationStore must implement revokeToken() and isRevoked() to rotate tokens', { status: 500 });
    }
    if (revocationStore.isRevoked(payload)) {
      if (typeof payload.sid === 'string' && typeof revocationStore.revokeSession === 'function') {
        revocationStore.revokeSession(payload.sid);
      }
      if (revokeSubjectOnReuse && typeof revocationStore.revokeSubject === 'function') {
        revocationStore.revokeSubject(payload.sub, { issuedBefore: options.now ?? new Date() });
      }
      if (typeof onReuseDetected === 'function') {
        onReuseDetected({ subject: payload.sub, sessionId: payload.sid, payload });
      }
      throw createError('AUTH_REFRESH_TOKEN_REUSED', 'Refresh token has already been used', { status: 401, details: { subject: payload.sub } });
    }
    revocationStore.revokeToken(payload);
  }

  const pair = issueTokenPair({
    subject: payload.sub,
    roles: roles ?? payload.roles ?? [],
    permissions: permissions ?? payload.permissions ?? [],
    claims: claims ?? {},
    secret: options.secret,
    keyring: options.keyring,
    issuer: options.issuer,
    audience: options.audience,
    accessTokenTtlSeconds: options.accessTokenTtlSeconds ?? 900,
    refreshTokenTtlSeconds: options.refreshTokenTtlSeconds ?? 2_592_000,
    now: options.now,
    sessionId: options.sessionId
  });

  return { ...pair, rotatedFrom: payload };
}

/**
 * Ends a session (logout) by revoking its `sid` when present, so the access
 * token and the refresh token issued together stop verifying at once. Falls
 * back to single-token revocation for tokens issued without a session id.
 *
 * @param {TokenPayload} payload A verified token payload.
 * @param {{revocationStore?: TokenRevocationLike}} [options]
 * @returns {{sessionId?: string, tokenId?: string}} What was revoked.
 */
export function revokeSession(payload, { revocationStore } = {}) {
  if (!payload || typeof payload !== 'object') {
    throw createError('AUTH_INVALID_TOKEN', 'Token payload must be an object', { status: 401 });
  }
  if (!revocationStore || typeof revocationStore.revokeToken !== 'function') {
    throw createError('AUTH_INVALID_REVOCATION_STORE', 'revocationStore must implement revokeToken() to end a session', { status: 500 });
  }

  if (typeof payload.sid === 'string' && payload.sid.length > 0 && typeof revocationStore.revokeSession === 'function') {
    revocationStore.revokeSession(
      payload.sid,
      payload.token_use === 'refresh' ? { expiresAt: payload.exp } : undefined
    );
    return { sessionId: payload.sid };
  }

  return { tokenId: revocationStore.revokeToken(payload) };
}

function issueAccessTokenFromRefreshPayload(payload, options) {
  return issueToken({
    subject: payload.sub,
    roles: payload.roles ?? [],
    permissions: payload.permissions ?? [],
    claims: typeof payload.sid === 'string' ? { sid: payload.sid } : {},
    secret: options.secret,
    keyring: options.keyring,
    issuer: options.issuer,
    audience: options.audience,
    ttlSeconds: options.accessTokenTtlSeconds ?? 900,
    now: options.now,
    tokenUse: 'access'
  });
}
