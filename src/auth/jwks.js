import { createError } from '../shared/errors.js';
import { assertSecureUrl, fetchJson } from '../shared/fetch-json.js';
import { createJwtKeyring, decodeToken } from './jwt.js';

/**
 * @typedef {import('./jwt.js').JwtKeyring} Keyring
 * @typedef {{keyringFor: (token: any) => Promise<Keyring>}} RemoteJwks
 */

/**
 * Fetch-style handler for `/.well-known/jwks.json`. Only public keys are
 * served. Keep `maxAgeSeconds` shorter than the time a new key is published
 * before it becomes the active signing key.
 *
 * @param {Keyring} keyring
 * @param {{maxAgeSeconds?: number}} [options]
 * @returns {() => Response}
 */
export function createJwksHandler(keyring, { maxAgeSeconds = 300 } = {}) {
  const body = JSON.stringify(keyring.toJwks());
  return () => new Response(body, {
    headers: { 'content-type': 'application/jwk-set+json', 'cache-control': `public, max-age=${maxAgeSeconds}` }
  });
}

/**
 * Builds a verify-only keyring from a JWK Set. Keys this package cannot use
 * (encryption keys, other algorithms, symmetric keys) are skipped.
 *
 * @param {{keys?: Array<Record<string, any>>}} jwks
 * @returns {Keyring}
 */
export function keyringFromJwks(jwks) {
  if (!Array.isArray(jwks?.keys)) {
    throw createError('AUTH_INVALID_JWKS', 'A JWK Set must contain a keys array', { status: 502 });
  }
  const keys = [];
  for (const [index, jwk] of jwks.keys.slice(0, 100).entries()) {
    if (!['EC', 'RSA'].includes(jwk?.kty) || (jwk.use !== undefined && jwk.use !== 'sig')) {
      continue;
    }
    const key = { id: jwk.kid ?? `unnamed-${index}`, publicKey: jwk, algorithm: jwk.alg };
    try {
      createJwtKeyring({ keys: [...keys, key] });
      keys.push(key);
    } catch {
      // One unusable key must not take the usable ones down with it.
    }
  }
  if (keys.length === 0) {
    throw createError('AUTH_INVALID_JWKS', 'The JWK Set has no usable ES256 or RS256 key', { status: 502 });
  }
  return createJwtKeyring({ keys });
}

/**
 * Fetches and caches another service's JWK Set. `keyringFor(token)` refetches
 * when the token names an unknown key, at most once per `cooldownSeconds` so
 * made-up key ids cannot flood the issuer. Refreshes also respect the cooldown
 * after cache expiry; an expired cache fails closed until a retry is allowed.
 * `cacheSeconds` and `cooldownSeconds` must be finite, non-negative numbers
 * whose millisecond values do not overflow JavaScript's Date range.
 * `verifyToken()` stays synchronous:
 * `verifyToken(token, { keyring: await jwks.keyringFor(token), issuer, audience })`.
 *
 * @param {{url: string, fetchImpl?: any, cacheSeconds?: number, cooldownSeconds?: number, timeoutMs?: number, now?: () => number}} options
 * @returns {RemoteJwks}
 */
export function createRemoteJwks({ url, fetchImpl, cacheSeconds = 600, cooldownSeconds = 30, timeoutMs, now = () => Date.now() }) {
  const href = assertSecureUrl(url, 'JWKS url');
  const maxMilliseconds = 8_640_000_000_000_000;
  for (const [name, seconds] of [['cacheSeconds', cacheSeconds], ['cooldownSeconds', cooldownSeconds]]) {
    if (typeof seconds !== 'number'
      || !Number.isFinite(seconds)
      || seconds < 0
      || !Number.isFinite(seconds * 1000)
      || seconds * 1000 > maxMilliseconds) {
      throw createError('AUTH_INVALID_JWKS_CONFIG', `${name} must be a finite, non-negative number that is not overflowing`, { status: 500 });
    }
  }
  /** @type {Keyring|undefined} */
  let keyring;
  let fetchedAt = -Infinity;
  let attemptedAt = -Infinity;
  let failedAt = -Infinity;
  /** @type {unknown} */
  let lastFailure;
  /** @type {Promise<Keyring>|undefined} */
  let pending;

  function refresh() {
    attemptedAt = pending === undefined ? now() : attemptedAt;
    pending ??= fetchJson(href, { fetchImpl, timeoutMs, name: 'JWKS' })
      .then(({ ok, status, body }) => {
        if (!ok) {
          throw createError('AUTH_JWKS_UNAVAILABLE', `JWKS endpoint responded with ${status}`, { status: 502 });
        }
        keyring = keyringFromJwks(body);
        fetchedAt = now();
        failedAt = -Infinity;
        lastFailure = undefined;
        return keyring;
      })
      .catch((error) => {
        failedAt = now();
        lastFailure = error;
        throw error;
      })
      .finally(() => { pending = undefined; });
    return pending;
  }

  return {
    async keyringFor(token) {
      const { header } = decodeToken(token);
      const currentTime = now();
      if (keyring === undefined || currentTime - fetchedAt >= cacheSeconds * 1000) {
        if (pending !== undefined) {
          return pending;
        }
        if (currentTime - failedAt < cooldownSeconds * 1000) {
          throw lastFailure;
        }
        if (keyring !== undefined && currentTime - attemptedAt < cooldownSeconds * 1000) {
          throw createError('AUTH_JWKS_UNAVAILABLE', 'JWKS cache expired before another refresh is allowed', {
            status: 502,
            details: { retryAfterSeconds: Math.ceil((cooldownSeconds * 1000 - (currentTime - attemptedAt)) / 1000) }
          });
        }
        return refresh();
      }
      const known = header?.kid === undefined || keyring.keyIds.includes(header.kid);
      if (known) {
        return keyring;
      }
      if (pending !== undefined) {
        return pending;
      }
      return now() - attemptedAt < cooldownSeconds * 1000 ? keyring : refresh();
    }
  };
}
