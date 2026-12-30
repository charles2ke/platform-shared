import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { createAuditor } from '../shared/audit.js';
import { createError } from '../shared/errors.js';
import { assertSecureUrl, fetchJson } from '../shared/fetch-json.js';
import { assertRecordStore, hashKey, iterateRecords } from '../shared/record-store.js';
import { createRemoteJwks } from './jwks.js';
import { verifyToken } from './jwt.js';

const DISCOVERY_CACHE_MS = 3_600_000;

/**
 * @typedef {{issuer: string, subject: string, email?: string, name?: string, picture?: string, claims: Record<string, any>}} ExternalIdentity
 *   `email` is only set when the provider says it verified the address.
 */

const randomValue = () => randomBytes(32).toString('base64url');

function rejected(message, status = 401) {
  return createError('AUTH_OIDC_REJECTED', message, { status });
}

/** Allows only paths on this site, so sign-in cannot become an open redirect. */
function safeReturnTo(value) {
  if (typeof value !== 'string' || !value.startsWith('/') || value.length > 2_048) {
    return '/';
  }
  try {
    const url = new URL(value, 'https://site.invalid');
    return url.origin === 'https://site.invalid' ? `${url.pathname}${url.search}${url.hash}`.replace(/^\/{2,}/, '/') : '/';
  } catch {
    return '/';
  }
}

/**
 * Sign-in with one OpenID Connect provider (Google, Microsoft Entra single
 * tenant, Okta, Auth0, Keycloak...) using the authorization-code flow with
 * PKCE. Providers without OpenID Connect (such as GitHub) and Microsoft's
 * multi-tenant `common` issuer are not supported.
 *
 * Put the `state` returned by `start()` in a `Secure; HttpOnly; SameSite=Lax`
 * cookie and hand it to `finish()` as `expectedState`. That ties the callback
 * to the browser that began the flow; without it an attacker could sign a
 * victim in to the attacker's account.
 *
 * @param {{issuer: string, clientId: string, clientSecret?: string, redirectUri: string, store: import('../shared/record-store.js').RecordStore, scopes?: string[], fetchImpl?: any, timeoutMs?: number, stateTtlSeconds?: number, clockToleranceSeconds?: number, audit?: import('../shared/audit.js').AuditSinkLike, now?: () => number}} options
 *   `issuer` must equal the provider's `iss` exactly. Omit `clientSecret` for a public client.
 */
export function createOidcClient({ issuer, clientId, clientSecret, redirectUri, store, scopes = ['openid', 'email', 'profile'], fetchImpl, timeoutMs, stateTtlSeconds = 600, clockToleranceSeconds = 60, audit, now = () => Date.now() }) {
  assertRecordStore(store);
  assertSecureUrl(issuer, 'OIDC issuer');
  assertSecureUrl(redirectUri, 'OIDC redirectUri');
  if (typeof clientId !== 'string' || clientId.trim().length === 0
    || (clientSecret !== undefined && (typeof clientSecret !== 'string' || clientSecret.length === 0))
    || !Array.isArray(scopes) || scopes.length === 0
    || !scopes.every((scope) => typeof scope === 'string' && scope.length > 0 && !/\s/.test(scope))
    || !scopes.includes('openid')
    || !Number.isInteger(stateTtlSeconds) || stateTtlSeconds < 1
    || !Number.isFinite(clockToleranceSeconds) || clockToleranceSeconds < 0
    || (timeoutMs !== undefined && (!Number.isFinite(timeoutMs) || timeoutMs <= 0))) {
    throw createError('AUTH_INVALID_OIDC_CONFIG', 'OIDC needs a clientId, valid scopes including openid, positive state TTL and non-negative clock tolerance', { status: 500 });
  }
  const auditor = createAuditor(audit);
  const stateKey = (state) => `oidc:${hashKey(issuer, clientId, state)}`;
  let provider;
  let discoveredAt = -Infinity;

  async function discover() {
    if (provider && now() - discoveredAt < DISCOVERY_CACHE_MS) {
      return provider;
    }
    const { ok, body } = await fetchJson(`${issuer.replace(/\/$/, '')}/.well-known/openid-configuration`, { fetchImpl, timeoutMs, name: 'OIDC discovery' });
    if (!ok || body?.issuer !== issuer) {
      throw createError('AUTH_OIDC_DISCOVERY_FAILED', 'The OIDC provider configuration is unavailable or names another issuer', { status: 502 });
    }
    const methods = body.token_endpoint_auth_methods_supported ?? ['client_secret_basic'];
    provider = {
      authorizationEndpoint: assertSecureUrl(body.authorization_endpoint, 'OIDC authorization endpoint'),
      tokenEndpoint: assertSecureUrl(body.token_endpoint, 'OIDC token endpoint'),
      sendsIssuer: body.authorization_response_iss_parameter_supported === true,
      basicAuth: methods.includes('client_secret_basic'),
      jwks: createRemoteJwks({ url: body.jwks_uri, fetchImpl, timeoutMs, now })
    };
    discoveredAt = now();
    return provider;
  }

  async function redeem({ tokenEndpoint, basicAuth }, code, verifier) {
    const form = new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: redirectUri, code_verifier: verifier });
    /** @type {Record<string, string>} */
    const headers = {};
    if (clientSecret !== undefined && basicAuth) {
      // RFC 6749 form-encodes both parts before joining them.
      const encode = (value) => new URLSearchParams({ '': value }).toString().slice(1);
      headers.authorization = `Basic ${Buffer.from(`${encode(clientId)}:${encode(clientSecret)}`).toString('base64')}`;
    } else {
      form.set('client_id', clientId);
      if (clientSecret !== undefined) {
        form.set('client_secret', clientSecret);
      }
    }
    const { ok, status, body } = await fetchJson(tokenEndpoint, { fetchImpl, timeoutMs, name: 'OIDC token', init: { method: 'POST', headers, body: form } });
    if (!ok || typeof body?.id_token !== 'string') {
      throw createError('AUTH_OIDC_REJECTED', 'The OIDC provider did not accept the sign-in', { status: 401, details: { providerStatus: status } });
    }
    return body.id_token;
  }

  /** ID token rules of OpenID Connect Core 3.1.3.7. */
  async function verifyIdToken(idToken, { jwks }, nonce) {
    const claims = verifyToken(idToken, { keyring: await jwks.keyringFor(idToken), issuer, now: new Date(now()), clockToleranceSeconds });
    const audiences = [claims.aud].flat();
    if (!audiences.includes(clientId) || (audiences.length > 1 && claims.azp === undefined) || (claims.azp !== undefined && claims.azp !== clientId)) {
      throw createError('AUTH_INVALID_AUDIENCE', 'Token audience is invalid', { status: 401 });
    }
    if (typeof claims.exp !== 'number' || typeof claims.iat !== 'number' || typeof claims.sub !== 'string' || claims.sub.length === 0) {
      throw rejected('The ID token is missing required claims');
    }
    if (claims.nonce !== nonce) {
      throw rejected('The ID token belongs to another sign-in');
    }
    return claims;
  }

  return {
    /**
     * @param {{returnTo?: string}} [options] Where to go afterwards; only same-site paths are kept.
     * @returns {Promise<{url: string, state: string}>}
     */
    async start({ returnTo } = {}) {
      const { authorizationEndpoint } = await discover();
      const [state, nonce, verifier] = [randomValue(), randomValue(), randomValue()];
      await store.insert(stateKey(state), { nonce, verifier, returnTo: safeReturnTo(returnTo) }, { expiresAt: now() + stateTtlSeconds * 1000 });
      const url = new URL(authorizationEndpoint);
      for (const [name, value] of Object.entries({
        response_type: 'code',
        client_id: clientId,
        redirect_uri: redirectUri,
        scope: scopes.join(' '),
        state,
        nonce,
        code_challenge: createHash('sha256').update(verifier).digest('base64url'),
        code_challenge_method: 'S256'
      })) {
        url.searchParams.set(name, value);
      }
      return { url: url.href, state };
    },

    /**
     * Handles the redirect back from the provider.
     * @param {{params: URLSearchParams|Record<string, any>, expectedState: string|undefined}} input
     *   `params` is the callback query; `expectedState` comes from the cookie.
     * @returns {Promise<{identity: ExternalIdentity, returnTo: string}>}
     */
    async finish({ params, expectedState }) {
      return auditor.run({ action: 'auth.oidc.sign-in', details: { issuer } }, async () => {
        const { state, code, error, iss } = params instanceof URLSearchParams ? Object.fromEntries(params) : params ?? {};
        const [given, expected] = [state, expectedState].map((value) => createHash('sha256').update(typeof value === 'string' ? value : '').digest());
        if (typeof state !== 'string' || state.length === 0 || !timingSafeEqual(given, expected)) {
          throw rejected('This sign-in was not started in this browser', 400);
        }
        const pending = (await store.take(stateKey(state)))?.value;
        if (!pending) {
          throw rejected('This sign-in expired or was already completed', 400);
        }
        const configuration = await discover();
        if (iss === undefined ? configuration.sendsIssuer : iss !== issuer) {
          throw rejected('The response came from another provider', 400);
        }
        if (error !== undefined || typeof code !== 'string' || code.length === 0) {
          throw rejected('The provider did not complete the sign-in');
        }
        const claims = await verifyIdToken(await redeem(configuration, code, pending.verifier), configuration, pending.nonce);
        // Some providers send this flag as a string.
        const verified = [true, 'true'].includes(claims.email_verified) && typeof claims.email === 'string';
        return {
          identity: { issuer, subject: claims.sub, email: verified ? claims.email.toLowerCase() : undefined, name: claims.name, picture: claims.picture, claims },
          returnTo: pending.returnTo
        };
      }, { describe: ({ identity }) => ({ target: identity.subject }) });
    }
  };
}

/**
 * Maps external identities to canonical profiles, keyed on issuer and subject,
 * the only pair a provider guarantees to be stable and unique.
 *
 * An identity is never attached to an existing profile because the email
 * matches: whoever controls that address at any provider would take over the
 * account. A signed-in user links another provider explicitly with `link()`.
 *
 * @param {{store: import('../shared/record-store.js').RecordStore, profiles: import('../profile/service.js').ProfileService, principal?: import('./rbac.js').Principal, audit?: import('../shared/audit.js').AuditSinkLike}} options
 *   `principal` is the service identity used when `profiles` enforces a policy.
 */
export function createIdentityLinker({ store, profiles, principal, audit }) {
  assertRecordStore(store);
  const auditor = createAuditor(audit);
  const keyFor = ({ issuer, subject }) => `identity:${hashKey(issuer, subject)}`;
  const groupFor = (profileId) => `identity:${hashKey(profileId)}`;

  async function attach(profileId, { issuer, subject, email }) {
    return store.insert(keyFor({ issuer, subject }), { profileId, issuer, subject, email, linkedAt: new Date().toISOString() }, { group: groupFor(profileId) });
  }

  async function activeProfile(profileId) {
    const profile = await profiles.get(profileId, { principal });
    if (profile.status !== 'active') {
      throw createError('AUTH_ACCOUNT_DISABLED', 'This account is not active', { status: 403 });
    }
    return profile;
  }

  return {
    /**
     * Finds the profile of an identity, creating one on first sign-in.
     * @param {ExternalIdentity} identity
     * @returns {Promise<{profile: import('../profile/memory-store.js').Profile, created: boolean}>}
     */
    async resolve(identity) {
      return auditor.run({ action: 'auth.identity.resolve', details: { issuer: identity.issuer } }, async () => {
        const existing = await store.get(keyFor(identity));
        if (existing) {
          return { profile: await activeProfile(existing.value.profileId), created: false };
        }
        const displayName = typeof identity.name === 'string' && identity.name.trim().length >= 2 ? identity.name : 'New user';
        const avatarUrl = typeof identity.picture === 'string' && identity.picture.startsWith('https://') && URL.canParse(identity.picture) ? identity.picture : undefined;
        const profile = await profiles.create({ displayName, avatarUrl, contact: { email: identity.email } }, { principal });
        if (await attach(profile.id, identity)) {
          return { profile, created: true };
        }
        // A concurrent first sign-in won: drop this profile and use that one.
        await profiles.delete(profile.id, { principal });
        const winner = await store.get(keyFor(identity));
        if (!winner) {
          throw createError('AUTH_IDENTITY_CONFLICT', 'The identity changed during sign-in; try again', { status: 409 });
        }
        return { profile: await activeProfile(winner.value.profileId), created: false };
      }, { describe: ({ profile, created }) => ({ target: profile.id, details: { issuer: identity.issuer, created } }) });
    },

    /** Links an identity to the signed-in user's profile. @param {{profileId: string, identity: ExternalIdentity}} input @returns {Promise<void>} */
    async link({ profileId, identity }) {
      await auditor.run({ action: 'auth.identity.link', actor: profileId, target: profileId, details: { issuer: identity.issuer } }, async () => {
        await activeProfile(profileId);
        if (!(await attach(profileId, identity)) && (await store.get(keyFor(identity)))?.value.profileId !== profileId) {
          throw createError('AUTH_IDENTITY_CONFLICT', 'This identity belongs to another account', { status: 409 });
        }
      });
    },

    /** @param {string} profileId @returns {Promise<Array<{issuer: string, subject: string, email?: string, linkedAt: string}>>} */
    async list(profileId) {
      const identities = [];
      for await (const { value: { profileId: _owner, ...identity } } of iterateRecords(store, { group: groupFor(profileId) })) {
        identities.push(identity);
      }
      return identities;
    },

    /**
     * Removes an identity, including the last one: the linker cannot see
     * passwords or passkeys. Before calling, the caller must make sure another
     * way to sign in remains, and serialise that check with other removals.
     * @param {{profileId: string, issuer: string, subject: string}} input @returns {Promise<boolean>}
     */
    async unlink({ profileId, issuer, subject }) {
      const record = await store.get(keyFor({ issuer, subject }));
      const removed = record?.value.profileId === profileId && await store.delete(record.key, { version: record.version });
      auditor.record({ action: 'auth.identity.unlink', actor: profileId, target: profileId, details: { issuer, removed } });
      return removed;
    }
  };
}
