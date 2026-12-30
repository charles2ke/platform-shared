import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { createError } from '../src/shared/errors.js';
import {
  authorize,
  createAccessPolicy,
  createIdentityLinker,
  createJwtKeyring,
  createOidcClient,
  createOneTimeTokenService,
  createOrganizationService,
  createRoleRegistry,
  createSessionService,
  createSharedLoginThrottle,
  InMemoryTokenRevocationStore,
  issueToken,
  issueTokenPair,
  ONE_TIME_TOKEN_PURPOSE,
  resolvePrincipal,
  rotateSharedTokenPair,
  rotateTokenPair,
  SharedTokenRevocationStore,
  verifyToken
} from '../src/auth/index.js';
import { ProfileService } from '../src/profile/index.js';
import { InMemoryAuditSink, InMemoryRecordStore } from '../src/shared/index.js';

const secret = 'account-test-secret-0123456789abcdef';
const issuer = 'https://idp.example.com';
const redirectUri = 'https://app.example.com/callback';

function createProvider({ metadata = {} } = {}) {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const keyring = createJwtKeyring({ keys: [{ id: 'idp', privateKey }] });
  const requests = [];
  const provider = {
    requests,
    keyring,
    challenge: '',
    claims: {},
    async fetchImpl(url, init) {
      requests.push({ url, init });
      if (url.endsWith('/.well-known/openid-configuration')) {
        return Response.json({ issuer, authorization_endpoint: `${issuer}/authorize`, token_endpoint: `${issuer}/token`, jwks_uri: `${issuer}/jwks`, ...metadata });
      }
      if (url.endsWith('/jwks')) {
        return Response.json(keyring.toJwks());
      }
      const verifier = init.body.get('code_verifier');
      if (createHash('sha256').update(verifier).digest('base64url') !== provider.challenge) {
        return Response.json({ error: 'invalid_grant' }, { status: 400 });
      }
      return Response.json({ id_token: provider.idToken() });
    },
    idToken() {
      const { iss = issuer, aud = 'client', sub = 'ext-1', ttlSeconds = 300, signer = keyring, ...claims } = provider.claims;
      return issueToken({ subject: sub, issuer: iss, audience: aud, ttlSeconds, keyring: signer, claims: { nonce: provider.nonce, ...claims } });
    },
    /** Follows the authorization URL like a browser would. */
    authorize(url) {
      const query = new URL(url).searchParams;
      provider.challenge = query.get('code_challenge');
      provider.nonce = query.get('nonce');
      return { code: 'code-1', state: query.get('state') };
    }
  };
  return provider;
}

function oidcSetup(options = {}, providerOptions) {
  const clock = { time: Date.now() };
  const store = new InMemoryRecordStore({ now: () => clock.time });
  const provider = createProvider(providerOptions);
  const client = createOidcClient({ issuer, clientId: 'client', clientSecret: 's:cret', redirectUri, store, fetchImpl: provider.fetchImpl, now: () => clock.time, ...options });
  async function signIn(claims = {}, start) {
    provider.claims = claims;
    const { url, state } = await client.start(start);
    return client.finish({ params: provider.authorize(url), expectedState: state });
  }
  return { clock, store, provider, client, signIn };
}

test('OIDC sign-in uses PKCE and returns a verified identity', async () => {
  const { provider, signIn } = oidcSetup();
  const { identity, returnTo } = await signIn({ email: 'Ada@Example.com', email_verified: true, name: 'Ada' }, { returnTo: '/settings?tab=1' });
  assert.deepEqual([identity.issuer, identity.subject, identity.email, identity.name, returnTo], [issuer, 'ext-1', 'ada@example.com', 'Ada', '/settings?tab=1']);
  const token = provider.requests.find(({ url }) => url.endsWith('/token'));
  assert.equal(token.init.headers.authorization, `Basic ${Buffer.from('client:s%3Acret').toString('base64')}`);
  assert.equal(token.init.redirect, 'error');
  assert.equal((await signIn({ email: 'a@b.c', email_verified: false })).identity.email, undefined);

  const post = oidcSetup({}, { metadata: { token_endpoint_auth_methods_supported: ['client_secret_post'] } });
  await post.signIn();
  assert.equal(post.provider.requests.find(({ url }) => url.endsWith('/token')).init.body.get('client_secret'), 's:cret');
});

test('OIDC rejects ID tokens for another audience, issuer, sign-in or key', async () => {
  const { signIn } = oidcSetup();
  const other = createJwtKeyring({ keys: [{ id: 'idp', privateKey: generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey }] });
  const symmetric = createJwtKeyring({ keys: [{ id: 'idp', secret }] });
  for (const [claims, code] of /** @type {Array<[any, string]>} */ ([
    [{ aud: 'other' }, 'AUTH_INVALID_AUDIENCE'],
    [{ aud: ['client', 'other'] }, 'AUTH_INVALID_AUDIENCE'],
    [{ aud: ['client', 'other'], azp: 'other' }, 'AUTH_INVALID_AUDIENCE'],
    [{ iss: 'https://evil.test' }, 'AUTH_INVALID_ISSUER'],
    [{ nonce: 'stale' }, 'AUTH_OIDC_REJECTED'],
    [{ ttlSeconds: -120 }, 'AUTH_TOKEN_EXPIRED'],
    [{ signer: other }, 'AUTH_INVALID_SIGNATURE'],
    [{ signer: symmetric }, 'AUTH_UNSUPPORTED_ALGORITHM']
  ])) {
    await assert.rejects(signIn(claims), { code }, JSON.stringify(Object.keys(claims)));
  }
  await signIn({ aud: ['client', 'other'], azp: 'client' });
});

test('OIDC callbacks are bound to the browser, single use and expire', async () => {
  const { client, provider, clock } = oidcSetup();
  const rejected = { code: 'AUTH_OIDC_REJECTED' };
  const { url, state } = await client.start();
  const params = provider.authorize(url);
  await assert.rejects(client.finish({ params, expectedState: undefined }), rejected);
  await assert.rejects(client.finish({ params, expectedState: 'other' }), rejected);
  await assert.rejects(client.finish({ params: {}, expectedState: undefined }), rejected);
  await client.finish({ params: new URLSearchParams(params), expectedState: state });
  await assert.rejects(client.finish({ params, expectedState: state }), rejected);

  const attempt = async (extra) => {
    const started = await client.start();
    return client.finish({ params: { ...provider.authorize(started.url), ...extra }, expectedState: started.state });
  };
  await assert.rejects(attempt({ error: 'access_denied' }), rejected);
  await assert.rejects(attempt({ iss: 'https://evil.test' }), rejected);
  await attempt({ iss: issuer });
  const late = await client.start();
  clock.time += 600_000;
  await assert.rejects(client.finish({ params: provider.authorize(late.url), expectedState: late.state }), rejected);
});

test('OIDC refuses unsafe configuration and redirects', async () => {
  const { signIn } = oidcSetup();
  for (const returnTo of ['https://evil.test', '//evil.test', '/\\evil.test', '/\t/evil.test', '/x/..//evil.test', 'javascript:alert(1)', undefined]) {
    const result = await signIn({}, { returnTo });
    assert.equal(new URL(result.returnTo, 'https://app.example.com').origin, 'https://app.example.com', String(returnTo));
  }
  await assert.rejects(oidcSetup({}, { metadata: { issuer: 'https://evil.test' } }).client.start(), { code: 'AUTH_OIDC_DISCOVERY_FAILED' });
  await assert.rejects(oidcSetup({}, { metadata: { token_endpoint: 'http://idp.example.com/token' } }).client.start(), { code: 'INVALID_URL' });
  await assert.rejects(oidcSetup({}, { metadata: { authorization_response_iss_parameter_supported: true } }).signIn(), { code: 'AUTH_OIDC_REJECTED' });
  assert.throws(() => oidcSetup({ issuer: 'http://idp.example.com' }), { code: 'INVALID_URL' });
  assert.throws(() => oidcSetup({ scopes: ['email'] }), { code: 'AUTH_INVALID_OIDC_CONFIG' });
  for (const options of [
    { stateTtlSeconds: 0 },
    { stateTtlSeconds: 1.5 },
    { clockToleranceSeconds: -1 },
    { clockToleranceSeconds: Number.NaN },
    { timeoutMs: 0 },
    { clientSecret: '' },
    { scopes: 'openid' },
    { scopes: ['openid', ''] },
    { scopes: ['openid', 'email profile'] }
  ]) {
    assert.throws(() => oidcSetup(options), { code: 'AUTH_INVALID_OIDC_CONFIG' });
  }
});

test('identities map to one profile and are never matched by email', async () => {
  const profiles = new ProfileService();
  const linker = createIdentityLinker({ store: new InMemoryRecordStore(), profiles });
  const google = { issuer, subject: 'g', email: 'ada@example.com', name: 'Ada', claims: {} };
  const victim = await profiles.create({ displayName: 'Victim', contact: { email: 'ada@example.com' } });

  const results = await Promise.all([1, 2, 3].map(() => linker.resolve(google)));
  assert.equal(new Set(results.map(({ profile }) => profile.id)).size, 1);
  assert.equal(results.filter(({ created }) => created).length, 1);
  assert.notEqual(results[0].profile.id, victim.id);
  assert.equal((await profiles.list()).length, 2, 'losing profiles are cleaned up');

  const { id } = results[0].profile;
  const okta = { issuer: 'https://okta.test', subject: 'g', claims: {} };
  await linker.link({ profileId: id, identity: okta });
  await linker.link({ profileId: id, identity: okta });
  await assert.rejects(linker.link({ profileId: victim.id, identity: okta }), { code: 'AUTH_IDENTITY_CONFLICT' });
  assert.equal((await linker.resolve(okta)).profile.id, id);
  assert.equal((await linker.list(id)).length, 2);
  assert.equal(await linker.unlink({ profileId: victim.id, ...okta }), false);
  assert.equal(await linker.unlink({ profileId: id, ...okta }), true);

  await profiles.update(id, { status: 'suspended' });
  await assert.rejects(linker.resolve(google), { code: 'AUTH_ACCOUNT_DISABLED' });
});

test('sessions are listed per user and revoked one at a time', async () => {
  const audit = new InMemoryAuditSink();
  const revocationStore = new InMemoryTokenRevocationStore();
  const sessions = createSessionService({ store: new InMemoryRecordStore(), revocationStore, audit });
  const signIn = async (subject, name) => {
    const pair = issueTokenPair({ subject, secret });
    await sessions.track(verifyToken(pair.refreshToken, { secret }), {
      accessPayload: verifyToken(pair.accessToken, { secret }),
      device: { name }
    });
    return pair;
  };
  const phone = await signIn('u1', 'Phone');
  const laptop = await signIn('u1', 'Laptop');
  const other = await signIn('u2', 'Other');
  const list = await sessions.list('u1', { currentSessionId: laptop.sessionId });
  assert.deepEqual(list.map(({ device, current }) => [device.name, current]).sort(), [['Laptop', true], ['Phone', false]]);

  await assert.rejects(sessions.revoke({ subject: 'u1', sessionId: other.sessionId }), { code: 'AUTH_SESSION_NOT_FOUND' });
  const rotated = rotateTokenPair(phone.refreshToken, { secret, revocationStore, sessionId: phone.sessionId });
  assert.equal(await sessions.touch(verifyToken(rotated.refreshToken, { secret }), {
    accessPayload: verifyToken(rotated.accessToken, { secret })
  }), true);
  await sessions.revoke({ subject: 'u1', sessionId: phone.sessionId });
  assert.throws(() => verifyToken(rotated.accessToken, { secret, revocationStore }), { code: 'AUTH_TOKEN_REVOKED' });
  assert.equal(await sessions.touch(verifyToken(rotated.refreshToken, { secret }), {
    accessPayload: verifyToken(rotated.accessToken, { secret })
  }), false, 'an ended session is not revived');
  verifyToken(laptop.accessToken, { secret, revocationStore });

  await signIn('u1', 'Tablet');
  assert.equal(await sessions.revokeAll({ subject: 'u1', exceptSessionId: laptop.sessionId }), 1);
  assert.equal((await sessions.list('u1')).length, 1);
  await assert.rejects(sessions.track(verifyToken(laptop.accessToken, { secret })), { code: 'AUTH_INVALID_TOKEN' });
  assert.deepEqual(audit.events.map(({ action, outcome }) => [action, outcome]), [['auth.session.revoke', 'failure'], ['auth.session.revoke', 'success'], ['auth.session.revoke-all', 'success']]);
});

test('session records remain available through verifier clock tolerance', async () => {
  let time = 1_700_000_000_000;
  const store = new InMemoryRecordStore({ now: () => time });
  const sessions = createSessionService({
    store,
    revocationStore: new InMemoryTokenRevocationStore(),
    clockToleranceSeconds: 15,
    now: () => time
  });
  const pair = issueTokenPair({ subject: 'u1', secret, now: new Date(time), accessTokenTtlSeconds: 1, refreshTokenTtlSeconds: 1 });
  await sessions.track(verifyToken(pair.refreshToken, { secret, now: new Date(time), expectedUse: 'refresh' }), {
    accessPayload: verifyToken(pair.accessToken, { secret, now: new Date(time), expectedUse: 'access' })
  });
  time += 1_000;
  assert.equal((await sessions.list('u1')).length, 1);
  time += 15_000;
  assert.equal((await sessions.list('u1')).length, 0);
  for (const clockToleranceSeconds of [-1, Number.NaN, Number.POSITIVE_INFINITY]) {
    assert.throws(() => createSessionService({ store, revocationStore: new InMemoryTokenRevocationStore(), clockToleranceSeconds }), { code: 'AUTH_INVALID_CLOCK_TOLERANCE' });
  }
});

test('session records expire only after both access and refresh tokens expire', async () => {
  let time = 1_700_000_000_000;
  const store = new InMemoryRecordStore({ now: () => time });
  const sessions = createSessionService({ store, revocationStore: new InMemoryTokenRevocationStore(), now: () => time });
  const pair = issueTokenPair({
    subject: 'u1',
    secret,
    now: new Date(time),
    accessTokenTtlSeconds: 30,
    refreshTokenTtlSeconds: 10
  });
  await sessions.track(
    verifyToken(pair.refreshToken, { secret, now: new Date(time), expectedUse: 'refresh' }),
    { accessPayload: verifyToken(pair.accessToken, { secret, now: new Date(time), expectedUse: 'access' }) }
  );

  time += 11_000;
  assert.equal((await sessions.list('u1')).length, 1, 'the still-valid access token keeps the session listed');

  const refreshed = issueTokenPair({
    subject: 'u1',
    secret,
    now: new Date(time),
    accessTokenTtlSeconds: 60,
    refreshTokenTtlSeconds: 20,
    sessionId: pair.sessionId
  });
  assert.equal(await sessions.touch(
    verifyToken(refreshed.refreshToken, { secret, now: new Date(time), expectedUse: 'refresh' }),
    { accessPayload: verifyToken(refreshed.accessToken, { secret, now: new Date(time), expectedUse: 'access' }) }
  ), true);
  time += 21_000;
  assert.equal((await sessions.list('u1')).length, 1, 'touch extends expiry through the new access token');
  time += 39_000;
  assert.equal((await sessions.list('u1')).length, 0);
});

test('session tracking requires matching verified access and refresh payloads', async () => {
  const sessions = createSessionService({ store: new InMemoryRecordStore(), revocationStore: new InMemoryTokenRevocationStore() });
  const pair = issueTokenPair({ subject: 'u1', secret });
  const refreshPayload = verifyToken(pair.refreshToken, { secret });
  const accessPayload = verifyToken(pair.accessToken, { secret });
  await assert.rejects(sessions.track(refreshPayload), { code: 'AUTH_INVALID_TOKEN' });
  for (const invalidPayload of [
    { ...accessPayload, sub: 'u2' },
    { ...accessPayload, sid: 'another-session' },
    { ...accessPayload, token_use: 'refresh' }
  ]) {
    await assert.rejects(sessions.track(refreshPayload, { accessPayload: invalidPayload }), { code: 'AUTH_INVALID_TOKEN' });
  }
});

test('shared revocation reaches other instances and survives store failures', async () => {
  const store = new InMemoryRecordStore();
  const [a, b] = [new SharedTokenRevocationStore({ store }), new SharedTokenRevocationStore({ store })];
  await b.refresh();
  const [one, two, three] = ['u1', 'u2', 'u3'].map((subject) => issueTokenPair({ subject, secret }));
  const payload = (token) => verifyToken(token, { secret });
  a.revokeToken(payload(one.accessToken));
  a.revokeSession(two.sessionId, { expiresAt: 1 });
  a.revokeSubject('u3');
  assert.equal(a.isRevoked(payload(one.accessToken)), true);
  await a.flush();
  await b.refresh();
  for (const token of [one.accessToken, two.refreshToken, three.accessToken]) {
    assert.equal(b.isRevoked(payload(token)), true);
  }
  assert.equal(b.isRevoked(payload(one.refreshToken)), false);

  const { insert } = store;
  store.insert = async () => { throw new Error('down'); };
  a.revokeToken(payload(one.refreshToken));
  await assert.rejects(a.flush(), /down/);
  store.insert = insert;
  await a.flush();
  await b.refresh();
  assert.equal(b.isRevoked(payload(one.refreshToken)), true);

  b.start();
  b.start();
  b.stop();
  assert.ok(b.lastRefreshedAt > 0);
});

test('shared revocation refresh reconciles records across every cursor page', async () => {
  const store = new InMemoryRecordStore();
  const remote = new SharedTokenRevocationStore({ store });
  const count = 1_105;
  for (let index = 0; index < count; index += 1) {
    await store.insert(`revocation:token:${index}`, { type: 'token', id: `token-${index}` }, { group: 'revocation', order: index });
  }
  await remote.refresh();
  assert.equal(remote.isRevoked({ jti: 'token-0' }), true);
  assert.equal(remote.isRevoked({ jti: `token-${count - 1}` }), true);
});

test('shared revocation keeps token claims through verifier clock tolerance', async () => {
  let time = 1_700_000_000_000;
  const now = () => time;
  const store = new InMemoryRecordStore({ now });
  const revocationStore = new SharedTokenRevocationStore({
    store,
    now,
    refreshMs: 1_000,
    clockSkewMs: 0,
    clockToleranceSeconds: 10
  });
  const token = issueToken({ subject: 'u1', secret, ttlSeconds: 1, now: new Date(time) });
  const payload = verifyToken(token, { secret, now: new Date(time) });
  revocationStore.revokeToken(payload);
  await revocationStore.flush();
  const [record] = await store.list({ group: 'revocation' });
  assert.ok(record.expiresAt >= payload.exp * 1000 + 10_000);

  time += 5_000;
  assert.equal(revocationStore.prune(new Date(time)), 0);
  assert.throws(
    () => verifyToken(token, { secret, now: new Date(time), clockToleranceSeconds: 10, revocationStore }),
    { code: 'AUTH_TOKEN_REVOKED' }
  );

  time += 7_000;
  assert.equal(revocationStore.prune(new Date(time)), 1);
});

test('shared revocation rejects invalid clock tolerance settings', () => {
  const store = new InMemoryRecordStore();
  for (const clockToleranceSeconds of [-1, Number.NaN, Number.POSITIVE_INFINITY]) {
    assert.throws(
      () => new SharedTokenRevocationStore({ store, clockToleranceSeconds }),
      { code: 'AUTH_INVALID_CLOCK_TOLERANCE' }
    );
  }
});

test('shared revocation coalesces concurrent flushes of the same pending write', async () => {
  const store = new InMemoryRecordStore();
  const revocationStore = new SharedTokenRevocationStore({ store });
  const insert = store.insert.bind(store);
  let writes = 0;
  let releaseWrite;
  let signalStarted;
  const writeStarted = new Promise((resolve) => { signalStarted = resolve; });
  const writeGate = new Promise((resolve) => { releaseWrite = resolve; });
  store.insert = async (...args) => {
    writes += 1;
    signalStarted();
    await writeGate;
    return insert(...args);
  };

  revocationStore.revokeToken({ jti: 'concurrent-write' });
  await writeStarted;
  const flushes = Promise.all([revocationStore.flush(), revocationStore.flush()]);
  assert.equal(writes, 1);
  releaseWrite();
  await flushes;
  await revocationStore.flush();
  assert.equal(writes, 1);
});

test('a refresh token rotates once across instances and reuse ends every session', async () => {
  const store = new InMemoryRecordStore();
  const instances = Array.from({ length: 4 }, () => new SharedTokenRevocationStore({ store }));
  const { refreshToken } = issueTokenPair({ subject: 'u1', secret });
  const results = await Promise.allSettled(instances.map((revocationStore) => rotateSharedTokenPair(refreshToken, { secret, revocationStore })));
  const winners = results.filter(({ status }) => status === 'fulfilled');
  assert.equal(winners.length, 1);
  for (const { reason } of results.filter(({ status }) => status === 'rejected')) {
    assert.equal(reason.code, 'AUTH_REFRESH_TOKEN_REUSED');
  }
  await Promise.all(instances.map((instance) => instance.refresh()));
  for (const instance of instances) {
    assert.equal(instance.isRevoked(verifyToken(winners[0].value.accessToken, { secret })), true);
  }
});

test('a background refresh during rotation is not mistaken for reuse', async () => {
  const store = new InMemoryRecordStore();
  const revocationStore = new SharedTokenRevocationStore({ store });
  const { insert } = store;
  store.insert = async function (...args) {
    const inserted = await insert.apply(store, args);
    await revocationStore.refresh();
    return inserted;
  };
  const { refreshToken } = issueTokenPair({ subject: 'u1', secret });
  const pair = await rotateSharedTokenPair(refreshToken, { secret, revocationStore });
  await rotateSharedTokenPair(pair.refreshToken, { secret, revocationStore });
  await assert.rejects(rotateSharedTokenPair(refreshToken, { secret, revocationStore }), { code: 'AUTH_REFRESH_TOKEN_REUSED' });
});

test('shared refresh rotation persists its claim only once and caches it locally', async () => {
  const store = new InMemoryRecordStore();
  const revocationStore = new SharedTokenRevocationStore({ store });
  const { insert } = store;
  let inserts = 0;
  store.insert = async (...args) => {
    inserts += 1;
    if (inserts === 2) {
      throw new Error('down');
    }
    return insert.call(store, ...args);
  };
  const { refreshToken } = issueTokenPair({ subject: 'u1', secret });
  const pair = await rotateSharedTokenPair(refreshToken, { secret, revocationStore });
  assert.ok(pair.accessToken);
  assert.equal(inserts, 1);
  assert.equal(revocationStore.isRevoked(verifyToken(refreshToken, { secret })), true);
  await revocationStore.flush();
  assert.equal(inserts, 1);
  store.insert = insert;
  await revocationStore.flush();
  await revocationStore.refresh();
  await assert.rejects(
    rotateSharedTokenPair(refreshToken, { secret, revocationStore }),
    { code: 'AUTH_REFRESH_TOKEN_REUSED' }
  );
});

test('shared login throttle counts parallel attempts exactly', async () => {
  let time = 0;
  const now = () => time;
  const store = new InMemoryRecordStore({ now });
  const throttles = [1, 2].map(() => createSharedLoginThrottle({ store, now, maxAttempts: 3 }));
  const results = await Promise.allSettled(Array.from({ length: 8 }, (_, index) => throttles[index % 2].attempt('ada@example.com')));
  assert.equal(results.filter(({ status }) => status === 'fulfilled').length, 3);
  assert.equal((await throttles[0].check('ada@example.com')).allowed, false);
  assert.doesNotMatch(JSON.stringify(await store.list({ prefix: 'throttle:' })), /ada@/);
  time = 15 * 60_000;
  const attempt = await throttles[0].attempt('ada@example.com');
  assert.equal(attempt.failures, 1);
  await throttles[1].recordSuccess('ada@example.com', attempt);
  assert.equal((await throttles[0].check('ada@example.com')).failures, 0);
  assert.throws(() => createSharedLoginThrottle({ store, maxAttempts: 0 }), { code: 'AUTH_INVALID_THROTTLE_CONFIG' });
});

test('shared throttle success does not clear a newer failure or lockout', async () => {
  const store = new InMemoryRecordStore();
  const throttle = createSharedLoginThrottle({ store, maxAttempts: 2 });
  const successfulAttempt = await throttle.attempt('ada@example.com');
  const laterAttempt = await throttle.attempt('ada@example.com');

  assert.equal(laterAttempt.allowed, false);
  assert.equal(await throttle.recordSuccess('ada@example.com', successfulAttempt), false);
  assert.equal((await throttle.check('ada@example.com')).allowed, false);
  assert.equal((await throttle.check('ada@example.com')).failures, 2);

  assert.equal(await throttle.recordSuccess('ada@example.com', laterAttempt), true);
  assert.equal((await throttle.check('ada@example.com')).failures, 0);
});

test('shared throttle success preserves a concurrent attempt before its conditional delete', async () => {
  class RacingStore extends InMemoryRecordStore {
    beforeDelete;

    async delete(key, options) {
      if (this.beforeDelete && options?.version !== undefined) {
        const beforeDelete = this.beforeDelete;
        this.beforeDelete = undefined;
        await beforeDelete();
      }
      return super.delete(key, options);
    }
  }
  const store = new RacingStore();
  const throttle = createSharedLoginThrottle({ store, maxAttempts: 2 });
  const attempt = await throttle.attempt('ada@example.com');
  store.beforeDelete = () => throttle.attempt('ada@example.com');

  assert.equal(await throttle.recordSuccess('ada@example.com', attempt), false);
  const state = await throttle.check('ada@example.com');
  assert.equal(state.failures, 2);
  assert.equal(state.allowed, false);
});

test('shared throttle rejects stale or missing attempts after expiry, reset, or legacy records', async () => {
  let time = 0;
  const now = () => time;
  const store = new InMemoryRecordStore({ now });
  const throttle = createSharedLoginThrottle({ store, now, windowMs: 100 });
  const expired = await throttle.attempt('ada@example.com');
  time = 100;
  const current = await throttle.attempt('ada@example.com');
  assert.equal(await throttle.recordSuccess('ada@example.com', expired), false);
  assert.equal((await throttle.check('ada@example.com')).failures, 1);
  await throttle.reset('ada@example.com');
  await throttle.attempt('ada@example.com');
  assert.equal(await throttle.recordSuccess('ada@example.com', current), false);
  assert.equal((await throttle.check('ada@example.com')).failures, 1);

  const [record] = await store.list({ prefix: 'throttle:' });
  await store.replace(record.key, { failures: 1 }, { version: record.version, expiresAt: record.expiresAt });
  assert.equal(await throttle.recordSuccess('ada@example.com'), false);
  assert.equal(await throttle.recordSuccess('ada@example.com', { attemptId: '' }), false);
  assert.equal((await throttle.check('ada@example.com')).failures, 1);
});

function organizationSetup() {
  const store = new InMemoryRecordStore();
  const tokens = createOneTimeTokenService({ store });
  const organizations = createOrganizationService({
    store,
    tokens,
    roles: { owner: ['*'], admin: { permissions: ['organization:members', 'report:write'], inherits: ['viewer'] }, viewer: ['report:read'] }
  });
  const join = async (organizationId, actor, subject, role) => {
    const { token } = await organizations.invite({ organizationId, actor, email: `${subject}@example.com`, role });
    return organizations.acceptInvitation({ token, subject, verifiedEmail: `${subject}@Example.com` });
  };
  return { store, tokens, organizations, join };
}

test('organisation invitations are bound to the address and single use', async () => {
  const { organizations } = organizationSetup();
  const { id: organizationId } = await organizations.create({ name: 'Acme', owner: 'olga' });
  const invite = () => organizations.invite({ organizationId, actor: 'olga', email: 'Bob@Example.com', role: 'viewer' });
  const { token } = await invite();
  await assert.rejects(organizations.acceptInvitation({ token, subject: 'eve', verifiedEmail: 'eve@example.com' }), { code: 'ORGANIZATION_INVITATION_MISMATCH' });
  await organizations.acceptInvitation({ token, subject: 'bob', verifiedEmail: 'bob@example.com' });
  await assert.rejects(organizations.acceptInvitation({ token, subject: 'bob', verifiedEmail: 'bob@example.com' }), { code: 'AUTH_INVALID_ONE_TIME_TOKEN' });
  assert.deepEqual((await organizations.listFor('bob')).map(({ name, role }) => [name, role]), [['Acme', 'viewer']]);

  const again = await invite();
  await assert.rejects(organizations.acceptInvitation({ token: again.token, subject: 'bob', verifiedEmail: 'bob@example.com' }), { code: 'ORGANIZATION_ALREADY_MEMBER' });
  assert.equal(await organizations.revokeInvitation({ organizationId, actor: 'olga', email: 'bob@example.com' }), true);
  await assert.rejects(organizations.acceptInvitation({ token: again.token, subject: 'bob', verifiedEmail: 'bob@example.com' }), { code: 'AUTH_INVALID_ONE_TIME_TOKEN' });
});

test('a join rejected after the invitation is claimed gives the invitation back', async () => {
  const { store, tokens, organizations } = organizationSetup();
  const { id: organizationId } = await organizations.create({ name: 'Acme', owner: 'olga' });
  const email = 'bob@example.com';
  const { token } = await organizations.invite({ organizationId, actor: 'olga', email, role: 'viewer' });
  const accept = () => organizations.acceptInvitation({ token, subject: 'bob', verifiedEmail: email });

  const replace = store.replace.bind(store);
  let contended = true;
  store.replace = async (key, value, options) => (contended && key.startsWith('organization:') ? false : replace(key, value, options));
  await assert.rejects(accept(), { code: 'RECORD_STORE_CONTENTION' });
  contended = false;

  const results = await Promise.allSettled([accept(), accept()]);
  assert.equal(results.filter(({ status }) => status === 'fulfilled').length, 1);
  await assert.rejects(tokens.inspect({ purpose: ONE_TIME_TOKEN_PURPOSE.INVITATION, token }), { code: 'AUTH_INVALID_ONE_TIME_TOKEN' });
});

test('a revoked or half-completed redemption does not give the token back', async () => {
  const { tokens } = organizationSetup();
  const purpose = ONE_TIME_TOKEN_PURPOSE.INVITATION;
  const invalid = { code: 'AUTH_INVALID_ONE_TIME_TOKEN' };
  const revoked = await tokens.issue({ purpose, subject: 'a' });
  await assert.rejects(tokens.redeem({ purpose, token: revoked.token }, async () => {
    assert.equal(await tokens.revoke({ purpose, subject: 'a' }), 0);
    throw createError('REJECTED', 'no');
  }), { code: 'REJECTED' });
  await assert.rejects(tokens.inspect({ purpose, token: revoked.token }), invalid);

  const failed = await tokens.issue({ purpose, subject: 'b' });
  await assert.rejects(tokens.redeem({ purpose, token: failed.token }, async () => { throw new Error('connection lost'); }), /connection lost/);
  await assert.rejects(tokens.inspect({ purpose, token: failed.token }), invalid);
});

test('one-time token redemption restores only explicitly safe failures', async () => {
  const { tokens } = organizationSetup();
  const purpose = ONE_TIME_TOKEN_PURPOSE.INVITATION;
  const ambiguous = await tokens.issue({ purpose, subject: 'ambiguous' });
  await assert.rejects(tokens.redeem({ purpose, token: ambiguous.token }, async () => {
    throw createError('PARTIAL_WORK', 'work may have completed');
  }), { code: 'PARTIAL_WORK' });
  await assert.rejects(tokens.inspect({ purpose, token: ambiguous.token }), { code: 'AUTH_INVALID_ONE_TIME_TOKEN' });

  const safe = await tokens.issue({ purpose, subject: 'safe' });
  await assert.rejects(tokens.redeem({ purpose, token: safe.token }, async () => {
    throw createError('RECORD_STORE_CONTENTION', 'no write won');
  }, { restoreOnError: (error) => error.code === 'RECORD_STORE_CONTENTION' }), { code: 'RECORD_STORE_CONTENTION' });
  assert.equal((await tokens.inspect({ purpose, token: safe.token })).subject, 'safe');
});

test('organisation members cannot grant or touch more than they hold', async () => {
  const { organizations, join } = organizationSetup();
  const { id: organizationId } = await organizations.create({ name: 'Acme', owner: 'olga' });
  await join(organizationId, 'olga', 'adam', 'admin');
  await join(organizationId, 'adam', 'vera', 'viewer');
  const forbidden = { code: 'AUTH_FORBIDDEN' };
  await assert.rejects(organizations.invite({ organizationId, actor: 'adam', email: 'x@example.com', role: 'owner' }), forbidden);
  await assert.rejects(organizations.setRole({ organizationId, actor: 'adam', subject: 'adam', role: 'owner' }), forbidden);
  await assert.rejects(organizations.removeMember({ organizationId, actor: 'adam', subject: 'olga' }), forbidden);
  await assert.rejects(organizations.setRole({ organizationId, actor: 'vera', subject: 'adam', role: 'viewer' }), forbidden);
  await assert.rejects(organizations.delete({ organizationId, actor: 'adam' }), forbidden);
  await assert.rejects(organizations.setRole({ organizationId, actor: 'olga', subject: 'vera', role: 'root' }), { code: 'ORGANIZATION_INVALID_ROLE' });
  for (const call of [organizations.get({ organizationId, actor: 'eve' }), organizations.removeMember({ organizationId, actor: 'eve', subject: 'vera' }), organizations.get({ organizationId: 'nope', actor: 'olga' })]) {
    await assert.rejects(call, { code: 'ORGANIZATION_NOT_FOUND' });
  }

  const pending = await organizations.invite({ organizationId, actor: 'adam', email: 'late@example.com', role: 'viewer' });
  await organizations.removeMember({ organizationId, actor: 'olga', subject: 'adam' });
  await assert.rejects(organizations.acceptInvitation({ token: pending.token, subject: 'late', verifiedEmail: 'late@example.com' }), { code: 'ORGANIZATION_NOT_FOUND' }, 'a removed inviter cannot let people in');
});

test('organisation members can delegate only their own and inherited roles', async () => {
  const store = new InMemoryRecordStore();
  const tokens = createOneTimeTokenService({ store });
  const organizations = createOrganizationService({
    store,
    tokens,
    roles: {
      owner: ['*'],
      manager: { permissions: ['organization:members', 'report:read'], inherits: ['reader'] },
      managerAlias: ['report:read', 'organization:members'],
      reader: ['report:read'],
      writer: ['report:write'],
      finance: ['report:read'],
      guest: []
    }
  });
  const { id: organizationId } = await organizations.create({ name: 'Acme', owner: 'owner' });
  const invite = async (actor, subject, role) => {
    const { token } = await organizations.invite({ organizationId, actor, email: `${subject}@example.com`, role });
    return organizations.acceptInvitation({ token, subject, verifiedEmail: `${subject}@example.com` });
  };
  await invite('owner', 'manager', 'manager');
  await assert.rejects(invite('manager', 'writer', 'writer'), { code: 'AUTH_FORBIDDEN' });
  await invite('manager', 'reader', 'reader');
  await assert.rejects(invite('manager', 'alias', 'managerAlias'), { code: 'AUTH_FORBIDDEN' });
  await assert.rejects(organizations.setRole({ organizationId, actor: 'manager', subject: 'reader', role: 'managerAlias' }), { code: 'AUTH_FORBIDDEN' });
  await assert.rejects(organizations.setRole({ organizationId, actor: 'manager', subject: 'reader', role: 'writer' }), { code: 'AUTH_FORBIDDEN' });
  await assert.rejects(invite('manager', 'guest', 'guest'), { code: 'AUTH_FORBIDDEN' });
  await assert.rejects(invite('manager', 'finance', 'finance'), { code: 'AUTH_FORBIDDEN' });
  await assert.rejects(organizations.setRole({ organizationId, actor: 'manager', subject: 'manager', role: 'finance' }), { code: 'AUTH_FORBIDDEN' });
  await assert.rejects(organizations.setRole({ organizationId, actor: 'manager', subject: 'reader', role: 'finance' }), { code: 'AUTH_FORBIDDEN' });
  assert.equal((await organizations.setRole({ organizationId, actor: 'owner', subject: 'reader', role: 'writer' })).members.find(({ subject }) => subject === 'reader').role, 'writer');
  assert.equal((await organizations.setRole({ organizationId, actor: 'owner', subject: 'reader', role: 'managerAlias' })).members.find(({ subject }) => subject === 'reader').role, 'managerAlias');
  await assert.rejects(organizations.removeMember({ organizationId, actor: 'manager', subject: 'reader' }), { code: 'AUTH_FORBIDDEN' });
});

test('organisation deletion rechecks authorization after a concurrent role change', async () => {
  const { store, organizations, join } = organizationSetup();
  const { id: organizationId } = await organizations.create({ name: 'Acme', owner: 'olga' });
  await join(organizationId, 'olga', 'otto', 'owner');

  const deleteRecord = store.delete.bind(store);
  let changedRole = false;
  store.delete = async (key, options) => {
    if (!changedRole && key.startsWith('organization:')) {
      changedRole = true;
      await organizations.setRole({ organizationId, actor: 'olga', subject: 'otto', role: 'viewer' });
    }
    return deleteRecord(key, options);
  };

  await assert.rejects(organizations.delete({ organizationId, actor: 'otto' }), { code: 'AUTH_FORBIDDEN' });
  assert.equal((await organizations.get({ organizationId, actor: 'olga' })).members.find(({ subject }) => subject === 'otto').role, 'viewer');
});

test('organisation rejoin keeps its membership index when removal cleanup races', async () => {
  const { store, organizations, join } = organizationSetup();
  const { id: organizationId } = await organizations.create({ name: 'Acme', owner: 'olga' });
  await join(organizationId, 'olga', 'bob', 'viewer');
  const invitation = await organizations.invite({ organizationId, actor: 'olga', email: 'bob@example.com', role: 'viewer' });

  const deleteRecord = store.delete.bind(store);
  let rejoined = false;
  store.delete = async (key, options) => {
    if (!rejoined && key.startsWith('membership:')) {
      rejoined = true;
      await organizations.acceptInvitation({ token: invitation.token, subject: 'bob', verifiedEmail: 'bob@example.com' });
    }
    return deleteRecord(key, options);
  };

  await organizations.removeMember({ organizationId, actor: 'olga', subject: 'bob' });
  assert.deepEqual((await organizations.listFor('bob')).map(({ id }) => id), [organizationId]);
});

test('an organisation always keeps an owner, even in a race', async () => {
  const { organizations, join } = organizationSetup();
  const { id: organizationId } = await organizations.create({ name: 'Acme', owner: 'olga' });
  await join(organizationId, 'olga', 'otto', 'owner');
  const results = await Promise.allSettled(['olga', 'otto'].map((subject) => organizations.removeMember({ organizationId, actor: subject, subject })));
  assert.deepEqual(results.map(({ reason }) => reason?.code).filter(Boolean), ['ORGANIZATION_LAST_OWNER']);
  const [{ subject: owner }] = (await organizations.get({ organizationId, actor: results[0].status === 'fulfilled' ? 'otto' : 'olga' })).members;
  await organizations.delete({ organizationId, actor: owner });
  assert.deepEqual(await organizations.listFor(owner), []);
});

test('organisation principals drop global rights', async () => {
  const { organizations, join } = organizationSetup();
  const { id: organizationId } = await organizations.create({ name: 'Acme', owner: 'olga' });
  await join(organizationId, 'olga', 'vera', 'viewer');
  const principal = { id: 'vera', roles: ['superuser'], permissions: ['*'], claims: { amr: ['mfa'] } };
  const scoped = await organizations.principalFor({ organizationId, principal });
  authorize(scoped, { permissions: ['report:read'], amr: 'mfa' });
  const globalPolicy = createAccessPolicy({
    wipe: { permissions: ['wipe'] },
    admin: { roles: ['viewer'] }
  }, { roleRegistry: createRoleRegistry({ viewer: ['*'] }) });
  for (const action of globalPolicy.actions()) {
    assert.throws(() => globalPolicy.enforce(action, scoped), { code: 'AUTH_FORBIDDEN' }, 'a global role with the same name does not apply');
  }
  authorize(scoped, { roles: ['org:viewer'] });
  assert.throws(() => authorize(scoped, { permissions: ['report:write'] }), { code: 'AUTH_FORBIDDEN' });
  await assert.rejects(organizations.principalFor({ organizationId, principal: { ...principal, id: 'eve' } }), { code: 'ORGANIZATION_NOT_FOUND' });
});

test('global role registries cannot claim or expand organization roles', () => {
  assert.throws(() => createRoleRegistry({ 'org:viewer': ['*'] }), { code: 'AUTH_INVALID_ROLE_REGISTRY' });
  assert.throws(() => createRoleRegistry({ administrator: { permissions: ['*'], inherits: ['org:viewer'] } }), { code: 'AUTH_INVALID_ROLE_REGISTRY' });

  const stringRole = resolvePrincipal({ id: 'vera', roles: 'reader' }, createRoleRegistry({ reader: ['report:read'] }));
  assert.deepEqual(stringRole.effectiveRoles, ['reader']);
  assert.deepEqual(stringRole.permissions, ['report:read']);

  const resolved = resolvePrincipal(
    { id: 'vera', roles: ['org:viewer'], permissions: ['report:read'] },
    {
      rolesFor: (roles) => roles.includes('org:viewer') ? ['org:viewer', 'superuser'] : roles,
      permissionsFor: (roles) => roles.includes('org:viewer') ? ['*'] : []
    }
  );
  assert.deepEqual(resolved.effectiveRoles, ['org:viewer']);
  assert.deepEqual(resolved.permissions, ['report:read']);
});
