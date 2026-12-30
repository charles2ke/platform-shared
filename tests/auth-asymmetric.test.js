import assert from 'node:assert/strict';
import { createHmac, generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import {
  authorize,
  createAuthenticationClaims,
  createAuthGuard,
  createJwksHandler,
  createJwtKeyring,
  createRemoteJwks,
  issueToken,
  issueTokenPair,
  keyringFromJwks,
  rotateTokenPair,
  verifyToken
} from '../src/auth/index.js';
import { InMemoryAuditSink } from '../src/shared/index.js';

const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' });
const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
const secret = 'asymmetric-test-secret-0123456789abcdef';
const issuer = 'https://auth.example.com';
const pem = (key) => key.export({ type: key.type === 'private' ? 'pkcs8' : 'spki', format: 'pem' });
const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
const jsonResponse = (body, status = 200) => new Response(JSON.stringify(body), { status });

for (const [name, pair] of [['ES256', ec], ['RS256', rsa]]) {
  test(`${name} tokens verify with only the public key`, () => {
    const signer = createJwtKeyring({ keys: [{ id: 'k1', privateKey: pem(pair.privateKey) }] });
    const verifier = createJwtKeyring({ keys: [{ id: 'k1', publicKey: pem(pair.publicKey), algorithm: name }] });
    const token = issueToken({ subject: 'u1', keyring: signer, issuer, audience: 'api' });

    assert.equal(verifyToken(token, { keyring: verifier, issuer, audience: 'api' }).sub, 'u1');
    assert.throws(() => verifyToken(token, { keyring: verifier, audience: 'other' }), { code: 'AUTH_INVALID_AUDIENCE' });
    assert.throws(() => verifyToken(token, { keyring: verifier, now: new Date(Date.now() + 3_600_000) }), { code: 'AUTH_TOKEN_EXPIRED' });
    const [header, , signature] = token.split('.');
    assert.throws(() => verifyToken(`${header}.${encode({ sub: 'admin' })}.${signature}`, { keyring: verifier }), { code: 'AUTH_INVALID_SIGNATURE' });
    assert.throws(() => verifyToken(`${token}=`, { keyring: verifier }), { code: 'AUTH_INVALID_SIGNATURE' });
    assert.throws(() => issueToken({ subject: 'u1', keyring: verifier }), { code: 'AUTH_NO_SIGNING_KEY' });
  });
}

test('a public key can never be used as an HMAC secret', () => {
  const publicPem = pem(rsa.publicKey);
  const input = `${encode({ alg: 'HS256', typ: 'JWT', kid: 'k1' })}.${encode({ sub: 'admin' })}`;
  const forged = `${input}.${createHmac('sha256', publicPem).update(input).digest('base64url')}`;
  const publicOnly = createJwtKeyring({ keys: [{ id: 'k1', publicKey: publicPem }] });
  const mixed = createJwtKeyring({ keys: [{ id: 'k0', secret }, { id: 'k1', publicKey: publicPem }] });

  for (const keyring of [publicOnly, mixed]) {
    assert.throws(() => verifyToken(forged, { keyring }), { code: 'AUTH_UNSUPPORTED_ALGORITHM' });
  }
  const none = `${encode({ alg: 'none' })}.${encode({ sub: 'admin' })}.`;
  assert.throws(() => verifyToken(none, { keyring: mixed }), { code: 'AUTH_UNSUPPORTED_ALGORITHM' });
  assert.throws(() => createJwtKeyring({ keys: [{ id: 'k1', secret: publicPem }] }), { code: 'AUTH_INVALID_KEYRING' });
});

test('keyring rejects unusable key pairs', () => {
  const invalid = [
    { privateKey: generateKeyPairSync('rsa', { modulusLength: 1024 }).privateKey },
    { privateKey: generateKeyPairSync('ec', { namedCurve: 'P-384' }).privateKey },
    { privateKey: generateKeyPairSync('ed25519').privateKey },
    { privateKey: ec.publicKey },
    { publicKey: ec.privateKey },
    { publicKey: 'not a key' },
    { publicKey: ec.publicKey, algorithm: 'RS256' },
    { publicKey: ec.publicKey, secret }
  ];
  for (const key of invalid) {
    assert.throws(() => createJwtKeyring({ keys: [{ id: 'k', .../** @type {any} */ (key) }] }), { code: 'AUTH_INVALID_KEYRING' });
  }
});

test('JWKS exposes public members only and round-trips', async () => {
  const keyring = createJwtKeyring({ keys: [{ id: 'old', secret }, { id: 'ec', privateKey: ec.privateKey }, { id: 'rsa', privateKey: rsa.privateKey }], activeKeyId: 'ec' });
  const response = createJwksHandler(keyring, { maxAgeSeconds: 60 })();
  assert.equal(response.headers.get('cache-control'), 'public, max-age=60');
  const jwks = await response.json();
  assert.deepEqual(jwks.keys.map(({ kid, alg, use }) => [kid, alg, use]), [['ec', 'ES256', 'sig'], ['rsa', 'RS256', 'sig']]);
  for (const key of jwks.keys) {
    for (const member of ['d', 'p', 'q', 'dp', 'dq', 'qi', 'k']) {
      assert.equal(key[member], undefined);
    }
  }
  const verifier = keyringFromJwks({ keys: [{ kty: 'oct', k: 'c2VjcmV0', kid: 'x' }, { kty: 'EC', crv: 'P-521', kid: 'y' }, ...jwks.keys] });
  assert.deepEqual(verifier.keyIds, ['ec', 'rsa']);
  assert.equal(verifyToken(issueToken({ subject: 'u1', keyring }), { keyring: verifier }).sub, 'u1');
  assert.throws(() => keyringFromJwks({ keys: [] }), { code: 'AUTH_INVALID_JWKS' });
});

test('remote JWKS rejects invalid cache and cooldown timing', () => {
  for (const [name, values] of Object.entries({
    cacheSeconds: [NaN, Infinity, -Infinity, -1, Number.MAX_VALUE, 8_640_000_000_001, '60', Symbol('cache')],
    cooldownSeconds: [NaN, Infinity, -Infinity, -1, Number.MAX_VALUE, 8_640_000_000_001, '30', Symbol('cooldown')]
  })) {
    for (const value of values) {
      assert.throws(
        () => createRemoteJwks({ url: 'https://auth.example.com/jwks', [name]: value }),
        { code: 'AUTH_INVALID_JWKS_CONFIG' },
        `${name}: ${String(value)}`
      );
    }
  }
  assert.doesNotThrow(() => createRemoteJwks({
    url: 'https://auth.example.com/jwks',
    cacheSeconds: 0.001,
    cooldownSeconds: 0
  }));
  assert.doesNotThrow(() => createRemoteJwks({
    url: 'https://auth.example.com/jwks',
    cacheSeconds: 0,
    cooldownSeconds: 8_640_000_000_000
  }));
});

test('remote JWKS caches, follows rotation and limits refetching', async () => {
  let time = 0;
  let fetches = 0;
  let status = 200;
  const next = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const before = createJwtKeyring({ keys: [{ id: 'a', privateKey: ec.privateKey }] });
  const after = createJwtKeyring({ keys: [{ id: 'b', privateKey: next.privateKey }] });
  let published = before;
  const remote = createRemoteJwks({
    url: 'https://auth.example.com/jwks',
    now: () => time,
    fetchImpl: async (url, init) => {
      fetches += 1;
      assert.equal(init.redirect, 'error');
      return jsonResponse(published.toJwks(), status);
    }
  });
  const verify = async (keyring) => {
    const token = issueToken({ subject: 'u1', keyring });
    return verifyToken(token, { keyring: await remote.keyringFor(token) }).sub;
  };

  assert.deepEqual(await Promise.all([verify(before), verify(before)]), ['u1', 'u1']);
  assert.equal(fetches, 1);
  published = after;
  await assert.rejects(verify(after), { code: 'AUTH_UNKNOWN_KEY_ID' });
  assert.equal(fetches, 1, 'unknown key ids are not refetched within the cooldown');
  time = 30_000;
  assert.equal(await verify(after), 'u1');
  await assert.rejects(verify(before), { code: 'AUTH_UNKNOWN_KEY_ID' });
  assert.equal(fetches, 2);
  time = 700_000;
  status = 500;
  await assert.rejects(verify(after), { code: 'AUTH_JWKS_UNAVAILABLE' });
  assert.throws(() => createRemoteJwks({ url: 'http://auth.example.com/jwks' }), { code: 'INVALID_URL' });
});

test('step-up requirements fail closed and are reported separately', () => {
  const principal = (claims) => ({ id: 'u1', roles: ['user'], permissions: [], claims });
  const fresh = createAuthenticationClaims({ methods: ['pwd', 'otp'], acr: 'urn:mfa' });
  assert.deepEqual(fresh.amr, ['pwd', 'otp', 'mfa']);
  assert.deepEqual(createAuthenticationClaims({ methods: ['pwd'] }).amr, ['pwd']);
  assert.deepEqual(createAuthenticationClaims({ methods: ['otp', 'recovery'] }).amr, ['otp', 'recovery'], 'two of the same factor are not MFA');
  assert.deepEqual(createAuthenticationClaims({ methods: ['hwk'], mfa: true }).amr, ['hwk', 'mfa']);

  const requirements = { roles: ['user'], amr: ['mfa'], acr: ['urn:mfa'], maxAuthAgeSeconds: 60 };
  authorize(principal(fresh), requirements);
  const old = { ...fresh, auth_time: fresh.auth_time - 120 };
  for (const claims of [undefined, {}, old, { ...fresh, amr: 'mfa' }, { ...fresh, acr: 'low' }, { ...fresh, auth_time: undefined }]) {
    assert.throws(() => authorize(principal(claims), requirements), { code: 'AUTH_STEP_UP_REQUIRED', status: 401 });
  }
  assert.throws(() => authorize(principal(fresh), { ...requirements, maxAuthAgeSeconds: 'soon' }), { code: 'AUTH_STEP_UP_REQUIRED' });
  assert.throws(() => authorize(principal({}), { ...requirements, roles: ['admin'] }), { code: 'AUTH_FORBIDDEN' });
});

test('guards enforce step-up, audit denials and rotation keeps auth_time', () => {
  const audit = new InMemoryAuditSink();
  const guard = createAuthGuard({ secret, audit });
  const claims = createAuthenticationClaims({ methods: ['pwd', 'otp'], authenticatedAt: new Date(Date.now() - 600_000) });
  const pair = issueTokenPair({ subject: 'u1', secret, claims });
  const rotated = rotateTokenPair(pair.refreshToken, { secret });
  const request = { headers: { authorization: ['Bearer', rotated.accessToken].join(' ') } };

  assert.equal(guard(request, { amr: 'mfa' }).id, 'u1');
  assert.throws(() => guard(request, { amr: 'mfa', maxAuthAgeSeconds: 300 }), { code: 'AUTH_STEP_UP_REQUIRED' });
  assert.throws(() => guard({ headers: {} }), { code: 'AUTH_MISSING_TOKEN' });
  assert.deepEqual(audit.events.map(({ action, outcome, actor, code }) => [action, outcome, actor, code]), [
    ['auth.guard', 'denied', 'u1', 'AUTH_STEP_UP_REQUIRED'],
    ['auth.guard', 'denied', undefined, 'AUTH_MISSING_TOKEN']
  ]);
});
