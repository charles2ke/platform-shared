import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import {
  authorize,
  createAuthenticationClaims,
  createJwtKeyring,
  createRemoteJwks,
  issueToken
} from '../src/auth/index.js';

const jsonResponse = (body, status = 200) => new Response(JSON.stringify(body), { status });
const secret = 'auth-review-regression-secret-0123456789';

test('auth_time requirements reject future and non-finite times and limits', () => {
  const requirements = { maxAuthAgeSeconds: 60 };
  const now = Date.now() / 1000;
  authorize({ claims: { auth_time: now - 30 } }, requirements);

  for (const authTime of [now + 1, Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
    assert.throws(() => authorize({ claims: { auth_time: authTime } }, requirements), { code: 'AUTH_STEP_UP_REQUIRED' });
  }
  for (const maxAuthAgeSeconds of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, -1]) {
    assert.throws(
      () => authorize({ claims: { auth_time: now } }, { maxAuthAgeSeconds }),
      { code: 'AUTH_STEP_UP_REQUIRED' }
    );
  }
});

test('unknown authentication method names cannot be treated as inherited MFA factors', () => {
  for (const method of ['constructor', 'toString', '__proto__']) {
    const claims = createAuthenticationClaims({ methods: ['pwd', method] });
    assert.deepEqual(claims.amr, ['pwd', method]);
  }
  assert.deepEqual(createAuthenticationClaims({ methods: ['pwd', 'otp'] }).amr, ['pwd', 'otp', 'mfa']);
});

test('expired JWKS caches respect the cooldown and share an in-flight refresh', async () => {
  let time = 0;
  let fetches = 0;
  let holdRefresh = false;
  let releaseRefresh;
  let refreshStarted;
  const pair = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const publisher = createJwtKeyring({ keys: [{ id: 'key-1', privateKey: pair.privateKey }] });
  const token = issueToken({ subject: 'user-1', keyring: publisher });
  const remote = createRemoteJwks({
    url: 'https://auth.example.com/jwks',
    cacheSeconds: 1,
    cooldownSeconds: 5,
    now: () => time,
    fetchImpl: async () => {
      fetches += 1;
      if (holdRefresh) {
        refreshStarted();
        await new Promise((resolve) => { releaseRefresh = resolve; });
      }
      return jsonResponse(publisher.toJwks());
    }
  });

  await remote.keyringFor(token);
  assert.equal(fetches, 1);
  time = 1_000;
  await assert.rejects(remote.keyringFor(token), { code: 'AUTH_JWKS_UNAVAILABLE' });
  assert.equal(fetches, 1, 'an expired keyring is not used to bypass refresh cooldown');

  time = 4_999;
  await assert.rejects(remote.keyringFor(token), { code: 'AUTH_JWKS_UNAVAILABLE' });
  assert.equal(fetches, 1);

  time = 5_000;
  holdRefresh = true;
  const started = new Promise((resolve) => { refreshStarted = resolve; });
  const first = remote.keyringFor(token);
  await started;
  const second = remote.keyringFor(token);
  assert.equal(fetches, 2, 'concurrent expired-cache requests share one refresh');
  releaseRefresh();
  const [firstKeyring, secondKeyring] = await Promise.all([first, second]);
  assert.strictEqual(firstKeyring, secondKeyring);

  holdRefresh = false;
  time = 6_000;
  await assert.rejects(remote.keyringFor(token), { code: 'AUTH_JWKS_UNAVAILABLE' });
  assert.equal(fetches, 2, 'a successful refresh also starts a cooldown for later expiry');
});

test('unknown-key JWKS refreshes are shared even when the cached keyring is fresh', async () => {
  let time = 0;
  let fetches = 0;
  let releaseRefresh;
  let refreshStarted;
  const firstPair = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const secondPair = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const oldPublisher = createJwtKeyring({ keys: [{ id: 'key-1', privateKey: firstPair.privateKey }] });
  const newPublisher = createJwtKeyring({ keys: [
    { id: 'key-1', privateKey: firstPair.privateKey },
    { id: 'key-2', privateKey: secondPair.privateKey }
  ] });
  const knownToken = issueToken({ subject: 'user-1', keyring: oldPublisher });
  const newKeyToken = issueToken({ subject: 'user-1', keyring: createJwtKeyring({ keys: [{ id: 'key-2', privateKey: secondPair.privateKey }] }) });
  const remote = createRemoteJwks({
    url: 'https://auth.example.com/jwks',
    cacheSeconds: 60,
    cooldownSeconds: 5,
    now: () => time,
    fetchImpl: async () => {
      fetches += 1;
      if (fetches > 1) {
        refreshStarted();
        await new Promise((resolve) => { releaseRefresh = resolve; });
      }
      return jsonResponse((fetches === 1 ? oldPublisher : newPublisher).toJwks());
    }
  });

  await remote.keyringFor(knownToken);
  time = 5_000;
  const started = new Promise((resolve) => { refreshStarted = resolve; });
  const first = remote.keyringFor(newKeyToken);
  await started;
  const second = remote.keyringFor(newKeyToken);
  releaseRefresh();
  const [firstKeyring, secondKeyring] = await Promise.all([first, second]);
  assert.strictEqual(firstKeyring, secondKeyring);
  assert.deepEqual(firstKeyring.keyIds, ['key-1', 'key-2']);
  assert.equal(fetches, 2);
});

test('failed JWKS refreshes are cooled down and retried after the cooldown', async () => {
  let time = 0;
  let fetches = 0;
  let status = 200;
  const pair = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const publisher = createJwtKeyring({ keys: [{ id: 'key-1', privateKey: pair.privateKey }] });
  const token = issueToken({ subject: 'user-1', keyring: publisher });
  const remote = createRemoteJwks({
    url: 'https://auth.example.com/jwks',
    cacheSeconds: 1,
    cooldownSeconds: 5,
    now: () => time,
    fetchImpl: async () => {
      fetches += 1;
      return jsonResponse(publisher.toJwks(), status);
    }
  });

  await remote.keyringFor(token);
  time = 5_000;
  status = 503;
  await assert.rejects(remote.keyringFor(token), { code: 'AUTH_JWKS_UNAVAILABLE' });
  assert.equal(fetches, 2);

  time = 6_000;
  await assert.rejects(remote.keyringFor(token), { code: 'AUTH_JWKS_UNAVAILABLE' });
  assert.equal(fetches, 2, 'repeated requests during failure cooldown do not refetch');

  time = 10_000;
  status = 200;
  await remote.keyringFor(token);
  assert.equal(fetches, 3, 'a refresh is allowed after the cooldown');
});

test('PEM-encoded keys cannot be used as HS256 secrets', () => {
  const pair = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const pemSecrets = [
    pair.publicKey.export({ type: 'spki', format: 'pem' }),
    pair.publicKey.export({ type: 'pkcs1', format: 'pem' }),
    pair.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    pair.privateKey.export({ type: 'pkcs1', format: 'pem' }),
    `-----BEGIN RSA-PSS PRIVATE KEY-----\n${'A'.repeat(40)}\n-----END RSA-PSS PRIVATE KEY-----`
  ];

  for (const pemSecret of pemSecrets) {
    assert.throws(() => createJwtKeyring({ keys: [{ id: 'pem', secret: pemSecret }] }), { code: 'AUTH_INVALID_KEYRING' });
    assert.throws(() => issueToken({ subject: 'user-1', secret: pemSecret }), { code: 'AUTH_MISSING_SECRET' });
  }

  assert.doesNotThrow(() => createJwtKeyring({ keys: [{ id: 'hmac', secret }] }));
});
