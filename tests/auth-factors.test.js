import assert from 'node:assert/strict';
import test from 'node:test';
import {
  createOneTimeTokenService,
  createPasskeyService,
  createTotpService,
  ONE_TIME_TOKEN_PURPOSE,
  totpCode,
  totpUri
} from '../src/auth/index.js';
import { decodeCbor } from '../src/auth/cbor.js';
import { InMemoryAuditSink, InMemoryRecordStore } from '../src/shared/index.js';
import { hashKey } from '../src/shared/record-store.js';
import { createAuthenticator } from './helpers/authenticator.js';

const RESET = ONE_TIME_TOKEN_PURPOSE.PASSWORD_RESET;
const VERIFY = ONE_TIME_TOKEN_PURPOSE.EMAIL_VERIFICATION;

function setup() {
  const clock = { time: Date.parse('2026-01-01T00:00:00Z') };
  const now = () => clock.time;
  return { clock, now, store: new InMemoryRecordStore({ now }), audit: new InMemoryAuditSink() };
}

const dump = async (store, prefix) => JSON.stringify(await store.list({ prefix }));

test('one-time tokens are single use, hashed at rest and bound to a purpose', async () => {
  const { store, now, audit } = setup();
  const tokens = createOneTimeTokenService({ store, now, audit });
  const { token } = await tokens.issue({ purpose: VERIFY, subject: 'u1', data: { email: 'ada@example.com' } });
  assert.doesNotMatch(await dump(store, 'ott:'), new RegExp(token));

  const invalid = { code: 'AUTH_INVALID_ONE_TIME_TOKEN', status: 400 };
  await assert.rejects(tokens.consume({ purpose: RESET, token }), invalid);
  await tokens.inspect({ purpose: VERIFY, token });
  const results = await Promise.allSettled(Array.from({ length: 5 }, () => tokens.consume({ purpose: VERIFY, token })));
  const winners = results.filter(({ status }) => status === 'fulfilled');
  assert.equal(winners.length, 1);
  assert.deepEqual([winners[0].value.subject, winners[0].value.data], ['u1', { email: 'ada@example.com' }]);
  for (const bad of [undefined, '', {}, 'x'.repeat(10_000)]) {
    await assert.rejects(tokens.consume({ purpose: VERIFY, token: bad }), invalid);
  }
  assert.doesNotMatch(JSON.stringify(audit.events), new RegExp(token));
});

test('one-time tokens expire, are superseded and can be revoked', async () => {
  const { store, clock, now } = setup();
  const tokens = createOneTimeTokenService({ store, now });
  const invalid = { code: 'AUTH_INVALID_ONE_TIME_TOKEN' };

  const first = await tokens.issue({ purpose: RESET, subject: 'u1' });
  const second = await tokens.issue({ purpose: RESET, subject: 'u1' });
  const other = await tokens.issue({ purpose: RESET, subject: 'u2' });
  await assert.rejects(tokens.consume({ purpose: RESET, token: first.token }), invalid);
  assert.equal(await tokens.revoke({ purpose: RESET, subject: 'u2' }), 1);
  await assert.rejects(tokens.consume({ purpose: RESET, token: other.token }), invalid);
  clock.time += 1_800_000;
  await assert.rejects(tokens.consume({ purpose: RESET, token: second.token }), invalid);
});

test('concurrent issuance leaves only one token valid across service instances', async () => {
  const { store, now } = setup();
  const first = createOneTimeTokenService({ store, now });
  const second = createOneTimeTokenService({ store, now });
  const issued = await Promise.all([
    first.issue({ purpose: RESET, subject: 'u1' }),
    second.issue({ purpose: RESET, subject: 'u1' })
  ]);
  const results = await Promise.allSettled(issued.map(({ token }) => first.consume({ purpose: RESET, token })));
  assert.equal(results.filter(({ status }) => status === 'fulfilled').length, 1);
  assert.equal(results.filter(({ status, reason }) => status === 'rejected' && reason.code === 'AUTH_INVALID_ONE_TIME_TOKEN').length, 1);
});

test('a replaced token cannot be consumed after its replacement is issued', async () => {
  let release;
  let deletionStarted;
  const started = new Promise((resolve) => { deletionStarted = resolve; });
  const proceed = new Promise((resolve) => { release = resolve; });
  class DelayedDeleteStore extends InMemoryRecordStore {
    async delete(key, options) {
      if (key.startsWith('ott:current:')) {
        deletionStarted();
        await proceed;
      }
      return super.delete(key, options);
    }
  }
  const tokens = createOneTimeTokenService({ store: new DelayedDeleteStore() });
  const old = await tokens.issue({ purpose: RESET, subject: 'u1' });
  const consuming = tokens.consume({ purpose: RESET, token: old.token });
  await started;
  const replacement = await tokens.issue({ purpose: RESET, subject: 'u1' });
  release();
  await assert.rejects(consuming, { code: 'AUTH_INVALID_ONE_TIME_TOKEN' });
  assert.equal((await tokens.consume({ purpose: RESET, token: replacement.token })).subject, 'u1');
});

test('TOTP matches RFC 6238 and builds an otpauth URI', () => {
  const secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
  assert.equal(totpCode(secret, { time: 59_000, digits: 8 }), '94287082');
  assert.equal(totpCode(secret, { time: 1_111_111_109_000, digits: 8 }), '07081804');
  assert.equal(totpCode(secret, { time: 20_000_000_000_000, digits: 8 }), '65353130');
  assert.match(totpUri({ secret, issuer: 'My App', accountName: 'a@b.c' }), /^otpauth:\/\/totp\/My%20App:a%40b\.c\?secret=/);
});

async function enrolled() {
  const context = setup();
  const totp = createTotpService({ ...context, encryptionKey: 'totp-encryption-key-0123', issuer: 'App' });
  const { secret } = await totp.beginEnrolment({ subject: 'u1', accountName: 'ada' });
  const code = () => totpCode(secret, { time: context.clock.time });
  const { recoveryCodes } = await totp.confirmEnrolment({ subject: 'u1', code: code() });
  return { ...context, totp, secret, code, recoveryCodes };
}

test('TOTP enrolment must be confirmed and cannot be overwritten', async () => {
  const context = setup();
  const totp = createTotpService({ ...context, encryptionKey: 'totp-encryption-key-0123', issuer: 'App' });
  const { secret } = await totp.beginEnrolment({ subject: 'u1', accountName: 'ada' });
  assert.equal((await totp.status({ subject: 'u1' })).enrolled, false);
  await assert.rejects(totp.verify({ subject: 'u1', code: totpCode(secret, { time: context.clock.time }) }), { code: 'AUTH_MFA_NOT_ENROLLED' });
  await assert.rejects(totp.confirmEnrolment({ subject: 'u1', code: '000000x' }), { code: 'AUTH_INVALID_MFA_CODE' });
  context.clock.time += 600_000;
  await assert.rejects(totp.confirmEnrolment({ subject: 'u1', code: totpCode(secret, { time: context.clock.time }) }), { code: 'AUTH_MFA_NOT_ENROLLED' });

  const { totp: active, store, secret: stored, recoveryCodes } = await enrolled();
  await assert.rejects(active.beginEnrolment({ subject: 'u1', accountName: 'ada' }), { code: 'AUTH_MFA_ALREADY_ENROLLED' });
  const persisted = await dump(store, 'totp');
  assert.doesNotMatch(persisted, new RegExp(stored));
  assert.doesNotMatch(persisted, new RegExp(recoveryCodes[0]));
  assert.throws(() => createTotpService({ store, encryptionKey: 'short', issuer: 'App' }), { code: 'CRYPTO_INVALID_KEY' });
  for (const name of ['maxAttempts', 'lockoutSeconds', 'enrolmentTtlSeconds']) {
    for (const value of [NaN, Infinity, 0, -1, 1.5, '5']) {
      assert.throws(() => createTotpService({ store, encryptionKey: 'totp-encryption-key-0123', issuer: 'App', [name]: value }), { code: 'AUTH_INVALID_TOTP_CONFIG' }, `${name}=${value}`);
    }
  }
});

test('TOTP codes cannot be replayed and expire', async () => {
  const { totp, clock, code } = await enrolled();
  const invalid = { code: 'AUTH_INVALID_MFA_CODE', status: 401 };
  await assert.rejects(totp.verify({ subject: 'u1', code: code() }), invalid, 'the enrolment code is used up');
  clock.time += 30_000;
  const current = code();
  const results = await Promise.allSettled([1, 2, 3].map(() => totp.verify({ subject: 'u1', code: current })));
  assert.equal(results.filter(({ status }) => status === 'fulfilled').length, 1);
  const old = code();
  clock.time += 90_000;
  await assert.rejects(totp.verify({ subject: 'u1', code: old }), invalid);
  assert.deepEqual(await totp.verify({ subject: 'u1', code: code() }), { method: 'otp' });
});

test('repeated wrong MFA codes lock the factor, even in parallel', async () => {
  const { totp, clock, code, recoveryCodes, audit } = await enrolled();
  clock.time += 30_000;
  const results = await Promise.allSettled(Array.from({ length: 8 }, () => totp.verify({ subject: 'u1', code: 'nope' })));
  assert.equal(results.filter(({ reason }) => reason.code === 'AUTH_INVALID_MFA_CODE').length, 5);
  assert.equal(results.filter(({ reason }) => reason.code === 'AUTH_MFA_LOCKED').length, 3);
  await assert.rejects(totp.verify({ subject: 'u1', code: code() }), { code: 'AUTH_MFA_LOCKED', status: 429 });
  await assert.rejects(totp.verifyRecoveryCode({ subject: 'u1', code: recoveryCodes[0] }), { code: 'AUTH_MFA_LOCKED' });
  clock.time += 900_000;
  await totp.verify({ subject: 'u1', code: code() });
  assert.equal(audit.events.filter(({ outcome }) => outcome === 'denied').length, 5);
});

test('recovery codes work once and can be replaced', async () => {
  const { totp, recoveryCodes } = await enrolled();
  assert.equal(new Set(recoveryCodes).size, 10);
  const messy = ` ${recoveryCodes[0].toLowerCase().replaceAll('-', ' ')} `;
  assert.deepEqual(await totp.verifyRecoveryCode({ subject: 'u1', code: messy }), { method: 'recovery', remaining: 9 });
  await assert.rejects(totp.verifyRecoveryCode({ subject: 'u1', code: recoveryCodes[0] }), { code: 'AUTH_INVALID_MFA_CODE' });
  await assert.rejects(totp.verifyRecoveryCode({ subject: 'u1', code: undefined }), { code: 'AUTH_INVALID_MFA_CODE' });
  const replaced = await totp.regenerateRecoveryCodes({ subject: 'u1' });
  await assert.rejects(totp.verifyRecoveryCode({ subject: 'u1', code: recoveryCodes[1] }), { code: 'AUTH_INVALID_MFA_CODE' });
  await totp.verifyRecoveryCode({ subject: 'u1', code: replaced.recoveryCodes[0] });
  assert.equal(await totp.disable({ subject: 'u1' }), true);
  await assert.rejects(totp.verifyRecoveryCode({ subject: 'u1', code: replaced.recoveryCodes[1] }), { code: 'AUTH_MFA_NOT_ENROLLED' });
});

// Stands in for the challenge a server keeps in the browser session.
function signed(credential) {
  const json = credential?.response?.clientDataJSON;
  let expectedChallenge = 'session-challenge';
  try {
    expectedChallenge = JSON.parse(Buffer.from(json, 'base64url').toString()).challenge;
  } catch {
    // Malformed responses keep the placeholder.
  }
  return { credential, expectedChallenge };
}

function passkeySetup(options = {}) {
  const context = setup();
  const passkeys = createPasskeyService({ ...context, rpId: 'example.com', rpName: 'App', origins: ['https://app.example.com'], ...options });
  return { ...context, passkeys };
}

async function registered(options, authenticatorOptions) {
  const context = passkeySetup(options);
  const authenticator = createAuthenticator(authenticatorOptions);
  const creation = await context.passkeys.startRegistration({ subject: 'u1', userName: 'ada' });
  await context.passkeys.finishRegistration({ subject: 'u1', ...signed(authenticator.create(creation)), name: 'Laptop' });
  return { ...context, authenticator };
}

for (const algorithm of ['ES256', 'RS256', 'EdDSA']) {
  test(`passkey registration and sign-in with ${algorithm}`, async () => {
    const { passkeys, authenticator } = await registered({}, { algorithm });
    const result = await passkeys.finishAuthentication({ ...signed(authenticator.get(await passkeys.startAuthentication())) });
    assert.deepEqual([result.subject, result.methods, result.mfa, result.passkey.name], ['u1', ['passkey'], true, 'Laptop']);
    assert.deepEqual((await passkeys.list({ subject: 'u1' })).map(({ id }) => id), [authenticator.id]);
  });
}

test('passkey responses cannot be replayed and challenges expire', async () => {
  const { passkeys, authenticator, clock } = await registered();
  const invalid = { code: 'AUTH_INVALID_PASSKEY' };
  const credential = authenticator.get(await passkeys.startAuthentication());
  await passkeys.finishAuthentication({ ...signed(credential) });
  await assert.rejects(passkeys.finishAuthentication({ ...signed(credential) }), invalid);
  const late = authenticator.get(await passkeys.startAuthentication());
  clock.time += 300_000;
  await assert.rejects(passkeys.finishAuthentication({ ...signed(late) }), invalid);
});

test('passkey authentication binds the browser challenge', async () => {
  const { passkeys, authenticator } = await registered();
  const options = await passkeys.startAuthentication();
  const credential = authenticator.get(options);
  await assert.rejects(
    passkeys.finishAuthentication({
      credential: authenticator.get(options, { client: { challenge: { wrong: 'type' } } }),
      expectedChallenge: options.challenge
    }),
    { code: 'AUTH_INVALID_PASSKEY' }
  );
  await assert.rejects(
    passkeys.finishAuthentication({ credential, expectedChallenge: { wrong: 'type' } }),
    { code: 'AUTH_INVALID_PASSKEY' }
  );
  await assert.rejects(
    passkeys.finishAuthentication({ credential, expectedChallenge: 'a-different-challenge' }),
    { code: 'AUTH_INVALID_PASSKEY' }
  );
  for (const expectedChallenge of [undefined, '']) {
    await assert.rejects(passkeys.finishAuthentication({ credential, expectedChallenge }), { code: 'AUTH_INVALID_PASSKEY' });
  }
  const registration = createAuthenticator().create(await passkeys.startRegistration({ subject: 'u1', userName: 'ada' }));
  await assert.rejects(passkeys.finishRegistration({ subject: 'u1', credential: registration, expectedChallenge: undefined }), { code: 'AUTH_INVALID_PASSKEY' });
  assert.equal((await passkeys.finishAuthentication({ credential, expectedChallenge: options.challenge })).subject, 'u1');
});

test('passkey sign-in rejects responses for another origin, site, operation or user', async () => {
  const { passkeys, authenticator } = await registered();
  const attempt = async (overrides, options) => passkeys.finishAuthentication({ ...signed(authenticator.get(await passkeys.startAuthentication(options), overrides)) });
  const invalid = { code: 'AUTH_INVALID_PASSKEY' };
  const cases = {
    origin: { client: { origin: 'https://app.example.com.evil.test' } },
    'cross origin': { client: { crossOrigin: true } },
    type: { client: { type: 'webauthn.create' } },
    challenge: { client: { challenge: 'bWFkZS11cA' } },
    'relying party': { auth: { rpId: 'evil.test' } },
    'user verification': { auth: { flags: 0x01 } },
    'user presence': { auth: { flags: 0x04 } },
    'backup flags': { auth: { flags: 0x15 } },
    'user handle': { handle: 'c29tZW9uZQ' },
    'missing user handle': { handle: null }
  };
  for (const [name, overrides] of Object.entries(cases)) {
    await assert.rejects(attempt(overrides), invalid, name);
  }
  await assert.rejects(attempt({}, { subject: 'u2' }), invalid, 'challenge for another user');
  assert.equal((await attempt({ handle: undefined }, { subject: 'u1' })).subject, 'u1');

  const stranger = createAuthenticator();
  stranger.create({ user: { id: 'eA' }, challenge: 'eA' });
  await assert.rejects(passkeys.finishAuthentication({ ...signed(stranger.get(await passkeys.startAuthentication())) }), invalid);
  const forged = authenticator.get(await passkeys.startAuthentication());
  forged.response.signature = Buffer.alloc(70, 1).toString('base64url');
  await assert.rejects(passkeys.finishAuthentication({ ...signed(forged) }), invalid);
  for (const credential of [undefined, {}, { response: {} }, { response: { clientDataJSON: 'bm90IGpzb24' } }]) {
    await assert.rejects(passkeys.finishAuthentication({ ...signed(credential) }), invalid);
  }
});

test('a passkey counter going backwards is refused', async () => {
  const { passkeys, authenticator } = await registered();
  const attempt = async (counter) => passkeys.finishAuthentication({ ...signed(authenticator.get(await passkeys.startAuthentication(), { auth: { counter } })) });
  await attempt(5);
  await assert.rejects(attempt(5), { code: 'AUTH_PASSKEY_CLONED' });
  await assert.rejects(attempt(0), { code: 'AUTH_PASSKEY_CLONED' });
  await attempt(6);
});

test('passkey authentication rejects a credential record replaced after signature verification', async () => {
  const { passkeys, store, authenticator } = await registered();
  const options = await passkeys.startAuthentication();
  const credential = signed(authenticator.get(options));
  const key = `passkey:${hashKey(authenticator.id)}`;
  const get = store.get.bind(store);
  let initialRead = true;
  store.get = async (target) => {
    const record = await get(target);
    if (target === key && initialRead) {
      initialRead = false;
      return record;
    }
    if (target === key && !initialRead) {
      store.get = get;
      await store.replace(key, { ...record.value, subject: 'u2' }, { version: record.version });
      return get(key);
    }
    return record;
  };

  await assert.rejects(passkeys.finishAuthentication({ ...credential }), { code: 'AUTH_INVALID_PASSKEY' });
  const replaced = await get(key);
  assert.equal(replaced.value.subject, 'u2');
  assert.equal(replaced.value.signCount, 0);
});

test('synced passkeys without a counter keep working and use the generic passkey method', async () => {
  const { passkeys, authenticator } = await registered({}, { flags: 0x1d });
  for (let index = 0; index < 2; index += 1) {
    const result = await passkeys.finishAuthentication({ ...signed(authenticator.get(await passkeys.startAuthentication(), { auth: { counter: 0 } })) });
    assert.deepEqual(result.methods, ['passkey']);
  }
});

test('passkey TTL configuration is positive and removal cannot delete a replaced record', async () => {
  for (const challengeTtlSeconds of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
    assert.throws(() => passkeySetup({ challengeTtlSeconds }), { code: 'AUTH_INVALID_PASSKEY_CONFIG' });
  }

  const { passkeys, store, authenticator } = await registered();
  const key = `passkey:${hashKey(authenticator.id)}`;
  const original = await store.get(key);
  const replace = store.replace.bind(store);
  let raced = false;
  store.delete = async (target, options) => {
    if (!raced && target === key) {
      raced = true;
      await replace(key, { ...original.value, subject: 'u2' }, { version: original.version });
    }
    return InMemoryRecordStore.prototype.delete.call(store, target, options);
  };
  assert.equal(await passkeys.remove({ subject: 'u1', id: authenticator.id }), false);
  assert.equal((await store.get(key)).value.subject, 'u2');
});

test('passkey registration is bound to the user and cannot be repeated', async () => {
  const { passkeys, authenticator } = await registered();
  const options = await passkeys.startRegistration({ subject: 'u1', userName: 'ada' });
  assert.deepEqual(options.excludeCredentials.map(({ id }) => id), [authenticator.id]);
  await assert.rejects(passkeys.finishRegistration({ subject: 'u1', ...signed(authenticator.create(options)) }), { code: 'AUTH_PASSKEY_EXISTS' });
  const other = await passkeys.startRegistration({ subject: 'u2', userName: 'bob' });
  assert.notEqual(other.user.id, options.user.id);
  await assert.rejects(passkeys.finishRegistration({ subject: 'u1', ...signed(createAuthenticator().create(other)) }), { code: 'AUTH_INVALID_PASSKEY' });

  const broken = createAuthenticator().create(await passkeys.startRegistration({ subject: 'u1', userName: 'ada' }));
  broken.response.attestationObject = 'oA';
  await assert.rejects(passkeys.finishRegistration({ subject: 'u1', ...signed(broken) }), { code: 'AUTH_INVALID_PASSKEY' });

  assert.equal(await passkeys.remove({ subject: 'u2', id: authenticator.id }), false);
  assert.equal(await passkeys.remove({ subject: 'u1', id: authenticator.id }), true);
  await assert.rejects(passkeys.finishAuthentication({ ...signed(authenticator.get(await passkeys.startAuthentication())) }), { code: 'AUTH_INVALID_PASSKEY' });
});

test('without required user verification a passkey is one factor', async () => {
  const { passkeys, authenticator } = await registered({ userVerification: 'preferred' });
  const result = await passkeys.finishAuthentication({ ...signed(authenticator.get(await passkeys.startAuthentication(), { auth: { flags: 0x01 } })) });
  assert.equal(result.mfa, false);
  for (const origins of [[], ['https://evil.test'], ['https://notexample.com'], ['https://app.example.com/'], ['nonsense']]) {
    assert.throws(() => passkeySetup({ origins }), { code: 'AUTH_INVALID_PASSKEY_CONFIG' });
  }
});

test('CBOR decoder rejects truncated, nested and ambiguous input', () => {
  for (const hex of ['', '42ff', '5f', 'c101', 'a2010101', 'a201010102', 'fb3ff0000000000000', '9affffffff', '81'.repeat(20) + '01']) {
    assert.throws(() => decodeCbor(Buffer.from(hex, 'hex')), { code: 'AUTH_INVALID_PASSKEY' }, hex);
  }
  assert.deepEqual(decodeCbor(Buffer.from('83f5f620', 'hex')), { value: [true, null, -1], end: 4 });
});
