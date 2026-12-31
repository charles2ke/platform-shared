import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { createJwtKeyring, createOneTimeTokenService, InMemoryAccountStore, ONE_TIME_TOKEN_PURPOSE, totpCode, verifyPassword } from '../src/auth/index.js';
import { CHANNELS, MockChannelAdapter } from '../src/notifications/index.js';
import { InMemoryRecordStore } from '../src/shared/index.js';
import { MongoAccountStore } from '../src/storage/index.js';
import { createSecureAccounts } from '../examples/secure-accounts.js';
import { createAuthenticator } from './helpers/authenticator.js';

const secret = 'example-secret-that-is-long-enough-abc';
const passwordOptions = { cost: 2 ** 10 };

function setup(accountStore = new InMemoryAccountStore()) {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const email = new MockChannelAdapter({ channel: CHANNELS.EMAIL });
  const store = new InMemoryRecordStore();
  const app = createSecureAccounts({
    jwtKeyring: createJwtKeyring({ keys: [{ id: 'key', privateKey }] }),
    encryptionKey: secret, adapters: { email }, accountStore, store, passwordOptions
  });
  return { app, accountStore, email, store, link: () => email.deliveries.at(-1).message.body.split('#')[1] };
}

async function register(ctx) {
  await ctx.app.register({ id: 'user', email: 'old@example.com', password: 'old password' });
  await ctx.app.verifyEmail(ctx.link());
}

test('MFA and passkey reject unverified accounts without consuming an MFA factor', async () => {
  const ctx = setup();
  await register(ctx);
  const { app, accountStore } = ctx;
  const { secret: totpSecret } = await app.totp.beginEnrolment({ subject: 'user', accountName: 'old@example.com' });
  const { recoveryCodes } = await app.totp.confirmEnrolment({ subject: 'user', code: totpCode(totpSecret) });
  const { mfaChallenge } = await app.signIn({ email: 'old@example.com', password: 'old password' });
  const authenticator = createAuthenticator({ rpId: 'app.example.com' });
  const registration = await app.passkeys.startRegistration({ subject: 'user', userName: 'old@example.com' });
  await app.passkeys.finishRegistration({ subject: 'user', credential: authenticator.create(registration), expectedChallenge: registration.challenge });
  const authentication = await app.passkeys.startAuthentication();
  const credential = authenticator.get(authentication);

  await accountStore.updateEmailVerified('user', 'old@example.com', false);
  await assert.rejects(app.completeSignIn({ mfaChallenge, recoveryCode: recoveryCodes[0] }), { code: 'AUTH_EMAIL_NOT_VERIFIED' });
  await assert.rejects(app.signInWithPasskey({ credential, expectedChallenge: authentication.challenge }), { code: 'AUTH_EMAIL_NOT_VERIFIED' });
  await accountStore.updateEmailVerified('user', 'old@example.com', true);
  const completed = await app.completeSignIn({ mfaChallenge, recoveryCode: recoveryCodes[0] });
  assert.ok(completed.accessToken);
});

test('reset grants reject changed emails, old-format grants, and concurrent email changes', async () => {
  class RacingStore extends InMemoryAccountStore {
    async updatePasswordHashForEmail(id, expectedEmail, expectedHash, passwordHash) {
      if (this.race) await this.upsert({ ...await this.findById(id), email: 'raced@example.com' });
      return super.updatePasswordHashForEmail(id, expectedEmail, expectedHash, passwordHash);
    }
  }
  const accountStore = new RacingStore();
  const ctx = setup(accountStore);
  await register(ctx);
  const original = await accountStore.findById('user');
  await ctx.app.requestPasswordReset(original.email);
  const stale = ctx.link();
  await accountStore.upsert({ ...original, email: 'new@example.com' });
  await assert.rejects(ctx.app.resetPassword({ token: stale, password: 'new password' }), { code: 'AUTH_PASSWORD_RESET_STALE' });
  const oldGrant = await createOneTimeTokenService({ store: ctx.store }).issue({
    purpose: ONE_TIME_TOKEN_PURPOSE.PASSWORD_RESET, subject: 'user', data: { passwordHash: original.passwordHash }
  });
  await assert.rejects(ctx.app.resetPassword({ token: oldGrant.token, password: 'new password' }), { code: 'AUTH_PASSWORD_RESET_STALE' });
  await ctx.app.requestPasswordReset('new@example.com');
  const racingToken = ctx.link();
  accountStore.race = true;
  await assert.rejects(ctx.app.resetPassword({ token: racingToken, password: 'new password' }), { code: 'AUTH_PASSWORD_RESET_CONFLICT' });
  const current = await accountStore.findById('user');
  assert.equal(current.email, 'raced@example.com');
  assert.equal(await verifyPassword('old password', current.passwordHash, passwordOptions), true);
});

test('account store email-and-hash compare-and-set preserves unrelated fields', async () => {
  let document;
  const collection = {
    async insertOne(value) { document = { ...value }; },
    async replaceOne() { throw new Error('unexpected replacement'); },
    async findOne(filter) { return document?.id === filter.id ? { ...document } : null; },
    async updateOne(filter, update) {
      if (!document || !Object.entries(filter).every(([key, value]) => document[key] === value)) return { matchedCount: 0 };
      Object.assign(document, update.$set);
      return { matchedCount: 1 };
    }
  };
  for (const store of [new InMemoryAccountStore(), new MongoAccountStore({ collection })]) {
    await store.insert({ id: 'user', email: 'old@example.com', passwordHash: 'old', roles: ['member'] });
    assert.equal(await store.updatePasswordHashForEmail('missing', 'old@example.com', 'old', 'new'), false);
    assert.equal(await store.updatePasswordHashForEmail('user', 'new@example.com', 'old', 'new'), false);
    assert.equal(await store.updatePasswordHashForEmail('user', 'old@example.com', 'wrong', 'new'), false);
    assert.equal(await store.updatePasswordHashForEmail('user', { $ne: null }, 'old', 'new'), false);
    assert.equal(await store.updatePasswordHashForEmail('user', 'old@example.com', 'old', 'new'), true);
    const account = await store.findById('user');
    assert.equal(account.passwordHash, 'new');
    assert.equal(account.email, 'old@example.com');
    assert.deepEqual(account.roles, ['member']);
  }
});

test('Mongo password reset CAS does not retry and rejects unconfirmed writes', async () => {
  for (const outcome of ['committed', 'failed', 'unacknowledged']) {
    let document = { id: 'user', email: 'old@example.com', passwordHash: 'old' };
    let calls = 0;
    const collection = {
      async findOne() { return document; },
      async insertOne() {},
      async replaceOne() {},
      async updateOne(_filter, update) {
        calls += 1;
        if (outcome !== 'failed') document = { ...document, ...update.$set };
        if (outcome === 'unacknowledged') return { acknowledged: false };
        throw new Error('connection lost');
      }
    };
    const store = new MongoAccountStore({ collection, retry: { retries: 5, shouldRetry: () => true, sleep: async () => {} } });
    await assert.rejects(store.updatePasswordHashForEmail('user', 'old@example.com', 'old', 'new'),
      outcome === 'unacknowledged' ? { code: 'AUTH_PASSWORD_RESET_UNCONFIRMED' } : /connection lost/);
    assert.equal(calls, 1);
    assert.equal(document.passwordHash, outcome === 'failed' ? 'old' : 'new');
  }
});

test('an uncertain password reset revokes sessions and does not restore the grant', async () => {
  for (const committed of [false, true]) {
    class UncertainStore extends InMemoryAccountStore {
      async updatePasswordHashForEmail(...args) {
        if (committed) await super.updatePasswordHashForEmail(...args);
        throw new Error('connection lost');
      }
    }
    const ctx = setup(new UncertainStore());
    await register(ctx);
    const tokens = await ctx.app.signIn({ email: 'old@example.com', password: 'old password' });
    await ctx.app.requestPasswordReset('old@example.com');
    const token = ctx.link();
    await assert.rejects(ctx.app.resetPassword({ token, password: 'new password' }), /connection lost/);
    const request = { headers: { authorization: 'Bearer ' + tokens.accessToken } };
    assert.throws(() => ctx.app.requireMember(request), { code: 'AUTH_TOKEN_REVOKED' });
    assert.deepEqual(await ctx.app.sessions.list('user'), []);
    assert.equal(await verifyPassword('new password', (await ctx.accountStore.findById('user')).passwordHash, passwordOptions), committed);
    await assert.rejects(ctx.app.resetPassword({ token, password: 'new password' }), { code: 'AUTH_INVALID_ONE_TIME_TOKEN' });
  }
});

test('Mongo reset revokes sessions after a lost acknowledgement or timeout', async () => {
  for (const outcome of ['lost', 'timeout']) {
    let document;
    let passwordWrites = 0;
    const collection = {
      async insertOne(value) { document = { ...value }; },
      async replaceOne() { throw new Error('unexpected replacement'); },
      async findOne(filter) {
        return document && Object.entries(filter).every(([key, value]) => document[key] === value)
          ? { ...document } : null;
      },
      async updateOne(filter, update) {
        if (!document || !Object.entries(filter).every(([key, value]) => document[key] === value)) return { matchedCount: 0 };
        Object.assign(document, update.$set);
        if ('passwordHash' in filter) {
          passwordWrites += 1;
          if (outcome === 'timeout') await new Promise((resolve) => setTimeout(resolve, 30));
          else throw new Error('acknowledgement lost');
        }
        return { matchedCount: 1 };
      }
    };
    const accountStore = new MongoAccountStore({ collection, timeoutMs: 10, retry: { retries: 3, sleep: async () => {} } });
    const ctx = setup(accountStore);
    await register(ctx);
    const { accessToken } = await ctx.app.signIn({ email: 'old@example.com', password: 'old password' });
    await ctx.app.requestPasswordReset('old@example.com');
    const token = ctx.link();
    await assert.rejects(ctx.app.resetPassword({ token, password: 'new password' }),
      outcome === 'timeout' ? { code: 'OPERATION_TIMEOUT' } : /acknowledgement lost/);
    assert.equal(passwordWrites, 1);
    assert.equal(await verifyPassword('new password', document.passwordHash, passwordOptions), true);
    assert.throws(() => ctx.app.requireMember({ headers: { authorization: 'Bearer ' + accessToken } }), { code: 'AUTH_TOKEN_REVOKED' });
    assert.deepEqual(await ctx.app.sessions.list('user'), []);
  }
});
