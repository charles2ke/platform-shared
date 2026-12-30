import assert from 'node:assert/strict';
import test from 'node:test';
import { createSecureAccounts } from '../examples/secure-accounts.js';
import { createJwtKeyring, hashPassword, InMemoryAccountStore, issueToken, SharedTokenRevocationStore } from '../src/auth/index.js';
import { InMemoryRecordStore } from '../src/shared/index.js';

const secret = 'example-secret-that-is-long-enough-abc';
const passwordOptions = { cost: 2 ** 10 };
const login = { email: 'user@example.com', password: 'a long password' };

class FaultStore extends InMemoryRecordStore {
  failTouch = false;
  failRevocation = false;
  removeDuringTouch = false;

  async get(key) {
    if (this.failTouch && key.startsWith('session:')) throw new Error('session read failed');
    return super.get(key);
  }

  async insert(key, value, options) {
    if (this.failRevocation && key.startsWith('revocation:session:')) throw new Error('revocation write failed');
    return super.insert(key, value, options);
  }

  async replace(key, value, options) {
    if (this.removeDuringTouch && key.startsWith('session:')) {
      this.removeDuringTouch = false;
      await super.delete(key);
    }
    return super.replace(key, value, options);
  }
}

async function setup() {
  const store = new FaultStore();
  const accountStore = new InMemoryAccountStore();
  const keyring = createJwtKeyring({ keys: [{ id: 'key', secret }] });
  await accountStore.insert({ id: 'user', email: login.email, emailVerified: true, roles: ['member'], passwordHash: await hashPassword(login.password, passwordOptions) });
  const app = createSecureAccounts({ jwtKeyring: keyring, encryptionKey: secret, adapters: {}, store, accountStore, passwordOptions });
  const tokens = await app.signIn(login);
  return { app, store, keyring, tokens };
}

async function sessionRecord(store) {
  return (await store.list({ prefix: 'session:' }))[0];
}

async function assertDurablyRevoked(store, payload) {
  const otherInstance = new SharedTokenRevocationStore({ store });
  await otherInstance.refreshToken(payload);
  assert.equal(otherInstance.isRevoked(payload), true);
}

test('refresh succeeds for a tracked session and rejects tokens without a session id', async () => {
  const { app, store, keyring, tokens } = await setup();
  const refreshed = await app.refresh(tokens.refreshToken);
  assert.equal(refreshed.sessionId, tokens.sessionId);
  assert.equal((await app.sessions.list('user')).length, 1);
  const missingSid = issueToken({ subject: 'user', keyring, issuer: 'platform-shared', audience: 'secure-accounts', tokenUse: 'refresh' });
  const emptySid = issueToken({ subject: 'user', keyring, issuer: 'platform-shared', audience: 'secure-accounts', tokenUse: 'refresh', claims: { sid: '' } });
  for (const token of [missingSid, emptySid]) {
    await assert.rejects(app.refresh(token), { code: 'AUTH_INVALID_TOKEN' });
  }
  assert.equal((await store.list({ group: 'revocation:claims' })).length, 1);
});

for (const missing of ['deleted', 'expired']) {
  test(`refresh fails closed and durably revokes the ${missing} session`, async () => {
    const { app, store, tokens } = await setup();
    const record = await sessionRecord(store);
    if (missing === 'deleted') {
      await store.delete(record.key);
    } else {
      await store.replace(record.key, record.value, { ...record, expiresAt: Date.now() - 1 });
    }
    await assert.rejects(app.refresh(tokens.refreshToken), { code: 'AUTH_SESSION_NOT_FOUND' });
    await assertDurablyRevoked(store, { sid: tokens.sessionId });
    assert.throws(() => app.requireMember({ headers: { authorization: ['Bearer', tokens.accessToken].join(' ') } }), { code: 'AUTH_TOKEN_REVOKED' });
  });
}

test('refresh fails closed when the session disappears during its update', async () => {
  const { app, store, tokens } = await setup();
  store.removeDuringTouch = true;
  await assert.rejects(app.refresh(tokens.refreshToken), { code: 'AUTH_SESSION_NOT_FOUND' });
  await assertDurablyRevoked(store, { sid: tokens.sessionId });
});

test('refresh revokes the session when tracking fails after rotation', async () => {
  const { app, store, tokens } = await setup();
  store.failTouch = true;
  await assert.rejects(app.refresh(tokens.refreshToken), /session read failed/);
  await assertDurablyRevoked(store, { sid: tokens.sessionId });
});

test('refresh rejects if revocation cannot be stored and leaves it queued for retry', async () => {
  const { app, store, tokens } = await setup();
  await store.delete((await sessionRecord(store)).key);
  store.failRevocation = true;
  await assert.rejects(app.refresh(tokens.refreshToken), /revocation write failed/);
  assert.equal(app.revocationStore.isRevoked({ sid: tokens.sessionId }), true);
  store.failRevocation = false;
  await app.revocationStore.flush();
  await assertDurablyRevoked(store, { sid: tokens.sessionId });
});
