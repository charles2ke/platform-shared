import assert from 'node:assert/strict';
import test from 'node:test';
import { issueTokenPair, rotateSharedTokenPair, SharedTokenRevocationStore, verifyToken } from '../src/auth/index.js';
import { hashKey, InMemoryRecordStore } from '../src/shared/index.js';

const secret = 'account-test-secret-0123456789abcdef';
const quietLogger = { warn() {} };

test('explicit revoke promotes a prior claim with a versioned write and preserves its expiry', async () => {
  const now = 1_700_000_000_000;
  const store = new InMemoryRecordStore({ now: () => now });
  const writer = new SharedTokenRevocationStore({ store, now: () => now, logger: quietLogger });
  const reader = new SharedTokenRevocationStore({ store, now: () => now, logger: quietLogger });
  const pair = issueTokenPair({ subject: 'user', secret, now: new Date(now) });
  const payload = verifyToken(pair.refreshToken, { secret, now: new Date(now) });
  const key = `revocation:token:${hashKey(payload.jti)}`;
  await writer.claimToken(payload);
  const claim = await store.get(key);
  assert.equal(claim.group, 'revocation:claims');
  await reader.refresh();
  assert.equal(reader.isRevoked(payload), false);

  writer.revokeToken(payload);
  await writer.flush();
  const promoted = await store.get(key);
  assert.equal(promoted.group, 'revocation');
  assert.equal(promoted.value.id, payload.jti);
  assert.equal(promoted.value.exp, payload.exp);
  assert.equal(promoted.expiresAt, claim.expiresAt);
  assert.equal(promoted.version, claim.version + 1);
  await reader.refresh();
  assert.equal(reader.isRevoked(payload), true);
});

test('explicit revoke wins a race with a claim whose insert has not completed', async () => {
  const store = new InMemoryRecordStore();
  const revocationStore = new SharedTokenRevocationStore({ store, logger: quietLogger });
  const pair = issueTokenPair({ subject: 'user', secret });
  const payload = verifyToken(pair.refreshToken, { secret });
  const key = `revocation:token:${hashKey(payload.jti)}`;
  const insert = store.insert.bind(store);
  let releaseClaim;
  let signalClaimInsert;
  const claimInsertStarted = new Promise((resolve) => { signalClaimInsert = resolve; });
  const claimGate = new Promise((resolve) => { releaseClaim = resolve; });
  store.insert = async (recordKey, value, options) => {
    if (options.group === 'revocation:claims') {
      signalClaimInsert();
      await claimGate;
    }
    return insert(recordKey, value, options);
  };

  const claim = revocationStore.claimToken(payload);
  await claimInsertStarted;
  revocationStore.revokeToken(payload);
  await revocationStore.flush();
  releaseClaim();
  assert.equal(await claim, false);
  assert.equal((await store.get(key)).group, 'revocation');
});

test('explicit promotion retries after storage failure and treats missing expiry as permanent', async () => {
  const now = 1_700_000_000_000;
  const store = new InMemoryRecordStore({ now: () => now });
  const revocationStore = new SharedTokenRevocationStore({ store, now: () => now, logger: quietLogger });
  const pair = issueTokenPair({ subject: 'user', secret, now: new Date(now) });
  const payload = verifyToken(pair.refreshToken, { secret, now: new Date(now) });
  const key = `revocation:token:${hashKey(payload.jti)}`;
  await revocationStore.claimToken(payload);

  const replace = store.replace.bind(store);
  let failPromotion = true;
  store.replace = async (recordKey, value, options) => {
    if (recordKey === key && options.group === 'revocation' && failPromotion) {
      throw new Error('promotion unavailable');
    }
    return replace(recordKey, value, options);
  };
  revocationStore.revokeToken(payload);
  await assert.rejects(revocationStore.flush(), /promotion unavailable/);
  assert.equal((await store.get(key)).group, 'revocation:claims');

  failPromotion = false;
  await revocationStore.flush();
  assert.equal((await store.get(key)).group, 'revocation');

  const permanentId = 'permanent-expiry';
  const permanentKey = `revocation:token:${hashKey(permanentId)}`;
  await insertClaimWithoutExpiry(store, permanentKey, permanentId, now);
  revocationStore.revokeToken({ jti: permanentId, exp: payload.exp + 120 });
  await revocationStore.flush();
  const permanent = await store.get(permanentKey);
  assert.equal(permanent.group, 'revocation');
  assert.equal(permanent.expiresAt, undefined);
  assert.equal(permanent.value.exp, undefined);
});

async function insertClaimWithoutExpiry(store, key, tokenId, now) {
  await store.insert(key, { type: 'token', id: tokenId, exp: undefined }, {
    group: 'revocation:claims', order: now
  });
}

test('a successful rotation does not flush an unrelated pending revocation', async () => {
  const store = new InMemoryRecordStore();
  const unrelatedKey = `revocation:session:${hashKey('unrelated-session')}`;
  const insert = store.insert.bind(store);
  store.insert = async (key, ...args) => {
    if (key === unrelatedKey) throw new Error('unrelated write unavailable');
    return insert(key, ...args);
  };
  const revocationStore = new SharedTokenRevocationStore({ store, logger: quietLogger });
  revocationStore.revokeSession('unrelated-session');
  await assert.rejects(revocationStore.flush(), /unrelated write unavailable/);

  const pair = issueTokenPair({ subject: 'user', secret });
  const rotated = await rotateSharedTokenPair(pair.refreshToken, { secret, revocationStore });
  assert.ok(rotated.accessToken);
});

test('reuse handling propagates failures to persist its revocations', async () => {
  const store = new InMemoryRecordStore();
  const revocationStore = new SharedTokenRevocationStore({ store, logger: quietLogger });
  const pair = issueTokenPair({ subject: 'user', secret });

  await rotateSharedTokenPair(pair.refreshToken, { secret, revocationStore });
  store.insert = async () => { throw new Error('revocation write unavailable'); };

  await assert.rejects(
    rotateSharedTokenPair(pair.refreshToken, {
      secret, revocationStore, revokeSubjectOnReuse: false
    }),
    /revocation write unavailable/
  );
});
