import assert from 'node:assert/strict';
import test from 'node:test';
import { issueTokenPair, rotateSharedTokenPair, SharedTokenRevocationStore, verifyToken } from '../src/auth/index.js';
import { InMemoryRecordStore } from '../src/shared/index.js';

const secret = 'account-test-secret-0123456789abcdef';

test('rotation checks only relevant persisted revocations without a full refresh', async () => {
  for (const kind of ['token', 'session', 'subject']) {
    const store = new InMemoryRecordStore();
    const remote = new SharedTokenRevocationStore({ store });
    const local = new SharedTokenRevocationStore({ store });
    const pair = issueTokenPair({ subject: 'user', secret });
    const payload = verifyToken(pair.refreshToken, { secret });
    if (kind === 'token') remote.revokeToken(payload);
    if (kind === 'session') remote.revokeSession(payload.sid);
    if (kind === 'subject') remote.revokeSubject(payload.sub, { issuedBefore: payload.iat * 1000 });
    remote.revokeSession('unrelated');
    await remote.flush();
    store.list = async () => { throw new Error('unexpected full scan'); };

    let reuse = 0;
    await assert.rejects(rotateSharedTokenPair(pair.refreshToken, {
      secret, revocationStore: local, revokeSubjectOnReuse: false, onReuseDetected: () => { reuse += 1; }
    }), { code: 'AUTH_REFRESH_TOKEN_REUSED' }, kind);
    assert.equal(reuse, 1, kind);
    assert.equal(local.isRevoked({ sid: 'unrelated' }), false);
    assert.equal(local.lastRefreshedAt, undefined);
  }
});

test('rotation respects subject cutoff and cached local revocations', async () => {
  const store = new InMemoryRecordStore();
  const remote = new SharedTokenRevocationStore({ store });
  const local = new SharedTokenRevocationStore({ store });
  const pair = issueTokenPair({ subject: 'user', secret });
  const payload = verifyToken(pair.refreshToken, { secret });
  remote.revokeSubject(payload.sub, { issuedBefore: (payload.iat - 1) * 1000 });
  await remote.flush();
  store.list = async () => { throw new Error('unexpected full scan'); };
  await rotateSharedTokenPair(pair.refreshToken, { secret, revocationStore: local });

  const next = issueTokenPair({ subject: 'other', secret });
  const insert = store.insert.bind(store);
  store.insert = async () => { throw new Error('offline'); };
  local.revokeSession(next.sessionId);
  await assert.rejects(rotateSharedTokenPair(next.refreshToken, {
    secret, revocationStore: local, revokeSubjectOnReuse: false
  }), /offline/);
  store.insert = insert;
  await assert.rejects(rotateSharedTokenPair(next.refreshToken, {
    secret, revocationStore: local, revokeSubjectOnReuse: false
  }), { code: 'AUTH_REFRESH_TOKEN_REUSED' });
  await local.flush();
});

test('lookup failures fail closed before claiming and parallel rotation still has one winner', async () => {
  const store = new InMemoryRecordStore();
  const instances = [new SharedTokenRevocationStore({ store }), new SharedTokenRevocationStore({ store })];
  const { refreshToken } = issueTokenPair({ subject: 'user', secret });
  const get = store.get.bind(store);
  const insert = store.insert.bind(store);
  let claims = 0;
  store.get = async () => { throw new Error('offline'); };
  store.insert = async (...args) => { claims += 1; return insert(...args); };
  await assert.rejects(rotateSharedTokenPair(refreshToken, { secret, revocationStore: instances[0] }), /offline/);
  assert.equal(claims, 0);

  store.get = get;
  store.list = async () => { throw new Error('unexpected full scan'); };
  const results = await Promise.allSettled(instances.map((revocationStore) =>
    rotateSharedTokenPair(refreshToken, { secret, revocationStore })));
  assert.equal(results.filter((result) => result.status === 'fulfilled').length, 1);
  assert.equal(results.find((result) => result.status === 'rejected').reason.code, 'AUTH_REFRESH_TOKEN_REUSED');
});

test('polling excludes rotation claims but still reconciles explicit revocations', async () => {
  const store = new InMemoryRecordStore();
  const writer = new SharedTokenRevocationStore({ store });
  const reader = new SharedTokenRevocationStore({ store });
  for (let index = 0; index < 1_105; index += 1) {
    await writer.claimToken({ jti: `rotated-${index}` });
  }
  writer.revokeToken({ jti: 'explicit' });
  writer.revokeSession('ended');
  writer.revokeSubject('blocked');
  await writer.flush();
  const list = store.list.bind(store);
  let scanned = 0;
  store.list = async (query) => {
    assert.equal(query.group, 'revocation');
    const records = await list(query);
    scanned += records.length;
    return records;
  };
  await reader.refresh();
  assert.equal(scanned, 3);
  assert.equal(reader.isRevoked({ jti: 'explicit' }), true);
  assert.equal(reader.isRevoked({ sid: 'ended' }), true);
  assert.equal(reader.isRevoked({ sub: 'blocked', iat: 0 }), true);
  assert.equal(reader.isRevoked({ jti: 'rotated-0' }), false);
  await reader.refreshToken({ jti: 'rotated-0' });
  assert.equal(reader.isRevoked({ jti: 'rotated-0' }), true);
});

test('claim write failures fail closed without caching an unpersisted token', async () => {
  const store = new InMemoryRecordStore();
  const revocationStore = new SharedTokenRevocationStore({ store });
  const insert = store.insert.bind(store);
  store.insert = async () => { throw new Error('claim failed'); };
  const pair = issueTokenPair({ subject: 'user', secret });
  const payload = verifyToken(pair.refreshToken, { secret });
  await assert.rejects(rotateSharedTokenPair(pair.refreshToken, { secret, revocationStore }), /claim failed/);
  assert.equal(revocationStore.isRevoked(payload), false);
  store.insert = insert;
  assert.ok((await rotateSharedTokenPair(pair.refreshToken, { secret, revocationStore })).accessToken);
});
