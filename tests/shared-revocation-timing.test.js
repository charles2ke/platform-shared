import assert from 'node:assert/strict';
import test from 'node:test';
import { issueTokenPair, SharedTokenRevocationStore, verifyToken } from '../src/auth/index.js';
import { InMemoryRecordStore } from '../src/shared/index.js';

const secret = 'account-test-secret-0123456789abcdef';

test('shared revocation rejects invalid and overflowing timing configuration', () => {
  const store = new InMemoryRecordStore();
  for (const [name, values] of Object.entries({
    refreshMs: [0, -1, 0.5, 2_147_483_648, '1000', NaN, Infinity, Symbol('refresh')],
    retentionSeconds: [0, -1, '60', NaN, Infinity, Number.MAX_VALUE, Symbol('retention')],
    clockSkewMs: [-1, '1000', NaN, Infinity, Number.MAX_VALUE, Symbol('skew')]
  })) {
    for (const value of values) {
      assert.throws(() => new SharedTokenRevocationStore({ store, [name]: value }), { code: 'AUTH_INVALID_REVOCATION_TIMING' }, `${name}: ${String(value)}`);
    }
  }
  assert.throws(() => new SharedTokenRevocationStore({ store, clockToleranceSeconds: Number.MAX_VALUE }), { code: 'AUTH_INVALID_REVOCATION_TIMING' });
  assert.throws(() => new SharedTokenRevocationStore({ store, retentionSeconds: Number.MAX_SAFE_INTEGER / 1000 }), { code: 'AUTH_INVALID_REVOCATION_TIMING' });
  assert.doesNotThrow(() => new SharedTokenRevocationStore({ store, refreshMs: 1, retentionSeconds: 0.001, clockSkewMs: 0 }));
});

test('session logout survives the longer access lifetime and verifier tolerance on a fresh instance', async () => {
  let time = 1_700_000_000_000;
  const now = () => time;
  const store = new InMemoryRecordStore({ now });
  const config = { store, now, retentionSeconds: 30, refreshMs: 1_000, clockSkewMs: 2_000, clockToleranceSeconds: 5 };
  const writer = new SharedTokenRevocationStore(config);
  const pair = issueTokenPair({ subject: 'user', secret, now: new Date(time), accessTokenTtlSeconds: 30, refreshTokenTtlSeconds: 5 });
  writer.revokeSession(pair.sessionId, { expiresAt: time / 1000 + 5 });
  await writer.flush();
  const [record] = await store.list({ group: 'revocation' });
  assert.equal(record.expiresAt, time + 38_000);

  time += 34_000;
  assert.equal(writer.prune(new Date(time)), 0);
  const reader = new SharedTokenRevocationStore(config);
  await reader.refresh();
  assert.throws(() => verifyToken(pair.accessToken, {
    secret, now: new Date(time), clockToleranceSeconds: 5, revocationStore: reader
  }), { code: 'AUTH_TOKEN_REVOKED' });
  assert.equal(writer.isRevoked({ sid: pair.sessionId }), true);
  time += 4_000;
  assert.equal((await store.list({ group: 'revocation' })).length, 0);
});

test('repeated session and subject revocations extend retention without reducing the cutoff', async () => {
  let time = 1_700_000_000_000;
  const now = () => time;
  const store = new InMemoryRecordStore({ now });
  const revocations = new SharedTokenRevocationStore({ store, now, retentionSeconds: 10, refreshMs: 1_000, clockSkewMs: 0, clockToleranceSeconds: 2 });
  revocations.revokeSession('session');
  revocations.revokeSubject('user', { issuedBefore: time + 20_000 });
  revocations.revokeSubject('second', { issuedBefore: time });
  await revocations.flush();
  let records = await store.list({ group: 'revocation' });
  assert.equal(records.find((record) => record.value.id === 'user').expiresAt, time + 33_000);

  time += 5_000;
  revocations.revokeSession('session');
  revocations.revokeSubject('user', { issuedBefore: time });
  revocations.revokeSubject('second', { issuedBefore: time - 5_000 });
  await revocations.flush();
  records = await store.list({ group: 'revocation' });
  assert.equal(records.find((record) => record.value.type === 'session').expiresAt, time + 13_000);
  assert.equal(records.find((record) => record.value.id === 'user').value.cutoff, (time + 15_000) / 1000);
  assert.equal(records.find((record) => record.value.id === 'second').expiresAt, time + 13_000);
  time += 9_000;
  const reader = new SharedTokenRevocationStore({ store, now, retentionSeconds: 10, refreshMs: 1_000, clockSkewMs: 0, clockToleranceSeconds: 2 });
  await reader.refresh();
  assert.equal(reader.isRevoked({ sid: 'session' }), true);
  assert.equal(reader.isRevoked({ sub: 'user', iat: time / 1000 }), true);
});
