import assert from 'node:assert/strict';
import test from 'node:test';
import { AccountStore, authorize, createAccessPolicy, createJwtKeyring, hashPassword, needsRehash, revokeSession, toAccessPolicy, decodeToken, describeToken, createAuthGuard, createRoleRegistry, getBearerToken, InMemoryAccountStore, InMemoryTokenRevocationStore, issueToken, issueTokenPair, protect, refreshAccessToken, resolvePrincipal, rotateTokenPair, TokenRevocationStore, verifyPassword, verifyToken } from '../src/auth/index.js';
import { redact } from '../src/shared/index.js';

const secret = 'test-secret-that-is-long-enough-for-hmac';

test('rejects JWT secrets shorter than 32 characters', () => {
  assert.throws(
    () => issueToken({ subject: 'user-1', secret: 'a'.repeat(31) }),
    /JWT secret is required/
  );
});

test('issues and verifies JWT access tokens', () => {
  const now = new Date('2026-01-01T00:00:00Z');
  const token = issueToken({
    subject: 'user-1',
    roles: ['member'],
    permissions: ['profile:read'],
    secret,
    issuer: 'platform-shared',
    audience: 'social',
    now
  });

  const payload = verifyToken(token, {
    secret,
    issuer: 'platform-shared',
    audience: 'social',
    now: new Date('2026-01-01T00:01:00Z'),
    expectedUse: 'access'
  });

  assert.equal(payload.sub, 'user-1');
  assert.deepEqual(payload.roles, ['member']);
  assert.deepEqual(payload.permissions, ['profile:read']);
});

test('refreshes access tokens from refresh tokens', () => {
  const pair = issueTokenPair({ subject: 'user-2', roles: ['admin'], permissions: ['notifications:send'], secret });
  const refreshed = refreshAccessToken(pair.refreshToken, { secret, accessTokenTtlSeconds: 60 });
  const payload = verifyToken(refreshed, { secret, expectedUse: 'access' });

  assert.equal(payload.sub, 'user-2');
  assert.deepEqual(payload.permissions, ['notifications:send']);
});

test('guard authenticates bearer tokens and enforces RBAC', async () => {
  const token = issueToken({ subject: 'user-3', roles: ['member'], permissions: ['profile:read'], secret });
  const guard = createAuthGuard({ secret });
  const scheme = 'Bearer';
  const authorization = `${scheme} ${token}`;
  const principal = guard({ headers: { authorization } }, { roles: ['member'], permissions: ['profile:read'] });

  assert.equal(principal.id, 'user-3');

  const handler = protect((_request, context) => context.principal.id, guard, { permissions: ['profile:read'] });
  assert.equal(await handler({ headers: { authorization } }), 'user-3');
  assert.throws(() => guard({ headers: { authorization } }, { permissions: ['admin:write'] }), /required access/);
});

test('supports wildcard permission checks and string requirements in RBAC', () => {
  const token = issueToken({
    subject: 'user-wildcard',
    roles: ['member'],
    permissions: ['profile:*', 'notifications:send'],
    secret
  });
  const guard = createAuthGuard({ secret });
  const authorization = 'Bearer ' + token;

  const principal = guard({ headers: { authorization } }, { roles: 'member', permissions: 'profile:read' });
  assert.equal(principal.id, 'user-wildcard');
  assert.throws(
    () => guard({ headers: { authorization } }, { permissions: ['profile:read', 'admin:write'], requireAllPermissions: true }),
    /required access/
  );
  assert.throws(() => guard({ headers: { authorization } }, { roles: {} }), /required access/);
  assert.throws(() => guard({ headers: { authorization } }, { roles: '' }), /required access/);
  assert.throws(() => guard({ headers: { authorization } }, { permissions: {} }), /required access/);
  assert.throws(() => guard({ headers: { authorization } }, { permissions: ['profile:read', ''] }), /required access/);
  assert.throws(() => guard({ headers: { authorization } }, { permissions: 'notifications:*' }), /required access/);
  assert.throws(() => guard({ headers: { authorization } }, { permissions: 'profile:' }), /required access/);
});

test('treats empty bearer token headers as missing', () => {
  assert.equal(getBearerToken({ headers: { authorization: 'Bearer ' } }), undefined);
});

test('looks up in-memory accounts by normalized email', async () => {
  const store = new InMemoryAccountStore();
  await store.upsert({ id: 'account-1', email: 'User@Example.COM' });

  assert.equal((await store.findByEmail('user@example.com')).id, 'account-1');
});

test('in-memory account insertion is insert-only and enforces unique ids and emails', async () => {
  const store = new InMemoryAccountStore();
  await store.insert({ id: 'account-1', email: 'User@Example.COM', passwordHash: 'original' });

  await assert.rejects(store.insert({ id: 'account-1', email: 'other@example.com' }), { code: 'AUTH_ACCOUNT_EXISTS', status: 409 });
  await assert.rejects(store.insert({ id: 'account-2', email: 'user@example.com' }), { code: 'AUTH_ACCOUNT_EXISTS', status: 409 });
  assert.deepEqual(await store.findById('account-1'), {
    id: 'account-1',
    email: 'User@Example.COM',
    passwordHash: 'original'
  });
});

test('in-memory password hash updates compare-and-set only the hash field', async () => {
  const store = new InMemoryAccountStore();
  await store.insert({ id: 'account-1', email: 'user@example.com', roles: ['member'], passwordHash: 'old' });

  assert.equal(await store.updatePasswordHash('account-1', 'changed', 'rehash'), false);
  assert.deepEqual(await store.findById('account-1'), {
    id: 'account-1',
    email: 'user@example.com',
    roles: ['member'],
    passwordHash: 'old'
  });
  assert.equal(await store.updatePasswordHash('account-1', 'old', 'rehash'), true);
  assert.deepEqual(await store.findById('account-1'), {
    id: 'account-1',
    email: 'user@example.com',
    roles: ['member'],
    passwordHash: 'rehash'
  });
});

test('ignores non-string emails when indexing accounts', async () => {
  const store = new InMemoryAccountStore();
  await store.upsert({ id: 'account-1', email: {} });
  await store.upsert({ id: 'account-1', email: 'user@example.com' });

  assert.equal((await store.findByEmail('USER@EXAMPLE.COM')).id, 'account-1');
  assert.equal(await store.findByEmail({}), undefined);
});

test('exposes an account store contract that requires implementations', async () => {
  const store = new AccountStore();
  assert.ok(new InMemoryAccountStore() instanceof AccountStore);
  await assert.rejects(() => store.findById('user-1'), { code: 'AUTH_STORE_NOT_IMPLEMENTED' });
});

test('rejects revoked tokens by jti and by subject cutoff', () => {
  const revocationStore = new InMemoryTokenRevocationStore();
  const token = issueToken({ subject: 'user-revoke', roles: ['member'], secret });
  const payload = verifyToken(token, { secret });
  const guard = createAuthGuard({ secret, revocationStore });
  const authorization = 'Bearer ' + token;

  assert.equal(guard({ headers: { authorization } }).id, 'user-revoke');

  revocationStore.revokeToken(payload);
  assert.throws(() => guard({ headers: { authorization } }), { code: 'AUTH_TOKEN_REVOKED' });

  const otherToken = issueToken({ subject: 'user-logout-all', secret });
  const otherPayload = verifyToken(otherToken, { secret });
  revocationStore.revokeSubject('user-logout-all');
  assert.equal(revocationStore.isRevoked(otherPayload), true);
  assert.equal(revocationStore.isRevoked({ sub: 'someone-else', iat: otherPayload.iat }), false);
});

test('prunes expired revocation entries and validates inputs', () => {
  const revocationStore = new InMemoryTokenRevocationStore();
  const token = issueToken({ subject: 'user-prune', secret, ttlSeconds: 60 });
  const longLivedToken = issueToken({ subject: 'user-keep', secret, ttlSeconds: 3_600 });
  revocationStore.revokeToken(verifyToken(token, { secret }));
  revocationStore.revokeToken(verifyToken(longLivedToken, { secret }));

  assert.equal(revocationStore.prune(new Date(Date.now() + 120_000)), 1);
  assert.equal(revocationStore.prune(new Date(Date.now() + 120_000)), 0);
  assert.equal(revocationStore.isRevoked(verifyToken(longLivedToken, { secret })), true);
  assert.throws(() => revocationStore.revokeToken({}), { code: 'AUTH_TOKEN_NOT_REVOCABLE' });
  assert.throws(() => revocationStore.revokeSubject(''), { code: 'AUTH_MISSING_SUBJECT' });
  assert.throws(() => revocationStore.revokeSubject('user-1', { issuedBefore: 'not-a-date' }), { code: 'AUTH_INVALID_REVOCATION_TIME' });
  assert.throws(() => new TokenRevocationStore().isRevoked({}), { code: 'AUTH_REVOCATION_STORE_NOT_IMPLEMENTED' });
});

test('rotates refresh tokens and invalidates the previous refresh token', () => {
  const revocationStore = new InMemoryTokenRevocationStore();
  const pair = issueTokenPair({ subject: 'user-rotate', roles: ['member'], permissions: ['profile:read'], secret });
  const rotated = rotateTokenPair(pair.refreshToken, { secret, revocationStore });

  assert.equal(verifyToken(rotated.accessToken, { secret, expectedUse: 'access' }).sub, 'user-rotate');
  assert.deepEqual(verifyToken(rotated.refreshToken, { secret, expectedUse: 'refresh' }).permissions, ['profile:read']);
  assert.notEqual(rotated.refreshToken, pair.refreshToken);
  assert.throws(
    () => verifyToken(pair.refreshToken, { secret, expectedUse: 'refresh', revocationStore }),
    { code: 'AUTH_TOKEN_REVOKED' }
  );
  assert.throws(() => rotateTokenPair(rotated.refreshToken, { secret, revocationStore: {} }), { code: 'AUTH_INVALID_REVOCATION_STORE' });
  assert.throws(() => verifyToken(rotated.accessToken, { secret, revocationStore: {} }), { code: 'AUTH_INVALID_REVOCATION_STORE' });
});

test('resolves permissions from a role registry with inheritance', () => {
  const registry = createRoleRegistry({
    member: ['profile:read'],
    moderator: { permissions: ['post:delete'], inherits: ['member'] },
    admin: { permissions: ['*'], inherits: ['moderator', 'admin'] }
  });

  assert.deepEqual(registry.roles(), ['member', 'moderator', 'admin']);
  assert.deepEqual(registry.permissionsFor(['moderator']), ['post:delete', 'profile:read']);
  assert.deepEqual(registry.permissionsFor(['unknown']), []);
  assert.deepEqual(registry.permissionsFor('member'), ['profile:read']);
  assert.deepEqual(registry.permissionsFor({}), []);

  const resolved = resolvePrincipal({ roles: ['moderator'], permissions: ['profile:read'] }, registry);
  assert.deepEqual(resolved.permissions, ['profile:read', 'post:delete']);
  assert.deepEqual(resolvePrincipal({ roles: ['member'] }), { roles: ['member'] });
  assert.throws(() => resolvePrincipal({ roles: [] }, {}), { code: 'AUTH_INVALID_ROLE_REGISTRY' });
  assert.throws(() => createRoleRegistry([]), { code: 'AUTH_INVALID_ROLE_REGISTRY' });
  assert.throws(() => createRoleRegistry({ member: [1] }), { code: 'AUTH_INVALID_ROLE_REGISTRY' });
});

test('guard enforces registry-derived permissions that are absent from the token', () => {
  const registry = createRoleRegistry({ moderator: { permissions: ['post:delete'], inherits: ['member'] }, member: ['profile:read'] });
  const token = issueToken({ subject: 'user-registry', roles: ['moderator'], secret });
  const guard = createAuthGuard({ secret, roleRegistry: registry });
  const authorization = 'Bearer ' + token;

  assert.deepEqual(guard({ headers: { authorization } }, { permissions: ['post:delete', 'profile:read'] }).roles, ['moderator']);
  assert.throws(() => guard({ headers: { authorization } }, { permissions: ['billing:write'] }), { code: 'AUTH_FORBIDDEN' });
});

test('authorize throws a 403 platform error outside of route guards', () => {
  const principal = { id: 'worker', roles: ['job-runner'], permissions: ['notifications:send'] };
  assert.equal(authorize(principal, { permissions: ['notifications:send'] }), principal);
  assert.throws(() => authorize(principal, { roles: ['admin'] }), { code: 'AUTH_FORBIDDEN', status: 403 });
});

test('detects refresh token reuse and revokes every session for the subject', () => {
  const revocationStore = new InMemoryTokenRevocationStore();
  const reuse = [];
  const pair = issueTokenPair({ subject: 'user-replay', roles: ['member'], secret });
  const rotated = rotateTokenPair(pair.refreshToken, { secret, revocationStore });

  assert.throws(
    () => rotateTokenPair(pair.refreshToken, { secret, revocationStore, onReuseDetected: (event) => reuse.push(event) }),
    { code: 'AUTH_REFRESH_TOKEN_REUSED', status: 401 }
  );
  assert.deepEqual(reuse.map((event) => event.subject), ['user-replay']);
  assert.throws(
    () => verifyToken(rotated.accessToken, { secret, expectedUse: 'access', revocationStore }),
    { code: 'AUTH_TOKEN_REVOKED' }
  );
});

test('keeps other sessions alive when reuse detection should not revoke the subject', () => {
  const revocationStore = new InMemoryTokenRevocationStore();
  const pair = issueTokenPair({ subject: 'user-scoped-replay', roles: ['member'], secret });
  const rotated = rotateTokenPair(pair.refreshToken, { secret, revocationStore });

  assert.throws(
    () => rotateTokenPair(pair.refreshToken, { secret, revocationStore, revokeSubjectOnReuse: false }),
    { code: 'AUTH_REFRESH_TOKEN_REUSED' }
  );
  assert.equal(verifyToken(rotated.accessToken, { secret, expectedUse: 'access', revocationStore }).sub, 'user-scoped-replay');
});

test('expands inherited roles onto the principal without rewriting token roles', () => {
  const registry = createRoleRegistry({
    member: ['profile:read'],
    moderator: { permissions: ['post:delete'], inherits: ['member'] },
    admin: { permissions: ['*'], inherits: ['moderator'] }
  });

  assert.deepEqual(registry.rolesFor(['admin']), ['admin', 'moderator', 'member']);
  assert.deepEqual(registry.rolesFor(['unknown']), ['unknown']);
  assert.deepEqual(registry.rolesFor({}), []);

  const principal = resolvePrincipal({ id: 'user-1', roles: ['admin'] }, registry);
  assert.deepEqual(principal.roles, ['admin']);
  assert.deepEqual(principal.effectiveRoles, ['admin', 'moderator', 'member']);
  assert.equal(authorize(principal, { roles: ['member'] }), principal);
  assert.deepEqual(resolvePrincipal({ roles: ['admin'] }, { permissionsFor: () => [] }).effectiveRoles, ['admin']);
});

test('decodes and describes tokens for introspection', () => {
  const issuedAt = new Date('2026-01-01T00:00:00Z');
  const token = issueToken({ subject: 'user-describe', roles: ['member'], secret, issuer: 'platform-shared', audience: 'social', ttlSeconds: 60, now: issuedAt });
  const { header, payload } = decodeToken(token);

  assert.equal(header.alg, 'HS256');
  assert.equal(payload.sub, 'user-describe');

  const summary = describeToken(payload, { now: new Date('2026-01-01T00:00:30Z') });
  assert.equal(summary.tokenUse, 'access');
  assert.equal(summary.issuedAt, '2026-01-01T00:00:00.000Z');
  assert.equal(summary.expiresAt, '2026-01-01T00:01:00.000Z');
  assert.equal(summary.expiresInSeconds, 30);
  assert.equal(summary.expired, false);
  assert.equal(describeToken(payload, { now: '2026-01-01T00:00:30Z' }).expiresInSeconds, 30);
  assert.equal(describeToken(payload, { now: new Date('2026-01-01T00:05:00Z') }).expired, true);
  assert.throws(() => describeToken(payload, { now: 'invalid-date' }), { code: 'AUTH_INVALID_TOKEN' });
  assert.throws(() => decodeToken('not-a-token'), { code: 'AUTH_INVALID_TOKEN' });
  assert.throws(() => decodeToken(42), { code: 'AUTH_INVALID_TOKEN' });
  assert.throws(() => describeToken(null), { code: 'AUTH_INVALID_TOKEN' });
});

test('issues access and refresh tokens under one session id and revokes them together', () => {
  const revocationStore = new InMemoryTokenRevocationStore();
  const now = new Date('2026-01-01T00:00:00Z');
  const pair = issueTokenPair({
    subject: 'user-session',
    roles: ['member'],
    secret,
    now,
    accessTokenTtlSeconds: 60,
    refreshTokenTtlSeconds: 600
  });
  const accessPayload = verifyToken(pair.accessToken, { secret, expectedUse: 'access', now });
  const refreshPayload = verifyToken(pair.refreshToken, { secret, expectedUse: 'refresh', now });

  assert.equal(accessPayload.sid, pair.sessionId);
  assert.equal(refreshPayload.sid, pair.sessionId);
  assert.notEqual(accessPayload.jti, refreshPayload.jti);
  assert.equal(describeToken(accessPayload).sessionId, pair.sessionId);

  assert.deepEqual(revokeSession(accessPayload, { revocationStore }), { sessionId: pair.sessionId });
  assert.throws(() => verifyToken(pair.accessToken, { secret, expectedUse: 'access', revocationStore, now }), { code: 'AUTH_TOKEN_REVOKED' });
  assert.throws(() => verifyToken(pair.refreshToken, { secret, expectedUse: 'refresh', revocationStore, now }), { code: 'AUTH_TOKEN_REVOKED' });
  const twoMinutesLater = new Date(now.getTime() + 120_000);
  assert.equal(revocationStore.prune(twoMinutesLater), 0);
  assert.throws(
    () => verifyToken(pair.refreshToken, { secret, expectedUse: 'refresh', revocationStore, now: twoMinutesLater }),
    { code: 'AUTH_TOKEN_REVOKED' }
  );
});

test('revokeSession falls back to single token revocation and validates input', () => {
  const revocationStore = new InMemoryTokenRevocationStore();
  const token = issueToken({ subject: 'user-legacy', secret });
  const payload = verifyToken(token, { secret });

  const result = revokeSession(payload, { revocationStore });
  assert.equal(result.tokenId, payload.jti);
  assert.throws(() => verifyToken(token, { secret, revocationStore }), { code: 'AUTH_TOKEN_REVOKED' });
  assert.throws(() => revokeSession(payload, {}), { code: 'AUTH_INVALID_REVOCATION_STORE' });
  assert.throws(() => revokeSession(undefined, { revocationStore }), { code: 'AUTH_INVALID_TOKEN' });
  assert.throws(() => revocationStore.revokeSession(''), { code: 'AUTH_SESSION_NOT_REVOCABLE' });
});

test('refresh token replay ends the replayed session and rotation starts a new one', () => {
  const revocationStore = new InMemoryTokenRevocationStore();
  const pair = issueTokenPair({ subject: 'user-chain', roles: ['member'], secret });
  const rotated = rotateTokenPair(pair.refreshToken, { secret, revocationStore });

  assert.notEqual(rotated.sessionId, pair.sessionId);
  assert.throws(
    () => rotateTokenPair(pair.refreshToken, { secret, revocationStore, revokeSubjectOnReuse: false }),
    { code: 'AUTH_REFRESH_TOKEN_REUSED' }
  );
  // The replayed session's access token stops verifying, the new session survives.
  assert.throws(() => verifyToken(pair.accessToken, { secret, expectedUse: 'access', revocationStore }), { code: 'AUTH_TOKEN_REVOKED' });
  assert.equal(verifyToken(rotated.accessToken, { secret, expectedUse: 'access', revocationStore }).sub, 'user-chain');
});

test('refreshed access tokens keep the session id and prune drops expired sessions', () => {
  const revocationStore = new InMemoryTokenRevocationStore();
  const now = new Date('2026-01-01T00:00:00Z');
  const pair = issueTokenPair({ subject: 'user-refresh-session', secret, now });
  const accessToken = refreshAccessToken(pair.refreshToken, { secret, now });
  const payload = verifyToken(accessToken, { secret, expectedUse: 'access', now });

  assert.equal(payload.sid, pair.sessionId);
  revocationStore.revokeSession(payload.sid, { expiresAt: payload.exp });
  assert.equal(revocationStore.prune(now), 0);
  assert.equal(revocationStore.prune(new Date('2026-01-02T00:00:00Z')), 1);

  // A permanent revocation is never downgraded to an expiring one.
  const permanent = new InMemoryTokenRevocationStore();
  permanent.revokeSession('session-permanent');
  permanent.revokeSession('session-permanent', { expiresAt: 0 });
  assert.equal(permanent.prune(new Date('2030-01-01T00:00:00Z')), 0);
  assert.equal(permanent.isRevoked({ sid: 'session-permanent' }), true);
  assert.equal(verifyToken(accessToken, { secret, expectedUse: 'access', now, revocationStore }).sid, pair.sessionId);
});

test('guards expose the session id on the principal', () => {
  const guard = createAuthGuard({ secret });
  const pair = issueTokenPair({ subject: 'user-guard-session', roles: ['member'], secret });
  const principal = guard({ headers: { authorization: 'Bearer ' + pair.accessToken } });
  assert.equal(principal.sessionId, pair.sessionId);
});

test('access policies enforce RBAC outside of HTTP routes', () => {
  const roleRegistry = createRoleRegistry({ coach: ['profile:write'] });
  const policy = createAccessPolicy({
    'profile.update': { permissions: ['profile:write'] },
    'profile.list': { roles: ['admin'] }
  }, { roleRegistry });

  assert.deepEqual(policy.actions(), ['profile.update', 'profile.list']);
  assert.deepEqual(policy.requirementsFor('profile.update'), { permissions: ['profile:write'] });
  assert.equal(policy.enforce('profile.update', { id: 'coach-1', roles: ['coach'] }).id, 'coach-1');
  assert.equal(policy.enforce('profile.read', undefined), undefined);
  assert.throws(() => policy.enforce('profile.list', { id: 'coach-1', roles: ['coach'] }), { code: 'AUTH_FORBIDDEN', status: 403 });
  assert.throws(() => policy.enforce('profile.update', undefined), { code: 'AUTH_PRINCIPAL_REQUIRED', status: 401 });
});

test('access policies validate their configuration and optional principals', () => {
  assert.throws(() => createAccessPolicy([]), { code: 'AUTH_INVALID_POLICY' });
  assert.throws(() => createAccessPolicy({ 'a.b': ['profile:read'] }), { code: 'AUTH_INVALID_POLICY' });

  const optional = createAccessPolicy({ 'job.run': { permissions: ['job:run'] } }, { requirePrincipal: false });
  assert.equal(optional.enforce('job.run', undefined), undefined);
  assert.equal(toAccessPolicy(undefined), undefined);
  assert.equal(toAccessPolicy(optional), optional);
  assert.throws(() => toAccessPolicy({ 'job.run': { roles: ['worker'] } }).enforce('job.run', { id: 'j', roles: [] }), { code: 'AUTH_FORBIDDEN' });
});

const previousSecret = 'previous-secret-that-is-long-enough-abc';
const currentSecret = 'current-secret-that-is-long-enough-abcd';
const encodeSegment = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');

test('JWT keyrings sign with the active key id and verify with the key it names', () => {
  const keyring = createJwtKeyring({ keys: [{ id: '2026-11', secret: currentSecret }, { id: '2026-05', secret: previousSecret }] });
  const token = issueToken({ subject: 'user-kid', keyring });

  assert.deepEqual(decodeToken(token).header, { alg: 'HS256', typ: 'JWT', kid: '2026-11' });
  assert.equal(verifyToken(token, { keyring }).sub, 'user-kid');
  assert.equal(decodeToken(issueToken({ subject: 'user-plain', secret })).header.kid, undefined);

  // Tokens signed with a plain secret before the keyring existed have no kid.
  assert.equal(verifyToken(issueToken({ subject: 'user-legacy', secret: previousSecret }), { keyring }).sub, 'user-legacy');

  // A kid pins verification to that key; other ring keys are not tried.
  const wrongKey = issueToken({ subject: 'user-wrong-key', keyring: createJwtKeyring({ keys: [{ id: '2026-11', secret: previousSecret }] }) });
  assert.throws(() => verifyToken(wrongKey, { keyring }), { code: 'AUTH_INVALID_SIGNATURE', status: 401 });
  const unknownKey = issueToken({ subject: 'user-unknown-key', keyring: createJwtKeyring({ keys: [{ id: '2025-11', secret: currentSecret }] }) });
  assert.throws(() => verifyToken(unknownKey, { keyring }), { code: 'AUTH_UNKNOWN_KEY_ID', status: 401 });
  assert.throws(() => verifyToken(`${encodeSegment({ alg: 'HS256', kid: 7 })}.e30.sig`, { keyring }), { code: 'AUTH_INVALID_TOKEN', status: 401 });
  assert.throws(() => verifyToken(`${encodeSegment(null)}.e30.sig`, { keyring }), { code: 'AUTH_UNSUPPORTED_ALGORITHM', status: 401 });
});

test('rotating JWT signing keys keeps existing sessions signed in', () => {
  const revocationStore = new InMemoryTokenRevocationStore();
  const pair = issueTokenPair({ subject: 'user-key-rotation', roles: ['member'], keyring: createJwtKeyring({ keys: [{ id: 'k1', secret: previousSecret }] }) });

  // The new key signs; the previous key still verifies outstanding tokens.
  const keyring = createJwtKeyring({ keys: [{ id: 'k1', secret: previousSecret }, { id: 'k2', secret: currentSecret }], activeKeyId: 'k2' });
  assert.equal(createAuthGuard({ keyring })({ headers: { authorization: `Bearer ${pair.accessToken}` } }).id, 'user-key-rotation');
  assert.equal(decodeToken(refreshAccessToken(pair.refreshToken, { keyring })).header.kid, 'k2');
  const rotated = rotateTokenPair(pair.refreshToken, { keyring, revocationStore });
  assert.equal(decodeToken(rotated.accessToken).header.kid, 'k2');

  // After the previous key is removed, only re-signed sessions verify.
  const retired = createJwtKeyring({ keys: [{ id: 'k2', secret: currentSecret }] });
  assert.equal(verifyToken(rotated.refreshToken, { keyring: retired, expectedUse: 'refresh', revocationStore }).sub, 'user-key-rotation');
  assert.throws(() => verifyToken(pair.accessToken, { keyring: retired }), { code: 'AUTH_UNKNOWN_KEY_ID' });
});

test('JWT keyrings validate their keys and keep secrets out of serialization', () => {
  const key = { id: 'k1', secret };
  assert.throws(() => createJwtKeyring(undefined), { code: 'AUTH_INVALID_KEYRING', status: 500 });
  assert.throws(() => createJwtKeyring({ keys: [] }), { code: 'AUTH_INVALID_KEYRING' });
  assert.throws(() => createJwtKeyring({ keys: [{ id: '', secret }] }), { code: 'AUTH_INVALID_KEYRING' });
  assert.throws(() => createJwtKeyring({ keys: [key, key] }), { code: 'AUTH_INVALID_KEYRING' });
  assert.throws(() => createJwtKeyring({ keys: [{ id: 'k1', secret: 'a'.repeat(31) }] }), { code: 'AUTH_INVALID_KEYRING' });
  assert.throws(() => createJwtKeyring({ keys: [key], activeKeyId: 'k2' }), { code: 'AUTH_INVALID_KEYRING' });

  const keyring = createJwtKeyring({ keys: [key] });
  assert.equal(JSON.stringify(keyring), '{}');
  assert.throws(() => issueToken({ subject: 'user-1', secret, keyring }), { code: 'AUTH_INVALID_KEYRING' });
  assert.throws(() => verifyToken(issueToken({ subject: 'user-1', keyring }), { keyring: { activeKeyId: 'k1', keyIds: ['k1'] } }), { code: 'AUTH_INVALID_KEYRING' });
});

const fastPasswordHash = { cost: 2 ** 10 };

test('hashes passwords with salted scrypt and verifies them in constant time', async () => {
  const hash = await hashPassword('correct horse battery staple', fastPasswordHash);

  assert.match(hash, /^\$scrypt\$ln=10,r=8,p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$/);
  assert.notEqual(await hashPassword('correct horse battery staple', fastPasswordHash), hash);
  assert.equal(await verifyPassword('correct horse battery staple', hash, fastPasswordHash), true);
  assert.equal(await verifyPassword('correct horse battery stapler', hash, fastPasswordHash), false);
  // NFKC normalization: full-width letters match their ASCII form.
  assert.equal(await verifyPassword('ｃｏｒｒｅｃｔ horse battery staple', hash, fastPasswordHash), true);
  assert.equal(await verifyPassword('', hash, fastPasswordHash), false);
  // Unknown accounts still pay the scrypt cost before failing.
  assert.equal(await verifyPassword('correct horse battery staple', undefined, fastPasswordHash), false);
  assert.deepEqual(redact({ passwordHash: hash }), { passwordHash: '[redacted]' });
});

test('password hashes default to OWASP scrypt settings and flag outdated settings for rehash', async () => {
  const hash = await hashPassword('default-settings');
  assert.match(hash, /^\$scrypt\$ln=17,r=8,p=1\$/);
  assert.equal(await verifyPassword('default-settings', hash), true);
  assert.equal(needsRehash(hash), false);

  const weaker = await hashPassword('default-settings', fastPasswordHash);
  assert.equal(needsRehash(weaker), true);
  assert.equal(needsRehash(weaker, fastPasswordHash), false);
  // Stored hashes verify with their own settings after the target changes.
  assert.equal(await verifyPassword('default-settings', weaker), true);
});

test('failed checks against hashes with cheaper settings are padded to the target scrypt work', async () => {
  const cheaper = await hashPassword('correct horse battery staple', fastPasswordHash);
  const target = { cost: 2 ** 14 };
  const unknownMs = [];
  const paddedMs = [];
  for (let i = 0; i < 3; i += 1) {
    let started = performance.now();
    assert.equal(await verifyPassword('wrong', undefined, target), false);
    unknownMs.push(performance.now() - started);
    started = performance.now();
    assert.equal(await verifyPassword('wrong', cheaper, target), false);
    paddedMs.push(performance.now() - started);
  }

  const median = (samples) => samples.sort((a, b) => a - b)[1];
  const [unknown, padded] = [median(unknownMs), median(paddedMs)];
  // Unpadded, the 2^10 hash would fail about 16x faster than the 2^14 unknown-account path.
  assert.ok(padded > unknown / 2, `padded ${padded.toFixed(1)} ms vs unknown account ${unknown.toFixed(1)} ms`);
});

test('password helpers reject invalid passwords, settings, and stored hashes', async () => {
  await assert.rejects(hashPassword('', fastPasswordHash), { code: 'AUTH_INVALID_PASSWORD', status: 400 });
  await assert.rejects(hashPassword('x'.repeat(1025), fastPasswordHash), { code: 'AUTH_INVALID_PASSWORD', status: 400 });
  await assert.rejects(verifyPassword(undefined, null, fastPasswordHash), { code: 'AUTH_INVALID_PASSWORD', status: 400 });
  await assert.rejects(hashPassword('pw', { cost: 1000 }), { code: 'AUTH_INVALID_PASSWORD_OPTIONS', status: 500 });
  await assert.rejects(hashPassword('pw', { cost: 2 ** 21 }), { code: 'AUTH_INVALID_PASSWORD_OPTIONS' });
  await assert.rejects(hashPassword('pw', { blockSize: 0 }), { code: 'AUTH_INVALID_PASSWORD_OPTIONS' });
  // OpenSSL needs N < 2^(16r): surface a structured error, not ERR_CRYPTO_INVALID_SCRYPT_PARAMS.
  await assert.rejects(hashPassword('pw', { cost: 2 ** 16, blockSize: 1 }), { code: 'AUTH_INVALID_PASSWORD_OPTIONS' });

  const hash = await hashPassword('pw', fastPasswordHash);
  await assert.rejects(verifyPassword('pw', hash.replace('ln=10', 'ln=25'), fastPasswordHash), { code: 'AUTH_INVALID_PASSWORD_HASH', status: 500 });
  await assert.rejects(verifyPassword('pw', hash.replace('ln=10,r=8', 'ln=16,r=1'), fastPasswordHash), { code: 'AUTH_INVALID_PASSWORD_HASH' });
  await assert.rejects(verifyPassword('pw', '$2b$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234', fastPasswordHash), { code: 'AUTH_INVALID_PASSWORD_HASH' });
  assert.throws(() => needsRehash('plaintext'), { code: 'AUTH_INVALID_PASSWORD_HASH' });
});
