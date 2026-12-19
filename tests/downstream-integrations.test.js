import assert from 'node:assert/strict';
import test from 'node:test';
import { createLoginThrottle, decodeToken, InMemoryAccountStore, issueTokenPair } from '../src/auth/index.js';
import { CHANNELS, DELIVERY_STATUS, MockChannelAdapter } from '../src/notifications/index.js';
import { createLegacyIntegration } from '../examples/legacy.js';
import { createTaxBreakIntegration, TAX_BREAK_COOKIE } from '../examples/open-tax-break.js';
import { verifyAndUpgradePassword } from '../examples/password-migration.js';

const jwtSecret = 'example-secret-that-is-long-enough-abc';
const passwordOptions = { cost: 2 ** 10 };
const password = 'correct horse battery staple';

// Stand-ins for bcrypt.compare / argon2.verify so tests need no native modules.
const fakeBcryptHash = (value) => `$2b$10$fake:${value}`;
const verifyFakeBcrypt = async (value, hash) => hash === fakeBcryptHash(value);
const legacyOptions = { verifyLegacyHash: verifyFakeBcrypt, legacyDummyHash: fakeBcryptHash('dummy'), legacyVerificationBudgetMs: 1 };

function bearer(token) {
  return { headers: { authorization: 'Bearer ' + token } };
}

test('password migration verifies legacy hashes and upgrades them to scrypt', async () => {
  const legacy = await verifyAndUpgradePassword(password, fakeBcryptHash(password), { ...legacyOptions, passwordOptions });
  assert.equal(legacy.valid, true);
  assert.match(legacy.upgradedHash, /^\$scrypt\$ln=10,/);

  const scrypt = await verifyAndUpgradePassword(password, legacy.upgradedHash, { passwordOptions });
  assert.deepEqual(scrypt, { valid: true, upgradedHash: undefined });

  assert.deepEqual(await verifyAndUpgradePassword('wrong', fakeBcryptHash(password), { ...legacyOptions, passwordOptions }), { valid: false });
  assert.deepEqual(await verifyAndUpgradePassword(password, fakeBcryptHash(password), { passwordOptions }), { valid: false });
  assert.deepEqual(await verifyAndUpgradePassword(password, undefined, { passwordOptions }), { valid: false });
});

test('password migration rejects non-string passwords consistently for all account types', async () => {
  const hash = await verifyAndUpgradePassword(password, fakeBcryptHash(password), { ...legacyOptions, passwordOptions });
  for (const input of [undefined, null, 123, {}]) {
    for (const storedHash of [undefined, fakeBcryptHash(password), hash.upgradedHash]) {
      await assert.rejects(verifyAndUpgradePassword(input, storedHash, { ...legacyOptions, passwordOptions }), { code: 'AUTH_INVALID_PASSWORD', status: 400 });
    }
  }
});

test('password migration applies legacy and scrypt work to failed checks for every account type', async () => {
  const scrypt = await verifyAndUpgradePassword(password, fakeBcryptHash(password), { ...legacyOptions, passwordOptions });
  const hashes = [];
  const options = {
    ...legacyOptions,
    passwordOptions,
    legacyVerificationBudgetMs: 30,
    verifyLegacyHash: async (value, hash) => {
      hashes.push(hash);
      return verifyFakeBcrypt(value, hash);
    }
  };
  for (const hash of [fakeBcryptHash(password), undefined, scrypt.upgradedHash]) {
    const start = performance.now();
    assert.deepEqual(await verifyAndUpgradePassword('wrong', hash, options), { valid: false });
    assert.ok(performance.now() - start >= 29);
  }
  assert.deepEqual(hashes, [fakeBcryptHash(password), legacyOptions.legacyDummyHash, legacyOptions.legacyDummyHash]);
  await assert.rejects(verifyAndUpgradePassword('wrong', undefined, { verifyLegacyHash: verifyFakeBcrypt, passwordOptions }), { code: 'AUTH_INVALID_PASSWORD_OPTIONS' });
  await assert.rejects(verifyAndUpgradePassword('wrong', undefined, { ...options, legacyVerificationBudgetMs: 2_147_483_648 }), { code: 'AUTH_INVALID_PASSWORD_OPTIONS' });
  assert.deepEqual(await verifyAndUpgradePassword('dummy', undefined, { ...legacyOptions, passwordOptions }), { valid: false });
  assert.deepEqual(await verifyAndUpgradePassword('', fakeBcryptHash(password), options), { valid: false });
  assert.deepEqual(await verifyAndUpgradePassword('', undefined, options), { valid: false });
});

test('open-tax-break signs in bcrypt accounts, upgrades them, and guards cookie or header tokens', async () => {
  const accountStore = new InMemoryAccountStore();
  await accountStore.insert({ id: '1', email: 'filer@example.com', role: 'user', passwordHash: fakeBcryptHash(password) });
  await accountStore.insert({ id: '2', email: 'admin@example.com', role: 'admin', passwordHash: fakeBcryptHash(password) });
  const taxBreak = createTaxBreakIntegration({ jwtSecret, accountStore, ...legacyOptions, passwordOptions });

  const tokens = await taxBreak.signIn({ email: 'Filer@example.com', password });
  assert.match((await accountStore.findById('1')).passwordHash, /^\$scrypt\$/);
  assert.deepEqual(decodeToken(tokens.accessToken).payload.roles, ['user']);
  assert.equal(decodeToken(tokens.accessToken).payload.email, 'filer@example.com');

  const cookieRequest = { headers: {}, cookies: { [TAX_BREAK_COOKIE]: tokens.accessToken } };
  assert.equal((await taxBreak.requireUser(cookieRequest)).id, '1');
  assert.equal((await taxBreak.requireUser(bearer(tokens.accessToken))).id, '1');
  await assert.rejects(taxBreak.requireAdmin(cookieRequest), { code: 'AUTH_FORBIDDEN', status: 403 });
  await assert.rejects(taxBreak.requireUser({ headers: {}, cookies: {} }), { code: 'AUTH_MISSING_TOKEN', status: 401 });

  const adminTokens = await taxBreak.signIn({ email: 'admin@example.com', password });
  assert.equal((await taxBreak.requireAdmin(bearer(adminTokens.accessToken))).id, '2');

  // Signing in again uses the upgraded scrypt hash.
  await taxBreak.signIn({ email: 'filer@example.com', password });

  await taxBreak.logout(cookieRequest);
  await assert.rejects(taxBreak.requireUser(cookieRequest), { code: 'AUTH_TOKEN_REVOKED' });
  // A refresh token from a revoked session is treated as reuse.
  await assert.rejects(taxBreak.refresh(tokens.refreshToken), { code: 'AUTH_REFRESH_TOKEN_REUSED' });
});

test('open-tax-break uses current account roles and rejects deleted accounts on requests and refresh', async () => {
  const accountStore = new InMemoryAccountStore();
  const account = { id: '2', email: 'admin@example.com', role: 'admin', passwordHash: fakeBcryptHash(password) };
  await accountStore.insert(account);
  const taxBreak = createTaxBreakIntegration({ jwtSecret, accountStore, ...legacyOptions, passwordOptions });
  const tokens = await taxBreak.signIn({ email: account.email, password });
  const request = bearer(tokens.accessToken);
  assert.equal((await taxBreak.requireAdmin(request)).id, account.id);

  await accountStore.upsert({ ...account, role: 'user' });
  await assert.rejects(taxBreak.requireAdmin(request), { code: 'AUTH_FORBIDDEN', status: 403 });
  assert.deepEqual((await taxBreak.requireUser(request)).roles, ['user']);
  await assert.rejects(taxBreak.readTaxpayerProfile(request, 'another-user'), { code: 'AUTH_FORBIDDEN' });
  const forbidden = { statusCode: 0, status(code) { this.statusCode = code; return this; }, json(body) { this.body = body; } };
  await taxBreak.requireAdminMiddleware(request, forbidden, () => assert.fail('Demoted account was authorized'));
  assert.equal(forbidden.statusCode, 403);
  const privilegedTokens = issueTokenPair({ subject: account.id, roles: ['admin'], permissions: ['*'], secret: jwtSecret, issuer: 'platform-shared', audience: 'open-tax-break' });
  await assert.rejects(taxBreak.authenticate(bearer(privilegedTokens.accessToken), { permissions: ['profile:manage-any'] }), { code: 'AUTH_FORBIDDEN' });
  const refreshed = await taxBreak.refresh(privilegedTokens.refreshToken);
  assert.deepEqual(decodeToken(refreshed.accessToken).payload.roles, ['user']);
  assert.deepEqual(decodeToken(refreshed.accessToken).payload.permissions, []);
  assert.equal(decodeToken(refreshed.accessToken).payload.email, account.email);
  assert.equal(decodeToken(refreshed.refreshToken).payload.email, account.email);
  assert.equal((await taxBreak.requireUser(bearer(refreshed.accessToken))).claims.email, account.email);
  await assert.rejects(taxBreak.requireAdmin(bearer(refreshed.accessToken)), { code: 'AUTH_FORBIDDEN' });

  accountStore.findById = async () => undefined;
  await assert.rejects(taxBreak.requireUser(request), { code: 'AUTH_ACCOUNT_NOT_FOUND', status: 401 });
  await assert.rejects(taxBreak.refresh(tokens.refreshToken), { code: 'AUTH_ACCOUNT_NOT_FOUND', status: 401 });
  await assert.rejects(taxBreak.refresh(refreshed.refreshToken), { code: 'AUTH_ACCOUNT_NOT_FOUND', status: 401 });
  const response = { statusCode: 0, status(code) { this.statusCode = code; return this; }, json(body) { this.body = body; } };
  await taxBreak.requireAuthMiddleware(request, response, () => assert.fail('Deleted account was authorized'));
  assert.equal(response.statusCode, 401);
});

test('open-tax-break registers users only, throttles guesses, and mounts Express middleware', async () => {
  const taxBreak = createTaxBreakIntegration({ jwtSecret, passwordOptions, loginThrottle: createLoginThrottle({ maxAttempts: 2 }) });
  assert.deepEqual(await taxBreak.register({ id: '3', email: 'new@example.com', password, roles: ['admin'] }), { id: '3', email: 'new@example.com', roles: ['user'] });

  await assert.rejects(taxBreak.signIn({ email: 'new@example.com', password: 'wrong' }), { code: 'AUTH_INVALID_CREDENTIALS', status: 401 });
  await assert.rejects(taxBreak.signIn({ email: 'new@example.com', password: 'wrong' }), { code: 'AUTH_INVALID_CREDENTIALS' });
  await assert.rejects(taxBreak.signIn({ email: 'new@example.com', password }), { code: 'AUTH_LOGIN_LOCKED', status: 429 });

  const tokens = createTaxBreakIntegration({ jwtSecret, accountStore: taxBreak.accountStore, passwordOptions }).signIn({ email: 'new@example.com', password });
  const request = { headers: {}, cookies: { [TAX_BREAK_COOKIE]: (await tokens).accessToken } };
  let nextCalls = 0;
  await taxBreak.requireAuthMiddleware(request, {}, () => { nextCalls += 1; });
  assert.equal(request.principal.id, '3');
  assert.equal(nextCalls, 1);

  const response = { statusCode: 0, body: undefined, status(code) { this.statusCode = code; return this; }, json(body) { this.body = body; } };
  await taxBreak.requireAdminMiddleware(request, response, () => { nextCalls += 1; });
  assert.equal(response.statusCode, 403);
  assert.equal(nextCalls, 1);
});

test('open-tax-break taxpayers manage only their own profile; admins manage any', async () => {
  const accountStore = new InMemoryAccountStore();
  await accountStore.insert({ id: '1', email: 'filer@example.com', role: 'user', passwordHash: fakeBcryptHash(password) });
  await accountStore.insert({ id: '2', email: 'admin@example.com', role: 'admin', passwordHash: fakeBcryptHash(password) });
  const taxBreak = createTaxBreakIntegration({ jwtSecret, accountStore, ...legacyOptions, passwordOptions });
  const user = bearer((await taxBreak.signIn({ email: 'filer@example.com', password })).accessToken);
  const admin = bearer((await taxBreak.signIn({ email: 'admin@example.com', password })).accessToken);

  const created = await taxBreak.saveTaxpayerProfile(user, { id: '1', displayName: 'Ada Filer', contact: { email: 'filer@example.com' }, metadata: { filingStatus: 'single' } });
  assert.equal(created.metadata.filingStatus, 'single');
  const updated = await taxBreak.saveTaxpayerProfile(user, { id: '1', metadata: { filingStatus: 'married' } });
  assert.equal(updated.metadata.filingStatus, 'married');

  await assert.rejects(taxBreak.saveTaxpayerProfile(user, { id: '2', displayName: 'Someone Else' }), { code: 'AUTH_FORBIDDEN', status: 403 });
  await assert.rejects(taxBreak.readTaxpayerProfile(user, '2'), { code: 'AUTH_FORBIDDEN' });
  assert.equal((await taxBreak.readTaxpayerProfile(admin, '1')).displayName, 'Ada Filer');
});

test('legacy upgrades argon2 accounts, enforces moderator RBAC on session users, and throttles sign-in', async () => {
  const accountStore = new InMemoryAccountStore();
  await accountStore.insert({ id: '10', email: 'owner@example.com', role: 'owner', passwordHash: fakeBcryptHash(password) });
  const legacy = createLegacyIntegration({ appBaseUrl: 'https://legacy.example', accountStore, ...legacyOptions, passwordOptions, loginThrottle: createLoginThrottle({ maxAttempts: 2 }) });

  assert.deepEqual(await legacy.signIn({ email: 'owner@example.com', password }), { id: '10', roles: ['owner'] });
  assert.match((await accountStore.findById('10')).passwordHash, /^\$scrypt\$/);
  assert.deepEqual(await legacy.signUp({ id: '11', email: 'second@example.com', password }), { id: '11', roles: ['owner'] });

  await assert.rejects(legacy.signIn({ email: 'owner@example.com', password: 'wrong' }), { code: 'AUTH_INVALID_CREDENTIALS' });
  await assert.rejects(legacy.signIn({ email: 'owner@example.com', password: 'wrong' }), { code: 'AUTH_INVALID_CREDENTIALS' });
  await assert.rejects(legacy.signIn({ email: 'owner@example.com', password }), { code: 'AUTH_LOGIN_LOCKED', status: 429 });

  assert.equal(legacy.requireModerator({ id: 1, role: 'moderator' }).id, '1');
  assert.throws(() => legacy.requireModerator({ id: 10, role: 'owner' }), { code: 'AUTH_FORBIDDEN', status: 403 });
  assert.throws(() => legacy.requireModerator(undefined), { code: 'AUTH_MISSING_SESSION', status: 401 });

  const response = { statusCode: 0, status(code) { this.statusCode = code; return this; }, json() {} };
  let nextCalls = 0;
  legacy.moderatorOnlyMiddleware({ user: { id: 10, role: 'owner' } }, response, () => { nextCalls += 1; });
  assert.equal(response.statusCode, 403);
  const moderatorRequest = { user: { id: 1, role: 'moderator' } };
  legacy.moderatorOnlyMiddleware(moderatorRequest, response, () => { nextCalls += 1; });
  legacy.requireUserMiddleware({ user: { id: 10, role: 'owner' } }, response, () => { nextCalls += 1; });
  assert.equal(nextCalls, 2);
  assert.equal(moderatorRequest.principal.id, '1');
});

test('legacy sends reset emails and retries profile-decision emails before dead-lettering them', async () => {
  const email = new MockChannelAdapter({ channel: CHANNELS.EMAIL });
  const legacy = createLegacyIntegration({ appBaseUrl: 'https://legacy.example', adapters: { email } });

  const reset = await legacy.sendPasswordReset('owner@example.com', 'tok123');
  assert.equal(reset.status, DELIVERY_STATUS.SENT);
  assert.match(email.deliveries[0].message.body, /https:\/\/legacy\.example\/reset\.html\?token=tok123/);

  const moderator = { id: 1, role: 'moderator' };
  const when = new Date('2026-08-01T00:00:00Z');
  await legacy.queueProfileDecision(moderator, 'owner@example.com', { profileId: 7, decision: 'approved', name: 'Ada', slug: 'ada' }, when);
  const dispatched = await legacy.dispatchDueEmails(when);
  assert.equal(dispatched.status, DELIVERY_STATUS.SENT);
  assert.equal(email.deliveries[1].message.subject, 'Your Legacy profile is published');
  assert.match(email.deliveries[1].message.body, /"Ada".*\n\nhttps:\/\/legacy\.example\/profile\.html\?slug=ada/s);

  await assert.rejects(
    legacy.queueProfileDecision({ id: 10, role: 'owner' }, 'owner@example.com', { profileId: 7, decision: 'approved', name: 'Ada', slug: 'ada' }, when),
    { code: 'AUTH_FORBIDDEN' }
  );

  const failing = createLegacyIntegration({ appBaseUrl: 'https://legacy.example', adapters: { email: new MockChannelAdapter({ channel: CHANNELS.EMAIL, fail: true }) } });
  await failing.queueProfileDecision(moderator, 'owner@example.com', { profileId: 8, decision: 'changes_requested', name: 'Bo', slug: 'bo' }, when);
  let attempt = when;
  for (let index = 0; index < 5; index += 1) {
    await failing.dispatchDueEmails(attempt);
    attempt = new Date(attempt.getTime() + 60 * 60_000);
  }
  assert.deepEqual((await failing.deadLetterStore.list()).map((entry) => entry.notification.id), ['profile-decision-8-changes_requested']);
});

test('legacy requires appBaseUrl', () => {
  assert.throws(() => createLegacyIntegration({}), { code: 'LEGACY_INVALID_CONFIG' });
});
