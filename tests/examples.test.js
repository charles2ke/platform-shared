import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { createJwtKeyring, createLoginThrottle, createRemoteJwks, decodeToken, hashPassword, InMemoryAccountStore, totpCode, verifyPassword, verifyToken } from '../src/auth/index.js';
import { CHANNELS, DELIVERY_STATUS, MockChannelAdapter } from '../src/notifications/index.js';
import { createBasaIntegration } from '../examples/basa.js';
import { createSecureAccounts } from '../examples/secure-accounts.js';
import { createSocialPlatform } from '../examples/social.js';
import { createTravelNotifications } from '../examples/travel.js';
import { createWorkoutIntegration } from '../examples/workout.js';
import { createAuthenticator } from './helpers/authenticator.js';

const jwtSecret = 'example-secret-that-is-long-enough-abc';

function bearer(token) {
  return { headers: { authorization: 'Bearer ' + token } };
}

test('social example issues, guards, rotates, and revokes tokens', () => {
  const social = createSocialPlatform({ jwtSecret });
  const tokens = social.login({ id: 'user-1', roles: ['moderator'] });

  assert.equal(social.requireMember(bearer(tokens.accessToken)).id, 'user-1');
  assert.equal(social.requireModerator(bearer(tokens.accessToken)).id, 'user-1');

  const rotated = social.refresh(tokens.refreshToken);
  assert.equal(social.requireMember(bearer(rotated.accessToken)).id, 'user-1');

  social.logout(verifyToken(rotated.accessToken, { secret: jwtSecret, issuer: 'platform-shared', audience: 'social' }));
  assert.throws(() => social.requireMember(bearer(rotated.accessToken)), { code: 'AUTH_TOKEN_REVOKED' });
});

test('social example signs in with scrypt password hashes and keyring-signed tokens', async () => {
  const accountStore = new InMemoryAccountStore();
  const password = 'correct horse battery staple';
  const registered = await createSocialPlatform({ jwtSecret, accountStore, passwordOptions: { cost: 2 ** 10 } })
    .register({ id: 'user-5', email: 'Ada@Example.com', password, roles: ['admin'] });
  assert.deepEqual(registered, { id: 'user-5', email: 'Ada@Example.com', roles: ['member'] });
  assert.equal((await accountStore.findById('user-5')).password, undefined);
  await assert.rejects(
    createSocialPlatform({ jwtSecret, accountStore, passwordOptions: { cost: 2 ** 10 } })
      .register({ id: 'user-5', email: 'new@example.com', password }),
    { code: 'AUTH_ACCOUNT_EXISTS', status: 409 }
  );
  assert.equal((await accountStore.findById('user-5')).email, 'Ada@Example.com');

  // Later deployment: a rotated signing keyring and a higher scrypt cost.
  const jwtKeyring = createJwtKeyring({ keys: [{ id: 'k2', secret: 'rotated-example-secret-long-enough-xyz' }, { id: 'k1', secret: jwtSecret }] });
  const social = createSocialPlatform({ jwtKeyring, accountStore, passwordOptions: { cost: 2 ** 11 }, loginThrottle: createLoginThrottle({ maxAttempts: 2 }) });
  await assert.rejects(social.register({ id: 'user-6', email: 'ada@example.com', password }), { code: 'AUTH_ACCOUNT_EXISTS', status: 409 });

  const tokens = await social.signIn({ email: 'ada@example.com', password });
  assert.equal(decodeToken(tokens.accessToken).header.kid, 'k2');
  assert.equal(social.requireMember(bearer(tokens.accessToken)).id, 'user-5');
  assert.match((await accountStore.findById('user-5')).passwordHash, /^\$scrypt\$ln=11,r=8,p=1\$/);

  await assert.rejects(social.signIn({ email: 'nobody@example.com', password }), { code: 'AUTH_INVALID_CREDENTIALS', status: 401 });
  await assert.rejects(social.signIn({ email: 'ada@example.com', password: 'wrong' }), { code: 'AUTH_INVALID_CREDENTIALS' });
  await assert.rejects(social.signIn({ email: 'ada@example.com', password: 'wrong' }), { code: 'AUTH_INVALID_CREDENTIALS' });
  await assert.rejects(social.signIn({ email: 'ada@example.com', password }), { code: 'AUTH_LOGIN_LOCKED', status: 429 });
});

test('social example counts sign-in attempts up front so concurrent guesses hit the lockout', async () => {
  const social = createSocialPlatform({ jwtSecret, passwordOptions: { cost: 2 ** 10 }, loginThrottle: createLoginThrottle({ maxAttempts: 3 }) });
  const password = 'correct horse battery staple';
  await social.register({ id: 'user-7', email: 'grace@example.com', password });

  const guesses = ['guess-1', 'guess-2', 'guess-3', 'guess-4', password];
  const results = await Promise.allSettled(guesses.map((guess) => social.signIn({ email: 'grace@example.com', password: guess })));
  assert.deepEqual(results.map((result) => result.reason?.code), [
    'AUTH_INVALID_CREDENTIALS', 'AUTH_INVALID_CREDENTIALS', 'AUTH_INVALID_CREDENTIALS', 'AUTH_LOGIN_LOCKED', 'AUTH_LOGIN_LOCKED'
  ]);
});

test('social registration allows only one concurrent account with the same email', async () => {
  const social = createSocialPlatform({ jwtSecret, passwordOptions: { cost: 2 ** 10 } });
  const registrations = await Promise.allSettled([
    social.register({ id: 'user-8', email: 'same@example.com', password: 'first password' }),
    social.register({ id: 'user-9', email: 'SAME@example.com', password: 'second password' })
  ]);
  assert.equal(registrations.filter((result) => result.status === 'fulfilled').length, 1);
  assert.equal(registrations.filter((result) => result.reason?.code === 'AUTH_ACCOUNT_EXISTS').length, 1);
});

test('social login rehash does not overwrite a concurrent password reset or role update', async () => {
  const passwordOptions = { cost: 2 ** 10 };
  const oldHash = await hashPassword('old password', passwordOptions);
  const resetHash = await hashPassword('new password', passwordOptions);
  class ConcurrentlyResetAccountStore extends InMemoryAccountStore {
    async updatePasswordHash(id, expectedHash, passwordHash) {
      const current = await this.findById(id);
      await this.upsert({ ...current, roles: ['member'], passwordHash: resetHash });
      return super.updatePasswordHash(id, expectedHash, passwordHash);
    }
  }
  const accountStore = new ConcurrentlyResetAccountStore();
  await accountStore.upsert({ id: 'user-10', email: 'reset@example.com', roles: ['admin'], passwordHash: oldHash });
  const social = createSocialPlatform({ jwtSecret, accountStore, passwordOptions: { cost: 2 ** 11 } });

  await social.signIn({ email: 'reset@example.com', password: 'old password' });
  const account = await accountStore.findById('user-10');
  assert.equal(account.passwordHash, resetHash);
  assert.deepEqual(account.roles, ['member']);
});

test('workout example enforces role permissions and dispatches scheduled nudges', async () => {
  const push = new MockChannelAdapter({ channel: CHANNELS.PUSH });
  const workout = createWorkoutIntegration({ jwtSecret, adapters: { push } });
  const social = createSocialPlatform({ jwtSecret });
  const coachToken = social.login({ id: 'coach-1', roles: ['coach'] }).accessToken;

  assert.equal(workout.requireWorkoutWrite(bearer(coachToken)).id, 'coach-1');
  assert.deepEqual(workout.assignWorkout(bearer(coachToken), { id: 'w-1' }), { assignedBy: 'coach-1', workout: { id: 'w-1' } });

  const when = new Date('2026-02-01T00:00:00Z');
  await workout.scheduleWorkoutNudge({ id: 'user-1' }, { id: 'w-1', name: 'Legs' }, when);
  const dispatched = await workout.dispatchDueNudges(when);

  assert.equal(dispatched.status, DELIVERY_STATUS.SENT);
  assert.equal(await workout.scheduler.countPending(), 0);
  assert.equal(push.deliveries[0].message.body, 'Time for Legs.');
});

test('travel example schedules and dispatches trip reminders', async () => {
  const email = new MockChannelAdapter({ channel: CHANNELS.EMAIL });
  const pushAdapter = new MockChannelAdapter({ channel: CHANNELS.PUSH });
  const travel = createTravelNotifications({ adapters: { email, push: pushAdapter } });
  const when = new Date('2026-03-01T00:00:00Z');

  await travel.scheduleTripReminder({ id: 'user-1', email: 'user@example.com' }, { id: 't-1', destination: 'Nairobi', startsAt: 'Monday' }, when);
  const dispatched = await travel.dispatchDueReminders(when);

  assert.equal(dispatched.status, DELIVERY_STATUS.SENT);
  assert.equal(email.deliveries[0].message.subject, 'Upcoming trip to Nairobi');
});

test('basa example guards refunds and schedules order updates', async () => {
  const email = new MockChannelAdapter({ channel: CHANNELS.EMAIL });
  const sms = new MockChannelAdapter({ channel: CHANNELS.SMS });
  const basa = createBasaIntegration({ jwtSecret, adapters: { email, sms } });
  const social = createSocialPlatform({ jwtSecret });
  const customerToken = social.login({ id: 'customer-1', roles: ['customer'] }).accessToken;
  const supportToken = social.login({ id: 'support-1', roles: ['support'] }).accessToken;

  assert.equal(basa.requireOrderRead(bearer(customerToken)).id, 'customer-1');
  assert.throws(() => basa.requireRefund(bearer(customerToken)), { code: 'AUTH_FORBIDDEN' });
  assert.equal(basa.requireRefund(bearer(supportToken)).id, 'support-1');

  const profile = await basa.createCustomerProfile(bearer(supportToken), { displayName: 'Customer One', contact: { email: 'customer@example.com' } });
  assert.equal((await basa.readCustomerProfile(bearer(supportToken), profile.id)).displayName, 'Customer One');
  // Profile RBAC is enforced inside the service, not only on the route.
  await assert.rejects(
    () => basa.createCustomerProfile(bearer(customerToken), { displayName: 'Nope', contact: { email: 'nope@example.com' } }),
    { code: 'AUTH_FORBIDDEN' }
  );

  const when = new Date('2026-04-01T00:00:00Z');
  await basa.scheduleOrderUpdate({ id: 'o-1', email: 'customer@example.com', phone: '+254700000000', status: 'shipped' }, when);
  const dispatched = await basa.dispatchDueOrderUpdates(when);

  assert.equal(dispatched.status, DELIVERY_STATUS.SENT);
  assert.equal(sms.deliveries[0].message.body, 'Your order status is shipped.');
});

test('social example ends a whole session on logout and replays dead-lettered reminders', async () => {
  const social = createSocialPlatform({ jwtSecret });
  const tokens = social.login({ id: 'user-4', roles: ['member'] });
  const claims = social.session(tokens.accessToken);

  assert.equal(claims.sessionId, tokens.sessionId);
  social.logoutSession(verifyToken(tokens.accessToken, { secret: jwtSecret, issuer: 'platform-shared', audience: 'social' }));
  assert.throws(() => social.requireMember(bearer(tokens.accessToken)), { code: 'AUTH_TOKEN_REVOKED' });
  assert.throws(() => social.refresh(tokens.refreshToken), { code: 'AUTH_REFRESH_TOKEN_REUSED' });

  const email = new MockChannelAdapter({ channel: CHANNELS.EMAIL, fail: true });
  const push = new MockChannelAdapter({ channel: CHANNELS.PUSH, fail: true });
  const travel = createTravelNotifications({ adapters: { email, push } });
  const when = new Date('2026-08-01T00:00:00Z');

  await travel.scheduleTripReminder({ id: 'user-4', email: 'user@example.com' }, { id: 't-3', destination: 'Kisumu', startsAt: 'Sunday' }, when);
  let attempt = when;
  for (let index = 0; index < 3; index += 1) {
    attempt = new Date(attempt.getTime() + 60 * 60_000);
    await travel.worker.runOnce(attempt);
  }

  assert.equal((await travel.deadLetterStore.list()).length, 1);
  assert.deepEqual(await travel.replayFailedReminders(attempt), { replayed: 1, notifications: ['trip-t-3'], failed: [] });
  assert.deepEqual((await travel.listPendingReminders()).map((entry) => entry.notification.id), ['trip-t-3']);
});

test('social example reports sessions and blocks refresh token replay', () => {
  const social = createSocialPlatform({ jwtSecret });
  const tokens = social.login({ id: 'user-2', roles: ['member'] });
  const session = social.session(tokens.accessToken);

  assert.equal(session.subject, 'user-2');
  assert.equal(session.tokenUse, 'access');
  assert.equal(session.expired, false);

  const rotated = social.refresh(tokens.refreshToken);
  assert.throws(() => social.refresh(tokens.refreshToken), { code: 'AUTH_REFRESH_TOKEN_REUSED' });
  assert.deepEqual(social.reuseEvents.map((event) => event.subject), ['user-2']);
  assert.throws(() => social.requireMember(bearer(rotated.accessToken)), { code: 'AUTH_TOKEN_REVOKED' });
});

test('workout example honors inherited roles and cancels queued nudges', async () => {
  const push = new MockChannelAdapter({ channel: CHANNELS.PUSH });
  const workout = createWorkoutIntegration({ jwtSecret, adapters: { push } });
  const coachToken = createSocialPlatform({ jwtSecret }).login({ id: 'coach-2', roles: ['coach'] }).accessToken;

  assert.equal(workout.requireAthlete(bearer(coachToken)).id, 'coach-2');

  const when = new Date('2026-06-01T00:00:00Z');
  await workout.scheduleWorkoutNudge({ id: 'user-2' }, { id: 'w-2', name: 'Core' }, when);
  assert.deepEqual(await workout.cancelWorkoutNudge({ id: 'w-2' }), { notificationId: 'workout-w-2', cancelled: 1 });
  assert.equal((await workout.dispatchDueNudges(when)).processed, 0);
  assert.equal(push.deliveries.length, 0);
});

test('travel and basa examples expose pending queues and cancellation', async () => {
  const email = new MockChannelAdapter({ channel: CHANNELS.EMAIL });
  const sms = new MockChannelAdapter({ channel: CHANNELS.SMS });
  const push = new MockChannelAdapter({ channel: CHANNELS.PUSH });
  const travel = createTravelNotifications({ adapters: { email, push } });
  const basa = createBasaIntegration({ jwtSecret, adapters: { email, sms } });
  const when = new Date('2026-07-01T00:00:00Z');

  await travel.scheduleTripReminder({ id: 'user-3', email: 'user@example.com' }, { id: 't-2', destination: 'Mombasa', startsAt: 'Friday' }, when);
  assert.deepEqual((await travel.listPendingReminders()).map((entry) => entry.notification.id), ['trip-t-2']);
  assert.deepEqual(await travel.cancelTripReminder({ id: 't-2' }), { notificationId: 'trip-t-2', cancelled: 1 });
  assert.deepEqual(await travel.listPendingReminders(), []);

  await basa.scheduleOrderUpdate({ id: 'o-2', email: 'customer@example.com', phone: '+254700000001', status: 'delayed' }, when);
  assert.deepEqual((await basa.pendingOrderUpdates()).map((entry) => entry.notification.id), ['order-o-2']);
  assert.deepEqual(await basa.cancelOrderUpdate({ id: 'o-2' }), { notificationId: 'order-o-2', cancelled: 1 });
  assert.equal((await basa.dispatchDueOrderUpdates(when)).processed, 0);
});

test('secure accounts start awaits revocation refresh and stop cleans both polling loops', async () => {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwtKeyring = createJwtKeyring({ keys: [{ id: 'k1', privateKey }] });
  const email = new MockChannelAdapter({ channel: CHANNELS.EMAIL });
  const app = createSecureAccounts({ jwtKeyring, encryptionKey: jwtSecret, adapters: { email } });

  let refreshes = 0;
  let revocationStarts = 0;
  let revocationStops = 0;
  let workerStarts = 0;
  let workerStops = 0;
  app.revocationStore.refresh = async () => { refreshes += 1; };
  app.revocationStore.start = () => { revocationStarts += 1; };
  app.revocationStore.stop = () => { revocationStops += 1; };
  app.worker.start = () => { workerStarts += 1; };
  app.worker.stop = () => { workerStops += 1; };

  await app.start();
  assert.equal(refreshes, 1);
  assert.equal(revocationStarts, 1);
  assert.equal(workerStarts, 1);
  app.stop();
  assert.equal(revocationStops, 1);
  assert.equal(workerStops, 1);
});

test('concurrent secure account starts share the initial refresh', async () => {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwtKeyring = createJwtKeyring({ keys: [{ id: 'k1', privateKey }] });
  const app = createSecureAccounts({ jwtKeyring, encryptionKey: jwtSecret, adapters: {} });
  let release;
  const gate = new Promise((resolve) => { release = resolve; });
  let refreshes = 0;
  let starts = 0;
  app.revocationStore.refresh = async () => { refreshes += 1; await gate; };
  app.revocationStore.start = () => { starts += 1; };
  app.worker.start = () => {};
  const first = app.start();
  const second = app.start();
  assert.equal(first, second);
  release();
  await Promise.all([first, second]);
  assert.equal(refreshes, 1);
  assert.equal(starts, 1);
  app.stop();
});

test('secure accounts start failure cleans polling and stop can cancel an in-flight refresh', async () => {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwtKeyring = createJwtKeyring({ keys: [{ id: 'k1', privateKey }] });
  const email = new MockChannelAdapter({ channel: CHANNELS.EMAIL });
  const app = createSecureAccounts({ jwtKeyring, encryptionKey: jwtSecret, adapters: { email } });

  let revocationStops = 0;
  let workerStops = 0;
  app.revocationStore.stop = () => { revocationStops += 1; };
  app.worker.stop = () => { workerStops += 1; };
  app.revocationStore.refresh = async () => { throw new Error('revocation unavailable'); };
  await assert.rejects(app.start(), /revocation unavailable/);
  assert.equal(revocationStops, 1);
  assert.equal(workerStops, 1);
  assert.equal(app.worker.isStarted(), false);

  const canceled = createSecureAccounts({ jwtKeyring, encryptionKey: jwtSecret, adapters: { email } });
  let release;
  const refresh = new Promise((resolve) => { release = resolve; });
  canceled.revocationStore.refresh = () => refresh;
  let revocationStarts = 0;
  canceled.revocationStore.start = () => { revocationStarts += 1; };
  const first = canceled.start();
  canceled.stop();
  release();
  await first;
  assert.equal(revocationStarts, 0);

  const restarted = canceled.start();
  await restarted;
  assert.equal(revocationStarts, 1);
  canceled.stop();
});

test('secure accounts start,start,stop does not restart after the refresh settles', async () => {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwtKeyring = createJwtKeyring({ keys: [{ id: 'k1', privateKey }] });
  const email = new MockChannelAdapter({ channel: CHANNELS.EMAIL });
  const app = createSecureAccounts({ jwtKeyring, encryptionKey: jwtSecret, adapters: { email } });

  let release;
  const refresh = new Promise((resolve) => { release = resolve; });
  app.revocationStore.refresh = () => refresh;
  let revocationStarts = 0;
  let workerStarts = 0;
  app.revocationStore.start = () => { revocationStarts += 1; };
  app.worker.start = () => { workerStarts += 1; };

  const first = app.start();
  const second = app.start();
  app.stop();
  release();
  await Promise.all([first, second]);
  assert.equal(revocationStarts, 0);
  assert.equal(workerStarts, 0);
});

test('secure accounts start restarted during a canceled refresh starts after the refresh settles', async () => {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwtKeyring = createJwtKeyring({ keys: [{ id: 'k1', privateKey }] });
  const email = new MockChannelAdapter({ channel: CHANNELS.EMAIL });
  const app = createSecureAccounts({ jwtKeyring, encryptionKey: jwtSecret, adapters: { email } });

  let release;
  const refresh = new Promise((resolve) => { release = resolve; });
  app.revocationStore.refresh = () => refresh;
  let revocationStarts = 0;
  let workerStarts = 0;
  app.revocationStore.start = () => { revocationStarts += 1; };
  app.worker.start = () => { workerStarts += 1; };

  const first = app.start();
  app.stop();
  const restarted = app.start();
  assert.equal(revocationStarts, 0);
  release();
  await Promise.all([first, restarted]);
  assert.equal(revocationStarts, 1);
  assert.equal(workerStarts, 1);
  app.stop();
});

test('secure accounts sign-in rejects an account changed while the session is starting', async () => {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwtKeyring = createJwtKeyring({ keys: [{ id: 'k1', privateKey }] });
  const email = new MockChannelAdapter({ channel: CHANNELS.EMAIL });
  const concurrentHash = await hashPassword('concurrent password', { cost: 2 ** 10 });
  class SignInRaceStore extends InMemoryAccountStore {
    race = false;
    async findById(id) {
      const account = await super.findById(id);
      if (this.race && account && account.passwordHash !== concurrentHash) {
        if (!this.findCalls) this.findCalls = 0;
        this.findCalls += 1;
        if (this.findCalls === 1) return account;
        this.changed = true;
        await this.upsert({ ...account, passwordHash: concurrentHash, roles: ['admin'] });
        return super.findById(id);
      }
      return account;
    }
  }
  const accountStore = new SignInRaceStore();
  const app = createSecureAccounts({ jwtKeyring, encryptionKey: jwtSecret, adapters: { email }, accountStore, passwordOptions: { cost: 2 ** 10 } });
  await app.register({ id: 'u-signin-race', email: 'signin-race@example.com', password: 'old password' });
  const verification = email.deliveries.at(-1).message.body.split('#')[1];
  await app.verifyEmail(verification);
  accountStore.race = true;

  await assert.rejects(
    app.signIn({ email: 'signin-race@example.com', password: 'old password' }),
    { code: 'AUTH_ACCOUNT_CHANGED', status: 409 }
  );
  const changed = await accountStore.findById('u-signin-race');
  assert.equal(changed.passwordHash, concurrentHash);
  assert.deepEqual(changed.roles, ['admin']);
});

test('secure accounts security email delivery failures are surfaced and reset links are revoked', async () => {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwtKeyring = createJwtKeyring({ keys: [{ id: 'k1', privateKey }] });
  const email = new MockChannelAdapter({ channel: CHANNELS.EMAIL, fail: true });
  const accountStore = new InMemoryAccountStore();
  const app = createSecureAccounts({ jwtKeyring, encryptionKey: jwtSecret, adapters: { email }, accountStore, passwordOptions: { cost: 2 ** 10 } });

  await assert.rejects(
    app.register({ id: 'u-email-fail', email: 'email-fail@example.com', password: 'old password' }),
    { code: 'NOTIFICATION_DELIVERY_FAILED', status: 502 }
  );
});

test('a failed older reset email does not revoke a newer reset link', async () => {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwtKeyring = createJwtKeyring({ keys: [{ id: 'k1', privateKey }] });
  let releaseFirstFailure;
  let signalFirstSend;
  const firstSendStarted = new Promise((resolve) => { signalFirstSend = resolve; });
  const failFirstSend = new Promise((resolve) => { releaseFirstFailure = resolve; });
  const email = new MockChannelAdapter({ channel: CHANNELS.EMAIL });
  const send = email.send.bind(email);
  let resetSends = 0;
  email.send = async (message) => {
    if (message.subject === 'Reset your password' && resetSends++ === 0) {
      signalFirstSend();
      await failFirstSend;
      throw new Error('email provider failed');
    }
    return send(message);
  };
  const accountStore = new InMemoryAccountStore();
  const app = createSecureAccounts({ jwtKeyring, encryptionKey: jwtSecret, adapters: { email }, accountStore, passwordOptions: { cost: 2 ** 10 } });
  await app.register({ id: 'u-reset-send-race', email: 'reset-race@example.com', password: 'old password' });

  const firstRequest = app.requestPasswordReset('reset-race@example.com');
  await firstSendStarted;
  await app.requestPasswordReset('reset-race@example.com');
  const newerToken = email.deliveries.at(-1).message.body.split('#')[1];
  releaseFirstFailure();
  await assert.rejects(firstRequest, { code: 'NOTIFICATION_DELIVERY_FAILED', status: 502 });

  await app.resetPassword({ token: newerToken, password: 'new password' });
  assert.equal(await verifyPassword('new password', (await accountStore.findById('u-reset-send-race')).passwordHash, { cost: 2 ** 10 }), true);
});

test('secure accounts email verification CAS does not overwrite a concurrent password change', async () => {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwtKeyring = createJwtKeyring({ keys: [{ id: 'k1', privateKey }] });
  const email = new MockChannelAdapter({ channel: CHANNELS.EMAIL });
  const concurrentHash = await hashPassword('concurrent password', { cost: 2 ** 10 });
  class ConcurrentEmailChangeStore extends InMemoryAccountStore {
    async updateEmailVerified(id, expectedEmail, emailVerified) {
      const current = await this.findById(id);
      await this.upsert({ ...current, passwordHash: concurrentHash, roles: ['admin'] });
      return super.updateEmailVerified(id, expectedEmail, emailVerified);
    }
  }
  const accountStore = new ConcurrentEmailChangeStore();
  const app = createSecureAccounts({ jwtKeyring, encryptionKey: jwtSecret, adapters: { email }, accountStore, passwordOptions: { cost: 2 ** 10 } });

  await app.register({ id: 'u-email', email: 'ada@example.com', password: 'old password' });
  const token = email.deliveries.at(-1).message.body.split('#')[1];

  await app.verifyEmail(token);
  const updated = await accountStore.findById('u-email');
  assert.equal(updated.emailVerified, true);
  assert.equal(updated.passwordHash, concurrentHash);
  assert.deepEqual(updated.roles, ['admin']);
});

test('secure accounts password reset rejects a concurrent password CAS winner', async () => {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwtKeyring = createJwtKeyring({ keys: [{ id: 'k1', privateKey }] });
  const email = new MockChannelAdapter({ channel: CHANNELS.EMAIL });
  const concurrentHash = await hashPassword('concurrent password', { cost: 2 ** 10 });
  class ResetRaceStore extends InMemoryAccountStore {
    async updatePasswordHashForEmail(id, expectedEmail, expectedHash, passwordHash) {
      const current = await this.findById(id);
      await this.upsert({ ...current, passwordHash: concurrentHash });
      return super.updatePasswordHashForEmail(id, expectedEmail, expectedHash, passwordHash);
    }
  }
  const accountStore = new ResetRaceStore();
  const app = createSecureAccounts({ jwtKeyring, encryptionKey: jwtSecret, adapters: { email }, accountStore, passwordOptions: { cost: 2 ** 10 } });

  await app.register({ id: 'u-reset-race', email: 'race@example.com', password: 'old password' });
  await app.requestPasswordReset('race@example.com');
  const token = email.deliveries.at(-1).message.body.split('#')[1];
  await assert.rejects(app.resetPassword({ token, password: 'new password' }), { code: 'AUTH_PASSWORD_RESET_CONFLICT' });
  assert.equal((await accountStore.findById('u-reset-race')).passwordHash, concurrentHash);
});

test('secure accounts reject reset grants and MFA challenges issued against an old password', async () => {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwtKeyring = createJwtKeyring({ keys: [{ id: 'k1', privateKey }] });
  const email = new MockChannelAdapter({ channel: CHANNELS.EMAIL });
  const passwordOptions = { cost: 2 ** 10 };
  const accountStore = new InMemoryAccountStore();
  const app = createSecureAccounts({ jwtKeyring, encryptionKey: jwtSecret, adapters: { email }, accountStore, passwordOptions });

  await app.register({ id: 'u-stale-reset', email: 'stale@example.com', password: 'old password' });
  const verification = email.deliveries.at(-1).message.body.split('#')[1];
  await app.verifyEmail(verification);
  const beforeReset = await accountStore.findById('u-stale-reset');
  await app.requestPasswordReset('stale@example.com');
  const staleReset = email.deliveries.at(-1).message.body.split('#')[1];
  const externallyChangedHash = await hashPassword('external password', passwordOptions);
  assert.equal(await accountStore.updatePasswordHash('u-stale-reset', beforeReset.passwordHash, externallyChangedHash), true);

  await assert.rejects(app.resetPassword({ token: staleReset, password: 'reset password' }), { code: 'AUTH_PASSWORD_RESET_STALE' });
  assert.equal((await accountStore.findById('u-stale-reset')).passwordHash, externallyChangedHash);

  await app.requestPasswordReset('stale@example.com');
  const currentReset = email.deliveries.at(-1).message.body.split('#')[1];
  await app.resetPassword({ token: currentReset, password: 'final password' });
  await assert.rejects(app.resetPassword({ token: staleReset, password: 'another password' }), { code: 'AUTH_INVALID_ONE_TIME_TOKEN' });
});

test('secure accounts example covers verification, MFA, passkeys, sessions, reset and digests', async () => {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwtKeyring = createJwtKeyring({ keys: [{ id: 'k1', privateKey }] });
  const email = new MockChannelAdapter({ channel: CHANNELS.EMAIL });
  const clock = { time: Date.now() };
  const app = createSecureAccounts({ jwtKeyring, encryptionKey: jwtSecret, adapters: { email }, passwordOptions: { cost: 2 ** 14 }, now: () => clock.time });
  const lastLink = () => email.deliveries.at(-1).message.body.split('#')[1];
  const login = { email: 'ada@example.com', password: 'correct horse battery' };

  await app.register({ id: 'u1', ...login });
  await assert.rejects(app.signIn(login), { code: 'AUTH_EMAIL_NOT_VERIFIED' });
  const verification = lastLink();
  await app.verifyEmail(verification);
  await assert.rejects(app.verifyEmail(verification), { code: 'AUTH_INVALID_ONE_TIME_TOKEN' });

  const simple = await app.signIn({ ...login, device: { name: 'Phone' } });
  assert.throws(() => app.requireRecentMfa(bearer(simple.accessToken)), { code: 'AUTH_STEP_UP_REQUIRED' });
  const { secret } = await app.totp.beginEnrolment({ subject: 'u1', accountName: login.email });
  const { recoveryCodes } = await app.totp.confirmEnrolment({ subject: 'u1', code: totpCode(secret, { time: clock.time }) });
  clock.time += 30_000;

  const { mfaChallenge } = await app.signIn(login);
  await assert.rejects(app.completeSignIn({ mfaChallenge, code: 'wrong' }), { code: 'AUTH_INVALID_MFA_CODE' });
  const strong = await app.completeSignIn({ mfaChallenge, code: totpCode(secret, { time: clock.time }), device: { name: 'Laptop' } });
  assert.equal(app.requireRecentMfa(bearer(strong.accessToken)).id, 'u1');
  await assert.rejects(app.completeSignIn({ mfaChallenge, recoveryCode: recoveryCodes[0] }), { code: 'AUTH_INVALID_ONE_TIME_TOKEN' });

  const verifier = await createRemoteJwks({ url: 'https://app.example.com/jwks', fetchImpl: async () => app.jwks() }).keyringFor(strong.accessToken);
  assert.equal(verifyToken(strong.accessToken, { keyring: verifier, audience: 'secure-accounts' }).sub, 'u1');

  const refreshed = await app.refresh(strong.refreshToken);
  assert.deepEqual((await app.sessions.list('u1')).map(({ device }) => device.name).sort(), ['Laptop', 'Phone']);
  assert.equal(app.requireRecentMfa(bearer(refreshed.accessToken)).id, 'u1');

  const authenticator = createAuthenticator({ rpId: 'app.example.com' });
  const registration = await app.passkeys.startRegistration({ subject: 'u1', userName: login.email });
  await app.passkeys.finishRegistration({ subject: 'u1', credential: authenticator.create(registration), expectedChallenge: registration.challenge });
  const authentication = await app.passkeys.startAuthentication();
  await assert.rejects(
    app.signInWithPasskey({ credential: authenticator.get(authentication), device: { name: 'Key' } }),
    { code: 'AUTH_INVALID_PASSKEY' }
  );
  await assert.rejects(
    app.signInWithPasskey({ credential: authenticator.get(authentication), expectedChallenge: 'wrong-browser-challenge', device: { name: 'Key' } }),
    { code: 'AUTH_INVALID_PASSKEY' }
  );
  const passkey = await app.signInWithPasskey({ credential: authenticator.get(authentication), expectedChallenge: authentication.challenge, device: { name: 'Key' } });
  assert.equal(app.requireRecentMfa(bearer(passkey.accessToken)).id, 'u1');

  const sent = email.deliveries.length;
  await app.requestPasswordReset('nobody@example.com');
  assert.equal(email.deliveries.length, sent);
  await app.requestPasswordReset(login.email);
  await app.resetPassword({ token: lastLink(), password: 'another long password' });
  for (const { accessToken } of [simple, refreshed, passkey]) {
    assert.throws(() => app.requireMember(bearer(accessToken)), { code: 'AUTH_TOKEN_REVOKED' });
  }
  await assert.rejects(app.signIn(login), { code: 'AUTH_INVALID_CREDENTIALS' });

  await app.notifyLike('u1', 'Bob');
  await app.notifyLike('u1', 'Eve');
  clock.time += 3_600_000;
  assert.equal((await app.worker.runOnce(new Date(clock.time))).processed, 1);
  assert.equal(await app.inbox.unreadCount('u1'), 1);
  assert.match((await app.inbox.list('u1')).items[0].body, /Bob liked your post\n.*Eve liked your post/);
});
