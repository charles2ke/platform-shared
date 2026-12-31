import { createAuthenticationClaims, createAuthGuard, createJwksHandler, createOneTimeTokenService, createPasskeyService, createRoleRegistry, createSessionService, createSharedLoginThrottle, createTotpService, hashPassword, InMemoryAccountStore, issueTokenPair, ONE_TIME_TOKEN_PURPOSE, rotateSharedTokenPair, SharedTokenRevocationStore, verifyPassword, verifyToken } from '../src/auth/index.js';
import { createNotificationWorker } from '../src/adapters/index.js';
import { createInbox, createNotificationDigest, createNotificationIdempotency, createNotificationPreferences, InboxChannelAdapter, NotificationService, RecordNotificationScheduler } from '../src/notifications/index.js';
import { createError, InMemoryRecordStore } from '../src/shared/index.js';

const MFA_CHALLENGE = 'mfa-challenge';
const ROLES = createRoleRegistry({ member: ['profile:read'] });

/**
 * One record store backs every stateful feature, so replacing
 * `InMemoryRecordStore` with `MongoRecordStore` makes all of them work across
 * instances: verified sign-up, password + TOTP or passkey sign-in, step-up,
 * device sessions, password reset, and digest/inbox notifications.
 *
 * Custom `accountStore` implementations must implement the atomic
 * `updateEmailVerified(id, expectedEmail, emailVerified)` method. It must set
 * `emailVerified` only when both `id` and `email` still match the supplied
 * snapshot and return whether the update won. Do not use `upsert` as a fallback:
 * replacing an account could overwrite a concurrent password or profile update.
 * Password resets also require `updatePasswordHashForEmail(id, expectedEmail,
 * expectedHash, passwordHash)`, atomically changing only the hash when both
 * the original email and hash still match. It must return false only for a
 * confirmed mismatch and throw if the write outcome is uncertain.
 *
 * @param {{jwtKeyring: import('../src/auth/jwt.js').JwtKeyring, encryptionKey: string, adapters: Record<string, any>, store?: import('../src/shared/record-store.js').RecordStore, accountStore?: import('../src/auth/stores.js').AccountStore, audit?: import('../src/shared/audit.js').AuditSinkLike, passwordOptions?: import('../src/auth/password.js').PasswordHashOptions, clockToleranceSeconds?: number, appUrl?: string, now?: () => number}} options
 *
 * Await `app.start()` before serving traffic. It refreshes shared revocations,
 * then starts revocation and notification polling. Call `app.stop()` during shutdown.
 * A browser must keep each passkey challenge in its session and pass it back as
 * `expectedChallenge` alongside the credential.
 */
export function createSecureAccounts({ jwtKeyring, encryptionKey, adapters, store = new InMemoryRecordStore(), accountStore = new InMemoryAccountStore(), audit, passwordOptions, clockToleranceSeconds = 0, appUrl = 'https://app.example.com', now = () => Date.now() }) {
  const tokenOptions = { keyring: jwtKeyring, issuer: 'platform-shared', audience: 'secure-accounts', clockToleranceSeconds };
  const revocationStore = new SharedTokenRevocationStore({ store, clockToleranceSeconds });
  const guard = createAuthGuard({ ...tokenOptions, revocationStore, roleRegistry: ROLES, audit });
  const oneTimeTokens = createOneTimeTokenService({ store, audit, ttlSeconds: { [MFA_CHALLENGE]: 300 }, now });
  const throttle = createSharedLoginThrottle({ store, now });
  const totp = createTotpService({ store, encryptionKey, issuer: 'Secure Accounts', audit, now });
  const passkeys = createPasskeyService({ store, rpId: new URL(appUrl).hostname, rpName: 'Secure Accounts', origins: [appUrl], audit, now });
  const sessions = createSessionService({ store, revocationStore, audit, clockToleranceSeconds });

  const inbox = createInbox({ store, now });
  const preferences = createNotificationPreferences({ store });
  const notifications = new NotificationService({
    adapters: { ...adapters, inbox: new InboxChannelAdapter({ inbox }) },
    scheduler: new RecordNotificationScheduler({ store }),
    idempotency: createNotificationIdempotency({ store, now }),
    preferences,
    essentialCategories: ['security'],
    skipPermanentFailures: true,
    audit
  });
  const digest = createNotificationDigest({ store, service: notifications, now });

  const sendSecurityEmail = async (account, subject, body) => {
    const delivery = await notifications.send({
      channel: 'email', category: 'security', bypassQuietHours: true, to: { userId: account.id, email: account.email }, subject, body
    });
    if (delivery.status === 'failed' || delivery.status === 'partial') {
      const failure = delivery.deliveries?.find((item) => item.status === 'failed')?.error;
      throw createError(failure?.code ?? 'NOTIFICATION_DELIVERY_FAILED', 'The security email could not be delivered', {
        status: 502,
        details: failure?.details
      });
    }
    return delivery;
  };

  const readRefreshToken = (token) => verifyToken(token, { ...tokenOptions, expectedUse: 'refresh' });
  const readAccessToken = (token) => verifyToken(token, { ...tokenOptions, expectedUse: 'access' });
  const requireVerifiedAccount = (account) => {
    if (!account) {
      throw createError('AUTH_ACCOUNT_NOT_FOUND', 'The account no longer exists', { status: 404 });
    }
    if (account.emailVerified !== true) {
      throw createError('AUTH_EMAIL_NOT_VERIFIED', 'Confirm your email address first', { status: 403 });
    }
  };
  const sameAccount = (account, current) => current
    && current.passwordHash === account.passwordHash
    && current.email === account.email
    && current.emailVerified === true
    && JSON.stringify(current.roles) === JSON.stringify(account.roles);
  const startSession = async (account, { methods, mfa, device }) => {
    requireVerifiedAccount(account);
    const tokens = issueTokenPair({ subject: account.id, roles: account.roles, claims: createAuthenticationClaims({ methods, mfa }), ...tokenOptions });
    await sessions.track(readRefreshToken(tokens.refreshToken), { accessPayload: readAccessToken(tokens.accessToken), device });
    const currentAccount = await accountStore.findById(account.id);
    if (!sameAccount(account, currentAccount)) {
      await sessions.revoke({ subject: account.id, sessionId: tokens.sessionId });
      throw createError('AUTH_ACCOUNT_CHANGED', 'The account changed while sign-in was completing', { status: 409 });
    }
    return tokens;
  };

  const worker = createNotificationWorker(notifications, { digest });
  let started = false;
  let starting;
  let lifecycleGeneration = 0;

  const start = () => {
    if (started) return Promise.resolve();
    if (starting?.generation === lifecycleGeneration) return starting.promise;
    const previous = starting?.promise;
    const attempt = { generation: lifecycleGeneration, promise: undefined };
    starting = attempt;
    attempt.promise = (async () => {
      try {
        await previous?.catch(() => undefined);
        if (attempt.generation !== lifecycleGeneration) return;
        await revocationStore.refresh();
        if (attempt.generation !== lifecycleGeneration) return;
        revocationStore.start();
        worker.start();
        started = true;
      } catch (error) {
        revocationStore.stop();
        worker.stop();
        throw error;
      } finally {
        if (starting === attempt) starting = undefined;
      }
    })();
    return attempt.promise;
  };

  const stop = () => {
    lifecycleGeneration += 1;
    started = false;
    revocationStore.stop();
    worker.stop();
  };

  return {
    passkeys, totp, sessions, inbox, preferences, notifications, digest, revocationStore,
    jwks: createJwksHandler(jwtKeyring),
    worker,
    start,
    stop,
    requireMember: (request) => guard(request, { roles: ['member'] }),
    // Sensitive actions need two factors, used in the last five minutes.
    requireRecentMfa: (request) => guard(request, { roles: ['member'], amr: ['mfa'], maxAuthAgeSeconds: 300 }),

    register: async ({ id, email, password }) => {
      const account = await accountStore.insert({ id, email, emailVerified: false, roles: ['member'], passwordHash: await hashPassword(password, passwordOptions) });
      const { token } = await oneTimeTokens.issue({ purpose: ONE_TIME_TOKEN_PURPOSE.EMAIL_VERIFICATION, subject: id, data: { email: account.email } });
      await sendSecurityEmail(account, 'Confirm your email', `${appUrl}/verify#${token}`);
    },
    verifyEmail: async (token) => {
      const { subject, data } = await oneTimeTokens.consume({ purpose: ONE_TIME_TOKEN_PURPOSE.EMAIL_VERIFICATION, token });
      // The link proves only the address it was sent to.
      const account = await accountStore.findById(subject);
      if (account?.email !== data.email) {
        throw createError('AUTH_EMAIL_CHANGED', 'The email address has changed since this link was sent', { status: 400 });
      }
      if (!(await accountStore.updateEmailVerified(subject, data.email, true))) {
        throw createError('AUTH_EMAIL_CHANGED', 'The email address has changed since this link was sent', { status: 400 });
      }
    },

    // Returns tokens, or a short-lived challenge when a second factor is set up.
    signIn: async ({ email, password, device }) => {
      const key = `account:${String(email).toLowerCase()}`;
      const attempt = await throttle.attempt(key);
      const account = await accountStore.findByEmail(email);
      if (!(await verifyPassword(password, account?.passwordHash, passwordOptions))) {
        throw createError('AUTH_INVALID_CREDENTIALS', 'Email or password is incorrect', { status: 401 });
      }
      await throttle.recordSuccess(key, attempt);
      requireVerifiedAccount(account);
      if ((await totp.status({ subject: account.id })).enrolled) {
        return { mfaChallenge: (await oneTimeTokens.issue({ purpose: MFA_CHALLENGE, subject: account.id, data: { passwordHash: account.passwordHash } })).token };
      }
      return startSession(account, { methods: ['pwd'], device });
    },
    // A wrong code keeps the challenge; the TOTP service limits the guesses.
    completeSignIn: async ({ mfaChallenge, code, recoveryCode, device }) => {
      const { subject, data } = await oneTimeTokens.inspect({ purpose: MFA_CHALLENGE, token: mfaChallenge });
      const account = await accountStore.findById(subject);
      if (!account || account.passwordHash !== data?.passwordHash) {
        throw createError('AUTH_ACCOUNT_CHANGED', 'The account changed while sign-in was pending', { status: 409 });
      }
      requireVerifiedAccount(account);
      const { method } = recoveryCode === undefined
        ? await totp.verify({ subject, code })
        : await totp.verifyRecoveryCode({ subject, code: recoveryCode });
      await oneTimeTokens.consume({ purpose: MFA_CHALLENGE, token: mfaChallenge });
      return startSession(account, { methods: ['pwd', method], device });
    },
    signInWithPasskey: async ({ credential, expectedChallenge, device }) => {
      if (typeof expectedChallenge !== 'string' || expectedChallenge.length === 0) {
        throw createError('AUTH_INVALID_PASSKEY', 'Passkey browser challenge is required', { status: 400 });
      }
      const { subject, methods, mfa } = await passkeys.finishAuthentication({ credential, expectedChallenge });
      return startSession(await accountStore.findById(subject), { methods, mfa, device });
    },
    // Keeping the session id leaves one entry per device in the session list.
    refresh: async (refreshToken) => {
      const { sid: sessionId } = readRefreshToken(refreshToken);
      if (typeof sessionId !== 'string' || sessionId.length === 0) {
        throw createError('AUTH_INVALID_TOKEN', 'Refresh token must have a session id', { status: 401 });
      }
      const tokens = await rotateSharedTokenPair(refreshToken, { ...tokenOptions, revocationStore, sessionId });
      try {
        if (!(await sessions.touch(readRefreshToken(tokens.refreshToken), { accessPayload: readAccessToken(tokens.accessToken) }))) {
          throw createError('AUTH_SESSION_NOT_FOUND', 'Session was not found', { status: 401 });
        }
      } catch (error) {
        revocationStore.revokeSession(sessionId);
        await revocationStore.flush();
        throw error;
      }
      return tokens;
    },

    // WARNING: this example response is not enumeration-safe over HTTP because
    // account lookup, email-provider latency/errors, and queued delivery may differ.
    // Use a durable uniform async queue for reset requests before relying on timing.
    requestPasswordReset: async (email) => {
      const account = await accountStore.findByEmail(email);
      if (account) {
        const { token } = await oneTimeTokens.issue({ purpose: ONE_TIME_TOKEN_PURPOSE.PASSWORD_RESET, subject: account.id, data: { email: account.email, passwordHash: account.passwordHash } });
        try {
          await sendSecurityEmail(account, 'Reset your password', `${appUrl}/reset#${token}`);
        } catch (error) {
          await oneTimeTokens.revoke({ purpose: ONE_TIME_TOKEN_PURPOSE.PASSWORD_RESET, subject: account.id, token });
          throw error;
        }
      }
    },
    resetPassword: async ({ token, password }) => {
      return oneTimeTokens.redeem({ purpose: ONE_TIME_TOKEN_PURPOSE.PASSWORD_RESET, token }, async ({ subject, data }) => {
        const account = await accountStore.findById(subject);
        if (!account) {
          throw createError('AUTH_ACCOUNT_NOT_FOUND', 'The account no longer exists', { status: 404 });
        }
        if (typeof data?.email !== 'string' || typeof data?.passwordHash !== 'string'
          || account.email !== data.email || account.passwordHash !== data.passwordHash) {
          throw createError('AUTH_PASSWORD_RESET_STALE', 'The account changed after this reset link was issued', { status: 409 });
        }
        const passwordHash = await hashPassword(password, passwordOptions);
        let updated;
        try {
          updated = await accountStore.updatePasswordHashForEmail(subject, data.email, data.passwordHash, passwordHash);
        } catch (error) {
          await sessions.revokeAll({ subject });
          throw error;
        }
        if (!updated) {
          throw createError('AUTH_PASSWORD_RESET_CONFLICT', 'The account changed while the reset was being processed', { status: 409 });
        }
        await oneTimeTokens.revoke({ purpose: ONE_TIME_TOKEN_PURPOSE.PASSWORD_RESET, subject });
        await oneTimeTokens.revoke({ purpose: MFA_CHALLENGE, subject });
        await sessions.revokeAll({ subject });
      }, {
        restoreOnError: (error) => error?.code === 'AUTH_PASSWORD_RESET_CONFLICT'
      });
    },

    // Likes are collected into one inbox item per hour.
    notifyLike: (userId, liker) => digest.add({ channel: 'inbox', category: 'likes', to: { userId }, body: '{{liker}} liked your post', variables: { liker } })
  };
}
