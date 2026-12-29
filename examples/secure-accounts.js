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
 * @param {{jwtKeyring: import('../src/auth/jwt.js').JwtKeyring, encryptionKey: string, adapters: Record<string, any>, store?: import('../src/shared/record-store.js').RecordStore, accountStore?: InMemoryAccountStore, audit?: import('../src/shared/audit.js').AuditSinkLike, passwordOptions?: import('../src/auth/password.js').PasswordHashOptions, appUrl?: string, now?: () => number}} options
 */
export function createSecureAccounts({ jwtKeyring, encryptionKey, adapters, store = new InMemoryRecordStore(), accountStore = new InMemoryAccountStore(), audit, passwordOptions, appUrl = 'https://app.example.com', now = () => Date.now() }) {
  const tokenOptions = { keyring: jwtKeyring, issuer: 'platform-shared', audience: 'secure-accounts' };
  const revocationStore = new SharedTokenRevocationStore({ store });
  const guard = createAuthGuard({ ...tokenOptions, revocationStore, roleRegistry: ROLES, audit });
  const oneTimeTokens = createOneTimeTokenService({ store, audit, ttlSeconds: { [MFA_CHALLENGE]: 300 }, now });
  const throttle = createSharedLoginThrottle({ store, now });
  const totp = createTotpService({ store, encryptionKey, issuer: 'Secure Accounts', audit, now });
  const passkeys = createPasskeyService({ store, rpId: new URL(appUrl).hostname, rpName: 'Secure Accounts', origins: [appUrl], audit, now });
  const sessions = createSessionService({ store, revocationStore, audit });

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

  const sendSecurityEmail = (account, subject, body) => notifications.send({
    channel: 'email', category: 'security', bypassQuietHours: true, to: { userId: account.id, email: account.email }, subject, body
  });

  const readRefreshToken = (token) => verifyToken(token, { ...tokenOptions, expectedUse: 'refresh' });
  const startSession = async (account, { methods, mfa, device }) => {
    const tokens = issueTokenPair({ subject: account.id, roles: account.roles, claims: createAuthenticationClaims({ methods, mfa }), ...tokenOptions });
    await sessions.track(readRefreshToken(tokens.refreshToken), { device });
    return tokens;
  };

  return {
    passkeys, totp, sessions, inbox, preferences, notifications, digest, revocationStore,
    jwks: createJwksHandler(jwtKeyring),
    worker: createNotificationWorker(notifications, { digest }),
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
      const account = await accountStore.findById(subject);
      // The link proves only the address it was sent to.
      if (account?.email !== data.email) {
        throw createError('AUTH_EMAIL_CHANGED', 'The email address has changed since this link was sent', { status: 400 });
      }
      await accountStore.upsert({ ...account, emailVerified: true });
    },

    // Returns tokens, or a short-lived challenge when a second factor is set up.
    signIn: async ({ email, password, device }) => {
      const key = `account:${String(email).toLowerCase()}`;
      await throttle.attempt(key);
      const account = await accountStore.findByEmail(email);
      if (!(await verifyPassword(password, account?.passwordHash, passwordOptions))) {
        throw createError('AUTH_INVALID_CREDENTIALS', 'Email or password is incorrect', { status: 401 });
      }
      await throttle.recordSuccess(key);
      if (!account.emailVerified) {
        throw createError('AUTH_EMAIL_NOT_VERIFIED', 'Confirm your email address first', { status: 403 });
      }
      if ((await totp.status({ subject: account.id })).enrolled) {
        return { mfaChallenge: (await oneTimeTokens.issue({ purpose: MFA_CHALLENGE, subject: account.id })).token };
      }
      return startSession(account, { methods: ['pwd'], device });
    },
    // A wrong code keeps the challenge; the TOTP service limits the guesses.
    completeSignIn: async ({ mfaChallenge, code, recoveryCode, device }) => {
      const { subject } = await oneTimeTokens.inspect({ purpose: MFA_CHALLENGE, token: mfaChallenge });
      const { method } = recoveryCode === undefined
        ? await totp.verify({ subject, code })
        : await totp.verifyRecoveryCode({ subject, code: recoveryCode });
      await oneTimeTokens.consume({ purpose: MFA_CHALLENGE, token: mfaChallenge });
      return startSession(await accountStore.findById(subject), { methods: ['pwd', method], device });
    },
    signInWithPasskey: async ({ credential, device }) => {
      const { subject, methods, mfa } = await passkeys.finishAuthentication({ credential });
      return startSession(await accountStore.findById(subject), { methods, mfa, device });
    },
    // Keeping the session id leaves one entry per device in the session list.
    refresh: async (refreshToken) => {
      const { sid: sessionId } = readRefreshToken(refreshToken);
      const tokens = await rotateSharedTokenPair(refreshToken, { ...tokenOptions, revocationStore, sessionId });
      await sessions.touch(readRefreshToken(tokens.refreshToken));
      return tokens;
    },

    // Answers the same way for unknown emails.
    requestPasswordReset: async (email) => {
      const account = await accountStore.findByEmail(email);
      if (account) {
        const { token } = await oneTimeTokens.issue({ purpose: ONE_TIME_TOKEN_PURPOSE.PASSWORD_RESET, subject: account.id });
        await sendSecurityEmail(account, 'Reset your password', `${appUrl}/reset#${token}`);
      }
    },
    resetPassword: async ({ token, password }) => {
      const passwordHash = await hashPassword(password, passwordOptions);
      const { subject } = await oneTimeTokens.consume({ purpose: ONE_TIME_TOKEN_PURPOSE.PASSWORD_RESET, token });
      const account = await accountStore.findById(subject);
      await accountStore.updatePasswordHash(subject, account.passwordHash, passwordHash);
      await oneTimeTokens.revoke({ purpose: MFA_CHALLENGE, subject });
      await sessions.revokeAll({ subject });
    },

    // Likes are collected into one inbox item per hour.
    notifyLike: (userId, liker) => digest.add({ channel: 'inbox', category: 'likes', to: { userId }, body: '{{liker}} liked your post', variables: { liker } })
  };
}
