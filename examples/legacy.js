import { authorize, createAccessPolicy, createLoginThrottle, createRoleRegistry, hashPassword, InMemoryAccountStore, resolvePrincipal } from '../src/auth/index.js';
import { createExpressAuthMiddleware } from '../src/adapters/index.js';
import { CHANNELS, InMemoryDeadLetterQueue, InMemoryNotificationScheduler, NotificationService } from '../src/notifications/index.js';
import { createError } from '../src/shared/index.js';
import { verifyAndUpgradePassword } from './password-migration.js';

// Legacy has two roles today: profile `owner`s and `moderator`s (the `role`
// column checked by `moderatorOnly` in `src/app.js`). Moderators do not own
// profiles, so the roles do not inherit from each other.
const LEGACY_ROLES = createRoleRegistry({
  owner: ['legacy-profile:read', 'legacy-profile:write'],
  moderator: ['legacy-profile:read', 'legacy-profile:moderate']
});

// Only moderators may queue profile-decision emails. Password-reset emails
// (`send`) and the worker's `dispatchScheduled()` have no requirement.
const LEGACY_NOTIFICATION_POLICY = createAccessPolicy({
  'notification.schedule': { permissions: ['legacy-profile:moderate'] },
  'notification.list': { permissions: ['legacy-profile:moderate'] },
  'notification.cancel': { permissions: ['legacy-profile:moderate'] }
}, { roleRegistry: LEGACY_ROLES });

/**
 * Legacy keeps `express-session` and its SQLite data, and adopts the shared
 * pieces that fit around them:
 *
 * - RBAC on the session user (`req.user = { id, role }`) instead of hard-coded
 *   `role !== 'moderator'` checks.
 * - Per-account login throttling on top of the existing per-IP `express-rate-limit`.
 * - scrypt password hashes. Existing argon2id hashes keep working: pass
 *   `verifyLegacyHash: (password, hash) => argon2.verify(hash, password)`,
 *   a dummy argon2 hash, and a calibrated legacy verification time budget.
 * - Profile-decision emails queued with retries and a dead-letter store, where
 *   today a failed send is only logged (`afterReply()` in `src/app.js`).
 *
 * `adapters.email` wraps the app's existing nodemailer transport.
 *
 * @param {{appBaseUrl: string, accountStore?: any, verifyLegacyHash?: (password: string, hash: string) => boolean|Promise<boolean>, legacyDummyHash?: string, legacyVerificationBudgetMs?: number, passwordOptions?: import('../src/auth/password.js').PasswordHashOptions, loginThrottle?: ReturnType<typeof createLoginThrottle>, adapters?: any, scheduler?: InMemoryNotificationScheduler, deadLetterStore?: InMemoryDeadLetterQueue, logger?: any}} options
 */
export function createLegacyIntegration({ appBaseUrl, accountStore = new InMemoryAccountStore(), verifyLegacyHash, legacyDummyHash, legacyVerificationBudgetMs, passwordOptions, loginThrottle = createLoginThrottle(), adapters, scheduler = new InMemoryNotificationScheduler(), deadLetterStore = new InMemoryDeadLetterQueue(), logger }) {
  if (typeof appBaseUrl !== 'string' || !appBaseUrl) {
    throw createError('LEGACY_INVALID_CONFIG', 'appBaseUrl is required', { status: 500 });
  }
  const notifications = new NotificationService({
    adapters,
    scheduler,
    logger,
    policy: LEGACY_NOTIFICATION_POLICY,
    maxScheduleAttempts: 5,
    retryDelayMs: 60_000,
    retryBackoffFactor: 2,
    deadLetterStore
  });

  const principalFromSession = (user) => {
    if (!user || user.id === undefined || user.id === null) {
      throw createError('AUTH_MISSING_SESSION', 'Sign in required', { status: 401 });
    }
    return resolvePrincipal({ id: String(user.id), roles: user.roles ?? [user.role] }, LEGACY_ROLES);
  };
  // Guard-shaped function so the shared Express adapter can mount it.
  const sessionGuard = (request, requirements) => authorize(principalFromSession(request?.user), requirements);

  return {
    roles: LEGACY_ROLES,
    accountStore,
    scheduler,
    deadLetterStore,
    principalFromSession,
    requireModerator: (user) => authorize(principalFromSession(user), { permissions: ['legacy-profile:moderate'] }),
    // Replacements for the signed-in check and `moderatorOnly`; mount after the
    // middleware that loads `req.user` from the session.
    requireUserMiddleware: createExpressAuthMiddleware(sessionGuard, { requirements: { roles: ['owner', 'moderator'] } }),
    moderatorOnlyMiddleware: createExpressAuthMiddleware(sessionGuard, { requirements: { permissions: ['legacy-profile:moderate'] } }),
    // Sign-up always creates an `owner`; moderators come from `npm run moderator:create`.
    signUp: async ({ id, email, password }) => {
      const account = await accountStore.insert({ id, email, roles: ['owner'], passwordHash: await hashPassword(password, passwordOptions) });
      return { id: account.id, roles: account.roles };
    },
    // Returns the session user; the app regenerates the session as it does
    // today. Each attempt counts as a failure before the first await, so
    // concurrent guesses cannot slip past the lockout; success clears it.
    signIn: async ({ email, password }) => {
      const throttleKey = `account:${String(email).toLowerCase()}`;
      loginThrottle.assertAllowed(throttleKey);
      loginThrottle.recordFailure(throttleKey);
      const account = await accountStore.findByEmail(email);
      const { valid, upgradedHash } = await verifyAndUpgradePassword(password, account?.passwordHash, { verifyLegacyHash, legacyDummyHash, legacyVerificationBudgetMs, passwordOptions });
      if (!valid) {
        throw createError('AUTH_INVALID_CREDENTIALS', 'Email or password is incorrect', { status: 401 });
      }
      loginThrottle.recordSuccess(throttleKey);
      if (upgradedHash) {
        await accountStore.updatePasswordHash(account.id, account.passwordHash, upgradedHash);
      }
      return { id: account.id, roles: account.roles ?? [account.role] };
    },
    sendPasswordReset: (email, token) => {
      const resetUrl = new URL('/reset.html', appBaseUrl);
      resetUrl.searchParams.set('token', token);
      return notifications.send({
        id: `password-reset-${Date.now()}`,
        channels: [CHANNELS.EMAIL],
        to: { email },
        subject: 'Reset your Legacy password',
        body: 'Use this single-use link within 30 minutes to reset your password:\n\n{{resetUrl}}\n\nIf you did not request this, ignore this message.',
        variables: { resetUrl: resetUrl.toString() }
      });
    },
    // Queued after the decision is saved; the worker retries failed sends and
    // dead-letters them after the last attempt instead of dropping them.
    queueProfileDecision: (moderator, ownerEmail, { profileId, decision, name, slug }, now = new Date()) => {
      const principal = principalFromSession(moderator);
      return notifications.schedule(buildProfileDecision(appBaseUrl, ownerEmail, { profileId, decision, name, slug }), now, { principal });
    },
    dispatchDueEmails: (now = new Date()) => notifications.dispatchScheduled({ now })
  };
}

function buildProfileDecision(appBaseUrl, ownerEmail, { profileId, decision, name, slug }) {
  const base = { id: `profile-decision-${profileId}-${decision}`, channels: [CHANNELS.EMAIL], to: { email: ownerEmail } };
  if (decision === 'approved') {
    const profileUrl = new URL('/profile.html', appBaseUrl);
    profileUrl.searchParams.set('slug', slug);
    return {
      ...base,
      subject: 'Your Legacy profile is published',
      body: 'A moderator approved your profile "{{name}}". It is now public:\n\n{{url}}\n\nLater edits are reviewed before they replace this version, and you can unpublish it from your dashboard at any time.',
      variables: { name, url: profileUrl.toString() }
    };
  }
  return {
    ...base,
    subject: 'Changes requested for your Legacy profile',
    body: 'A moderator asked for changes to your profile "{{name}}". Sign in to read their feedback, then edit the draft and submit it again:\n\n{{url}}',
    variables: { name, url: new URL('/dashboard.html', appBaseUrl).toString() }
  };
}
