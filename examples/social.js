import { createAuthGuard, createLoginThrottle, createRoleRegistry, describeToken, hashPassword, InMemoryAccountStore, InMemoryTokenRevocationStore, issueTokenPair, needsRehash, revokeSession, rotateTokenPair, verifyPassword, verifyToken } from '../src/auth/index.js';
import { createExpressAuthMiddleware } from '../src/adapters/index.js';
import { ProfileService } from '../src/profile/index.js';
import { createError } from '../src/shared/index.js';

const SOCIAL_ROLES = createRoleRegistry({
  member: ['profile:read', 'post:create'],
  moderator: { permissions: ['post:delete'], inherits: ['member'] },
  admin: { permissions: ['*'], inherits: ['moderator'] }
});

/**
 * Social wires the full JWT lifecycle: sign in -> guard -> rotate -> revoke.
 * Permissions stay out of the token and are resolved from roles at request time.
 * Pass `jwtKeyring` instead of `jwtSecret` to rotate signing keys without
 * logging users out.
 * @param {{jwtSecret?: string, jwtKeyring?: import('../src/auth/jwt.js').JwtKeyring, accountStore?: InMemoryAccountStore, passwordOptions?: import('../src/auth/password.js').PasswordHashOptions, loginThrottle?: ReturnType<typeof createLoginThrottle>, profileStore?: any, audience?: string, revocationStore?: InMemoryTokenRevocationStore, reuseEvents?: any[]}} options
 */
export function createSocialPlatform({ jwtSecret, jwtKeyring, accountStore = new InMemoryAccountStore(), passwordOptions, loginThrottle = createLoginThrottle(), profileStore, audience = 'social', revocationStore = new InMemoryTokenRevocationStore(), reuseEvents = [] }) {
  const tokenOptions = { secret: jwtSecret, keyring: jwtKeyring, issuer: 'platform-shared', audience };
  const guard = createAuthGuard({ ...tokenOptions, revocationStore, roleRegistry: SOCIAL_ROLES });
  const login = (account) => issueTokenPair({ subject: account.id, roles: account.roles ?? ['member'], ...tokenOptions });

  return {
    roles: SOCIAL_ROLES,
    revocationStore,
    accountStore,
    profiles: new ProfileService({ store: profileStore }),
    requireMember: (request) => guard(request, { roles: ['member', 'moderator', 'admin'] }),
    requireModerator: (request) => guard(request, { permissions: ['post:delete'] }),
    login,
    // Only the scrypt hash is stored, never the password.
    register: async ({ id, email, password, roles = ['member'] }) => {
      if (await accountStore.findByEmail(email)) {
        throw createError('AUTH_ACCOUNT_EXISTS', 'An account with this email already exists', { status: 409 });
      }
      const account = await accountStore.upsert({ id, email, roles, passwordHash: await hashPassword(password, passwordOptions) });
      return { id: account.id, email: account.email, roles: account.roles };
    },
    // Unknown emails still cost a full scrypt run, so timing does not reveal
    // which accounts exist. Each attempt counts as a failure before the first
    // await, so concurrent guesses cannot slip past the lockout; success clears it.
    signIn: async ({ email, password }) => {
      const throttleKey = `account:${String(email).toLowerCase()}`;
      loginThrottle.assertAllowed(throttleKey);
      loginThrottle.recordFailure(throttleKey);
      const account = await accountStore.findByEmail(email);
      if (!(await verifyPassword(password, account?.passwordHash, passwordOptions))) {
        throw createError('AUTH_INVALID_CREDENTIALS', 'Email or password is incorrect', { status: 401 });
      }
      loginThrottle.recordSuccess(throttleKey);
      if (needsRehash(account.passwordHash, passwordOptions)) {
        await accountStore.upsert({ ...account, passwordHash: await hashPassword(password, passwordOptions) });
      }
      return login(account);
    },
    reuseEvents,
    // Replaying an already-rotated refresh token logs the subject out everywhere.
    refresh: (refreshToken) => rotateTokenPair(refreshToken, {
      ...tokenOptions,
      revocationStore,
      onReuseDetected: (event) => reuseEvents.push(event)
    }),
    // Session endpoint: expiry/role summary for the current access token.
    session: (accessToken) => describeToken(verifyToken(accessToken, { ...tokenOptions, expectedUse: 'access', revocationStore })),
    // Express/Connect apps mount the shared guard as middleware.
    memberMiddleware: createExpressAuthMiddleware(guard, { requirements: { roles: ['member', 'moderator', 'admin'] } }),
    logout: (payload) => revocationStore.revokeToken(payload),
    // Ends the whole session: the access token issued with this refresh token
    // stops verifying at the same time.
    logoutSession: (payload) => revokeSession(payload, { revocationStore }),
    logoutEverywhere: (subject) => revocationStore.revokeSubject(subject)
  };
}
