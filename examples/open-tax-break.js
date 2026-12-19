import { authorize, createAccessPolicy, createAuthGuard, createLoginThrottle, createRoleRegistry, hashPassword, InMemoryAccountStore, InMemoryTokenRevocationStore, issueTokenPair, resolvePrincipal, revokeSession, rotateTokenPair, verifyToken } from '../src/auth/index.js';
import { toHttpErrorResponse } from '../src/adapters/index.js';
import { ProfileService } from '../src/profile/index.js';
import { createError } from '../src/shared/index.js';
import { verifyAndUpgradePassword } from './password-migration.js';

/** Cookie Open-Tax-Break already sets (`server/src/auth/jwt.ts`). */
export const TAX_BREAK_COOKIE = 'tax_break_token';

// Open-Tax-Break has two roles today: `user` and `admin` (`requireAdmin()` in
// `server/src/auth/middleware.ts`).
const TAX_BREAK_ROLES = createRoleRegistry({
  user: ['return:read', 'return:write', 'profile:read', 'profile:write'],
  admin: { permissions: ['*'], inherits: ['user'] }
});

const TAX_BREAK_PROFILE_POLICY = createAccessPolicy({
  'profile.create': { permissions: ['profile:write'] },
  'profile.get': { permissions: ['profile:read'] },
  'profile.update': { permissions: ['profile:write'] },
  'profile.delete': { permissions: ['profile:delete'] },
  'profile.list': { permissions: ['profile:list'] }
}, { roleRegistry: TAX_BREAK_ROLES });

/**
 * Lets the guard read the access token from the existing `tax_break_token`
 * cookie (parsed by `cookie-parser`) as well as an `Authorization` header.
 * Cookie-authenticated, state-changing routes still need Open-Tax-Break's
 * existing CSRF protection (`lusca`).
 */
function withCookieToken(request) {
  if (request?.headers?.authorization) {
    return request;
  }
  const token = request?.cookies?.[TAX_BREAK_COOKIE];
  return typeof token === 'string' && token ? { headers: { authorization: 'Bearer ' + token } } : request;
}

/** Open-Tax-Break stores a single `role` column; shared tokens carry a `roles` array. */
function rolesOf(account) {
  if (Array.isArray(account.roles) && account.roles.length > 0) {
    return account.roles;
  }
  return [account.role === 'admin' ? 'admin' : 'user'];
}

/**
 * Open-Tax-Break replaces its `jsonwebtoken`/`bcryptjs` auth with shared JWTs,
 * scrypt hashes, login throttling, and RBAC, and stores taxpayer contact
 * details through the canonical profile model.
 *
 * Existing bcrypt hashes keep working: pass `verifyLegacyHash: bcrypt.compare`,
 * a dummy bcrypt hash, and a calibrated legacy verification time budget.
 *
 * @param {{jwtSecret?: string, jwtKeyring?: import('../src/auth/jwt.js').JwtKeyring, accountStore?: any, verifyLegacyHash?: (password: string, hash: string) => boolean|Promise<boolean>, legacyDummyHash?: string, legacyVerificationBudgetMs?: number, passwordOptions?: import('../src/auth/password.js').PasswordHashOptions, loginThrottle?: ReturnType<typeof createLoginThrottle>, profileStore?: any, revocationStore?: InMemoryTokenRevocationStore, audience?: string}} options
 */
export function createTaxBreakIntegration({ jwtSecret, jwtKeyring, accountStore = new InMemoryAccountStore(), verifyLegacyHash, legacyDummyHash, legacyVerificationBudgetMs, passwordOptions, loginThrottle = createLoginThrottle(), profileStore, revocationStore = new InMemoryTokenRevocationStore(), audience = 'open-tax-break' }) {
  const tokenOptions = { secret: jwtSecret, keyring: jwtKeyring, issuer: 'platform-shared', audience };
  const guard = createAuthGuard({ ...tokenOptions, revocationStore, roleRegistry: TAX_BREAK_ROLES });
  const currentAccount = async (id) => {
    const account = await accountStore.findById(id);
    if (!account) {
      throw createError('AUTH_ACCOUNT_NOT_FOUND', 'Account no longer exists', { status: 401 });
    }
    return account;
  };
  const authenticate = async (request, requirements) => {
    const tokenPrincipal = guard(withCookieToken(request));
    const account = await currentAccount(tokenPrincipal.id);
    const principal = resolvePrincipal({ ...tokenPrincipal, roles: rolesOf(account), permissions: [] }, TAX_BREAK_ROLES);
    return authorize(principal, requirements);
  };
  const middleware = (requirements) => async (request, response, next) => {
    try {
      request.principal = await authenticate(request, requirements);
    } catch (error) {
      const { status, body } = toHttpErrorResponse(error);
      if (typeof response?.status === 'function' && typeof response?.json === 'function') {
        response.status(status).json(body);
        return;
      }
      return next(error);
    }
    next();
  };
  const profiles = new ProfileService({ store: profileStore, policy: TAX_BREAK_PROFILE_POLICY });

  // Users manage only their own taxpayer profile; admins (`*`) manage any.
  const assertOwnProfile = (principal, id) => {
    if (principal.id !== id) {
      authorize(principal, { permissions: ['profile:manage-any'] });
    }
    return principal;
  };

  return {
    roles: TAX_BREAK_ROLES,
    accountStore,
    revocationStore,
    profiles,
    authenticate,
    requireUser: (request) => authenticate(request, { roles: ['user', 'admin'] }),
    requireAdmin: (request) => authenticate(request, { roles: ['admin'] }),
    // Drop-in replacements for `requireAuth` and `requireAdmin`; the principal is on `req.principal`.
    requireAuthMiddleware: middleware({ roles: ['user', 'admin'] }),
    requireAdminMiddleware: middleware({ roles: ['admin'] }),
    // Self-registration always gets the `user` role, whatever the caller sends.
    register: async ({ id, email, password }) => {
      const account = await accountStore.insert({ id, email, roles: ['user'], passwordHash: await hashPassword(password, passwordOptions) });
      return { id: account.id, email: account.email, roles: account.roles };
    },
    // Each attempt counts as a failure before the first await, so concurrent
    // guesses cannot slip past the lockout; success clears it.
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
      return issueTokenPair({ subject: account.id, roles: rolesOf(account), claims: { email: account.email }, ...tokenOptions });
    },
    refresh: async (refreshToken) => {
      const payload = verifyToken(refreshToken, { ...tokenOptions, expectedUse: 'refresh' });
      const account = await currentAccount(payload.sub);
      return rotateTokenPair(refreshToken, { ...tokenOptions, revocationStore, roles: rolesOf(account), permissions: [], claims: { email: account.email } });
    },
    // Unlike the current 7-day cookie JWT, signing out ends the session server-side.
    logout: async (request) => revokeSession((await authenticate(request)).claims, { revocationStore }),
    saveTaxpayerProfile: async (request, input) => {
      const principal = assertOwnProfile(await authenticate(request), input.id);
      const existing = await profiles.get(input.id, { principal }).catch((error) => {
        if (error?.code === 'PROFILE_NOT_FOUND') {
          return undefined;
        }
        throw error;
      });
      return existing
        ? profiles.update(input.id, input, { principal })
        : profiles.create(input, { principal });
    },
    readTaxpayerProfile: async (request, id) => {
      const principal = assertOwnProfile(await authenticate(request), id);
      return profiles.get(id, { principal });
    }
  };
}
