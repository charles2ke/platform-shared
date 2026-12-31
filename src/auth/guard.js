import { AUDIT_OUTCOME, createAuditor } from '../shared/audit.js';
import { createError } from '../shared/errors.js';
import { noopLogger } from '../shared/logger.js';
import { verifyToken } from './jwt.js';
import { authorize, resolvePrincipal } from './rbac.js';

/**
 * @typedef {{headers?: any}} AuthRequest
 * @typedef {import('./jwt.js').TokenRevocationLike} GuardTokenRevocationLike
 */

/**
 * @param {AuthRequest} request
 * @returns {string|undefined}
 */
export function getBearerToken(request) {
  const headers = request?.headers;
  const authorization = headers?.authorization ?? headers?.Authorization ?? headers?.get?.('authorization');
  if (!authorization || typeof authorization !== 'string') {
    return undefined;
  }

  const separatorIndex = authorization.indexOf(' ');
  if (separatorIndex === -1) {
    return undefined;
  }

  const scheme = authorization.slice(0, separatorIndex);
  const token = authorization.slice(separatorIndex + 1).trim();
  return /^Bearer$/i.test(scheme) && token ? token : undefined;
}

/**
 * @param {import('./jwt.js').SigningKeyOptions & {issuer?: string, audience?: string, logger?: {debug?: Function, info?: Function, warn?: Function, error?: Function}, revocationStore?: GuardTokenRevocationLike, roleRegistry?: any, clockToleranceSeconds?: number, audit?: import('../shared/audit.js').AuditSinkLike}} options
 *   `audit` receives an `auth.guard` event for every rejected request.
 * @returns {(request: AuthRequest, requirements?: any) => import('./rbac.js').Principal}
 */
export function createAuthGuard({ secret, keyring, issuer, audience, logger = noopLogger, revocationStore, roleRegistry, clockToleranceSeconds = 0, audit } = {}) {
  const auditor = createAuditor(audit, { logger });
  const deny = (error, actor) => {
    auditor.record({ action: 'auth.guard', outcome: AUDIT_OUTCOME.DENIED, actor, code: error?.code });
    throw error;
  };

  return function guard(request, requirements = {}) {
    const token = getBearerToken(request);
    if (!token) {
      deny(createError('AUTH_MISSING_TOKEN', 'Access token is required', { status: 401 }));
    }

    let payload;
    try {
      payload = verifyToken(token, { secret, keyring, issuer, audience, expectedUse: 'access', revocationStore, clockToleranceSeconds });
    } catch (error) {
      deny(error);
    }
    const principal = resolvePrincipal({
      id: payload.sub,
      sessionId: payload.sid,
      roles: payload.roles ?? [],
      permissions: payload.permissions ?? [],
      claims: payload
    }, roleRegistry);

    try {
      return authorize(principal, requirements);
    } catch (error) {
      logger.warn('Authorization failed', { subject: principal.id, requirements });
      return deny(error, principal.id);
    }
  };
}

export function protect(handler, guard, requirements = {}) {
  return async function protectedHandler(request, ...args) {
    const principal = guard(request, requirements);
    return handler(request, { principal }, ...args);
  };
}
