import { createError } from '../shared/errors.js';

/**
 * @typedef {{id?: string, sessionId?: string, roles?: string[], effectiveRoles?: string[], permissions?: string[], claims?: Record<string, any>, [key: string]: any}} Principal
 * @typedef {{roles?: any, permissions?: any, requireAllRoles?: boolean, requireAllPermissions?: boolean, amr?: string|string[], acr?: string|string[], maxAuthAgeSeconds?: number}} AccessRequirements
 *   `amr` lists authentication methods that must all have been used (for example `mfa`), `acr` lists acceptable
 *   context classes, and `maxAuthAgeSeconds` bounds the time since the user last authenticated.
 * @typedef {{roles?: () => string[], rolesFor?: (roles?: any) => string[], permissionsFor: (roles?: any) => string[]}} RoleRegistry
 */

/**
 * Checks a role against `effectiveRoles` (roles expanded through registry
 * inheritance by `resolvePrincipal()`) and falls back to the raw token roles.
 *
 * @param {Principal} principal
 * @param {string} role
 */
export function hasRole(principal, role) {
  const roles = Array.isArray(principal?.effectiveRoles) ? principal.effectiveRoles : principal?.roles;
  return typeof role === 'string' && Array.isArray(roles) && roles.includes(role);
}

/**
 * @param {Principal} principal
 * @param {string} permission
 */
export function hasPermission(principal, permission) {
  if (typeof permission !== 'string' || !Array.isArray(principal?.permissions)) {
    return false;
  }

  return principal.permissions.some((grantedPermission) => permissionMatches(grantedPermission, permission));
}

/**
 * Returns true when role/permission requirements are satisfied.
 * Invalid requirement shapes fail closed and return false.
 */
/**
 * @param {Principal} principal
 * @param {AccessRequirements|any} [requirements]
 */
export function meetsRequirements(principal, requirements = {}) {
  return meetsAccess(principal, requirements) && meetsStepUp(principal, requirements);
}

function meetsAccess(principal, { roles = [], permissions = [], requireAllRoles = false, requireAllPermissions = true } = {}) {
  const normalizedRoles = normalizeRequirements(roles);
  const normalizedPermissions = normalizeRequirements(permissions);
  if (normalizedRoles === undefined || normalizedPermissions === undefined) {
    return false;
  }
  const roleCheck = normalizedRoles.length === 0 || (requireAllRoles ? normalizedRoles.every((role) => hasRole(principal, role)) : normalizedRoles.some((role) => hasRole(principal, role)));
  const permissionCheck = normalizedPermissions.length === 0
    || (requireAllPermissions
      ? normalizedPermissions.every((permission) => hasPermission(principal, permission))
      : normalizedPermissions.some((permission) => hasPermission(principal, permission)));
  return roleCheck && permissionCheck;
}

/** Checks how, and how recently, the principal authenticated. Fails closed. */
function meetsStepUp(principal, { amr, acr, maxAuthAgeSeconds }) {
  const claims = principal?.claims ?? {};
  if (amr !== undefined) {
    const required = normalizeRequirements(amr);
    if (required === undefined || !Array.isArray(claims.amr) || !required.every((method) => claims.amr.includes(method))) {
      return false;
    }
  }
  if (acr !== undefined && !normalizeRequirements(acr)?.includes(claims.acr)) {
    return false;
  }
  if (maxAuthAgeSeconds !== undefined) {
    if (!Number.isFinite(claims.auth_time) || !Number.isFinite(maxAuthAgeSeconds) || maxAuthAgeSeconds < 0) {
      return false;
    }
    const age = Date.now() / 1000 - claims.auth_time;
    return age >= 0 && age <= maxAuthAgeSeconds;
  }
  return true;
}

/**
 * @param {unknown} value A requirement string or an array of non-empty requirement strings.
 * @returns {string[]|undefined} Normalized requirement strings, or undefined when input is invalid.
 */
function normalizeRequirements(value) {
  if (typeof value === 'string') {
    return value.length > 0 ? [value] : undefined;
  }

  if (!Array.isArray(value)) {
    return undefined;
  }

  if (!value.every((item) => typeof item === 'string' && item.length > 0)) {
    return undefined;
  }

  return value;
}

/**
 * Wildcards are only honored on the granted permission side.
 * `*` grants global access, while `resource:*` grants access to any
 * permission under the same scoped prefix.
 */
function permissionMatches(grantedPermission, requiredPermission) {
  if (typeof grantedPermission !== 'string' || grantedPermission.length === 0) {
    return false;
  }
  if (grantedPermission === '*') {
    return true;
  }
  if (grantedPermission === requiredPermission) {
    return true;
  }

  if (grantedPermission.endsWith(':*')) {
    const prefix = grantedPermission.slice(0, -1);
    return requiredPermission.startsWith(prefix) && requiredPermission.length > prefix.length;
  }

  return false;
}

/**
 * Builds a role -> permission registry so downstream apps can keep tokens small
 * and enforce permissions from roles. Roles may inherit other roles.
 *
 * @param {any} definitions
 * @returns {RoleRegistry}
 */
export function createRoleRegistry(definitions = {}) {
  if (definitions === null || typeof definitions !== 'object' || Array.isArray(definitions)) {
    throw createError('AUTH_INVALID_ROLE_REGISTRY', 'Role registry definitions must be an object', { status: 500 });
  }

  const normalized = new Map();
  for (const [role, definition] of Object.entries(definitions)) {
    const permissions = Array.isArray(definition) ? definition : definition?.permissions ?? [];
    const inherits = Array.isArray(definition) ? [] : definition?.inherits ?? [];
    const inheritedRoles = normalizeRequirements(inherits);
    if (role.startsWith('org:')
      || normalizeRequirements(permissions) === undefined
      || inheritedRoles === undefined
      || inheritedRoles.some((inheritedRole) => inheritedRole.startsWith('org:'))) {
      throw createError('AUTH_INVALID_ROLE_REGISTRY', `Role "${role}" must define permissions and inherits as string arrays`, { status: 500 });
    }
    normalized.set(role, { permissions, inherits });
  }

  // Per-role expansions are precomputed once. Only roles defined in the
  // registry are cached, so attacker-supplied token roles cannot grow memory.
  const roleExpansions = new Map();
  const permissionExpansions = new Map();

  function rolesForRole(role, seen = new Set()) {
    if (seen.has(role) || !normalized.has(role)) {
      return seen.has(role) ? [] : [role];
    }
    seen.add(role);
    return [role, ...normalized.get(role).inherits.flatMap((inheritedRole) => rolesForRole(inheritedRole, seen))];
  }

  function permissionsForRole(role, seen = new Set()) {
    if (seen.has(role)) {
      return [];
    }
    seen.add(role);
    const definition = normalized.get(role);
    if (!definition) {
      return [];
    }

    return [
      ...definition.permissions,
      ...definition.inherits.flatMap((inheritedRole) => permissionsForRole(inheritedRole, seen))
    ];
  }

  for (const role of normalized.keys()) {
    roleExpansions.set(role, Object.freeze([...new Set(rolesForRole(role))]));
    permissionExpansions.set(role, Object.freeze([...new Set(permissionsForRole(role))]));
  }

  function expand(roles, expansions, includeUnknownRole) {
    const roleList = normalizeRequirements(roles) ?? [];
    const resolved = new Set();
    for (const role of roleList) {
      const expansion = expansions.get(role);
      if (expansion === undefined) {
        if (includeUnknownRole) {
          resolved.add(role);
        }
        continue;
      }
      for (const value of expansion) {
        resolved.add(value);
      }
    }
    return [...resolved];
  }

  return {
    roles: () => [...normalized.keys()],
    /** Expands the supplied roles into themselves plus every inherited role. */
    rolesFor(roles = []) {
      return expand(roles, roleExpansions, true);
    },
    /** Resolves the effective permissions granted by the supplied roles. */
    permissionsFor(roles = []) {
      return expand(roles, permissionExpansions, false);
    }
  };
}

/**
 * Expands a principal with the permissions granted by its roles and records the
 * inherited roles on `effectiveRoles`, leaving the token `roles` untouched.
 * Returns the principal unchanged when no registry is supplied.
 */
/**
 * @param {Principal} principal
 * @param {RoleRegistry|any} [roleRegistry]
 * @returns {Principal}
 */
export function resolvePrincipal(principal, roleRegistry) {
  if (!roleRegistry) {
    return principal;
  }
  if (typeof roleRegistry.permissionsFor !== 'function') {
    throw createError('AUTH_INVALID_ROLE_REGISTRY', 'roleRegistry must implement permissionsFor()', { status: 500 });
  }

  const rawRoles = principal?.roles ?? [];
  const roles = typeof rawRoles === 'string' ? [rawRoles] : Array.isArray(rawRoles) ? rawRoles : [];
  const organizationRoles = roles.filter((role) => typeof role === 'string' && role.startsWith('org:'));
  const globalRoles = roles.filter((role) => typeof role !== 'string' || !role.startsWith('org:'));
  const rolePermissions = roleRegistry.permissionsFor(globalRoles);
  const effectiveRoles = typeof roleRegistry.rolesFor === 'function' ? roleRegistry.rolesFor(globalRoles) : globalRoles;
  return {
    ...principal,
    effectiveRoles: [...new Set([...effectiveRoles, ...organizationRoles])],
    permissions: [...new Set([...(principal?.permissions ?? []), ...rolePermissions])]
  };
}

/**
 * Enforces requirements outside of route guards (jobs, queue consumers, RPC).
 * Throws a 403 PlatformError when the principal is not authorized, or a 401
 * `AUTH_STEP_UP_REQUIRED` when only the authentication strength (`amr`, `acr`,
 * `maxAuthAgeSeconds`) falls short, so clients know to ask for a second factor.
 */
/**
 * @param {Principal} principal
 * @param {AccessRequirements|any} [requirements]
 * @returns {Principal}
 */
export function authorize(principal, requirements = {}) {
  if (!meetsAccess(principal, requirements)) {
    throw createError('AUTH_FORBIDDEN', 'Principal does not have required access', { status: 403, details: requirements });
  }
  if (!meetsStepUp(principal, requirements)) {
    const { amr, acr, maxAuthAgeSeconds } = requirements;
    throw createError('AUTH_STEP_UP_REQUIRED', 'Stronger or more recent authentication is required', { status: 401, details: { amr, acr, maxAuthAgeSeconds } });
  }

  return principal;
}
