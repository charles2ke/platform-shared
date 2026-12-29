import { randomUUID } from 'node:crypto';
import { toAccessPolicy } from '../auth/policy.js';
import { createAuditor } from '../shared/audit.js';
import { createError } from '../shared/errors.js';
import { InMemoryProfileStore } from './memory-store.js';
import { searchProfiles } from './search.js';
import { assertValidProfile, normalizeProfile } from './validation.js';

/**
 * @typedef {import('./memory-store.js').Profile} ServiceProfile
 * @typedef {import('./memory-store.js').ProfileStore} ServiceProfileStore
 * @typedef {import('../auth/policy.js').AccessPolicy} ProfileAccessPolicy
 * @typedef {{principal?: import('../auth/rbac.js').Principal, [key: string]: any}} ServiceOptions
 */

/**
 * Profile CRUD over a replaceable store. Supplying `policy` enforces RBAC on
 * every call (`profile.create`, `profile.get`, `profile.update`,
 * `profile.delete`, `profile.list`, plus `profile.restore` and
 * `profile.search`) so authorization is not limited to HTTP routes. Callers
 * then pass `{ principal }` to each method. When `profile.restore` or
 * `profile.search` has no requirement of its own, `profile.delete` and
 * `profile.list` are enforced instead so new methods never bypass RBAC.
 *
 * With an `audit` sink, every change and every denied call is recorded. Events
 * name the changed fields, never their values.
 */
export class ProfileService {
  /**
   * @param {{store?: ServiceProfileStore, defaults?: Partial<ServiceProfile>, policy?: ProfileAccessPolicy|Record<string, import('../auth/rbac.js').AccessRequirements>, roleRegistry?: object, audit?: import('../shared/audit.js').AuditSinkLike}} [options]
   */
  constructor({ store = new InMemoryProfileStore(), defaults = {}, policy, roleRegistry, audit } = {}) {
    this.store = store;
    this.defaults = defaults;
    this.policy = toAccessPolicy(policy, { roleRegistry });
    this.auditor = createAuditor(audit);
  }

  #audited(action, target, { principal } = {}, operation, options) {
    return this.auditor.run({ action, actor: principal?.id, target }, operation, options);
  }

  #enforce(action, { principal } = {}) {
    if (this.policy) {
      this.policy.enforce(action, principal);
    }
  }

  #enforceWithFallback(action, fallbackAction, options) {
    if (!this.policy) {
      return;
    }
    const hasOwnRequirement = typeof this.policy.requirementsFor === 'function'
      && this.policy.requirementsFor(action) !== undefined;
    this.#enforce(hasOwnRequirement ? action : fallbackAction, options);
    if (!hasOwnRequirement && typeof this.policy.requirementsFor !== 'function') {
      this.#enforce(action, options);
    }
  }

  /**
   * @param {Partial<ServiceProfile> & {id?: string}} input
   * @param {ServiceOptions} [options]
   * @returns {Promise<ServiceProfile>}
   */
  async create(input, options = {}) {
    return this.#audited('profile.create', input?.id, options, async () => {
      this.#enforce('profile.create', options);
      const profile = normalizeProfile({ ...input, id: input?.id ?? randomUUID() }, this.defaults);
      assertValidProfile(profile);
      return this.store.create(profile);
    }, { describe: (profile) => ({ target: profile?.id }) });
  }

  /**
   * @param {string} id
   * @param {ServiceOptions} [options]
   * @returns {Promise<ServiceProfile>}
   */
  async get(id, options = {}) {
    return this.#audited('profile.get', id, options, async () => {
      this.#enforce('profile.get', options);
      return this.#requireProfile(id);
    }, { deniedOnly: true });
  }

  async #requireProfile(id) {
    const profile = await this.store.get(id);
    if (!profile) {
      throw createError('PROFILE_NOT_FOUND', 'Profile was not found', { status: 404, details: { id } });
    }
    return profile;
  }

  /**
   * @param {string} id
   * @param {Partial<ServiceProfile>} [updates]
   * @param {ServiceOptions} [options]
   * @returns {Promise<ServiceProfile>}
   */
  async update(id, updates = {}, options = {}) {
    return this.#audited('profile.update', id, options, async () => {
      this.#enforce('profile.update', options);
      const existing = await this.#requireProfile(id);
      const { deletedAt: _ignoredDeletedAt, ...changes } = updates ?? {};
      const merged = {
        ...existing,
        ...changes,
        contact: { ...existing.contact, ...changes.contact },
        preferences: { ...existing.preferences, ...changes.preferences },
        metadata: { ...existing.metadata, ...changes.metadata },
        id
      };
      // Status moves into or out of `deleted` carry the same RBAC and
      // `deletedAt` bookkeeping as softDelete()/restore().
      const wasDeleted = existing.status === 'deleted';
      const isDeleted = normalizeProfile(merged, this.defaults).status === 'deleted';
      if (!wasDeleted && isDeleted) {
        this.#enforce('profile.delete', options);
        merged.deletedAt = new Date().toISOString();
      } else if (wasDeleted && !isDeleted) {
        this.#enforceWithFallback('profile.restore', 'profile.delete', options);
        delete merged.deletedAt;
      }
      const profile = normalizeProfile(merged, this.defaults);
      assertValidProfile(profile);
      return this.store.update(id, profile);
    }, { describe: () => ({ details: { fields: Object.keys(updates ?? {}) } }) });
  }

  /**
   * @param {string} id
   * @param {ServiceOptions} [options]
   * @returns {Promise<boolean>}
   */
  async delete(id, options = {}) {
    return this.#audited('profile.delete', id, options, async () => {
      this.#enforce('profile.delete', options);
      const deleted = await this.store.delete(id);
      if (!deleted) {
        throw createError('PROFILE_NOT_FOUND', 'Profile was not found', { status: 404, details: { id } });
      }
      return true;
    });
  }

  /**
   * @param {ServiceOptions} [options]
   * @returns {Promise<ServiceProfile[]>}
   */
  async list(options = {}) {
    return this.#audited('profile.list', undefined, options, async () => {
      this.#enforce('profile.list', options);
      return this.store.list();
    }, { deniedOnly: true });
  }

  /**
   * Soft delete: keeps the record but marks it `deleted` with a `deletedAt`
   * timestamp so it can be restored. Use `delete()` for permanent removal.
   */
  /**
   * @param {string} id
   * @param {ServiceOptions} [options]
   * @returns {Promise<ServiceProfile>}
   */
  async softDelete(id, options = {}) {
    return this.#audited('profile.soft-delete', id, options, async () => {
      this.#enforce('profile.delete', options);
      const existing = await this.#requireProfile(id);
      if (existing.status === 'deleted') {
        return existing;
      }
      const profile = normalizeProfile({ ...existing, status: 'deleted', deletedAt: new Date().toISOString(), id }, this.defaults);
      assertValidProfile(profile);
      return this.store.update(id, profile);
    });
  }

  /**
   * Restores a soft-deleted profile to `options.status` (default `active`).
   * @param {string} id
   * @param {ServiceOptions & {status?: string}} [options]
   * @returns {Promise<ServiceProfile>}
   */
  async restore(id, options = {}) {
    return this.#audited('profile.restore', id, options, async () => {
      this.#enforceWithFallback('profile.restore', 'profile.delete', options);
      const existing = await this.#requireProfile(id);
      if (existing.status !== 'deleted') {
        throw createError('PROFILE_NOT_DELETED', 'Only soft-deleted profiles can be restored', { status: 409, details: { id } });
      }
      const { deletedAt, ...rest } = existing;
      const profile = normalizeProfile({ ...rest, status: options.status ?? 'active', id }, this.defaults);
      if (profile.status === 'deleted') {
        throw createError('PROFILE_VALIDATION_FAILED', 'Profile validation failed', { status: 400, details: [{ field: 'status', message: 'Restored status cannot be deleted' }] });
      }
      assertValidProfile(profile);
      return this.store.update(id, profile);
    });
  }

  /**
   * Searches profiles by `query` (display name or email), `status`, and
   * `includeDeleted`, paginated with `limit` and an opaque `cursor`.
   * Delegates to `store.search()` when available, otherwise filters
   * `store.list()` in memory.
   * @param {import('./memory-store.js').ProfileSearchCriteria & ServiceOptions} [criteria]
   * @returns {Promise<import('./memory-store.js').ProfileSearchResult>}
   */
  async search({ principal, ...criteria } = {}) {
    return this.#audited('profile.search', undefined, { principal }, async () => {
      this.#enforceWithFallback('profile.search', 'profile.list', { principal });
      if (typeof this.store.search === 'function') {
        return this.store.search(criteria);
      }
      return searchProfiles(await this.store.list(), criteria);
    }, { deniedOnly: true });
  }
}
