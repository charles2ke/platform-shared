import { createError } from '../shared/errors.js';

function notImplemented(method) {
  throw createError('AUTH_STORE_NOT_IMPLEMENTED', `AccountStore.${method}() must be implemented`, { status: 500 });
}

/**
 * Contract for persistent account stores. Downstream apps extend this class (or
 * provide an object with the same methods) to plug their own persistence layer.
 */
export class AccountStore {
  /** @param {{id: string, email?: string, [key: string]: any}} account @returns {Promise<{id: string, email?: string, [key: string]: any}|undefined>} */
  async insert(account) {
    return notImplemented('insert');
  }

  /** @param {{id: string, email?: string, [key: string]: any}} account @returns {Promise<{id: string, email?: string, [key: string]: any}|undefined>} */
  async upsert(account) {
    return notImplemented('upsert');
  }

  /** @param {string} id @param {string} expectedHash @param {string} passwordHash @returns {Promise<boolean>} */
  async updatePasswordHash(id, expectedHash, passwordHash) {
    return notImplemented('updatePasswordHash');
  }

  /** Returns false only for a confirmed mismatch; throws if the write outcome is uncertain. @param {string} id @param {string} expectedEmail @param {string} expectedHash @param {string} passwordHash @returns {Promise<boolean>} */
  async updatePasswordHashForEmail(id, expectedEmail, expectedHash, passwordHash) {
    return notImplemented('updatePasswordHashForEmail');
  }

  /** @param {string} id @param {string} expectedEmail @param {boolean} emailVerified @returns {Promise<boolean>} */
  async updateEmailVerified(id, expectedEmail, emailVerified) {
    return notImplemented('updateEmailVerified');
  }

  /** @param {string|any} id @returns {Promise<{id: string, email?: string, [key: string]: any}|undefined>} */
  async findById(id) {
    return notImplemented('findById');
  }

  /** @param {string|any} email @returns {Promise<{id: string, email?: string, [key: string]: any}|undefined>} */
  async findByEmail(email) {
    return notImplemented('findByEmail');
  }
}

export class InMemoryAccountStore extends AccountStore {
  #accounts = new Map();
  #accountIdsByEmail = new Map();

  /** @param {{id: string, email?: string, [key: string]: any}} account @returns {Promise<{id: string, email?: string, [key: string]: any}|undefined>} */
  async insert(account) {
    const email = normalizeEmail(account.email);
    if (this.#accounts.has(account.id) || (email && this.#accountIdsByEmail.has(email))) {
      throw createError('AUTH_ACCOUNT_EXISTS', 'An account with this id or email already exists', { status: 409 });
    }

    const storedAccount = { ...account };
    this.#accounts.set(account.id, storedAccount);
    if (email) {
      this.#accountIdsByEmail.set(email, account.id);
    }
    return this.findById(account.id);
  }

  /** @param {{id: string, email?: string, [key: string]: any}} account @returns {Promise<{id: string, email?: string, [key: string]: any}|undefined>} */
  async upsert(account) {
    const existing = this.#accounts.get(account.id);
    const existingEmail = normalizeEmail(existing?.email);
    if (existingEmail) {
      this.#accountIdsByEmail.delete(existingEmail);
    }

    const storedAccount = { ...account };
    this.#accounts.set(account.id, storedAccount);
    const storedEmail = normalizeEmail(storedAccount.email);
    if (storedEmail) {
      this.#accountIdsByEmail.set(storedEmail, account.id);
    }
    return this.findById(account.id);
  }

  /** @param {string} id @param {string} expectedHash @param {string} passwordHash @returns {Promise<boolean>} */
  async updatePasswordHash(id, expectedHash, passwordHash) {
    const account = this.#accounts.get(id);
    if (!account || account.passwordHash !== expectedHash) {
      return false;
    }
    account.passwordHash = passwordHash;
    return true;
  }

  /** @param {string} id @param {string} expectedEmail @param {string} expectedHash @param {string} passwordHash @returns {Promise<boolean>} */
  async updatePasswordHashForEmail(id, expectedEmail, expectedHash, passwordHash) {
    const account = this.#accounts.get(id);
    if (typeof expectedEmail !== 'string' || typeof expectedHash !== 'string'
      || !account || account.email !== expectedEmail || account.passwordHash !== expectedHash) {
      return false;
    }
    account.passwordHash = passwordHash;
    return true;
  }

  /** @param {string} id @param {string} expectedEmail @param {boolean} emailVerified @returns {Promise<boolean>} */
  async updateEmailVerified(id, expectedEmail, emailVerified) {
    const account = this.#accounts.get(id);
    if (!account || account.email !== expectedEmail) {
      return false;
    }
    account.emailVerified = emailVerified;
    return true;
  }

  /** @param {string|any} id @returns {Promise<{id: string, email?: string, [key: string]: any}|undefined>} */
  async findById(id) {
    const account = this.#accounts.get(id);
    return account ? { ...account } : undefined;
  }

  /** @param {string|any} email @returns {Promise<{id: string, email?: string, [key: string]: any}|undefined>} */
  async findByEmail(email) {
    const normalized = normalizeEmail(email);
    const accountId = this.#accountIdsByEmail.get(normalized);
    return accountId ? this.findById(accountId) : undefined;
  }
}

function normalizeEmail(email) {
  return typeof email === 'string' ? email.toLowerCase() : undefined;
}
