import { createHash, randomInt } from 'node:crypto';
import { createError } from './errors.js';

/**
 * One small persistence contract behind every stateful opt-in feature (one-time
 * tokens, passkeys, TOTP, sessions, organisations, revocation, throttling,
 * scheduling, idempotency, digests, inbox). An app implements it once, or uses
 * `InMemoryRecordStore` / `MongoRecordStore`, and shares it between features:
 * keys are namespaced per feature.
 *
 * Correctness across processes rests on four atomic operations: `insert()`
 * (only if absent), `replace()` (only if the version is unchanged), `take()`
 * (read and delete) and versioned `delete()`. An implementation that is not
 * atomic breaks single-use tokens and replay protection.
 *
 * @typedef {{key: string, group?: string, order: number, value: any, version: number, expiresAt?: number}} StoredRecord
 *   `order` and `expiresAt` are epoch milliseconds (`order` may be any number).
 *   `version` starts at `initialVersion()` and grows by one per replace.
 * @typedef {{group?: string, order?: number, expiresAt?: number}} RecordWriteOptions
 * @typedef {{group?: string, prefix?: string, minOrder?: number, maxOrder?: number, limit?: number, after?: {order: number, key: string}, descending?: boolean}} RecordQuery
 *   Exactly one of `group` or `prefix` selects the records.
 */

function notImplemented(method) {
  throw createError('RECORD_STORE_NOT_IMPLEMENTED', `RecordStore.${method}() must be implemented`, { status: 500 });
}

export class RecordStore {
  /** Expired records must never be returned. @param {string} key @returns {Promise<StoredRecord|undefined>} */
  async get(key) {
    return notImplemented('get');
  }

  /** Atomically creates a record. Returns false when a live record exists. @param {string} key @param {any} value @param {RecordWriteOptions} [options] @returns {Promise<boolean>} */
  async insert(key, value, options) {
    return notImplemented('insert');
  }

  /** Atomically replaces the record when its version still matches. @param {string} key @param {any} value @param {RecordWriteOptions & {version: number}} options @returns {Promise<boolean>} */
  async replace(key, value, options) {
    return notImplemented('replace');
  }

  /** Atomically reads and deletes a record, so only one caller ever gets it. @param {string} key @returns {Promise<StoredRecord|undefined>} */
  async take(key) {
    return notImplemented('take');
  }

  /** Deletes a record, optionally only when its version still matches. @param {string} key @param {{version?: number}} [options] @returns {Promise<boolean>} */
  async delete(key, options) {
    return notImplemented('delete');
  }

  /** Lists records by `(order, key)`. @param {RecordQuery} query @returns {Promise<StoredRecord[]>} */
  async list(query) {
    return notImplemented('list');
  }

  /** @param {{group?: string, prefix?: string}} query @returns {Promise<number>} */
  async count(query) {
    return notImplemented('count');
  }
}

/**
 * Single-process reference store for tests and local development. Values are
 * cloned on the way in and out, so callers cannot mutate stored state.
 */
export class InMemoryRecordStore extends RecordStore {
  /** @type {Map<string, StoredRecord>} */
  #records = new Map();
  #now;

  /** @param {{now?: () => number}} [options] */
  constructor({ now = () => Date.now() } = {}) {
    super();
    this.#now = now;
  }

  #live(key) {
    const record = this.#records.get(assertRecordKey(key));
    if (record?.expiresAt !== undefined && record.expiresAt <= this.#now()) {
      this.#records.delete(key);
      return undefined;
    }
    return record;
  }

  /** @param {string} key @returns {Promise<StoredRecord|undefined>} */
  async get(key) {
    const record = this.#live(key);
    return record && structuredClone(record);
  }

  /** @param {string} key @param {any} value @param {RecordWriteOptions} [options] @returns {Promise<boolean>} */
  async insert(key, value, { group, order = this.#now(), expiresAt } = {}) {
    if (this.#live(key)) {
      return false;
    }
    this.#records.set(key, structuredClone({ key, group, order, value, version: initialVersion(), expiresAt }));
    return true;
  }

  /** @param {string} key @param {any} value @param {RecordWriteOptions & {version: number}} options @returns {Promise<boolean>} */
  async replace(key, value, { version, group, order = this.#now(), expiresAt }) {
    if (this.#live(key)?.version !== version) {
      return false;
    }
    this.#records.set(key, structuredClone({ key, group, order, value, version: version + 1, expiresAt }));
    return true;
  }

  /** @param {string} key @returns {Promise<StoredRecord|undefined>} */
  async take(key) {
    const record = this.#live(key);
    this.#records.delete(key);
    return record;
  }

  /** @param {string} key @param {{version?: number}} [options] @returns {Promise<boolean>} */
  async delete(key, { version } = {}) {
    const record = this.#live(key);
    if (!record || (version !== undefined && record.version !== version)) {
      return false;
    }
    return this.#records.delete(key);
  }

  #matching({ group, prefix }) {
    assertRecordQuery({ group, prefix });
    return [...this.#records.keys()]
      .map((key) => this.#live(key))
      .filter((record) => record && (group === undefined ? record.key.startsWith(prefix) : record.group === group));
  }

  /** @param {RecordQuery} query @returns {Promise<StoredRecord[]>} */
  async list({ group, prefix, minOrder = -Infinity, maxOrder = Infinity, limit = 100, after, descending = false }) {
    const direction = descending ? -1 : 1;
    const compare = (a, b) => direction * (a.order - b.order || (a.key < b.key ? -1 : Number(a.key > b.key)));
    return this.#matching({ group, prefix })
      .filter((record) => record.order >= minOrder && record.order <= maxOrder && (after === undefined || compare(record, after) > 0))
      .sort(compare)
      .slice(0, limit)
      .map((record) => structuredClone(record));
  }

  /** @param {{group?: string, prefix?: string}} query @returns {Promise<number>} */
  async count(query) {
    return this.#matching(query).length;
  }

  /** Drops expired records. @returns {number} How many were removed. */
  prune() {
    const before = this.#records.size;
    for (const key of [...this.#records.keys()]) {
      this.#live(key);
    }
    return before - this.#records.size;
  }
}

/**
 * Optimistic read-modify-write. `change` receives the current record (or
 * undefined) and returns `{ value, group?, order?, expiresAt? }`, or undefined
 * to leave the record alone. It may run several times, so it must be free of
 * side effects. Throws `RECORD_STORE_CONTENTION` (503) instead of guessing when
 * other writers keep winning.
 *
 * @template T
 * @param {RecordStore} store
 * @param {string} key
 * @param {(record: StoredRecord|undefined) => ({value: T} & RecordWriteOptions)|undefined} change
 * @param {{attempts?: number}} [options]
 * @returns {Promise<T|undefined>} The written value.
 */
export async function updateRecord(store, key, change, { attempts = 20 } = {}) {
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    if (attempt > 0) {
      await new Promise((resolve) => { setTimeout(resolve, Math.random() * Math.min(50, 2 ** attempt)); });
    }
    const current = await store.get(key);
    const next = change(current);
    if (next === undefined) {
      return undefined;
    }
    const { value, ...options } = next;
    const written = current === undefined
      ? await store.insert(key, value, options)
      : await store.replace(key, value, { ...options, version: current.version });
    if (written) {
      return value;
    }
  }
  throw createError('RECORD_STORE_CONTENTION', 'The record is being changed by too many writers; try again', { status: 503 });
}

/** Iterates every record matching a query, page by page. @param {RecordStore} store @param {RecordQuery} query @returns {AsyncGenerator<StoredRecord>} */
export async function* iterateRecords(store, { limit = 100, ...query }) {
  let after = query.after;
  for (;;) {
    const page = await store.list({ ...query, limit, after });
    yield* page;
    if (page.length < limit) {
      return;
    }
    const { order, key } = page.at(-1);
    after = { order, key };
  }
}

/**
 * SHA-256 over length-delimited parts. Used for record keys built from
 * caller-supplied or secret values, so ids never collide across fields and raw
 * tokens, emails and provider ids are not readable from a key.
 * @param {...string} parts
 * @returns {string}
 */
export function hashKey(...parts) {
  const hash = createHash('sha256');
  for (const part of parts) {
    if (typeof part !== 'string' || part.length === 0) {
      throw createError('RECORD_STORE_INVALID_KEY', 'Record key parts must be non-empty strings', { status: 400 });
    }
    hash.update(`${Buffer.byteLength(part)}:`).update(part);
  }
  return hash.digest('base64url');
}

/**
 * Random first version for a record. Starting at a fixed number would let a
 * stale writer overwrite a record that was deleted and created again.
 * @returns {number}
 */
export function initialVersion() {
  return randomInt(1, 2 ** 47);
}

/** @param {any} store @returns {RecordStore} */
export function assertRecordStore(store) {
  if (['get', 'insert', 'replace', 'take', 'delete', 'list', 'count'].some((method) => typeof store?.[method] !== 'function')) {
    throw createError('RECORD_STORE_INVALID', 'store must implement the RecordStore contract', { status: 500 });
  }
  return store;
}

/** @param {unknown} key @returns {string} */
export function assertRecordKey(key) {
  if (typeof key !== 'string' || key.length === 0 || key.length > 512) {
    throw createError('RECORD_STORE_INVALID_KEY', 'Record keys must be strings of 1 to 512 characters', { status: 400 });
  }
  return key;
}

/** @param {{group?: string, prefix?: string}} query */
export function assertRecordQuery({ group, prefix }) {
  if ((group === undefined) === (prefix === undefined)) {
    throw createError('RECORD_STORE_INVALID_QUERY', 'Pass exactly one of group or prefix', { status: 500 });
  }
  assertRecordKey(group ?? prefix);
}
