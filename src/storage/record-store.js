import { createError, normalizeError } from '../shared/errors.js';
import { noopLogger } from '../shared/logger.js';
import { assertRecordKey, assertRecordQuery, initialVersion, RecordStore } from '../shared/record-store.js';
import { createResiliencePolicy } from '../shared/resilience.js';
import { decryptJSON, encryptJSON } from '../shared/crypto.js';

/**
 * @typedef {import('../shared/record-store.js').StoredRecord} StoredRecord
 * @typedef {import('../shared/record-store.js').RecordWriteOptions} RecordWriteOptions
 * @typedef {import('../shared/record-store.js').RecordQuery} RecordQuery
 */

function prefixUpperBound(prefix) {
  const characters = Array.from(prefix);
  for (let index = characters.length - 1; index >= 0; index -= 1) {
    const codePoint = characters[index].codePointAt(0);
    if (codePoint < 0x10ffff) {
      characters[index] = String.fromCodePoint(codePoint === 0xd7ff ? 0xe000 : codePoint + 1);
      return characters.slice(0, index + 1).join('');
    }
  }
  return undefined;
}

/**
 * `RecordStore` on one MongoDB collection, shared by every process of an app.
 * Values are encrypted at rest (AES-256-GCM) because they can hold PII and
 * credentials' metadata; keys, groups and timestamps stay readable. Call
 * `ensureIndexes()` before serving traffic: the unique index is what makes
 * `insert()` atomic, and therefore single-use tokens single-use.
 *
 * Reads are retried. Writes are not: after a lost acknowledgement a retry could
 * report the wrong winner, so the error is surfaced instead.
 */
export class MongoRecordStore extends RecordStore {
  #collection;
  #reads;
  #writes;
  #encryptionKey;
  #now;

  /**
   * @param {{collection?: any, encryptionKey?: string, logger?: {debug?: Function, info?: Function, warn?: Function, error?: Function}, timeoutMs?: number, retry?: object, breaker?: object, now?: () => number}} [options]
   */
  constructor({ collection, encryptionKey, logger = noopLogger, timeoutMs = 5_000, retry, breaker, now = () => Date.now() } = {}) {
    super();
    if (['findOne', 'insertOne', 'updateOne', 'findOneAndDelete', 'deleteOne', 'find', 'countDocuments'].some((method) => typeof collection?.[method] !== 'function')) {
      throw createError('MONGO_INVALID_COLLECTION', 'A MongoDB collection is required', { status: 500 });
    }
    if (typeof encryptionKey !== 'string' || encryptionKey.length < 16) {
      throw createError('MONGO_INVALID_ENCRYPTION_KEY', 'encryptionKey must be a string of at least 16 characters; records can carry PII and must be encrypted at rest', { status: 500 });
    }
    const shared = { timeoutMs, breaker: { failureThreshold: 5, resetTimeoutMs: 15_000, ...breaker }, bulkhead: { limit: 64, queueLimit: 2_000 }, logger };
    this.#collection = collection;
    this.#encryptionKey = encryptionKey;
    this.#now = now;
    this.#reads = createResiliencePolicy({ ...shared, name: 'mongo:records:read', retry: { retries: 2, baseDelayMs: 50, maxDelayMs: 1_000, ...retry } });
    this.#writes = createResiliencePolicy({ ...shared, name: 'mongo:records:write', retry: { retries: 0 } });
  }

  async ensureIndexes() {
    if (typeof this.#collection.createIndex !== 'function') {
      return false;
    }
    await this.#collection.createIndex({ key: 1 }, { unique: true });
    await this.#collection.createIndex({ group: 1, order: 1, key: 1 });
    await this.#collection.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 });
    return true;
  }

  // Mongo's TTL monitor runs about once a minute, so expiry is also a filter.
  #live() {
    return { $or: [{ expiresAt: null }, { expiresAt: { $gt: new Date(this.#now()) } }] };
  }

  #fields(key, value, { group, order = this.#now(), expiresAt }) {
    return {
      group: group ?? null,
      order,
      expiresAt: expiresAt === undefined ? null : new Date(expiresAt),
      // The key is sealed with the value, so records cannot be swapped.
      encrypted: encryptJSON({ key, value }, this.#encryptionKey)
    };
  }

  /** @returns {StoredRecord|undefined} */
  #toRecord(document) {
    if (!document) {
      return undefined;
    }
    const sealed = decryptJSON(document.encrypted, this.#encryptionKey);
    if (sealed.key !== document.key) {
      throw createError('CRYPTO_DECRYPT_FAILED', 'record does not belong to its key', { status: 500 });
    }
    return {
      key: document.key,
      group: document.group ?? undefined,
      order: document.order,
      value: sealed.value,
      version: document.version,
      expiresAt: document.expiresAt ? new Date(document.expiresAt).getTime() : undefined
    };
  }

  /** @param {string} key @returns {Promise<StoredRecord|undefined>} */
  async get(key) {
    assertRecordKey(key);
    return this.#toRecord(await this.#reads.execute((signal) => this.#collection.findOne({ key, ...this.#live() }, { signal })));
  }

  /** @param {string} key @param {any} value @param {RecordWriteOptions} [options] @returns {Promise<boolean>} */
  async insert(key, value, options = {}) {
    assertRecordKey(key);
    const document = { key, version: initialVersion(), ...this.#fields(key, value, options) };
    return this.#writes.execute(async (signal) => {
      try {
        await this.#collection.deleteOne({ key, expiresAt: { $ne: null, $lte: new Date(this.#now()) } }, { signal });
        await this.#collection.insertOne(document, { signal });
        return true;
      } catch (error) {
        // A duplicate key is an answer, not an outage: keep it off the breaker.
        if (error?.code === 11000) {
          return false;
        }
        throw normalizeError(error, 'RECORD_STORE_FAILED');
      }
    });
  }

  /** @param {string} key @param {any} value @param {RecordWriteOptions & {version: number}} options @returns {Promise<boolean>} */
  async replace(key, value, { version, ...options }) {
    assertRecordKey(key);
    const result = await this.#writes.execute((signal) => this.#collection.updateOne(
      { key, version, ...this.#live() },
      { $set: { ...this.#fields(key, value, options), version: version + 1 } },
      { signal }
    ));
    return result?.matchedCount === 1;
  }

  /** @param {string} key @returns {Promise<StoredRecord|undefined>} */
  async take(key) {
    assertRecordKey(key);
    const result = await this.#writes.execute((signal) => this.#collection.findOneAndDelete({ key, ...this.#live() }, { signal }));
    // Drivers before v6 wrap the document in `{ value }`.
    return this.#toRecord(result && Object.hasOwn(result, 'value') ? result.value : result);
  }

  /** @param {string} key @param {{version?: number}} [options] @returns {Promise<boolean>} */
  async delete(key, { version } = {}) {
    assertRecordKey(key);
    const result = await this.#writes.execute((signal) => this.#collection.deleteOne({ key, ...(version === undefined ? {} : { version }), ...this.#live() }, { signal }));
    return (result?.deletedCount ?? 0) > 0;
  }

  #selection({ group, prefix }) {
    assertRecordQuery({ group, prefix });
    if (group !== undefined) {
      return { group };
    }
    const upperBound = prefixUpperBound(prefix);
    return upperBound === undefined ? { key: { $gte: prefix } } : { key: { $gte: prefix, $lt: upperBound } };
  }

  /** @param {RecordQuery} query @returns {Promise<StoredRecord[]>} */
  async list({ group, prefix, minOrder, maxOrder, limit = 100, after, descending = false }) {
    const conditions = [this.#selection({ group, prefix }), this.#live()];
    if (limit === 0) {
      return [];
    }
    if (minOrder !== undefined) {
      conditions.push({ order: { $gte: minOrder } });
    }
    if (maxOrder !== undefined) {
      conditions.push({ order: { $lte: maxOrder } });
    }
    const beyond = descending ? '$lt' : '$gt';
    if (after !== undefined) {
      conditions.push({ $or: [{ order: { [beyond]: after.order } }, { order: after.order, key: { [beyond]: after.key } }] });
    }
    const direction = descending ? -1 : 1;
    const documents = await this.#reads.execute((signal) => this.#collection
      .find({ $and: conditions }, { signal })
      .sort({ order: direction, key: direction })
      .limit(Math.min(limit, 1_000))
      .toArray());
    return documents.map((document) => this.#toRecord(document));
  }

  /** @param {{group?: string, prefix?: string}} query @returns {Promise<number>} */
  async count(query) {
    const selection = this.#selection(query);
    return this.#reads.execute((signal) => this.#collection.countDocuments({ $and: [selection, this.#live()] }, { signal }));
  }

  stats() {
    return { reads: this.#reads.stats(), writes: this.#writes.stats() };
  }
}
