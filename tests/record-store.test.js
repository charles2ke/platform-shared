import assert from 'node:assert/strict';
import test from 'node:test';
import {
  createAuditor,
  createError,
  hashKey,
  InMemoryAuditSink,
  InMemoryRecordStore,
  iterateRecords,
  RecordStore,
  updateRecord
} from '../src/shared/index.js';
import { MongoRecordStore } from '../src/storage/index.js';
import { createFakeCollection } from './helpers/fake-mongo.js';
import { assertRecordStoreContract } from './helpers/record-store-contract.js';

const encryptionKey = 'record-store-test-key-0123456789';

test('in-memory record store meets the contract', () => assertRecordStoreContract((options) => new InMemoryRecordStore(options)));

test('Mongo record store meets the contract', () => assertRecordStoreContract((options) => new MongoRecordStore({ collection: createFakeCollection(), encryptionKey, ...options })));

test('Mongo record store uses Unicode-safe prefix ranges and zero limits', async () => {
  const collection = createFakeCollection();
  let findFilter;
  const originalFind = collection.find.bind(collection);
  collection.find = (filter, options) => {
    findFilter = filter;
    return originalFind(filter);
  };
  const store = new MongoRecordStore({ collection, encryptionKey });
  await store.insert('😀-one', 1);
  await store.insert('😀-two', 2);
  await store.insert('😁-other', 3);

  assert.deepEqual((await store.list({ prefix: '😀', limit: 0 })).map(({ key }) => key), []);
  assert.deepEqual((await store.list({ prefix: '😀' })).map(({ key }) => key), ['😀-one', '😀-two']);
  assert.deepEqual(findFilter.$and[0].key, { $gte: '😀', $lt: '😁' });

  await store.insert('prefix\uD7FF-one', 4);
  await store.insert('prefix\uE000-other', 5);
  assert.deepEqual((await store.list({ prefix: 'prefix\uD7FF' })).map(({ key }) => key), ['prefix\uD7FF-one']);
  assert.deepEqual(findFilter.$and[0].key, { $gte: 'prefix\uD7FF', $lt: 'prefix\uE000' });
  assert.equal(await store.count({ prefix: 'prefix\uD7FF' }), 1);
});

test('Mongo record store propagates the resilience abort signal', async () => {
  const collection = createFakeCollection();
  const seen = [];
  for (const method of ['findOne', 'insertOne', 'updateOne', 'findOneAndDelete', 'deleteOne', 'countDocuments']) {
    const original = collection[method].bind(collection);
    collection[method] = async (...args) => {
      seen.push([method, args.at(-1)?.signal]);
      return original(...args);
    };
  }
  const originalFind = collection.find.bind(collection);
  collection.find = (filter, options) => {
    seen.push(['find', options?.signal]);
    return originalFind(filter);
  };

  const store = new MongoRecordStore({ collection, encryptionKey, retry: { retries: 0 } });
  await store.insert('signal', 1);
  await store.get('signal');
  await store.replace('signal', 2, { version: (await store.get('signal')).version });
  await store.list({ prefix: 'sig' });
  await store.count({ prefix: 'sig' });
  await store.take('signal');

  assert.equal(seen.length >= 7, true);
  assert.ok(seen.every(([, signal]) => signal instanceof AbortSignal));
});

test('Mongo records are encrypted and bound to their key', async () => {
  const collection = createFakeCollection();
  const store = new MongoRecordStore({ collection, encryptionKey });
  await store.insert('one', { email: 'ada@example.com' });
  await store.insert('two', { email: 'bob@example.com' });
  assert.doesNotMatch(JSON.stringify(collection.documents), /ada@/);

  collection.documents[1].encrypted = collection.documents[0].encrypted;
  await assert.rejects(store.get('two'), { code: 'CRYPTO_DECRYPT_FAILED' });
  assert.throws(() => new MongoRecordStore({ collection, encryptionKey: 'short' }), { code: 'MONGO_INVALID_ENCRYPTION_KEY' });
});

test('record store base class and helpers fail loudly', async () => {
  await assert.rejects(new RecordStore().get('a'), { code: 'RECORD_STORE_NOT_IMPLEMENTED' });
  assert.notEqual(hashKey('ab', 'c'), hashKey('a', 'bc'));
  assert.throws(() => hashKey('a', ''), { code: 'RECORD_STORE_INVALID_KEY' });

  const store = new InMemoryRecordStore();
  store.replace = async () => false;
  await store.insert('busy', 1);
  await assert.rejects(updateRecord(store, 'busy', () => ({ value: 2 }), { attempts: 2 }), { code: 'RECORD_STORE_CONTENTION' });
});

test('in-memory records can be pruned and are isolated from callers', async () => {
  let time = 0;
  const store = new InMemoryRecordStore({ now: () => time });
  const value = { list: [1] };
  await store.insert('a', value, { expiresAt: 10 });
  value.list.push(2);
  assert.deepEqual((await store.get('a')).value, { list: [1] });
  time = 10;
  assert.equal(store.prune(), 1);
});

test('record iteration continues after non-final short pages', async () => {
  const store = new InMemoryRecordStore();
  for (let index = 0; index < 5; index += 1) {
    await store.insert(`record-${index}`, index, { group: 'short-pages', order: index });
  }
  const list = store.list.bind(store);
  store.list = (query) => list({ ...query, limit: Math.min(query.limit, 1) });

  const records = [];
  for await (const { key } of iterateRecords(store, { group: 'short-pages', limit: 3 })) {
    records.push(key);
  }
  assert.deepEqual(records, Array.from({ length: 5 }, (_, index) => `record-${index}`));
});

test('auditor records outcomes, redacts details and survives a failing sink', async () => {
  const sink = new InMemoryAuditSink();
  const auditor = createAuditor(sink);
  await auditor.run({ action: 'a', details: { password: 'hunter2' } }, async () => 'ok', { describe: (result) => ({ target: result }) });
  await assert.rejects(auditor.run({ action: 'b' }, () => { throw createError('NO', 'no', { status: 403 }); }));
  await assert.rejects(auditor.run({ action: 'c' }, () => { throw new Error('boom'); }));
  assert.deepEqual(sink.events.map(({ action, outcome, target }) => [action, outcome, target]), [['a', 'success', 'ok'], ['b', 'denied', undefined], ['c', 'failure', undefined]]);
  assert.doesNotMatch(JSON.stringify(sink.events), /hunter2/);

  const warnings = [];
  const broken = createAuditor({ record: async () => { throw new Error('down'); } }, { logger: { warn: (message) => warnings.push(message) } });
  assert.equal(await broken.run({ action: 'd' }, () => 1), 1);
  await new Promise((resolve) => { setImmediate(resolve); });
  assert.deepEqual(warnings, ['Audit sink failed']);
  assert.throws(() => createAuditor({}), { code: 'AUDIT_INVALID_SINK' });
});
