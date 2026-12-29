import assert from 'node:assert/strict';
import { iterateRecords, updateRecord } from '../../src/shared/index.js';

/**
 * Behaviour every RecordStore must have. `create({ now })` returns a store on
 * empty storage.
 */
export async function assertRecordStoreContract(create) {
  let time = 1_000_000;
  const store = await create({ now: () => time });

  assert.equal(await store.get('a'), undefined);
  assert.equal(await store.insert('a', { n: 1 }, { group: 'g', order: 2 }), true);
  assert.equal(await store.insert('a', { n: 2 }), false);
  const first = await store.get('a');
  assert.deepEqual([first.value, first.group, first.order], [{ n: 1 }, 'g', 2]);

  assert.equal(await store.replace('a', { n: 3 }, { version: first.version, group: 'g', order: 2 }), true);
  assert.equal(await store.replace('a', { n: 4 }, { version: first.version, group: 'g', order: 2 }), false);
  assert.equal(await store.delete('a', { version: first.version }), false);
  assert.deepEqual((await store.get('a')).value, { n: 3 });

  // A stale version must not match a record that was deleted and recreated.
  const stale = await store.get('a');
  assert.equal(await store.delete('a'), true);
  assert.equal(await store.delete('a'), false);
  await store.insert('a', { n: 5 }, { group: 'g', order: 2 });
  assert.equal(await store.replace('a', { n: 6 }, { version: stale.version }), false);

  await store.insert('b', 'b', { group: 'g', order: 1 });
  await store.insert('c', 'c', { group: 'g', order: 2 });
  await store.insert('other', 'x', { group: 'h', order: 0 });
  const keys = async (query) => (await store.list(query)).map(({ key }) => key);
  assert.deepEqual(await keys({ group: 'g' }), ['b', 'a', 'c']);
  assert.deepEqual(await keys({ group: 'g', descending: true, limit: 2 }), ['c', 'a']);
  assert.deepEqual(await keys({ group: 'g', minOrder: 2 }), ['a', 'c']);
  assert.deepEqual(await keys({ group: 'g', maxOrder: 1 }), ['b']);
  assert.deepEqual(await keys({ prefix: 'ot' }), ['other']);
  assert.equal(await store.count({ group: 'g' }), 3);
  const paged = [];
  for await (const { key } of iterateRecords(store, { group: 'g', limit: 1 })) {
    paged.push(key);
  }
  assert.deepEqual(paged, ['b', 'a', 'c']);
  await assert.rejects(async () => store.list({}), { code: 'RECORD_STORE_INVALID_QUERY' });
  await assert.rejects(async () => store.get(''), { code: 'RECORD_STORE_INVALID_KEY' });

  await store.insert('short', 1, { group: 'e', expiresAt: time + 1_000 });
  time += 1_000;
  assert.equal(await store.get('short'), undefined);
  assert.equal(await store.take('short'), undefined);
  assert.equal(await store.count({ group: 'e' }), 0);
  assert.equal(await store.insert('short', 2), true);

  // Exactly one winner, whatever the interleaving.
  const inserted = await Promise.all(Array.from({ length: 10 }, (_, index) => store.insert('race', index)));
  assert.equal(inserted.filter(Boolean).length, 1);
  const taken = await Promise.all(Array.from({ length: 10 }, () => store.take('race')));
  assert.equal(taken.filter(Boolean).length, 1);
  await Promise.all(Array.from({ length: 8 }, () => updateRecord(store, 'counter', (record) => ({ value: (record?.value ?? 0) + 1 }))));
  assert.equal((await store.get('counter')).value, 8);
}
