import assert from 'node:assert/strict';
import test from 'node:test';
import { createOneTimeTokenService, ONE_TIME_TOKEN_PURPOSE } from '../src/auth/index.js';
import { InMemoryRecordStore } from '../src/shared/index.js';

const purpose = ONE_TIME_TOKEN_PURPOSE.PASSWORD_RESET;
const subject = 'u1';

test('revoking a superseded token leaves the current token usable', async () => {
  const tokens = createOneTimeTokenService({ store: new InMemoryRecordStore() });
  const old = await tokens.issue({ purpose, subject });
  const current = await tokens.issue({ purpose, subject });

  assert.equal(await tokens.revoke({ purpose, subject, token: old.token }), 0);
  assert.equal((await tokens.consume({ purpose, token: current.token })).subject, subject);
});

test('revoking the exact current token prevents its use', async () => {
  const tokens = createOneTimeTokenService({ store: new InMemoryRecordStore() });
  const { token } = await tokens.issue({ purpose, subject });

  assert.equal(await tokens.revoke({ purpose, subject, token }), 1);
  await assert.rejects(tokens.consume({ purpose, token }), { code: 'AUTH_INVALID_ONE_TIME_TOKEN' });
});

test('a replacement issued between the revoke lookup and delete survives', async () => {
  const store = new InMemoryRecordStore();
  const tokens = createOneTimeTokenService({ store });
  const current = await tokens.issue({ purpose, subject });
  const remove = store.delete.bind(store);
  let replacement;
  store.delete = async (key, options) => {
    store.delete = remove;
    replacement = await tokens.issue({ purpose, subject });
    return remove(key, options);
  };

  assert.equal(await tokens.revoke({ purpose, subject, token: current.token }), 0);
  assert.equal((await tokens.consume({ purpose, token: replacement.token })).subject, subject);
});
