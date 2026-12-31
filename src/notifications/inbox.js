import { randomUUID } from 'node:crypto';
import { createError } from '../shared/errors.js';
import { assertRecordStore, hashKey, iterateRecords, updateRecord } from '../shared/record-store.js';
import { ChannelAdapter } from './mock-adapter.js';
import { requireRecipientId } from './preferences.js';
import { CHANNELS, DELIVERY_STATUS } from './types.js';

/**
 * @typedef {{id: string, title?: string, body: string, category?: string, data?: any, createdAt: string, readAt?: string}} InboxItem
 */

/**
 * In-app inbox. Every method takes the recipient id, which must come from the
 * signed-in principal and never from the request.
 *
 * @param {{store: import('../shared/record-store.js').RecordStore, retentionSeconds?: number, now?: () => number}} options
 */
export function createInbox({ store, retentionSeconds = 90 * 86_400, now = () => Date.now() }) {
  assertRecordStore(store);
  const prefixFor = (recipientId) => `inbox:${hashKey(recipientId)}`;
  const keyFor = (recipientId, id) => `${prefixFor(recipientId)}:${hashKey(id)}`;
  const groupFor = (recipientId, read) => `${prefixFor(recipientId)}:${read ? 'read' : 'unread'}`;

  async function setRead(recipientId, key, read) {
    let found = false;
    await updateRecord(store, key, (record) => {
      found = record !== undefined;
      if (!record || (record.value.readAt !== undefined) === read) {
        return undefined;
      }
      const { readAt, ...item } = record.value;
      return {
        value: read ? { ...item, readAt: new Date(now()).toISOString() } : item,
        group: groupFor(recipientId, read),
        order: record.order,
        expiresAt: record.expiresAt
      };
    });
    return found;
  }

  return {
    /**
     * Adds an item. Adding the same id and content again changes nothing, so
     * delivery retries are safe; new content replaces the item as unread.
     * @param {string} recipientId
     * @param {{id?: string, title?: string, body?: string, category?: string, data?: any}} input
     * @returns {Promise<string>} The item id.
     */
    async add(recipientId, { id = randomUUID(), title, body = '', category, data }) {
      const content = { title, body, category, data };
      await updateRecord(store, keyFor(recipientId, id), (record) => {
        if (record && sameContent(record.value, content)) {
          return undefined;
        }
        const time = now();
        return {
          value: { id, ...content, createdAt: new Date(time).toISOString() },
          group: groupFor(recipientId, false),
          order: time,
          expiresAt: time + retentionSeconds * 1_000
        };
      });
      return id;
    },

    /**
     * Newest first.
     * @param {string} recipientId
     * @param {{unreadOnly?: boolean, limit?: number, cursor?: string}} [options]
     * @returns {Promise<{items: InboxItem[], nextCursor?: string}>}
     */
    async list(recipientId, { unreadOnly = false, limit = 20, cursor } = {}) {
      if (!Number.isInteger(limit) || limit < 1 || limit > 100) {
        throw createError('INBOX_INVALID_LIMIT', 'limit must be an integer from 1 to 100', { status: 400 });
      }
      const after = decodeCursor(cursor);
      const groups = unreadOnly ? [false] : [false, true];
      const records = [];
      for (const read of groups) {
        let fetched = 0;
        for await (const record of iterateRecords(store, {
          group: groupFor(recipientId, read),
          descending: true,
          after,
          limit: limit + 1
        })) {
          records.push(record);
          fetched += 1;
          if (fetched === limit + 1) {
            break;
          }
        }
      }
      // An item marked read between the two queries shows up in both.
      const accumulated = [...new Map(records.map((record) => [record.key, record])).values()]
        .sort((a, b) => b.order - a.order || (a.key < b.key ? 1 : -1));
      const page = accumulated.slice(0, limit);
      const last = page.at(-1);
      return {
        items: page.map(({ value }) => value),
        nextCursor: accumulated.length > limit && last ? Buffer.from(JSON.stringify([last.order, last.key])).toString('base64url') : undefined
      };
    },

    /** @param {string} recipientId @returns {Promise<number>} */
    async unreadCount(recipientId) {
      return store.count({ group: groupFor(recipientId, false) });
    },

    /** @param {string} recipientId @param {string} id @returns {Promise<boolean>} False when there is no such item. */
    async markRead(recipientId, id) {
      return setRead(recipientId, keyFor(recipientId, id), true);
    },

    /** @param {string} recipientId @param {string} id @returns {Promise<boolean>} */
    async markUnread(recipientId, id) {
      return setRead(recipientId, keyFor(recipientId, id), false);
    },

    /** Marks everything that has arrived so far. @param {string} recipientId @returns {Promise<number>} */
    async markAllRead(recipientId) {
      let marked = 0;
      for await (const { key } of iterateRecords(store, { group: groupFor(recipientId, false), maxOrder: now() })) {
        marked += await setRead(recipientId, key, true) ? 1 : 0;
      }
      return marked;
    },

    /** @param {string} recipientId @param {string} id @returns {Promise<boolean>} */
    async remove(recipientId, id) {
      return store.delete(keyFor(recipientId, id));
    }
  };
}

/** Delivers to the inbox of `to.userId`; register it as `adapters.inbox`. */
export class InboxChannelAdapter extends ChannelAdapter {
  /** @param {{inbox: ReturnType<typeof createInbox>}} options */
  constructor({ inbox }) {
    super({ channel: CHANNELS.INBOX });
    this.inbox = inbox;
  }

  /** @param {import('./mock-adapter.js').NotificationMessage} message @returns {Promise<import('./mock-adapter.js').ChannelDelivery>} */
  async send(message) {
    const providerMessageId = await this.inbox.add(requireRecipientId(message), {
      id: message.id,
      title: message.subject,
      body: message.body,
      category: message.category,
      data: message.data
    });
    return { channel: this.channel, status: DELIVERY_STATUS.SENT, providerMessageId, sentAt: new Date().toISOString() };
  }
}

function sameContent(a, b) {
  return JSON.stringify([a.title, a.body, a.category, a.data]) === JSON.stringify([b.title, b.body, b.category, b.data]);
}

function decodeCursor(cursor) {
  if (cursor === undefined) {
    return undefined;
  }
  try {
    const [order, key] = JSON.parse(Buffer.from(cursor, 'base64url').toString());
    if (Number.isFinite(order) && typeof key === 'string') {
      return { order, key };
    }
  } catch {
    // Reported below.
  }
  throw createError('INBOX_INVALID_CURSOR', 'cursor is not valid', { status: 400 });
}
