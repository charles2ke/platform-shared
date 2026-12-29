import { randomUUID } from 'node:crypto';
import { createError } from '../shared/errors.js';
import { assertRecordStore, hashKey, iterateRecords } from '../shared/record-store.js';
import { NotificationScheduler } from './scheduler.js';

const GROUP = 'sched';

/**
 * @typedef {import('./scheduler.js').SchedulerEntry & {leaseId?: string}} LeasedSchedulerEntry
 */

/**
 * Persistent scheduler for several worker processes. Due entries are leased
 * instead of removed: `NotificationService` acknowledges each one after it has
 * been delivered, re-queued or dead-lettered, so a crashed worker's entries
 * come back once the lease ends. Delivery is therefore at least once. A batch
 * must finish within `leaseMs`, otherwise another worker may send it too.
 */
export class RecordNotificationScheduler extends NotificationScheduler {
  #store;
  #leaseMs;
  #batchSize;

  /** @param {{store: import('../shared/record-store.js').RecordStore, leaseMs?: number, batchSize?: number}} options */
  constructor({ store, leaseMs = 10 * 60_000, batchSize = 25 }) {
    super();
    if (!Number.isInteger(leaseMs) || leaseMs < 1_000 || !Number.isInteger(batchSize) || batchSize < 1 || batchSize > 1_000) {
      throw createError('NOTIFICATION_INVALID_SCHEDULER_CONFIG', 'leaseMs must be at least 1000 and batchSize between 1 and 1000', { status: 500 });
    }
    this.#store = assertRecordStore(store);
    this.#leaseMs = leaseMs;
    this.#batchSize = batchSize;
  }

  /** @param {any} notification @param {Date|string|number} scheduledFor @param {number} [attempts] @returns {Promise<LeasedSchedulerEntry>} */
  async enqueue(notification, scheduledFor, attempts = 0) {
    const order = toTime(scheduledFor);
    const entry = { notification, scheduledFor: new Date(order).toISOString(), attempts };
    await this.#store.insert(`${prefixFor(notification?.id)}${randomUUID()}`, entry, { group: GROUP, order });
    return entry;
  }

  /**
   * Puts a leased entry back for a later attempt. False when the entry was
   * cancelled, or taken over by another worker, in the meantime.
   * @param {any} notification
   * @param {Date|string|number} scheduledFor
   * @param {number} attempts
   * @param {string} [leaseId]
   * @returns {Promise<LeasedSchedulerEntry|false>}
   */
  async requeue(notification, scheduledFor, attempts, leaseId) {
    if (leaseId === undefined) {
      return this.enqueue(notification, scheduledFor, attempts);
    }
    const order = toTime(scheduledFor);
    const entry = { notification, scheduledFor: new Date(order).toISOString(), attempts };
    const { key, version } = parseLease(leaseId);
    return await this.#store.replace(key, entry, { version, group: GROUP, order }) && entry;
  }

  /** @param {Date|string|number} [now] @returns {Promise<LeasedSchedulerEntry[]>} */
  async dequeueDue(now = new Date()) {
    const time = toTime(now);
    const due = await this.#store.list({ group: GROUP, maxOrder: time, limit: this.#batchSize });
    const leased = [];
    for (const { key, value, version } of due) {
      if (await this.#store.replace(key, value, { version, group: GROUP, order: time + this.#leaseMs })) {
        leased.push({ ...value, leaseId: `${version + 1}:${key}` });
      }
    }
    return leased;
  }

  /** Removes a processed entry. False when the lease was lost or the entry cancelled. @param {string} leaseId @returns {Promise<boolean>} */
  async acknowledge(leaseId) {
    const { key, version } = parseLease(leaseId);
    return this.#store.delete(key, { version });
  }

  /** @param {string} notificationId @returns {Promise<number>} */
  async cancel(notificationId) {
    let cancelled = 0;
    for await (const { key } of iterateRecords(this.#store, { prefix: prefixFor(notificationId) })) {
      cancelled += await this.#store.delete(key) ? 1 : 0;
    }
    return cancelled;
  }

  /** Includes entries leased by a running worker. @returns {Promise<number>} */
  async countPending() {
    return this.#store.count({ group: GROUP });
  }

  /** @returns {Promise<LeasedSchedulerEntry[]>} */
  async list() {
    const entries = [];
    for await (const { value } of iterateRecords(this.#store, { group: GROUP })) {
      entries.push(value);
    }
    return entries;
  }
}

function parseLease(leaseId) {
  const separator = leaseId.indexOf(':');
  return { key: leaseId.slice(separator + 1), version: Number(leaseId.slice(0, separator)) };
}

function prefixFor(notificationId) {
  return `sched:${notificationId === undefined ? 'anonymous' : hashKey(String(notificationId))}:`;
}

function toTime(value) {
  const time = new Date(value).getTime();
  if (Number.isNaN(time)) {
    throw createError('NOTIFICATION_INVALID_SCHEDULE_TIME', 'Scheduled notification time must be a valid date value', { status: 400 });
  }
  return time;
}
