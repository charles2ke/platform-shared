import { createError } from '../shared/errors.js';

/**
 * @typedef {{notification: any, scheduledFor: string, attempts?: number}} SchedulerEntry
 */

function notImplemented(method) {
  throw createError('NOTIFICATION_SCHEDULER_NOT_IMPLEMENTED', `NotificationScheduler.${method}() must be implemented`, { status: 500 });
}

/**
 * Contract for notification schedulers. Downstream apps back this with a real
 * queue (SQS, BullMQ, cron table) and pass the instance to `NotificationService`.
 */
export class NotificationScheduler {
  /** @param {any} notification @param {Date|string|number} scheduledFor @param {number} [attempts] @returns {Promise<SchedulerEntry>} */
  async enqueue(notification, scheduledFor) {
    return notImplemented('enqueue');
  }

  /** @param {Date|string|number} [now] @returns {Promise<SchedulerEntry[]>} */
  async dequeueDue(now) {
    return notImplemented('dequeueDue');
  }

  /**
   * Leasing schedulers also get the `leaseId` and resolve false when the entry was cancelled meanwhile.
   * @param {any} notification @param {Date|string|number} scheduledFor @param {number} attempts @param {string} [leaseId]
   * @returns {Promise<SchedulerEntry|false>}
   */
  async requeue(notification, scheduledFor, attempts, leaseId) {
    return notImplemented('requeue');
  }

  /** @param {string} notificationId @returns {Promise<number|boolean>} */
  async cancel(notificationId) {
    return notImplemented('cancel');
  }

  /** @param {Date|string|number} [now] @returns {Promise<number>} */
  async countPending(now) {
    return notImplemented('countPending');
  }

  /** @returns {Promise<SchedulerEntry[]>} */
  async list() {
    return notImplemented('list');
  }
}

/**
 * Reference scheduler used by tests, local development, and as a template for
 * queue-backed implementations. Entries are `{ notification, scheduledFor, attempts }`.
 */
export class InMemoryNotificationScheduler extends NotificationScheduler {
  #entries = [];

  /** @param {any} notification @param {Date|string|number} scheduledFor @param {number} [attempts] @returns {Promise<SchedulerEntry>} */
  async enqueue(notification, scheduledFor, attempts = 0) {
    const entry = {
      notification,
      scheduledFor: normalizeDate(scheduledFor).toISOString(),
      attempts: Number.isInteger(attempts) && attempts >= 0 ? attempts : 0
    };
    this.#entries.push(entry);
    return { ...entry };
  }

  /** @param {Date|string|number} [now] @returns {Promise<SchedulerEntry[]>} */
  async dequeueDue(now = new Date()) {
    const nowDate = normalizeDate(now);
    const due = [];
    const pending = [];
    for (const entry of this.#entries) {
      if (new Date(entry.scheduledFor) <= nowDate) {
        due.push(entry);
      } else {
        pending.push(entry);
      }
    }

    this.#entries = pending;
    return due.map((entry) => ({ ...entry }));
  }

  /** @param {any} notification @param {Date|string|number} scheduledFor @param {number} attempts @returns {Promise<SchedulerEntry>} */
  async requeue(notification, scheduledFor, attempts) {
    return this.enqueue(notification, scheduledFor, attempts);
  }

  /**
   * Drops every pending entry for a notification id.
   * @returns {Promise<number>} How many entries were cancelled.
   */
  async cancel(notificationId) {
    const remaining = this.#entries.filter((entry) => entry.notification?.id !== notificationId);
    const cancelled = this.#entries.length - remaining.length;
    this.#entries = remaining;
    return cancelled;
  }

  async countPending() {
    return this.#entries.length;
  }

  /** Returns a copy of pending entries, useful for assertions and dashboards. */
  async list() {
    return this.#entries.map((entry) => ({ ...entry }));
  }
}

function normalizeDate(value) {
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) {
    throw createError('NOTIFICATION_INVALID_SCHEDULE_TIME', 'Scheduled notification time must be a valid date value', { status: 400 });
  }

  return date;
}
