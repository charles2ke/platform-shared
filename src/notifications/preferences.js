import { createError } from '../shared/errors.js';
import { assertRecordStore, hashKey, updateRecord } from '../shared/record-store.js';
import { normalizeQuietHours, quietHoursFromProfile } from './quiet-hours.js';
import { CHANNELS } from './types.js';

/**
 * @typedef {{optOutAll?: boolean, channels?: Record<string, boolean>, categories?: Record<string, boolean|Record<string, boolean>>, quietHours?: object}} NotificationPreferences
 *   Anything not mentioned is allowed. `categories.<name>` is `false`, or an
 *   object with a value per channel.
 * @typedef {{get: (recipientId: string) => Promise<NotificationPreferences|undefined>|NotificationPreferences|undefined}} NotificationPreferencesLike
 */

const SUPPORTED_CHANNELS = new Set(Object.values(CHANNELS));

/** Only `true` or a missing value allows delivery, so malformed data never overrides an opt-out. */
function allows(value) {
  return value === undefined || value === true;
}

/**
 * Whether a recipient accepts a category on a channel.
 * @param {NotificationPreferences|undefined} preferences
 * @param {{channel: string, category?: string}} message
 * @returns {boolean}
 */
export function isChannelAllowed(preferences, { channel, category }) {
  if (!preferences) {
    return true;
  }
  const { optOutAll, channels, categories } = preferences;
  if (optOutAll !== undefined && optOutAll !== false) {
    return false;
  }
  if (!allows(own(channels, channel))) {
    return false;
  }
  const rule = category === undefined ? undefined : own(categories, category);
  return rule !== null && typeof rule === 'object' ? allows(own(rule, channel)) : allows(rule);
}

/**
 * The user a notification is for: `to.userId`. Preferences, digests and the
 * inbox are kept per user, so they refuse a notification without one.
 * @param {import('./mock-adapter.js').NotificationMessage} notification
 * @returns {string}
 */
export function requireRecipientId(notification) {
  const id = notification.to?.userId;
  if (typeof id !== 'string' || id.length === 0) {
    throw createError('NOTIFICATION_RECIPIENT_REQUIRED', 'The notification needs to.userId', { status: 400, details: { retryable: false } });
  }
  return id;
}

function own(value, key) {
  return value && Object.hasOwn(value, key) ? value[key] : undefined;
}

/**
 * Reads `preferences.notifications` and `preferences.quietHours` from a
 * canonical profile.
 * @param {any} profile
 * @returns {NotificationPreferences}
 */
export function notificationPreferencesFromProfile(profile) {
  const { optOutAll, channels, categories } = profile?.preferences?.notifications ?? {};
  return { optOutAll, channels, categories, quietHours: quietHoursFromProfile(profile) };
}

/**
 * Stores preferences separately from profiles. `set()` replaces them as a
 * whole; the app must check that the caller may change this recipient.
 * @param {{store: import('../shared/record-store.js').RecordStore}} options
 */
export function createNotificationPreferences({ store }) {
  assertRecordStore(store);
  const keyFor = (recipientId) => `prefs:${hashKey(recipientId)}`;
  return {
    /** @param {string} recipientId @returns {Promise<NotificationPreferences|undefined>} */
    async get(recipientId) {
      return (await store.get(keyFor(recipientId)))?.value;
    },
    /** @param {string} recipientId @param {NotificationPreferences} preferences @returns {Promise<NotificationPreferences>} */
    async set(recipientId, preferences) {
      const value = validate(preferences);
      await updateRecord(store, keyFor(recipientId), () => ({ value }));
      return value;
    }
  };
}

function validate(preferences) {
  const invalid = (message) => createError('NOTIFICATION_INVALID_PREFERENCES', message, { status: 400 });
  const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
  function assertChannels(value, name) {
    if (!isObject(value) || Object.entries(value).some(([channel, allowed]) => !SUPPORTED_CHANNELS.has(channel) || typeof allowed !== 'boolean')) {
      throw invalid(`${name} must map known channels to true or false`);
    }
  }

  if (!isObject(preferences)) {
    throw invalid('Preferences must be an object');
  }
  const { optOutAll = false, channels = {}, categories = {}, quietHours } = preferences;
  if (typeof optOutAll !== 'boolean') {
    throw invalid('optOutAll must be true or false');
  }
  assertChannels(channels, 'channels');
  if (!isObject(categories) || Object.keys(categories).length > 100) {
    throw invalid('categories must be an object with at most 100 entries');
  }
  for (const rule of Object.values(categories)) {
    if (typeof rule !== 'boolean') {
      assertChannels(rule, 'Each category');
    }
  }
  if (!quietHours) {
    return { optOutAll, channels, categories };
  }
  const { start, end, timezone } = normalizeQuietHours(quietHours);
  return { optOutAll, channels, categories, quietHours: { start, end, timezone } };
}
