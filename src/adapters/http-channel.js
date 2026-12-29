import { createError, normalizeError } from '../shared/errors.js';
import { ChannelAdapter } from '../notifications/mock-adapter.js';
import { DELIVERY_STATUS } from '../notifications/types.js';

/**
 * @typedef {{ok?: boolean, status?: number, headers?: {get?: (name: string) => string|null}, json?: () => Promise<any>}} HttpResponseLike
 */

const RETRYABLE_STATUSES = new Set([408, 425, 429]);

/**
 * Concrete channel adapter that POSTs a rendered notification to an HTTP
 * provider (SendGrid-style transactional APIs, SMS gateways, push relays, or an
 * app's own webhook). Downstream repos usually only need to supply `endpoint`,
 * `headers`, and an optional `transform` for the provider payload shape.
 *
 * Failures carry `details.retryable`: true for timeouts, throttling (429) and
 * 5xx responses, false for requests the provider will never accept. Services
 * created with `skipPermanentFailures` use it to stop retrying.
 */
export class HttpChannelAdapter extends ChannelAdapter {
  /**
   * @param {{channel?: string, endpoint?: string, headers?: Record<string, string>|((message: import('../notifications/mock-adapter.js').NotificationMessage) => Record<string, string>|Promise<Record<string, string>>), fetchImpl?: any, transform?: any, timeoutMs?: number, encoding?: 'json'|'form', messageId?: (body: any) => string|undefined, describeError?: (body: any, status: number) => {code?: string, retryable?: boolean}}} [options]
   */
  constructor({ channel, endpoint, headers = {}, fetchImpl = globalThis.fetch, transform, timeoutMs, encoding = 'json', messageId, describeError } = {}) {
    super({ channel });
    if (typeof endpoint !== 'string' || endpoint.length === 0) {
      throw createError('NOTIFICATION_ADAPTER_MISCONFIGURED', 'HttpChannelAdapter requires an endpoint', { status: 500 });
    }
    if (typeof fetchImpl !== 'function') {
      throw createError('NOTIFICATION_ADAPTER_MISCONFIGURED', 'HttpChannelAdapter requires a fetch implementation', { status: 500 });
    }
    if (transform !== undefined && typeof transform !== 'function') {
      throw createError('NOTIFICATION_ADAPTER_MISCONFIGURED', 'HttpChannelAdapter transform must be a function', { status: 500 });
    }
    if (!['json', 'form'].includes(encoding)) {
      throw createError('NOTIFICATION_ADAPTER_MISCONFIGURED', 'HttpChannelAdapter encoding must be json or form', { status: 500 });
    }

    this.endpoint = endpoint;
    this.headers = headers;
    this.fetchImpl = fetchImpl;
    this.transform = transform;
    this.timeoutMs = timeoutMs;
    this.encoding = encoding;
    this.messageId = messageId;
    this.describeError = describeError;
  }

  /**
   * @param {import('../notifications/mock-adapter.js').NotificationMessage} message
   * @returns {Promise<import('../notifications/mock-adapter.js').ChannelDelivery>}
   */
  async send(message) {
    const payload = this.transform ? this.transform(message) : message;
    const headers = typeof this.headers === 'function' ? await this.headers(message) : this.headers;
    const response = await this.#post(payload, headers);
    if (!response?.ok) {
      const status = response?.status;
      const described = this.describeError?.(await readBody(response), status) ?? {};
      throw createError('NOTIFICATION_PROVIDER_ERROR', `${this.channel ?? 'provider'} responded with ${response?.status ?? 'no status'}`, {
        status: 502,
        details: {
          channel: this.channel,
          providerStatus: status,
          ...(described.code === undefined ? {} : { providerCode: described.code }),
          retryable: described.retryable ?? (status === undefined || status >= 500 || RETRYABLE_STATUSES.has(status))
        }
      });
    }

    return {
      channel: this.channel,
      status: DELIVERY_STATUS.SENT,
      providerMessageId: await readProviderMessageId(response, this.messageId),
      sentAt: new Date().toISOString()
    };
  }

  async #post(payload, headers) {
    const form = this.encoding === 'form';
    const signal = this.timeoutMs === undefined ? undefined : AbortSignal.timeout(this.timeoutMs);
    try {
      return await this.fetchImpl(this.endpoint, {
        method: 'POST',
        headers: { 'content-type': form ? 'application/x-www-form-urlencoded' : 'application/json', ...headers },
        body: form ? new URLSearchParams(payload).toString() : JSON.stringify(payload),
        signal
      });
    } catch (error) {
      throw createError('NOTIFICATION_PROVIDER_UNREACHABLE', `${this.channel ?? 'provider'} request failed`, {
        status: 502,
        details: { channel: this.channel, retryable: true },
        cause: normalizeError(error)
      });
    }
  }
}

async function readBody(response) {
  try {
    return await response?.json?.();
  } catch {
    return undefined;
  }
}

async function readProviderMessageId(response, messageId) {
  const header = response.headers?.get?.('x-message-id');
  if (header) {
    return header;
  }
  const body = await readBody(response);
  return messageId?.(body) ?? body?.id ?? body?.messageId ?? undefined;
}
