import { createError } from './errors.js';

/** Internal: HTTPS-only JSON requests to identity providers. */

/** Accepts https URLs, plus plain http on loopback for local development. */
export function assertSecureUrl(value, name) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw createError('INVALID_URL', `${name} must be an absolute URL`, { status: 500 });
  }
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) {
    throw createError('INVALID_URL', `${name} must use https`, { status: 500 });
  }
  return url.href;
}

/**
 * @param {string} url
 * @param {{fetchImpl?: any, timeoutMs?: number, name: string, init?: object}} options
 * @returns {Promise<{ok: boolean, status: number, body: any}>}
 */
export async function fetchJson(url, { fetchImpl = globalThis.fetch, timeoutMs = 5_000, name, init = {} }) {
  try {
    // Redirects are refused: they could forward credentials to another host.
    const response = await fetchImpl(url, { redirect: 'error', signal: AbortSignal.timeout(timeoutMs), ...init, headers: { accept: 'application/json', ...init.headers } });
    const body = await response.json();
    return { ok: response.ok, status: response.status, body };
  } catch (cause) {
    throw createError('UPSTREAM_REQUEST_FAILED', `${name} request failed`, { status: 502, cause });
  }
}
