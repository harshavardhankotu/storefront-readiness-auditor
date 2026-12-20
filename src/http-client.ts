import { validateAndResolveUrl, SsrfError } from './ssrf.js';
import {
  DEFAULT_USER_AGENT,
  MAX_REQUEST_TIMEOUT_MS,
  WHATSAPP_MAX_OG_IMAGE_BYTES
} from './types.js';

export interface SafeFetchOptions {
  timeoutMs?: number;
  maxRedirects?: number;
  maxBytes?: number;
  maxRetries?: number;
  userAgent?: string;
  accept?: string;
  method?: 'GET' | 'HEAD';
  headers?: Record<string, string>;
}

export interface SafeFetchResponse {
  requestedUrl: string;
  finalUrl: string;
  status: number;
  redirectHops: number;
  responseTimeMs: number;
  contentType: string;
  headers: Headers;
  body: string;
  bytesRead: number;
  truncated: boolean;
}

export interface OgImageProbeResult {
  status: number | null;
  contentType: string;
  bytes: number | null;
  oversizedForWhatsApp: boolean;
  error?: string;
}

export interface SafeHttpClientOptions {
  fetchImpl?: typeof fetch;
  skipDns?: boolean;
  defaultTimeoutMs?: number;
  defaultUserAgent?: string;
}

const TRANSIENT_STATUSES = new Set([429, 500, 502, 503, 504]);

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function parseContentRangeTotal(headerValue: string | null): number | null {
  if (!headerValue) return null;
  const match = headerValue.match(/\/(\d+)\s*$/);
  if (!match) return null;
  const parsed = Number(match[1]);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : null;
}

function parseContentLength(headerValue: string | null): number | null {
  if (!headerValue) return null;
  const parsed = Number(headerValue.trim());
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : null;
}

async function readStreamCapped(
  response: Response,
  maxBytes: number
): Promise<{ text: string; bytesRead: number; truncated: boolean }> {
  if (!response.body) {
    return { text: '', bytesRead: 0, truncated: false };
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let bytesRead = 0;
  let truncated = false;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;

      if (bytesRead + value.byteLength > maxBytes) {
        const remaining = maxBytes - bytesRead;
        if (remaining > 0) {
          chunks.push(value.subarray(0, remaining));
          bytesRead += remaining;
        }
        truncated = true;
        await reader.cancel().catch(() => {});
        break;
      }
      chunks.push(value);
      bytesRead += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }

  const combined = new Uint8Array(bytesRead);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  const text = new TextDecoder('utf-8', { fatal: false }).decode(combined);
  return { text, bytesRead, truncated };
}

async function countStreamBytesCapped(
  response: Response,
  stopAfterBytes: number
): Promise<{ bytes: number; exceededCap: boolean }> {
  if (!response.body) {
    return { bytes: 0, exceededCap: false };
  }
  const reader = response.body.getReader();
  let bytes = 0;
  let exceededCap = false;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      bytes += value.byteLength;
      if (bytes > stopAfterBytes) {
        exceededCap = true;
        await reader.cancel().catch(() => {});
        break;
      }
    }
  } finally {
    reader.releaseLock();
  }

  return { bytes, exceededCap };
}

export class SafeHttpClient {
  private readonly fetchImpl: typeof fetch;
  private readonly skipDns: boolean;
  private readonly defaultTimeoutMs: number;
  private readonly defaultUserAgent: string;

  constructor(options: SafeHttpClientOptions = {}) {
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.skipDns = Boolean(options.skipDns);
    this.defaultTimeoutMs = Math.min(
      MAX_REQUEST_TIMEOUT_MS,
      Math.max(1000, options.defaultTimeoutMs ?? 8000)
    );
    this.defaultUserAgent = options.defaultUserAgent?.trim() || DEFAULT_USER_AGENT;
  }

  private async fetchOnceWithTimeout(
    url: string,
    init: RequestInit,
    timeoutMs: number
  ): Promise<Response> {
    const controller = new AbortController();
    const timer = setTimeout(() => {
      controller.abort(new Error(`FETCH_TIMEOUT:${timeoutMs}ms`));
    }, timeoutMs);
    try {
      return await this.fetchImpl(url, {
        ...init,
        redirect: 'manual',
        signal: controller.signal
      });
    } finally {
      clearTimeout(timer);
    }
  }

  public async fetch(
    targetUrl: string,
    options: SafeFetchOptions = {}
  ): Promise<SafeFetchResponse> {
    const timeoutMs = Math.min(
      MAX_REQUEST_TIMEOUT_MS,
      Math.max(500, options.timeoutMs ?? this.defaultTimeoutMs)
    );
    const maxRedirects = options.maxRedirects ?? 5;
    const maxBytes = options.maxBytes ?? 2 * 1024 * 1024;
    const maxRetries = Math.min(3, Math.max(0, options.maxRetries ?? 2));
    const method = options.method ?? 'GET';
    const userAgent = options.userAgent?.trim() || this.defaultUserAgent;

    const startedAt = Date.now();
    let currentUrl = targetUrl.trim();
    let redirectHops = 0;

    while (true) {
      const validatedUrl = await validateAndResolveUrl(currentUrl, { skipDns: this.skipDns });
      const requestUrl = validatedUrl.toString();

      let response: Response | null = null;
      let lastError: unknown = null;

      for (let attempt = 0; attempt <= maxRetries; attempt++) {
        try {
          response = await this.fetchOnceWithTimeout(
            requestUrl,
            {
              method,
              headers: {
                'User-Agent': userAgent,
                Accept: options.accept ?? 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                'Accept-Language': 'en-US,en;q=0.9',
                ...(options.headers ?? {})
              }
            },
            timeoutMs
          );

          if (TRANSIENT_STATUSES.has(response.status) && attempt < maxRetries) {
            await response.body?.cancel().catch(() => {});
            const retryAfterRaw = response.headers.get('retry-after');
            const retryAfterSec = retryAfterRaw ? Number(retryAfterRaw) : NaN;
            const backoffMs = Number.isFinite(retryAfterSec)
              ? Math.min(2000, Math.max(200, retryAfterSec * 1000))
              : Math.min(1800, 250 * 2 ** attempt);
            await sleep(backoffMs);
            continue;
          }
          break;
        } catch (err) {
          lastError = err;
          if (err instanceof SsrfError) throw err;
          if (attempt < maxRetries) {
            await sleep(Math.min(1200, 200 * 2 ** attempt));
            continue;
          }
          throw err;
        }
      }

      if (!response) {
        throw lastError instanceof Error ? lastError : new Error('NETWORK_ERROR: Request failed');
      }

      // Handle manual redirect hops with SSRF validation on every hop
      if (response.status >= 300 && response.status < 400) {
        const location = response.headers.get('location');
        if (location) {
          await response.body?.cancel().catch(() => {});
          redirectHops += 1;
          if (redirectHops > maxRedirects) {
            throw new Error(`TOO_MANY_REDIRECTS: Exceeded maximum of ${maxRedirects} redirects.`);
          }
          currentUrl = new URL(location, requestUrl).toString();
          continue;
        }
      }

      const contentType = (response.headers.get('content-type') ?? '').trim().toLowerCase();
      if (method === 'HEAD') {
        await response.body?.cancel().catch(() => {});
        return {
          requestedUrl: targetUrl,
          finalUrl: requestUrl,
          status: response.status,
          redirectHops,
          responseTimeMs: Date.now() - startedAt,
          contentType,
          headers: response.headers,
          body: '',
          bytesRead: 0,
          truncated: false
        };
      }

      const { text, bytesRead, truncated } = await readStreamCapped(response, maxBytes);
      return {
        requestedUrl: targetUrl,
        finalUrl: requestUrl,
        status: response.status,
        redirectHops,
        responseTimeMs: Date.now() - startedAt,
        contentType,
        headers: response.headers,
        body: text,
        bytesRead,
        truncated
      };
    }
  }

  /**
   * Probes an og:image URL via HEAD first, falling back to a bounded Range: bytes=0-0
   * or capped streaming read (up to WHATSAPP_MAX_OG_IMAGE_BYTES + 1) to verify HTTP 200,
   * image content-type, and WhatsApp >300 KB size limit without loading huge images into RAM.
   */
  public async probeOgImage(
    imageUrl: string,
    options?: { timeoutMs?: number; userAgent?: string }
  ): Promise<OgImageProbeResult> {
    const timeoutMs = Math.min(MAX_REQUEST_TIMEOUT_MS, options?.timeoutMs ?? 6000);
    const userAgent = options?.userAgent?.trim() || this.defaultUserAgent;

    try {
      const headRes = await this.fetch(imageUrl, {
        method: 'HEAD',
        timeoutMs,
        maxRetries: 1,
        maxRedirects: 4,
        accept: 'image/*,*/*;q=0.8',
        userAgent
      });

      const headLength = parseContentLength(headRes.headers.get('content-length'));
      if (headRes.status === 200 && headLength !== null) {
        return {
          status: headRes.status,
          contentType: headRes.contentType,
          bytes: headLength,
          oversizedForWhatsApp: headLength > WHATSAPP_MAX_OG_IMAGE_BYTES
        };
      }

      // If HEAD returned a clear 404/410, stop early
      if (headRes.status === 404 || headRes.status === 410) {
        return {
          status: headRes.status,
          contentType: headRes.contentType,
          bytes: null,
          oversizedForWhatsApp: false
        };
      }

      // Fallback 1: bounded Range: bytes=0-0 probe
      const validatedUrl = await validateAndResolveUrl(headRes.finalUrl, { skipDns: this.skipDns });
      const rangeRes = await this.fetchOnceWithTimeout(
        validatedUrl.toString(),
        {
          method: 'GET',
          headers: {
            'User-Agent': userAgent,
            Accept: 'image/*,*/*;q=0.8',
            Range: 'bytes=0-0'
          }
        },
        timeoutMs
      );

      const rangeContentType = (rangeRes.headers.get('content-type') ?? '').trim().toLowerCase();
      const totalFromRange = parseContentRangeTotal(rangeRes.headers.get('content-range'));
      if ((rangeRes.status === 206 || rangeRes.status === 200) && totalFromRange !== null) {
        await rangeRes.body?.cancel().catch(() => {});
        return {
          status: rangeRes.status === 206 ? 200 : rangeRes.status,
          contentType: rangeContentType || headRes.contentType,
          bytes: totalFromRange,
          oversizedForWhatsApp: totalFromRange > WHATSAPP_MAX_OG_IMAGE_BYTES
        };
      }

      // Fallback 2: if server ignored Range and returned 200 with Content-Length
      const getLength = parseContentLength(rangeRes.headers.get('content-length'));
      if (rangeRes.status === 200 && getLength !== null) {
        await rangeRes.body?.cancel().catch(() => {});
        return {
          status: 200,
          contentType: rangeContentType || headRes.contentType,
          bytes: getLength,
          oversizedForWhatsApp: getLength > WHATSAPP_MAX_OG_IMAGE_BYTES
        };
      }

      // Fallback 3: capped stream read up to 300 KB + 1 byte
      if (rangeRes.status === 200) {
        const { bytes, exceededCap } = await countStreamBytesCapped(
          rangeRes,
          WHATSAPP_MAX_OG_IMAGE_BYTES
        );
        return {
          status: 200,
          contentType: rangeContentType || headRes.contentType,
          bytes,
          oversizedForWhatsApp: exceededCap || bytes > WHATSAPP_MAX_OG_IMAGE_BYTES
        };
      }

      await rangeRes.body?.cancel().catch(() => {});
      return {
        status: rangeRes.status || headRes.status,
        contentType: rangeContentType || headRes.contentType,
        bytes: null,
        oversizedForWhatsApp: false
      };
    } catch (err) {
      return {
        status: null,
        contentType: '',
        bytes: null,
        oversizedForWhatsApp: false,
        error: err instanceof Error ? err.message : String(err)
      };
    }
  }
}
