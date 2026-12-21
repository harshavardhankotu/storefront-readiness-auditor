import { Agent, fetch as undiciFetch, type Dispatcher } from 'undici';
import { createPinnedLookup, SsrfError, validateAndResolveUrl, type ResolvedSafeUrl } from './ssrf.js';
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
  signal?: AbortSignal;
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

export interface ImageDimensions {
  width: number;
  height: number;
}

export interface OgImageProbeResult {
  status: number | null;
  contentType: string;
  bytes: number | null;
  width: number | null;
  height: number | null;
  oversizedForWhatsApp: boolean;
  error?: string;
}

export interface SafeHttpClientOptions {
  fetchImpl?: typeof fetch;
  resolverFn?: (rawUrl: string) => Promise<ResolvedSafeUrl>;
  skipDns?: boolean;
  defaultTimeoutMs?: number;
  defaultUserAgent?: string;
}

const TRANSIENT_STATUSES = new Set([429, 500, 502, 503, 504]);
const DIMENSION_SAMPLE_BYTES = 65536; // First 64 KB is sufficient for PNG/GIF/WebP/JPEG headers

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

/**
 * Pure TypeScript binary header parser for PNG, GIF, WebP, and JPEG image dimensions.
 * Zero native image library dependencies.
 */
export function parseImageDimensions(bytes: Uint8Array): ImageDimensions | null {
  if (!bytes || bytes.length < 10) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  // PNG: 89 50 4E 47 0D 0A 1A 0A + IHDR
  if (
    bytes.length >= 24 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47
  ) {
    const width = view.getUint32(16, false);
    const height = view.getUint32(20, false);
    if (width > 0 && height > 0) return { width, height };
  }

  // GIF: GIF87a or GIF89a
  if (bytes.length >= 10 && bytes[0] === 0x47 && bytes[1] === 0x49 && bytes[2] === 0x46) {
    const width = view.getUint16(6, true);
    const height = view.getUint16(8, true);
    if (width > 0 && height > 0) return { width, height };
  }

  // WebP: RIFF....WEBP
  if (
    bytes.length >= 30 &&
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    const chunkType = String.fromCharCode(bytes[12], bytes[13], bytes[14], bytes[15]);
    if (chunkType === 'VP8X' && bytes.length >= 30) {
      const width = 1 + (bytes[24] | (bytes[25] << 8) | (bytes[26] << 16));
      const height = 1 + (bytes[27] | (bytes[28] << 8) | (bytes[29] << 16));
      if (width > 0 && height > 0) return { width, height };
    } else if (chunkType === 'VP8L' && bytes.length >= 25 && bytes[20] === 0x2f) {
      const b1 = bytes[21];
      const b2 = bytes[22];
      const b3 = bytes[23];
      const b4 = bytes[24];
      const width = 1 + (((b2 & 0x3f) << 8) | b1);
      const height = 1 + (((b4 & 0x0f) << 10) | (b3 << 2) | ((b2 & 0xc0) >> 6));
      if (width > 0 && height > 0) return { width, height };
    } else if (chunkType === 'VP8 ' && bytes.length >= 30 && bytes[23] === 0x9d && bytes[24] === 0x01 && bytes[25] === 0x2a) {
      const width = view.getUint16(26, true) & 0x3fff;
      const height = view.getUint16(28, true) & 0x3fff;
      if (width > 0 && height > 0) return { width, height };
    }
  }

  // JPEG: FF D8 ... SOF0..SOF15 (excluding C4, C8, CC)
  if (bytes.length >= 4 && bytes[0] === 0xff && bytes[1] === 0xd8) {
    let offset = 2;
    while (offset + 9 < bytes.length) {
      if (bytes[offset] !== 0xff) {
        offset += 1;
        continue;
      }
      while (offset < bytes.length && bytes[offset] === 0xff) offset += 1;
      if (offset >= bytes.length) break;
      const marker = bytes[offset];
      offset += 1;

      if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) continue;
      if (marker === 0xd9 || marker === 0xda) break;
      if (offset + 1 >= bytes.length) break;
      const segmentLength = view.getUint16(offset, false);
      if (segmentLength < 2) break;

      const isSof =
        marker >= 0xc0 &&
        marker <= 0xcf &&
        marker !== 0xc4 &&
        marker !== 0xc8 &&
        marker !== 0xcc;
      if (isSof && offset + 7 < bytes.length) {
        const height = view.getUint16(offset + 3, false);
        const width = view.getUint16(offset + 5, false);
        if (width > 0 && height > 0) return { width, height };
        return null;
      }
      offset += segmentLength;
    }
  }

  return null;
}

async function readStreamCapped(
  response: { body: ReadableStream<Uint8Array> | null },
  maxBytes: number,
  signal?: AbortSignal
): Promise<{ bytes: Uint8Array; bytesRead: number; truncated: boolean }> {
  if (!response.body) {
    return { bytes: new Uint8Array(0), bytesRead: 0, truncated: false };
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let bytesRead = 0;
  let truncated = false;

  const onAbort = () => {
    void reader.cancel(signal?.reason).catch(() => {});
  };
  if (signal) {
    if (signal.aborted) {
      await reader.cancel(signal.reason).catch(() => {});
      reader.releaseLock();
      throw signal.reason instanceof Error ? signal.reason : new Error('FETCH_TIMEOUT');
    }
    signal.addEventListener('abort', onAbort, { once: true });
  }

  try {
    while (true) {
      if (signal?.aborted) {
        throw signal.reason instanceof Error ? signal.reason : new Error('FETCH_TIMEOUT');
      }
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
    signal?.removeEventListener('abort', onAbort);
    reader.releaseLock();
  }

  const combined = new Uint8Array(bytesRead);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { bytes: combined, bytesRead, truncated };
}

async function countAndSampleStreamBytesCapped(
  response: { body: ReadableStream<Uint8Array> | null },
  stopAfterBytes: number,
  signal?: AbortSignal
): Promise<{ bytes: number; exceededCap: boolean; sample: Uint8Array }> {
  if (!response.body) {
    return { bytes: 0, exceededCap: false, sample: new Uint8Array(0) };
  }
  const reader = response.body.getReader();
  const sampleChunks: Uint8Array[] = [];
  let sampleBytes = 0;
  let bytes = 0;
  let exceededCap = false;

  const onAbort = () => {
    void reader.cancel(signal?.reason).catch(() => {});
  };
  if (signal) {
    if (signal.aborted) {
      await reader.cancel(signal.reason).catch(() => {});
      reader.releaseLock();
      throw signal.reason instanceof Error ? signal.reason : new Error('FETCH_TIMEOUT');
    }
    signal.addEventListener('abort', onAbort, { once: true });
  }

  try {
    while (true) {
      if (signal?.aborted) {
        throw signal.reason instanceof Error ? signal.reason : new Error('FETCH_TIMEOUT');
      }
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;

      if (sampleBytes < DIMENSION_SAMPLE_BYTES) {
        const take = Math.min(value.byteLength, DIMENSION_SAMPLE_BYTES - sampleBytes);
        sampleChunks.push(value.subarray(0, take));
        sampleBytes += take;
      }
      bytes += value.byteLength;
      if (bytes > stopAfterBytes) {
        exceededCap = true;
        await reader.cancel().catch(() => {});
        break;
      }
    }
  } finally {
    signal?.removeEventListener('abort', onAbort);
    reader.releaseLock();
  }

  const sample = new Uint8Array(sampleBytes);
  let offset = 0;
  for (const chunk of sampleChunks) {
    sample.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { bytes, exceededCap, sample };
}

export class SafeHttpClient {
  private readonly customFetchImpl?: typeof fetch;
  private readonly resolverFn?: (rawUrl: string) => Promise<ResolvedSafeUrl>;
  private readonly skipDns: boolean;
  private readonly defaultTimeoutMs: number;
  private readonly defaultUserAgent: string;

  constructor(options: SafeHttpClientOptions = {}) {
    this.customFetchImpl = options.fetchImpl;
    this.resolverFn = options.resolverFn;
    this.skipDns = Boolean(options.skipDns);
    this.defaultTimeoutMs = Math.min(
      MAX_REQUEST_TIMEOUT_MS,
      Math.max(1000, options.defaultTimeoutMs ?? 8000)
    );
    this.defaultUserAgent = options.defaultUserAgent?.trim() || DEFAULT_USER_AGENT;
  }

  private async resolveTarget(rawUrl: string): Promise<ResolvedSafeUrl> {
    if (this.resolverFn) {
      return await this.resolverFn(rawUrl);
    }
    return await validateAndResolveUrl(rawUrl, { skipDns: this.skipDns });
  }

  /**
   * Executes one HTTP request pinned strictly to the validated DNS IP address (preserving TLS SNI & Host header).
   * Returns both the response and a cleanup function that keeps AbortController active through the full body read.
   */
  private async startRequestPinned(
    resolved: ResolvedSafeUrl,
    init: RequestInit,
    timeoutMs: number,
    externalSignal?: AbortSignal
  ): Promise<{
    response: Response;
    signal: AbortSignal;
    cleanup: () => Promise<void>;
  }> {
    const controller = new AbortController();
    const timer = setTimeout(() => {
      controller.abort(new Error(`FETCH_TIMEOUT:${timeoutMs}ms`));
    }, timeoutMs);
    const onExternalAbort = () => {
      controller.abort(externalSignal?.reason ?? new Error('REQUEST_ABORTED'));
    };
    if (externalSignal) {
      if (externalSignal.aborted) {
        clearTimeout(timer);
        throw externalSignal.reason instanceof Error ? externalSignal.reason : new Error('REQUEST_ABORTED');
      }
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }

    const requestUrl = resolved.url.toString();
    let dispatcher: Dispatcher | null = null;

    const cleanup = async (): Promise<void> => {
      clearTimeout(timer);
      externalSignal?.removeEventListener('abort', onExternalAbort);
      if (dispatcher) {
        const d = dispatcher;
        dispatcher = null;
        await d.close().catch(() => {});
      }
    };

    try {
      if (this.customFetchImpl) {
        const response = await this.customFetchImpl(requestUrl, {
          ...init,
          redirect: 'manual',
          signal: controller.signal
        });
        return { response, signal: controller.signal, cleanup };
      }

      if (resolved.pinnedAddress && resolved.pinnedFamily) {
        dispatcher = new Agent({
          connect: {
            servername: resolved.hostname,
            lookup: createPinnedLookup(resolved.pinnedAddress, resolved.pinnedFamily) as any
          }
        });
      }

      const undiciRes = await undiciFetch(requestUrl, {
        method: init.method,
        headers: init.headers as any,
        redirect: 'manual',
        signal: controller.signal,
        ...(dispatcher ? { dispatcher } : {})
      });
      return {
        response: undiciRes as unknown as Response,
        signal: controller.signal,
        cleanup
      };
    } catch (err) {
      await cleanup();
      throw err;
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
      const resolved = await this.resolveTarget(currentUrl);
      const requestUrl = resolved.url.toString();

      let activeHandle: {
        response: Response;
        signal: AbortSignal;
        cleanup: () => Promise<void>;
      } | null = null;
      let lastError: unknown = null;

      for (let attempt = 0; attempt <= maxRetries; attempt++) {
        try {
          activeHandle = await this.startRequestPinned(
            resolved,
            {
              method,
              headers: {
                'User-Agent': userAgent,
                Accept: options.accept ?? 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                'Accept-Language': 'en-US,en;q=0.9',
                ...(options.headers ?? {})
              }
            },
            timeoutMs,
            options.signal
          );

          if (TRANSIENT_STATUSES.has(activeHandle.response.status) && attempt < maxRetries) {
            await activeHandle.response.body?.cancel().catch(() => {});
            const retryAfterRaw = activeHandle.response.headers.get('retry-after');
            const retryAfterSec = retryAfterRaw ? Number(retryAfterRaw) : NaN;
            await activeHandle.cleanup();
            activeHandle = null;
            const backoffMs = Number.isFinite(retryAfterSec)
              ? Math.min(2000, Math.max(200, retryAfterSec * 1000))
              : Math.min(1800, 250 * 2 ** attempt);
            await sleep(backoffMs);
            continue;
          }
          break;
        } catch (err) {
          if (activeHandle) {
            await activeHandle.cleanup();
            activeHandle = null;
          }
          lastError = err;
          if (err instanceof SsrfError) throw err;
          if (attempt < maxRetries) {
            await sleep(Math.min(1200, 200 * 2 ** attempt));
            continue;
          }
          throw err;
        }
      }

      if (!activeHandle) {
        throw lastError instanceof Error ? lastError : new Error('NETWORK_ERROR: Request failed');
      }

      const { response, signal, cleanup } = activeHandle;
      try {
        // Handle manual redirect hops with SSRF validation + DNS re-pinning on every hop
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

        // Keep AbortController active throughout the ENTIRE body read!
        const { bytes, bytesRead, truncated } = await readStreamCapped(response, maxBytes, signal);
        const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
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
      } finally {
        await cleanup();
      }
    }
  }

  /**
   * Probes an og:image URL via HEAD first, falling back to bounded Range: bytes=0-65535
   * or capped streaming read (up to WHATSAPP_MAX_OG_IMAGE_BYTES + 1 = 614,401 bytes)
   * to verify HTTP 200, image content-type, image dimensions, and WhatsApp >600 KB limit.
   */
  public async probeOgImage(
    imageUrl: string,
    options?: { timeoutMs?: number; userAgent?: string; signal?: AbortSignal }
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
        userAgent,
        signal: options?.signal
      });

      if (headRes.status === 404 || headRes.status === 410) {
        return {
          status: headRes.status,
          contentType: headRes.contentType,
          bytes: null,
          width: null,
          height: null,
          oversizedForWhatsApp: false
        };
      }

      const headLength = parseContentLength(headRes.headers.get('content-length'));
      const resolved = await this.resolveTarget(headRes.finalUrl);
      const handle = await this.startRequestPinned(
        resolved,
        {
          method: 'GET',
          headers: {
            'User-Agent': userAgent,
            Accept: 'image/*,*/*;q=0.8',
            Range: `bytes=0-${DIMENSION_SAMPLE_BYTES - 1}`
          }
        },
        timeoutMs,
        options?.signal
      );

      try {
        const rangeRes = handle.response;
        const rangeContentType = (rangeRes.headers.get('content-type') ?? '').trim().toLowerCase();
        const totalFromRange = parseContentRangeTotal(rangeRes.headers.get('content-range'));

        if (rangeRes.status === 206 || rangeRes.status === 200) {
          const { bytes: readLen, exceededCap, sample } = await countAndSampleStreamBytesCapped(
            rangeRes,
            WHATSAPP_MAX_OG_IMAGE_BYTES - 1,
            handle.signal
          );
          const dims = parseImageDimensions(sample);
          const getLength = parseContentLength(rangeRes.headers.get('content-length'));
          const effectiveBytes =
            totalFromRange ??
            headLength ??
            (rangeRes.status === 200 ? (getLength ?? readLen) : null);

          return {
            status: 200,
            contentType: rangeContentType || headRes.contentType,
            bytes: effectiveBytes,
            width: dims?.width ?? null,
            height: dims?.height ?? null,
            // Strict < 600 KB requirement: exactly 614,400 bytes fails as oversized
            oversizedForWhatsApp:
              exceededCap || (effectiveBytes !== null && effectiveBytes >= WHATSAPP_MAX_OG_IMAGE_BYTES)
          };
        }

        await rangeRes.body?.cancel().catch(() => {});
        // If server rejected Range GET (e.g., 405) but HEAD gave 200 + content-length, keep HEAD result
        if (headRes.status === 200 && headLength !== null) {
          return {
            status: 200,
            contentType: headRes.contentType,
            bytes: headLength,
            width: null,
            height: null,
            oversizedForWhatsApp: headLength >= WHATSAPP_MAX_OG_IMAGE_BYTES
          };
        }

        return {
          status: rangeRes.status || headRes.status,
          contentType: rangeContentType || headRes.contentType,
          bytes: headLength,
          width: null,
          height: null,
          oversizedForWhatsApp: headLength !== null && headLength >= WHATSAPP_MAX_OG_IMAGE_BYTES
        };
      } finally {
        await handle.cleanup();
      }
    } catch (err) {
      return {
        status: null,
        contentType: '',
        bytes: null,
        width: null,
        height: null,
        oversizedForWhatsApp: false,
        error: err instanceof Error ? err.message : String(err)
      };
    }
  }
}
