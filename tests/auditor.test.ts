import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it, vi } from 'vitest';
import {
  AgenticDiscoveryCache,
  classifyLlmsTxt,
  parseUcpProfile
} from '../src/agentic-discovery-cache.js';
import { auditStorefrontUrl, isValidGs1Gtin } from '../src/auditor.js';
import { parseImageDimensions, SafeHttpClient } from '../src/http-client.js';
import { buildChargeIdempotencyKey, normalizeActorInput, runAuditPipeline } from '../src/main.js';
import { isBotAllowedByRobots, parseRobotsTxt, RobotsCache } from '../src/robots-cache.js';
import { createPinnedLookup, isIpBlocked, validateAndResolveUrl, validateUrlStructure } from '../src/ssrf.js';
import { WHATSAPP_MAX_OG_IMAGE_BYTES, type StorefrontAuditRecord } from '../src/types.js';
import { extractSitemapEntries, extractUrlsFromCsv, loadTargetUrls } from '../src/url-sources.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

function makePngHeader(width: number, height: number): Uint8Array {
  const buf = new Uint8Array(24);
  buf.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
  const view = new DataView(buf.buffer);
  view.setUint32(16, width, false);
  view.setUint32(20, height, false);
  return buf;
}

describe('Bulk Storefront Readiness Auditor', () => {
  it('blocks SSRF targets: localhost, loopback, RFC1918, metadata, IPv6, obfuscated IPs, credentials, non-http schemes, and redirect hops', async () => {
    const blockedUrls = [
      'http://localhost/admin',
      'https://sub.localhost/test',
      'http://127.0.0.1/',
      'http://10.0.0.12/',
      'http://172.16.0.5/',
      'http://192.168.1.1/',
      'http://169.254.169.254/latest/meta-data/',
      'http://[::1]/',
      'http://[::ffff:127.0.0.1]/',
      'http://0x7f000001/',
      'http://2130706433/',
      'file:///etc/passwd',
      'ftp://example.com/file',
      'https://user:pass@example.com/',
      'https://example.com:8443/product',
      'http://metadata.google.internal/computeMetadata/v1/'
    ];

    for (const u of blockedUrls) {
      expect(() => validateUrlStructure(u), `Expected blocked URL: ${u}`).toThrow();
    }

    expect(isIpBlocked('127.0.0.1').blocked).toBe(true);
    expect(isIpBlocked('10.20.30.40').blocked).toBe(true);
    expect(isIpBlocked('172.20.0.1').blocked).toBe(true);
    expect(isIpBlocked('192.168.0.1').blocked).toBe(true);
    expect(isIpBlocked('169.254.169.254').blocked).toBe(true);
    expect(isIpBlocked('::1').blocked).toBe(true);
    expect(isIpBlocked('::ffff:127.0.0.1').blocked).toBe(true);
    expect(isIpBlocked('93.184.216.34').blocked).toBe(false);

    // Redirect hop to loopback must be rejected
    const mockFetch = vi.fn(async () =>
      new Response('', {
        status: 302,
        headers: { location: 'http://127.0.0.1/internal' }
      })
    );
    const client = new SafeHttpClient({ fetchImpl: mockFetch, skipDns: true });
    await expect(client.fetch('https://example.com/start')).rejects.toThrow(/BLOCKED|SSRF/i);
  });

  it('extracts URLs from sitemap index, urlset, and quoted CSV files', async () => {
    const indexXml = `<?xml version="1.0" encoding="UTF-8"?>
      <sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
        <sitemap><loc>https://shop.example/sitemap-products.xml</loc></sitemap>
      </sitemapindex>`;
    const urlsetXml = `<?xml version="1.0" encoding="UTF-8"?>
      <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
        <url><loc>https://shop.example/products/a#frag</loc></url>
        <url><loc>https://shop.example/products/b</loc></url>
        <url><loc>http://127.0.0.1/should-skip</loc></url>
      </urlset>`;
    const csvText = `Name,URL,Category\n"Widget, Pro","https://shop.example/products/c",Tech\n"Item D","https://shop.example/products/b",Dup\n`;

    expect(extractSitemapEntries(indexXml)).toEqual({
      kind: 'sitemapindex',
      locs: ['https://shop.example/sitemap-products.xml']
    });
    expect(extractUrlsFromCsv(csvText)).toEqual([
      'https://shop.example/products/c',
      'https://shop.example/products/b'
    ]);

    const mockFetch = vi.fn(async (input: RequestInfo | URL) => {
      const u = String(input);
      if (u === 'https://shop.example/sitemap.xml') {
        return new Response(indexXml, { status: 200, headers: { 'content-type': 'application/xml' } });
      }
      if (u === 'https://shop.example/sitemap-products.xml') {
        return new Response(urlsetXml, { status: 200, headers: { 'content-type': 'application/xml' } });
      }
      if (u === 'https://shop.example/urls.csv') {
        return new Response(csvText, { status: 200, headers: { 'content-type': 'text/csv' } });
      }
      return new Response('Not found', { status: 404 });
    });

    const client = new SafeHttpClient({ fetchImpl: mockFetch, skipDns: true });
    const loaded = await loadTargetUrls(
      normalizeActorInput({
        sitemapUrl: 'https://shop.example/sitemap.xml',
        csvUrl: 'https://shop.example/urls.csv',
        maxUrls: 10
      }),
      client
    );

    expect(loaded.urls).toEqual([
      'https://shop.example/products/a',
      'https://shop.example/products/b',
      'https://shop.example/products/c'
    ]);
    expect(loaded.sitemapUrls.has('https://shop.example/products/a')).toBe(true);
    expect(loaded.skippedInvalidUrls).toBe(1);
  });

  it('detects broken, oversized (>600 KB), narrow/bad-aspect-ratio og:image assets, missing og:url, and OG tags outside <head> <=300 KB', async () => {
    expect(WHATSAPP_MAX_OG_IMAGE_BYTES).toBe(614400);
    expect(parseImageDimensions(makePngHeader(1200, 630))).toEqual({ width: 1200, height: 630 });

    const htmlOversized = `<!doctype html><html><head>
      <title>Oversized Product Image Test Page</title>
      <meta name="description" content="A complete meta description well within the fifty to one sixty five character target range." />
      <link rel="canonical" href="https://store.example/heavy" />
      <meta property="og:title" content="Heavy Product" />
      <meta property="og:description" content="Heavy preview image test." />
      <meta property="og:url" content="https://store.example/heavy" />
      <meta property="og:image" content="https://cdn.example/heavy.png" />
      <script type="application/ld+json">{"@type":"Product","name":"Heavy Product","image":"https://cdn.example/heavy.png","offers":{"price":"999","priceCurrency":"INR","availability":"https://schema.org/InStock"}}</script>
    </head><body>ok</body></html>`;

    const htmlUnder600Kb = htmlOversized
      .replace(/https:\/\/store\.example\/heavy/g, 'https://store.example/ok450kb')
      .replace(/https:\/\/cdn\.example\/heavy\.png/g, 'https://cdn.example/ok450kb.png');

    const htmlNarrowMissingOgUrl = `<!doctype html><html><head>
      <title>Narrow Image And Missing OG URL Page</title>
      <meta name="description" content="Testing narrow image dimension flag and missing og:url warning on product page." />
      <link rel="canonical" href="https://store.example/narrow" />
      <meta property="og:title" content="Narrow Product" />
      <meta property="og:description" content="Narrow preview image." />
      <meta property="og:image" content="https://cdn.example/narrow.png" />
    </head><body>ok</body></html>`;

    const htmlBadRatio = htmlOversized
      .replace(/https:\/\/store\.example\/heavy/g, 'https://store.example/banner')
      .replace(/https:\/\/cdn\.example\/heavy\.png/g, 'https://cdn.example/banner.png');

    const htmlLateHead = `<!doctype html><html><head>${'<!--pad-->'.repeat(32000)}
      <title>Late OG Tags Past 300KB Page</title>
      <meta property="og:title" content="Late OG" />
      <meta property="og:description" content="Late OG description." />
      <meta property="og:url" content="https://store.example/late" />
      <meta property="og:image" content="https://cdn.example/ok450kb.png" />
    </head><body>ok</body></html>`;

    const htmlBroken = htmlOversized
      .replace(/https:\/\/store\.example\/heavy/g, 'https://store.example/broken')
      .replace(/https:\/\/cdn\.example\/heavy\.png/g, 'https://cdn.example/missing.jpg');

    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const u = String(input);
      const method = (init?.method || 'GET').toUpperCase();
      if (u === 'https://store.example/heavy') {
        return new Response(htmlOversized, { status: 200, headers: { 'content-type': 'text/html; charset=utf-8' } });
      }
      if (u === 'https://store.example/ok450kb') {
        return new Response(htmlUnder600Kb, { status: 200, headers: { 'content-type': 'text/html; charset=utf-8' } });
      }
      if (u === 'https://store.example/narrow') {
        return new Response(htmlNarrowMissingOgUrl, { status: 200, headers: { 'content-type': 'text/html; charset=utf-8' } });
      }
      if (u === 'https://store.example/banner') {
        return new Response(htmlBadRatio, { status: 200, headers: { 'content-type': 'text/html; charset=utf-8' } });
      }
      if (u === 'https://store.example/late') {
        return new Response(htmlLateHead, { status: 200, headers: { 'content-type': 'text/html; charset=utf-8' } });
      }
      if (u === 'https://store.example/broken') {
        return new Response(htmlBroken, { status: 200, headers: { 'content-type': 'text/html; charset=utf-8' } });
      }
      if (u === 'https://cdn.example/heavy.png') {
        if (method === 'HEAD') return new Response('', { status: 405, headers: { 'content-type': 'image/png' } });
        return new Response(makePngHeader(1200, 630), {
          status: 206,
          headers: {
            'content-type': 'image/png',
            'content-range': `bytes 0-23/${WHATSAPP_MAX_OG_IMAGE_BYTES + 4096}`
          }
        });
      }
      if (u === 'https://cdn.example/ok450kb.png') {
        if (method === 'HEAD') return new Response('', { status: 200, headers: { 'content-type': 'image/png', 'content-length': '460800' } });
        return new Response(makePngHeader(1200, 630), {
          status: 206,
          headers: { 'content-type': 'image/png', 'content-range': 'bytes 0-23/460800' }
        });
      }
      if (u === 'https://cdn.example/narrow.png') {
        if (method === 'HEAD') return new Response('', { status: 200, headers: { 'content-type': 'image/png', 'content-length': '12000' } });
        return new Response(makePngHeader(200, 200), {
          status: 206,
          headers: { 'content-type': 'image/png', 'content-range': 'bytes 0-23/12000' }
        });
      }
      if (u === 'https://cdn.example/banner.png') {
        if (method === 'HEAD') return new Response('', { status: 200, headers: { 'content-type': 'image/png', 'content-length': '50000' } });
        return new Response(makePngHeader(1200, 200), {
          status: 206,
          headers: { 'content-type': 'image/png', 'content-range': 'bytes 0-23/50000' }
        });
      }
      if (u === 'https://cdn.example/missing.jpg') {
        return new Response('', { status: 404, headers: { 'content-type': 'text/html' } });
      }
      if (u === 'https://store.example/robots.txt') {
        return new Response('User-agent: *\nAllow: /\n', { status: 200, headers: { 'content-type': 'text/plain' } });
      }
      return new Response('', { status: 404 });
    });

    const client = new SafeHttpClient({ fetchImpl: mockFetch, skipDns: true });
    const robotsCache = new RobotsCache();

    const heavyRec = await auditStorefrontUrl('https://store.example/heavy', {
      client,
      robotsCache,
      checkOgImageSize: true
    });
    expect(heavyRec.ogImageStatus).toBe(200);
    expect(heavyRec.ogImageBytes).toBe(WHATSAPP_MAX_OG_IMAGE_BYTES + 4096);
    expect(heavyRec.ogImageOversizedForWhatsApp).toBe(true);
    expect(heavyRec.whatsappPreviewReady).toBe(false);
    expect(heavyRec.whatsappPreviewStatus).toBe('NOT_READY');
    expect(heavyRec.issues.some((i) => i.code === 'OG_IMAGE_OVERSIZED_FOR_WHATSAPP')).toBe(true);

    // 450 KB image MUST PASS under the strict < 600 KB threshold!
    const ok450Rec = await auditStorefrontUrl('https://store.example/ok450kb', {
      client,
      robotsCache,
      checkOgImageSize: true
    });
    expect(ok450Rec.ogImageBytes).toBe(460800);
    expect(ok450Rec.ogImageWidth).toBe(1200);
    expect(ok450Rec.ogImageHeight).toBe(630);
    expect(ok450Rec.ogImageDimensionsOk).toBe(true);
    expect(ok450Rec.ogImageDimensionsStatus).toBe('VERIFIED_OK');
    expect(ok450Rec.ogTagsInHeadFirst300Kb).toBe(true);
    expect(ok450Rec.ogImageOversizedForWhatsApp).toBe(false);
    expect(ok450Rec.whatsappPreviewStatus).toBe('READY');
    expect(ok450Rec.whatsappPreviewReady).toBe(true);

    // Narrow image (<300px) & missing og:url
    const narrowRec = await auditStorefrontUrl('https://store.example/narrow', {
      client,
      robotsCache,
      checkOgImageSize: true
    });
    expect(narrowRec.ogImageDimensionsOk).toBe(false);
    expect(narrowRec.issues.some((i) => i.code === 'OG_IMAGE_TOO_NARROW')).toBe(true);
    expect(narrowRec.issues.some((i) => i.code === 'MISSING_OG_URL')).toBe(true);
    expect(narrowRec.whatsappPreviewReady).toBe(false);

    // Aspect ratio > 4:1
    const ratioRec = await auditStorefrontUrl('https://store.example/banner', {
      client,
      robotsCache,
      checkOgImageSize: true
    });
    expect(ratioRec.ogImageDimensionsOk).toBe(false);
    expect(ratioRec.issues.some((i) => i.code === 'OG_IMAGE_BAD_ASPECT_RATIO')).toBe(true);
    expect(ratioRec.whatsappPreviewReady).toBe(false);

    // OG tags past first 300 KB of HTML
    const lateRec = await auditStorefrontUrl('https://store.example/late', {
      client,
      robotsCache,
      checkOgImageSize: true
    });
    expect(lateRec.ogTagsInHeadFirst300Kb).toBe(false);
    expect(lateRec.issues.some((i) => i.code === 'OG_TAGS_OUTSIDE_HEAD_OR_AFTER_300KB')).toBe(true);
    expect(lateRec.whatsappPreviewReady).toBe(false);

    const brokenRec = await auditStorefrontUrl('https://store.example/broken', {
      client,
      robotsCache,
      checkOgImageSize: true
    });
    expect(brokenRec.ogImageStatus).toBe(404);
    expect(brokenRec.whatsappPreviewReady).toBe(false);
    expect(brokenRec.issues.some((i) => i.code === 'OG_IMAGE_BROKEN')).toBe(true);
  });

  it('parses valid @graph Product JSON-LD, flags incomplete fields, and flags invalid JSON-LD syntax', async () => {
    const html = `<!doctype html><html><head>
      <title>Mixed JSON-LD Storefront Product Page</title>
      <meta name="description" content="Testing valid Product schema inside @graph alongside broken JSON-LD script block." />
      <link rel="canonical" href="https://shop.example/p/1" />
      <meta property="og:title" content="Mixed Schema Product" />
      <meta property="og:description" content="Valid OG tags." />
      <meta property="og:url" content="https://shop.example/p/1" />
      <meta property="og:image" content="https://cdn.example/ok.png" />
      <script type="application/ld+json">
        {"@context":"https://schema.org","@graph":[{"@type":"Organization","name":"Shop"},{"@type":"Product","name":"Wireless Earbuds","offers":{"price":"1499","priceCurrency":"INR"}}]}
      </script>
      <script type="application/ld+json">{ bad json }</script>
    </head><body>ok</body></html>`;

    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const u = String(input);
      if (u === 'https://shop.example/p/1') {
        return new Response(html, { status: 200, headers: { 'content-type': 'text/html' } });
      }
      if (u === 'https://cdn.example/ok.png') {
        if ((init?.method || 'GET').toUpperCase() === 'HEAD') {
          return new Response('', {
            status: 200,
            headers: { 'content-type': 'image/png', 'content-length': '85000' }
          });
        }
        return new Response(makePngHeader(1200, 630), {
          status: 206,
          headers: { 'content-type': 'image/png', 'content-range': 'bytes 0-23/85000' }
        });
      }
      if (u === 'https://shop.example/robots.txt') {
        return new Response('User-agent: *\nAllow: /\n', { status: 200 });
      }
      return new Response('', { status: 404 });
    });

    const rec = await auditStorefrontUrl('https://shop.example/p/1', {
      client: new SafeHttpClient({ fetchImpl: mockFetch, skipDns: true }),
      robotsCache: new RobotsCache(),
      checkOgImageSize: true
    });

    expect(rec.jsonLdBlockCount).toBe(2);
    expect(rec.jsonLdInvalidCount).toBe(1);
    expect(rec.jsonLdTypes).toContain('Product');
    expect(rec.jsonLdTypes).toContain('Organization');
    expect(rec.hasProductJsonLd).toBe(true);
    expect(rec.productName).toBe('Wireless Earbuds');
    expect(rec.productPrice).toBe('1499');
    expect(rec.productCurrency).toBe('INR');
    expect(rec.missingProductSchemaFields).toEqual(['image', 'offers.availability']);
    expect(rec.issues.some((i) => i.code === 'JSON_LD_INVALID_SYNTAX')).toBe(true);
    expect(rec.issues.some((i) => i.code === 'PRODUCT_SCHEMA_INCOMPLETE')).toBe(true);
    expect(rec.whatsappPreviewReady).toBe(true);
  });

  it('evaluates robots.txt directives for Googlebot and AI search crawlers with origin caching', async () => {
    const robotsTxt = `
      User-agent: *
      Disallow: /checkout
      Allow: /products

      User-agent: GPTBot
      Disallow: /

      User-agent: PerplexityBot
      Disallow: /private/
      Allow: /private/public-guide

      User-agent: ClaudeBot
      Disallow: /

      User-agent: OAI-SearchBot
      Allow: /
    `;

    const parsed = parseRobotsTxt(robotsTxt);
    expect(isBotAllowedByRobots(parsed, 'Googlebot', '/products/item-1')).toBe(true);
    expect(isBotAllowedByRobots(parsed, 'Googlebot', '/checkout/step1')).toBe(false);
    expect(isBotAllowedByRobots(parsed, 'GPTBot', '/products/item-1')).toBe(false);
    expect(isBotAllowedByRobots(parsed, 'ClaudeBot', '/products/item-1')).toBe(false);
    expect(isBotAllowedByRobots(parsed, 'OAI-SearchBot', '/products/item-1')).toBe(true);
    expect(isBotAllowedByRobots(parsed, 'PerplexityBot', '/private/secret')).toBe(false);
    expect(isBotAllowedByRobots(parsed, 'PerplexityBot', '/private/public-guide')).toBe(true);

    let robotsFetchCount = 0;
    const mockFetch = vi.fn(async (input: RequestInfo | URL) => {
      const u = String(input);
      if (u.endsWith('/robots.txt')) {
        robotsFetchCount += 1;
        return new Response(robotsTxt, { status: 200, headers: { 'content-type': 'text/plain' } });
      }
      return new Response('<html><head><title>Valid Page Title Here</title></head></html>', {
        status: 200,
        headers: { 'content-type': 'text/html' }
      });
    });

    const client = new SafeHttpClient({ fetchImpl: mockFetch, skipDns: true });
    const robotsCache = new RobotsCache();
    await Promise.all([
      auditStorefrontUrl('https://cache.example/products/1', { client, robotsCache, checkOgImageSize: false }),
      auditStorefrontUrl('https://cache.example/products/2', { client, robotsCache, checkOgImageSize: false }),
      auditStorefrontUrl('https://cache.example/products/3', { client, robotsCache, checkOgImageSize: false })
    ]);
    expect(robotsFetchCount).toBe(1);
  });

  it('exits gracefully when PPE eventChargeLimitReached is returned and uses deterministic idempotency keys', async () => {
    expect(buildChargeIdempotencyKey('https://example.com/a')).toBe(
      buildChargeIdempotencyKey('https://example.com/a')
    );
    expect(buildChargeIdempotencyKey('https://example.com/a')).not.toBe(
      buildChargeIdempotencyKey('https://example.com/b')
    );

    const mockFetch = vi.fn(async (input: RequestInfo | URL) => {
      const u = String(input);
      if (u.endsWith('/robots.txt')) {
        return new Response('User-agent: *\nAllow: /\n', { status: 200 });
      }
      return new Response(
        '<html><head><title>Valid Storefront Product Page</title></head><body>hi</body></html>',
        { status: 200, headers: { 'content-type': 'text/html' } }
      );
    });

    const pushed: StorefrontAuditRecord[] = [];
    const chargeKeys: string[] = [];
    let savedSummary: any = null;

    const summary = await runAuditPipeline(
      normalizeActorInput({
        urls: [
          'https://ppe.example/1',
          'https://ppe.example/2',
          'https://ppe.example/3',
          'https://ppe.example/4'
        ],
        concurrency: 1,
        checkOgImageSize: false
      }),
      {
        client: new SafeHttpClient({ fetchImpl: mockFetch, skipDns: true }),
        robotsCache: new RobotsCache(),
        pushData: async (rec) => {
          pushed.push(rec);
        },
        chargePageAudited: async (key) => {
          chargeKeys.push(key);
          // Hit spending limit after the 2nd URL
          return {
            eventChargeLimitReached: chargeKeys.length >= 2,
            chargedCount: 1
          };
        },
        setSummary: async (s) => {
          savedSummary = s;
        }
      }
    );

    expect(pushed.length).toBe(2);
    expect(chargeKeys.length).toBe(2);
    expect(summary.stoppedByChargeLimit).toBe(true);
    expect(summary.totalUrlsQueued).toBe(4);
    expect(summary.totalUrlsAudited).toBe(2);
    expect(summary.totalChargedEvents).toBe(2);
    expect(savedSummary?.stoppedByChargeLimit).toBe(true);
  });

  it('validates output_schema.json wiring, DNS IP pinning, and stalled response body abort timeout', async () => {
    // 1. Store output schema exists and is referenced by actor.json
    const actorJson = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, '.actor/actor.json'), 'utf8'));
    expect(actorJson.output).toBe('./output_schema.json');
    const outputSchema = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, '.actor/output_schema.json'), 'utf8'));
    expect(outputSchema.actorOutputSchemaVersion).toBe(1);
    expect(outputSchema.properties.results.template).toBe('{{links.apiDefaultDatasetUrl}}/items');
    expect(outputSchema.properties.summary.template).toBe('{{links.apiDefaultKeyValueStoreUrl}}/records/SUMMARY');

    // 2. DNS pinning returns strictly the validated public IP (never re-queries DNS)
    const resolved = await validateAndResolveUrl('https://shop.example/product', {
      lookupFn: (async () => [{ address: '93.184.216.34', family: 4 }]) as any
    });
    expect(resolved.pinnedAddress).toBe('93.184.216.34');
    expect(resolved.pinnedFamily).toBe(4);
    const pinnedLookup = createPinnedLookup(resolved.pinnedAddress!, resolved.pinnedFamily!);
    await new Promise<void>((resolve, reject) => {
      pinnedLookup('shop.example', { all: true }, (err, addrs) => {
        if (err) return reject(err);
        expect(addrs).toEqual([{ address: '93.184.216.34', family: 4 }]);
        resolve();
      });
    });

    // 3. AbortController stays active through body read so stalled stream aborts cleanly
    const stalledFetch = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode('<html><head>'));
          init?.signal?.addEventListener('abort', () => {
            controller.error(init.signal?.reason || new Error('FETCH_TIMEOUT'));
          });
        }
      });
      return new Response(stream, { status: 200, headers: { 'content-type': 'text/html' } });
    });
    const client = new SafeHttpClient({ fetchImpl: stalledFetch, skipDns: true });
    await expect(
      client.fetch('https://slow.example/page', { timeoutMs: 500, maxRetries: 0 })
    ).rejects.toThrow(/FETCH_TIMEOUT/i);
  });

  it('proves real undici Agent TCP connection pinning, strict 614,400-byte boundary, relative og:image rejection, unknown dimensions, and actor.json 600 KB metadata', async () => {
    // 1. .actor/actor.json description reflects < 600 KB image size limit (no stale >300 KB image-size text)
    const actorJson = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, '.actor/actor.json'), 'utf8'));
    expect(actorJson.description).toMatch(/<\s*600\s*KB\s*image/i);
    expect(actorJson.description).not.toMatch(/>\s*300\s*KB/i);

    // 2. Real undici Agent TCP connection pinning against an ephemeral local HTTP server
    // Hostname 'nonexistent-pinned-host.invalid' does NOT exist in DNS; connection succeeds ONLY if undici Agent pins TCP directly to 127.0.0.1
    let observedHostHeader = '';
    const server = http.createServer((req, res) => {
      observedHostHeader = String(req.headers.host || '');
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('pinned-ok');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;
    try {
      const pinnedClient = new SafeHttpClient({
        resolverFn: async () => ({
          url: new URL(`http://nonexistent-pinned-host.invalid:${port}/check`),
          hostname: 'nonexistent-pinned-host.invalid',
          pinnedAddress: '127.0.0.1',
          pinnedFamily: 4
        })
      });
      const res = await pinnedClient.fetch(`http://nonexistent-pinned-host.invalid:${port}/check`, {
        maxRetries: 0,
        timeoutMs: 3000
      });
      expect(res.status).toBe(200);
      expect(res.body).toBe('pinned-ok');
      expect(observedHostHeader).toBe(`nonexistent-pinned-host.invalid:${port}`);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }

    // 3. Relative og:image, exact 614,400-byte boundary, and unsupported SVG format (unknown dimensions)
    const relHtml = `<!doctype html><html><head>
      <title>Relative OG Image Test Product Page</title>
      <meta name="description" content="Testing relative og:image rejection even when resolved URL returns HTTP 200." />
      <link rel="canonical" href="https://edge.example/rel" />
      <meta property="og:title" content="Relative Image" />
      <meta property="og:description" content="Relative URL test." />
      <meta property="og:url" content="https://edge.example/rel" />
      <meta property="og:image" content="/img/card.png" />
    </head><body>ok</body></html>`;

    const exact600Html = relHtml
      .replace(/https:\/\/edge\.example\/rel/g, 'https://edge.example/exact600')
      .replace('/img/card.png', 'https://cdn.example/exact600.png');

    const svgHtml = relHtml
      .replace(/https:\/\/edge\.example\/rel/g, 'https://edge.example/svg')
      .replace('/img/card.png', 'https://cdn.example/card.svg');

    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const u = String(input);
      const method = (init?.method || 'GET').toUpperCase();
      if (u === 'https://edge.example/rel') return new Response(relHtml, { status: 200, headers: { 'content-type': 'text/html' } });
      if (u === 'https://edge.example/exact600') return new Response(exact600Html, { status: 200, headers: { 'content-type': 'text/html' } });
      if (u === 'https://edge.example/svg') return new Response(svgHtml, { status: 200, headers: { 'content-type': 'text/html' } });
      if (u === 'https://edge.example/img/card.png') {
        if (method === 'HEAD') return new Response('', { status: 200, headers: { 'content-type': 'image/png', 'content-length': '20000' } });
        return new Response(makePngHeader(1200, 630), { status: 206, headers: { 'content-type': 'image/png', 'content-range': 'bytes 0-23/20000' } });
      }
      if (u === 'https://cdn.example/exact600.png') {
        if (method === 'HEAD') return new Response('', { status: 200, headers: { 'content-type': 'image/png', 'content-length': '614400' } });
        return new Response(makePngHeader(1200, 630), { status: 206, headers: { 'content-type': 'image/png', 'content-range': 'bytes 0-23/614400' } });
      }
      if (u === 'https://cdn.example/card.svg') {
        const svgBytes = new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg"></svg>');
        if (method === 'HEAD') return new Response('', { status: 200, headers: { 'content-type': 'image/svg+xml', 'content-length': String(svgBytes.byteLength) } });
        return new Response(svgBytes, { status: 206, headers: { 'content-type': 'image/svg+xml', 'content-range': `bytes 0-${svgBytes.byteLength - 1}/${svgBytes.byteLength}` } });
      }
      if (u === 'https://edge.example/robots.txt') return new Response('User-agent: *\nAllow: /\n', { status: 200 });
      return new Response('', { status: 404 });
    });

    const client = new SafeHttpClient({ fetchImpl: mockFetch, skipDns: true });
    const robotsCache = new RobotsCache();

    // Relative og:image must fail even though resolved URL returned 200 OK
    const relRec = await auditStorefrontUrl('https://edge.example/rel', { client, robotsCache, checkOgImageSize: true });
    expect(relRec.ogImageRaw).toBe('/img/card.png');
    expect(relRec.ogImageIsAbsoluteUrl).toBe(false);
    expect(relRec.ogImageStatus).toBe(200);
    expect(relRec.issues.some((i) => i.code === 'OG_IMAGE_NOT_ABSOLUTE_URL')).toBe(true);
    expect(relRec.whatsappPreviewStatus).toBe('NOT_READY');
    expect(relRec.whatsappPreviewReady).toBe(false);

    // Exactly 614,400 bytes MUST fail strictly < 600 KB
    const exactRec = await auditStorefrontUrl('https://edge.example/exact600', { client, robotsCache, checkOgImageSize: true });
    expect(exactRec.ogImageBytes).toBe(614400);
    expect(exactRec.ogImageOversizedForWhatsApp).toBe(true);
    expect(exactRec.issues.some((i) => i.code === 'OG_IMAGE_OVERSIZED_FOR_WHATSAPP')).toBe(true);
    expect(exactRec.whatsappPreviewStatus).toBe('NOT_READY');
    expect(exactRec.whatsappPreviewReady).toBe(false);

    // Unsupported SVG format with no dimension meta tags -> UNKNOWN, never READY
    const svgRec = await auditStorefrontUrl('https://edge.example/svg', { client, robotsCache, checkOgImageSize: true });
    expect(svgRec.ogImageDimensionsStatus).toBe('UNKNOWN');
    expect(svgRec.ogImageDimensionsOk).toBeNull();
    expect(svgRec.issues.some((i) => i.code === 'OG_IMAGE_DIMENSIONS_UNKNOWN')).toBe(true);
    expect(svgRec.whatsappPreviewStatus).toBe('UNKNOWN');
    expect(svgRec.whatsappPreviewReady).toBe(false);
  });

  it('enforces .actor/actor.json description <= 250 chars and prevents concurrent PPE spending-cap over-charges (concurrency >= 3)', async () => {
    const actorJson = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, '.actor/actor.json'), 'utf8'));
    expect(actorJson.description.length).toBeLessThanOrEqual(250);

    const datasetSchema = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, '.actor/dataset_schema.json'), 'utf8'));
    expect(datasetSchema.views.agentic_commerce).toBeDefined();

    // Launch 4 concurrent workers over 8 URLs; cap hits on the 2nd charge.
    // Workers finishing simultaneously must NOT push or charge past the 2nd URL.
    const mockFetch = vi.fn(async (input: RequestInfo | URL) => {
      const u = String(input);
      if (u.endsWith('/robots.txt')) {
        return new Response('User-agent: *\nAllow: /\n', { status: 200 });
      }
      await new Promise((r) => setTimeout(r, u.endsWith('/1') ? 10 : u.endsWith('/2') ? 15 : 20));
      return new Response(
        '<html><head><title>Concurrent Cap Test Product Page</title></head><body>ok</body></html>',
        { status: 200, headers: { 'content-type': 'text/html' } }
      );
    });

    const pushed: StorefrontAuditRecord[] = [];
    const chargeKeys: string[] = [];
    let savedSummary: any = null;

    const summary = await runAuditPipeline(
      normalizeActorInput({
        urls: [
          'https://cap.example/1',
          'https://cap.example/2',
          'https://cap.example/3',
          'https://cap.example/4',
          'https://cap.example/5',
          'https://cap.example/6',
          'https://cap.example/7',
          'https://cap.example/8'
        ],
        concurrency: 4,
        checkOgImageSize: false
      }),
      {
        client: new SafeHttpClient({ fetchImpl: mockFetch, skipDns: true }),
        robotsCache: new RobotsCache(),
        pushData: async (rec) => {
          pushed.push(rec);
        },
        chargePageAudited: async (key) => {
          await new Promise((r) => setTimeout(r, 10));
          chargeKeys.push(key);
          return {
            eventChargeLimitReached: chargeKeys.length >= 2,
            chargedCount: 1
          };
        },
        setSummary: async (s) => {
          savedSummary = s;
        }
      }
    );

    expect(chargeKeys.length).toBe(2);
    expect(pushed.length).toBe(2);
    expect(summary.totalChargedEvents).toBe(2);
    expect(summary.totalUrlsAudited).toBe(2);
    expect(summary.stoppedByChargeLimit).toBe(true);
    expect(savedSummary?.stoppedByChargeLimit).toBe(true);
  });

  it('audits /.well-known/ucp (strict schema), /llms.txt (CUSTOM vs SHOPIFY_DEFAULT vs NONE), split AI bots (0 penalty for training opt-outs), and all 6 Product JSON-LD agentic fields', async () => {
    // Strict UCP structural checks: reject empty {}, error objects, arrays, and missing version/capabilities
    expect(
      parseUcpProfile(
        200,
        '{"ucp":{"version":"2026-08-25","capabilities":{"dev.ucp.shopping.checkout":{}}}}'
      )
    ).toEqual({
      hasValidUcpProfile: true,
      ucpCapabilities: ['dev.ucp.shopping.checkout']
    });
    expect(parseUcpProfile(200, '{}')).toEqual({
      hasValidUcpProfile: false,
      ucpCapabilities: []
    });
    expect(parseUcpProfile(200, '{"error":"not found"}')).toEqual({
      hasValidUcpProfile: false,
      ucpCapabilities: []
    });
    expect(parseUcpProfile(200, '{"ucp":{"capabilities":["dev.ucp.shopping.checkout"]}}')).toEqual({
      hasValidUcpProfile: false,
      ucpCapabilities: []
    });
    expect(parseUcpProfile(200, '["not-an-object"]')).toEqual({
      hasValidUcpProfile: false,
      ucpCapabilities: []
    });
    expect(parseUcpProfile(404, '{"ucp":{"version":"2026-08-25","capabilities":["x"]}}')).toEqual({
      hasValidUcpProfile: false,
      ucpCapabilities: []
    });

    // GS1 GTIN check-digit validation
    expect(isValidGs1Gtin('853444007032')).toBe(true); // Ridge UPC-A
    expect(isValidGs1Gtin('5063167936273')).toBe(true); // Gymshark EAN-13
    expect(isValidGs1Gtin('853444007039')).toBe(false); // Bad check digit
    expect(isValidGs1Gtin('WOMENS_TREE_BREEZERS')).toBe(false); // SKU/handle, not GTIN

    expect(classifyLlmsTxt(200, '# Agent Instructions\nThis store supports Shopify Storefront MCP at /api/mcp and /products.json', 'text/plain')).toEqual({
      hasLlmsTxt: true,
      llmsTxtSource: 'SHOPIFY_DEFAULT'
    });
    expect(classifyLlmsTxt(200, '# Acme Running Shoes\nDirect catalog guide for shoppers and AI assistants.', 'text/plain')).toEqual({
      hasLlmsTxt: true,
      llmsTxtSource: 'CUSTOM'
    });
    expect(classifyLlmsTxt(200, '<!doctype html><html><body>Not found</body></html>', 'text/html')).toEqual({
      hasLlmsTxt: false,
      llmsTxtSource: 'NONE'
    });

    const robotsSplit = `
      User-agent: OAI-SearchBot
      Allow: /
      User-agent: ChatGPT-User
      Allow: /
      User-agent: PerplexityBot
      Allow: /
      User-agent: Perplexity-User
      Allow: /
      User-agent: Claude-SearchBot
      Allow: /
      User-agent: Claude-User
      Allow: /
      User-agent: GPTBot
      Disallow: /
      User-agent: ClaudeBot
      Disallow: /
      User-agent: Google-Extended
      Disallow: /
      User-agent: Amazonbot
      Disallow: /
    `;

    const fullAgenticProductHtml = `<!doctype html><html><head>
      <title>Full Agentic Commerce Product Page</title>
      <meta name="description" content="Complete product with GTIN, aggregateRating, shippingDetails, and merchant return policy." />
      <link rel="canonical" href="https://ready.example/products/shoe" />
      <script type="application/ld+json">${JSON.stringify({
        '@context': 'https://schema.org',
        '@type': 'Product',
        name: 'CloudRunner Pro',
        image: 'https://ready.example/shoe.png',
        gtin13: '8901234567890',
        aggregateRating: { '@type': 'AggregateRating', ratingValue: '4.7', reviewCount: '128' },
        offers: {
          '@type': 'Offer',
          price: '4999',
          priceCurrency: 'INR',
          availability: 'https://schema.org/InStock',
          shippingDetails: { '@type': 'OfferShippingDetails', shippingRate: { '@type': 'MonetaryAmount', value: '0', currency: 'INR' } },
          hasMerchantReturnPolicy: { '@type': 'MerchantReturnPolicy', returnPolicyCategory: 'https://schema.org/MerchantReturnFiniteReturnWindow' }
        }
      })}</script>
    </head><body>ok</body></html>`;

    const incompleteProductHtml = `<!doctype html><html><head>
      <title>Incomplete Agentic Product Page</title>
      <link rel="canonical" href="https://shopify-def.example/products/mug" />
      <script type="application/ld+json">${JSON.stringify({
        '@context': 'https://schema.org',
        '@type': 'Product',
        name: 'Ceramic Mug',
        image: 'https://shopify-def.example/mug.png',
        offers: { '@type': 'Offer', price: '499', priceCurrency: 'INR', availability: 'https://schema.org/InStock' }
      })}</script>
    </head><body>ok</body></html>`;

    let readyUcpFetches = 0;
    let readyLlmsFetches = 0;
    const mockFetch = vi.fn(async (input: RequestInfo | URL) => {
      const u = String(input);
      if (u === 'https://ready.example/robots.txt') return new Response(robotsSplit, { status: 200, headers: { 'content-type': 'text/plain' } });
      if (u === 'https://ready.example/.well-known/ucp') {
        readyUcpFetches += 1;
        return new Response(JSON.stringify({ ucp: { version: '2026-01-11', capabilities: [{ name: 'dev.ucp.shopping.checkout' }, { name: 'dev.ucp.shopping.order' }] } }), {
          status: 200,
          headers: { 'content-type': 'application/json' }
        });
      }
      if (u === 'https://ready.example/llms.txt') {
        readyLlmsFetches += 1;
        return new Response('# CloudRunner Store\nOfficial product catalog, warranty, and size guide.', {
          status: 200,
          headers: { 'content-type': 'text/plain' }
        });
      }
      if (u.startsWith('https://ready.example/products/')) {
        return new Response(fullAgenticProductHtml.replace('/products/shoe', new URL(u).pathname), {
          status: 200,
          headers: { 'content-type': 'text/html' }
        });
      }
      if (u === 'https://shopify-def.example/robots.txt') {
        return new Response('User-agent: OAI-SearchBot\nDisallow: /\nUser-agent: GPTBot\nAllow: /\n', { status: 200 });
      }
      if (u === 'https://shopify-def.example/.well-known/ucp') return new Response('not found', { status: 404 });
      if (u === 'https://shopify-def.example/llms.txt') {
        return new Response('# Agent Instructions\nAuto-generated by Shopify. Use /products.json and Storefront MCP.', {
          status: 200,
          headers: { 'content-type': 'text/plain' }
        });
      }
      if (u === 'https://shopify-def.example/products/mug') {
        return new Response(incompleteProductHtml, { status: 200, headers: { 'content-type': 'text/html' } });
      }
      return new Response('', { status: 404 });
    });

    const collected: StorefrontAuditRecord[] = [];
    const summary = await runAuditPipeline(
      normalizeActorInput({
        urls: [
          'https://ready.example/products/shoe',
          'https://ready.example/products/shoe-2',
          'https://shopify-def.example/products/mug'
        ],
        concurrency: 2,
        checkOgImageSize: false
      }),
      {
        client: new SafeHttpClient({ fetchImpl: mockFetch, skipDns: true }),
        robotsCache: new RobotsCache(),
        agenticDiscoveryCache: new AgenticDiscoveryCache(),
        pushData: async (rec) => {
          collected.push(rec);
        },
        chargePageAudited: async () => ({ eventChargeLimitReached: false, chargedCount: 1 }),
        setSummary: async () => {}
      }
    );

    // Cached once per origin across multiple URLs on ready.example
    expect(readyUcpFetches).toBe(1);
    expect(readyLlmsFetches).toBe(1);

    const readyRec = collected.find((r) => r.url === 'https://ready.example/products/shoe')!;
    expect(readyRec.hasValidUcpProfile).toBe(true);
    expect(readyRec.ucpCapabilities).toEqual(['dev.ucp.shopping.checkout', 'dev.ucp.shopping.order']);
    expect(readyRec.hasLlmsTxt).toBe(true);
    expect(readyRec.llmsTxtSource).toBe('CUSTOM');
    expect(readyRec.productGtin).toBe('8901234567890');
    expect(readyRec.hasAggregateRating).toBe(true);
    expect(readyRec.hasShippingDetails).toBe(true);
    expect(readyRec.hasReturnPolicy).toBe(true);
    expect(readyRec.missingAgenticProductFields).toEqual([]);
    // Shopping agents allowed while training crawlers blocked -> STILL agenticCommerceReady!
    expect(readyRec.allowsOaiSearchBot).toBe(true);
    expect(readyRec.allowsChatGptUser).toBe(true);
    expect(readyRec.allowsPerplexityBot).toBe(true);
    expect(readyRec.allowsPerplexityUser).toBe(true);
    expect(readyRec.allowsClaudeSearchBot).toBe(true);
    expect(readyRec.allowsClaudeUser).toBe(true);
    expect(readyRec.allowsGptBot).toBe(false);
    expect(readyRec.allowsClaudeBot).toBe(false);
    expect(readyRec.allowsGoogleExtended).toBe(false);
    expect(readyRec.allowsAmazonbot).toBe(false);
    expect(readyRec.agenticCommerceReady).toBe(true);
    expect(readyRec.issues.some((i) => i.code === 'ROBOTS_BLOCKS_AI_TRAINING_CRAWLERS')).toBe(true);
    expect(
      readyRec.issues.find((i) => i.code === 'ROBOTS_BLOCKS_AI_TRAINING_CRAWLERS')?.severity
    ).toBe('INFO');
    expect(readyRec.issues.some((i) => i.code === 'ROBOTS_BLOCKS_AI_SHOPPING_AGENTS')).toBe(false);

    const shopifyRec = collected.find((r) => r.url === 'https://shopify-def.example/products/mug')!;
    expect(shopifyRec.hasValidUcpProfile).toBe(false);
    expect(shopifyRec.hasLlmsTxt).toBe(true);
    expect(shopifyRec.llmsTxtSource).toBe('SHOPIFY_DEFAULT');
    expect(shopifyRec.missingAgenticProductFields).toEqual([
      'gtin',
      'aggregateRating',
      'shippingDetails',
      'hasMerchantReturnPolicy'
    ]);
    expect(shopifyRec.allowsOaiSearchBot).toBe(false);
    expect(shopifyRec.allowsGptBot).toBe(true);
    expect(shopifyRec.agenticCommerceReady).toBe(false);
    expect(shopifyRec.issues.some((i) => i.code === 'ROBOTS_BLOCKS_AI_SHOPPING_AGENTS')).toBe(true);
    expect(shopifyRec.issues.some((i) => i.code === 'LLMS_TXT_SHOPIFY_DEFAULT')).toBe(true);
    expect(shopifyRec.issues.some((i) => i.code === 'UCP_PROFILE_MISSING_OR_INVALID')).toBe(true);
    expect(shopifyRec.issues.some((i) => i.code === 'AGENTIC_PRODUCT_SCHEMA_INCOMPLETE')).toBe(true);

    // Aggregate run SUMMARY metrics aligned with per-page readiness
    expect(summary.ucpReadyOrigins).toBe(1);
    expect(summary.llmsTxtCustomOrigins).toBe(1);
    expect(summary.productSchemaCompleteCount).toBe(2);
    expect(summary.agenticCommerceReadyCount).toBe(2);
  });

  it('preserves rows in non-PPE mode, saves before charging, handles ProductGroup.hasVariant[], og:image:secure_url, and separates GTIN/MPN/SKU', async () => {
    // 1. Non-PPE mode (chargedCount: 0, eventChargeLimitReached: false) MUST save all rows
    const nonPpeFetch = vi.fn(async (input: RequestInfo | URL) => {
      const u = String(input);
      if (u.endsWith('/robots.txt')) return new Response('User-agent: *\nAllow: /\n', { status: 200 });
      return new Response('<html><head><title>Free Mode Test Product Page</title></head><body>ok</body></html>', {
        status: 200,
        headers: { 'content-type': 'text/html' }
      });
    });
    const order: string[] = [];
    const nonPpePushed: StorefrontAuditRecord[] = [];
    const nonPpeSummary = await runAuditPipeline(
      normalizeActorInput({
        urls: ['https://free.example/1', 'https://free.example/2'],
        concurrency: 2,
        checkOgImageSize: false
      }),
      {
        client: new SafeHttpClient({ fetchImpl: nonPpeFetch, skipDns: true }),
        robotsCache: new RobotsCache(),
        pushData: async (rec) => {
          order.push(`push:${rec.url}`);
          nonPpePushed.push(rec);
        },
        chargePageAudited: async (key) => {
          order.push(`charge:${key}`);
          return { eventChargeLimitReached: false, chargedCount: 0 };
        },
        setSummary: async () => {}
      }
    );
    expect(nonPpePushed.length).toBe(2);
    expect(nonPpeSummary.totalUrlsAudited).toBe(2);
    expect(nonPpeSummary.totalChargedEvents).toBe(0);
    expect(nonPpeSummary.stoppedByChargeLimit).toBe(false);
    // Strictly push before charge on first committed item
    expect(order[0].startsWith('push:')).toBe(true);
    expect(order[1].startsWith('charge:')).toBe(true);

    // 2. If pushData() throws, chargePageAudited() MUST NOT be called
    const chargeAfterFail = vi.fn(async () => ({ eventChargeLimitReached: false, chargedCount: 1 }));
    await expect(
      runAuditPipeline(
        normalizeActorInput({ urls: ['https://free.example/1'], concurrency: 1, checkOgImageSize: false }),
        {
          client: new SafeHttpClient({ fetchImpl: nonPpeFetch, skipDns: true }),
          robotsCache: new RobotsCache(),
          pushData: async () => {
            throw new Error('DATASET_WRITE_FAILED');
          },
          chargePageAudited: chargeAfterFail,
          setSummary: async () => {}
        }
      )
    ).rejects.toThrow('DATASET_WRITE_FAILED');
    expect(chargeAfterFail).not.toHaveBeenCalled();

    // 3. Shopify ProductGroup.hasVariant[] + og:image:secure_url + GTIN/MPN/SKU separation + 0 penalty for training bots
    const pgHtml = `<!doctype html><html><head>
      <title>Minimalist Aluminum Wallet — Valid Storefront Title</title>
      <meta name="description" content="Complete product page verifying ProductGroup.hasVariant extraction and og:image:secure_url precedence." />
      <link rel="canonical" href="https://variant.example/products/wallet" />
      <meta property="og:title" content="Aluminum Wallet" />
      <meta property="og:description" content="Slim RFID wallet." />
      <meta property="og:url" content="https://variant.example/products/wallet" />
      <meta property="og:image" content="http://variant.example/cdn/wallet.png" />
      <meta property="og:image:secure_url" content="https://variant.example/cdn/wallet.png" />
      <script type="application/ld+json">${JSON.stringify({
        '@context': 'https://schema.org',
        '@type': 'ProductGroup',
        name: 'Aluminum Wallet',
        sku: 'PARENT_HANDLE_SKU',
        hasVariant: [
          {
            '@type': 'Product',
            image: 'https://variant.example/cdn/wallet.png',
            sku: 'A0450',
            mpn: 'MPN-99',
            gtin12: '853444007032',
            offers: {
              '@type': 'Offer',
              price: '76.00',
              priceCurrency: 'USD',
              availability: 'http://schema.org/InStock',
              shippingDetails: { '@type': 'OfferShippingDetails' },
              hasMerchantReturnPolicy: { '@type': 'MerchantReturnPolicy' }
            }
          }
        ],
        aggregateRating: { '@type': 'AggregateRating', ratingValue: '4.8', reviewCount: '50' }
      })}</script>
    </head><body>ok</body></html>`;

    const badGtinSkuHtml = `<!doctype html><html><head>
      <title>SKU Only And Malformed GTIN Product Page</title>
      <meta name="description" content="Product page with only SKU and bad GTIN check digit to prove zero false-positive GTIN." />
      <link rel="canonical" href="https://sku.example/products/flat" />
      <script type="application/ld+json">${JSON.stringify({
        '@context': 'https://schema.org',
        '@type': 'ProductGroup',
        name: 'Tree Breezer',
        sku: 'WOMENS_TREE_BREEZERS',
        gtin12: '853444007039',
        offers: { price: '105', priceCurrency: 'USD', availability: 'https://schema.org/InStock' }
      })}</script>
    </head><body>ok</body></html>`;

    const liveMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const u = String(input);
      const method = (init?.method || 'GET').toUpperCase();
      if (u === 'https://variant.example/products/wallet') return new Response(pgHtml, { status: 200, headers: { 'content-type': 'text/html' } });
      if (u === 'https://variant.example/cdn/wallet.png') {
        if (method === 'HEAD') return new Response('', { status: 200, headers: { 'content-type': 'image/png', 'content-length': '15000' } });
        return new Response(makePngHeader(800, 800), { status: 206, headers: { 'content-type': 'image/png', 'content-range': 'bytes 0-23/15000' } });
      }
      if (u === 'https://variant.example/robots.txt') {
        // Blocks training bots only + user-directed ChatGPT-User; allows automated discovery bots
        return new Response(
          'User-agent: GPTBot\nDisallow: /\nUser-agent: ClaudeBot\nDisallow: /\nUser-agent: ChatGPT-User\nDisallow: /\n',
          { status: 200 }
        );
      }
      if (u === 'https://variant.example/.well-known/ucp') {
        return new Response(
          JSON.stringify({ ucp: { version: '2026-08-25', services: { 'dev.ucp.shopping': {} } } }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }
      // Optional /llms.txt missing -> MUST NOT fail agenticCommerceReady!
      if (u === 'https://variant.example/llms.txt') return new Response('not found', { status: 404 });
      if (u === 'https://sku.example/products/flat') return new Response(badGtinSkuHtml, { status: 200, headers: { 'content-type': 'text/html' } });
      if (u === 'https://sku.example/robots.txt') return new Response('User-agent: *\nAllow: /\n', { status: 200 });
      return new Response('', { status: 404 });
    });

    const client = new SafeHttpClient({ fetchImpl: liveMock, skipDns: true });
    const robotsCache = new RobotsCache();
    const agenticCache = new AgenticDiscoveryCache();

    const pgRec = await auditStorefrontUrl('https://variant.example/products/wallet', {
      client,
      robotsCache,
      agenticDiscoveryCache: agenticCache,
      checkOgImageSize: true
    });
    expect(pgRec.ogImageIsHttps).toBe(true);
    expect(pgRec.ogImage).toBe('https://variant.example/cdn/wallet.png');
    expect(pgRec.whatsappPreviewReady).toBe(true);
    expect(pgRec.productPrice).toBe('76.00');
    expect(pgRec.productCurrency).toBe('USD');
    expect(pgRec.productAvailability).toBe('InStock');
    expect(pgRec.productGtin).toBe('853444007032');
    expect(pgRec.productMpn).toBe('MPN-99');
    expect(pgRec.productSku).toBe('PARENT_HANDLE_SKU');
    expect(pgRec.hasAggregateRating).toBe(true);
    expect(pgRec.hasShippingDetails).toBe(true);
    expect(pgRec.hasReturnPolicy).toBe(true);
    expect(pgRec.missingAgenticProductFields).toEqual([]);
    // Missing optional /llms.txt and blocked ChatGPT-User MUST NOT fail agenticCommerceReady
    expect(pgRec.hasLlmsTxt).toBe(false);
    expect(pgRec.allowsChatGptUser).toBe(false);
    expect(pgRec.agenticCommerceReady).toBe(true);
    expect(pgRec.issues.find((i) => i.code === 'LLMS_TXT_MISSING')?.severity).toBe('INFO');
    expect(pgRec.issues.find((i) => i.code === 'ROBOTS_BLOCKS_AI_TRAINING_CRAWLERS')?.severity).toBe('INFO');

    const skuRec = await auditStorefrontUrl('https://sku.example/products/flat', {
      client,
      robotsCache,
      checkOgImageSize: false
    });
    expect(skuRec.productGtin).toBe('');
    expect(skuRec.productSku).toBe('WOMENS_TREE_BREEZERS');
    expect(skuRec.missingAgenticProductFields).toContain('gtin');
    expect(skuRec.issues.some((i) => i.code === 'PRODUCT_GTIN_INVALID')).toBe(true);

    // Zero score penalty check: clean page blocking ONLY training crawlers scores 100
    const scoreHtml = `<!doctype html><html><head>
      <title>Perfect Score With Training Bots Blocked</title>
      <meta name="description" content="Verifying that blocking GPTBot, ClaudeBot, Google-Extended, and Amazonbot carries zero score penalty." />
      <link rel="canonical" href="https://perfect.example/p" />
      <meta property="og:title" content="Perfect" />
      <meta property="og:description" content="Perfect preview." />
      <meta property="og:url" content="https://perfect.example/p" />
      <meta property="og:image" content="https://perfect.example/i.png" />
      <meta property="og:image:width" content="1200" />
      <meta property="og:image:height" content="630" />
      <script type="application/ld+json">${JSON.stringify({
        '@context': 'https://schema.org',
        '@type': 'Product',
        name: 'Perfect Item',
        image: 'https://perfect.example/i.png',
        gtin12: '853444007032',
        aggregateRating: { '@type': 'AggregateRating', ratingValue: '5', reviewCount: '10' },
        offers: {
          price: '100',
          priceCurrency: 'USD',
          availability: 'https://schema.org/InStock',
          shippingDetails: { '@type': 'OfferShippingDetails' },
          hasMerchantReturnPolicy: { '@type': 'MerchantReturnPolicy' }
        }
      })}</script>
    </head><body>ok</body></html>`;
    const perfMock = vi.fn(async (input: RequestInfo | URL) => {
      const u = String(input);
      if (u === 'https://perfect.example/p') return new Response(scoreHtml, { status: 200, headers: { 'content-type': 'text/html' } });
      if (u === 'https://perfect.example/robots.txt') {
        return new Response('User-agent: GPTBot\nDisallow: /\nUser-agent: ClaudeBot\nDisallow: /\nUser-agent: Google-Extended\nDisallow: /\nUser-agent: Amazonbot\nDisallow: /\n', { status: 200 });
      }
      return new Response('', { status: 404 });
    });
    const perfRec = await auditStorefrontUrl('https://perfect.example/p', {
      client: new SafeHttpClient({ fetchImpl: perfMock, skipDns: true }),
      robotsCache: new RobotsCache(),
      checkOgImageSize: false
    });
    expect(perfRec.readinessScore).toBe(100);
    expect(perfRec.warningCount).toBe(0);
    expect(perfRec.criticalCount).toBe(0);
    expect(perfRec.issues.find((i) => i.code === 'ROBOTS_BLOCKS_AI_TRAINING_CRAWLERS')?.severity).toBe('INFO');
  });
});
