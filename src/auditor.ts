import { load } from 'cheerio';
import { AgenticDiscoveryCache } from './agentic-discovery-cache.js';
import { SafeHttpClient } from './http-client.js';
import { isBotAllowedByRobots, RobotsCache } from './robots-cache.js';
import {
  type AuditIssue,
  OG_HEAD_MAX_BYTES,
  OG_IMAGE_MAX_ASPECT_RATIO,
  OG_IMAGE_MIN_WIDTH_PX,
  type OgImageDimensionsStatus,
  type StorefrontAuditRecord,
  WHATSAPP_MAX_OG_IMAGE_BYTES,
  type WhatsappPreviewStatus
} from './types.js';

export interface AuditPageOptions {
  client: SafeHttpClient;
  robotsCache: RobotsCache;
  agenticDiscoveryCache?: AgenticDiscoveryCache;
  checkOgImageSize: boolean;
  sitemapUrls?: Set<string>;
  userAgent?: string;
  signal?: AbortSignal;
}

interface ProductExtraction {
  hasProductJsonLd: boolean;
  productName: string;
  productPrice: string;
  productCurrency: string;
  productAvailability: string;
  productGtin: string;
  productMpn: string;
  productSku: string;
  invalidGtinRaw: string;
  hasAggregateRating: boolean;
  hasShippingDetails: boolean;
  hasReturnPolicy: boolean;
  missingProductSchemaFields: string[];
  missingAgenticProductFields: string[];
}

function normalizeUrlForComparison(raw: string): string {
  try {
    const u = new URL(raw.trim());
    u.hash = '';
    const pathname = u.pathname.length > 1 ? u.pathname.replace(/\/+$/, '') : u.pathname;
    return `${u.protocol}//${u.host.toLowerCase()}${pathname}${u.search}`;
  } catch {
    return raw.trim();
  }
}

function resolveMaybeRelativeUrl(raw: string, baseUrl: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return '';
  try {
    return new URL(trimmed, baseUrl).toString();
  } catch {
    return trimmed;
  }
}

function flattenJsonLdNodes(node: unknown, out: Record<string, unknown>[]): void {
  if (!node) return;
  if (Array.isArray(node)) {
    for (const item of node) {
      flattenJsonLdNodes(item, out);
    }
    return;
  }
  if (typeof node === 'object') {
    const rec = node as Record<string, unknown>;
    out.push(rec);
    if (Array.isArray(rec['@graph'])) {
      flattenJsonLdNodes(rec['@graph'], out);
    }
  }
}

function extractNodeTypes(node: Record<string, unknown>): string[] {
  const rawType = node['@type'];
  if (typeof rawType === 'string' && rawType.trim()) {
    return [rawType.trim()];
  }
  if (Array.isArray(rawType)) {
    return rawType
      .filter((t): t is string => typeof t === 'string' && t.trim().length > 0)
      .map((t) => t.trim());
  }
  return [];
}

function firstNonEmptyString(val: unknown): string {
  if (typeof val === 'string') return val.trim();
  if (typeof val === 'number' && Number.isFinite(val)) return String(val);
  if (Array.isArray(val)) {
    for (const item of val) {
      const str = firstNonEmptyString(item);
      if (str) return str;
    }
  }
  if (val && typeof val === 'object') {
    const rec = val as Record<string, unknown>;
    if (typeof rec.url === 'string') return rec.url.trim();
    if (typeof rec.contentUrl === 'string') return rec.contentUrl.trim();
  }
  return '';
}

function hasNonEmptyObjectOrArray(val: unknown): boolean {
  if (Array.isArray(val)) {
    return val.some((item) => item && typeof item === 'object');
  }
  return Boolean(val && typeof val === 'object' && Object.keys(val as Record<string, unknown>).length > 0);
}

function hasValidAggregateRating(val: unknown): boolean {
  if (!val || typeof val !== 'object' || Array.isArray(val)) return false;
  const rec = val as Record<string, unknown>;
  return Boolean(
    firstNonEmptyString(rec.ratingValue) ||
      firstNonEmptyString(rec.reviewCount) ||
      firstNonEmptyString(rec.ratingCount)
  );
}

/**
 * Validates GS1 GTIN-8, GTIN-12 (UPC-A), GTIN-13 (EAN-13), or GTIN-14 check digits.
 */
export function isValidGs1Gtin(raw: string): boolean {
  const digits = String(raw || '').replace(/[\s-]+/g, '').trim();
  if (!/^(?:\d{8}|\d{12}|\d{13}|\d{14})$/.test(digits)) return false;
  let sum = 0;
  let weight = 3;
  for (let i = digits.length - 2; i >= 0; i--) {
    sum += Number(digits[i]) * weight;
    weight = weight === 3 ? 1 : 3;
  }
  const expectedCheck = (10 - (sum % 10)) % 10;
  return expectedCheck === Number(digits[digits.length - 1]);
}

function asObjectArray(val: unknown): Record<string, unknown>[] {
  if (Array.isArray(val)) {
    return val.filter((v): v is Record<string, unknown> => Boolean(v && typeof v === 'object' && !Array.isArray(v)));
  }
  if (val && typeof val === 'object' && !Array.isArray(val)) {
    return [val as Record<string, unknown>];
  }
  return [];
}

function extractProductSchema(nodes: Record<string, unknown>[]): ProductExtraction {
  const productNode = nodes.find((n) =>
    extractNodeTypes(n).some((t) => t.toLowerCase() === 'product' || t.toLowerCase() === 'productgroup')
  );

  if (!productNode) {
    return {
      hasProductJsonLd: false,
      productName: '',
      productPrice: '',
      productCurrency: '',
      productAvailability: '',
      productGtin: '',
      productMpn: '',
      productSku: '',
      invalidGtinRaw: '',
      hasAggregateRating: false,
      hasShippingDetails: false,
      hasReturnPolicy: false,
      missingProductSchemaFields: [],
      missingAgenticProductFields: []
    };
  }

  // Modern Shopify ProductGroup JSON-LD stores offers, image, gtin, mpn, and sku inside hasVariant[].
  const variantNodes = asObjectArray(productNode.hasVariant);
  const candidateOfferNodes: Record<string, unknown>[] = [
    ...asObjectArray(productNode.offers),
    ...variantNodes.flatMap((v) => asObjectArray(v.offers))
  ];
  const offerNode = candidateOfferNodes[0] ?? null;

  const productName = firstNonEmptyString(productNode.name) || variantNodes.map((v) => firstNonEmptyString(v.name)).find(Boolean) || '';
  const productImage =
    firstNonEmptyString(productNode.image) ||
    variantNodes.map((v) => firstNonEmptyString(v.image)).find(Boolean) ||
    '';

  let productPrice = '';
  let productCurrency = '';
  let rawAvailability = '';
  for (const off of candidateOfferNodes) {
    if (!productPrice) productPrice = firstNonEmptyString(off.price ?? off.lowPrice ?? off.highPrice);
    if (!productCurrency) productCurrency = firstNonEmptyString(off.priceCurrency);
    if (!rawAvailability) rawAvailability = firstNonEmptyString(off.availability);
    if (productPrice && productCurrency && rawAvailability) break;
  }
  const productAvailability = rawAvailability
    ? rawAvailability.replace(/^https?:\/\/schema\.org\//i, '')
    : '';

  const identifierNodes: Record<string, unknown>[] = [productNode, ...candidateOfferNodes, ...variantNodes];
  let productGtin = '';
  let invalidGtinRaw = '';
  for (const node of identifierNodes) {
    const rawGtin = firstNonEmptyString(
      node.gtin ?? node.gtin14 ?? node.gtin13 ?? node.gtin12 ?? node.gtin8
    );
    if (!rawGtin) continue;
    if (isValidGs1Gtin(rawGtin)) {
      productGtin = rawGtin.replace(/[\s-]+/g, '').trim();
      invalidGtinRaw = '';
      break;
    } else if (!invalidGtinRaw) {
      invalidGtinRaw = rawGtin;
    }
  }

  let productMpn = '';
  let productSku = '';
  for (const node of identifierNodes) {
    if (!productMpn) productMpn = firstNonEmptyString(node.mpn);
    if (!productSku) productSku = firstNonEmptyString(node.sku);
    if (productMpn && productSku) break;
  }

  const hasAggregateRating =
    hasValidAggregateRating(productNode.aggregateRating) ||
    variantNodes.some((v) => hasValidAggregateRating(v.aggregateRating));
  const hasShippingDetails =
    hasNonEmptyObjectOrArray(productNode.shippingDetails) ||
    hasNonEmptyObjectOrArray(offerNode?.shippingDetails) ||
    candidateOfferNodes.some((off) => hasNonEmptyObjectOrArray(off.shippingDetails)) ||
    variantNodes.some((v) => hasNonEmptyObjectOrArray(v.shippingDetails));
  const hasReturnPolicy =
    hasNonEmptyObjectOrArray(productNode.hasMerchantReturnPolicy) ||
    hasNonEmptyObjectOrArray(offerNode?.hasMerchantReturnPolicy) ||
    candidateOfferNodes.some((off) => hasNonEmptyObjectOrArray(off.hasMerchantReturnPolicy)) ||
    variantNodes.some((v) => hasNonEmptyObjectOrArray(v.hasMerchantReturnPolicy));

  const missing: string[] = [];
  if (!productName) missing.push('name');
  if (!productImage) missing.push('image');
  if (!productPrice) missing.push('offers.price');
  if (!productAvailability) missing.push('offers.availability');

  const missingAgentic: string[] = [];
  if (!productPrice) missingAgentic.push('price');
  if (!productAvailability) missingAgentic.push('availability');
  if (!productGtin) missingAgentic.push('gtin');
  if (!hasAggregateRating) missingAgentic.push('aggregateRating');
  if (!hasShippingDetails) missingAgentic.push('shippingDetails');
  if (!hasReturnPolicy) missingAgentic.push('hasMerchantReturnPolicy');

  return {
    hasProductJsonLd: true,
    productName,
    productPrice,
    productCurrency,
    productAvailability,
    productGtin,
    productMpn,
    productSku,
    invalidGtinRaw,
    hasAggregateRating,
    hasShippingDetails,
    hasReturnPolicy,
    missingProductSchemaFields: missing,
    missingAgenticProductFields: missingAgentic
  };
}

function calculateReadinessScore(issues: AuditIssue[]): number {
  let score = 100;
  for (const issue of issues) {
    if (issue.severity === 'CRITICAL') {
      score -= 18;
    } else if (issue.severity === 'WARNING') {
      score -= 6;
    }
    // INFO issues carry 0 score penalty.
  }
  return Math.max(0, Math.min(100, score));
}

function buildErrorRecord(
  url: string,
  responseTimeMs: number,
  errorMessage: string,
  inSitemap: boolean
): StorefrontAuditRecord {
  const issues: AuditIssue[] = [
    {
      code: 'FETCH_FAILED',
      severity: 'CRITICAL',
      category: 'FETCH',
      message: 'Failed to fetch URL safely within timeout and SSRF rules.',
      evidence: errorMessage.slice(0, 240)
    }
  ];
  return {
    url,
    finalUrl: url,
    httpStatus: null,
    redirectHops: 0,
    responseTimeMs,
    contentType: '',
    ogTitle: '',
    ogDescription: '',
    ogUrl: '',
    ogImage: '',
    ogImageRaw: '',
    ogImageIsAbsoluteUrl: false,
    ogImageIsHttps: false,
    ogImageStatus: null,
    ogImageContentType: '',
    ogImageBytes: null,
    ogImageWidth: null,
    ogImageHeight: null,
    ogImageDimensionsOk: null,
    ogImageDimensionsStatus: 'UNKNOWN',
    ogTagsInHeadFirst300Kb: false,
    ogImageOversizedForWhatsApp: false,
    whatsappPreviewStatus: 'UNKNOWN',
    whatsappPreviewReady: false,
    jsonLdBlockCount: 0,
    jsonLdInvalidCount: 0,
    jsonLdTypes: [],
    hasProductJsonLd: false,
    productName: '',
    productPrice: '',
    productCurrency: '',
    productAvailability: '',
    productGtin: '',
    productMpn: '',
    productSku: '',
    hasAggregateRating: false,
    hasShippingDetails: false,
    hasReturnPolicy: false,
    missingProductSchemaFields: [],
    missingAgenticProductFields: [],
    title: '',
    titleLength: 0,
    metaDescription: '',
    metaDescriptionLength: 0,
    canonicalUrl: '',
    canonicalMatchesFinal: false,
    metaRobots: '',
    isIndexable: false,
    ucpProfileStatus: null,
    hasValidUcpProfile: false,
    ucpCapabilities: [],
    llmsTxtStatus: null,
    hasLlmsTxt: false,
    llmsTxtSource: 'NONE',
    agenticCommerceReady: false,
    robotsTxtStatus: null,
    inSitemap,
    allowsGooglebot: false,
    allowsOaiSearchBot: false,
    allowsChatGptUser: false,
    allowsPerplexityBot: false,
    allowsPerplexityUser: false,
    allowsClaudeSearchBot: false,
    allowsClaudeUser: false,
    allowsGptBot: false,
    allowsClaudeBot: false,
    allowsGoogleExtended: false,
    allowsAmazonbot: false,
    readinessScore: 0,
    criticalCount: 1,
    warningCount: 0,
    issues,
    issuesSummary: issues.map((i) => `${i.severity}:${i.code}`).join('; ')
  };
}

export async function auditStorefrontUrl(
  targetUrl: string,
  options: AuditPageOptions
): Promise<StorefrontAuditRecord> {
  const startedAt = Date.now();
  const inSitemap = Boolean(options.sitemapUrls?.has(targetUrl));
  const issues: AuditIssue[] = [];

  let res;
  try {
    res = await options.client.fetch(targetUrl, {
      maxRedirects: 5,
      maxBytes: 2 * 1024 * 1024,
      userAgent: options.userAgent,
      signal: options.signal
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return buildErrorRecord(targetUrl, Date.now() - startedAt, msg, inSitemap);
  }

  const finalUrl = res.finalUrl;
  const parsedFinal = new URL(finalUrl);

  if (res.status >= 400) {
    issues.push({
      code: 'HTTP_ERROR',
      severity: 'CRITICAL',
      category: 'FETCH',
      message: `Page returned HTTP ${res.status}.`,
      evidence: `${finalUrl} responded with HTTP ${res.status}.`
    });
  }
  if (res.redirectHops > 2) {
    issues.push({
      code: 'TOO_MANY_REDIRECTS_CHAIN',
      severity: 'WARNING',
      category: 'FETCH',
      message: `URL redirected ${res.redirectHops} times before settling.`,
      evidence: `${targetUrl} -> ${finalUrl} (${res.redirectHops} hops).`
    });
  }
  if (res.contentType && !/text\/html|application\/xhtml\+xml/i.test(res.contentType)) {
    issues.push({
      code: 'NON_HTML_CONTENT_TYPE',
      severity: 'CRITICAL',
      category: 'FETCH',
      message: 'Response Content-Type is not HTML.',
      evidence: `Content-Type: ${res.contentType}`
    });
  }

  const $ = load(res.body || '');

  // Core SEO & Canonical
  const title = $('title').first().text().replace(/\s+/g, ' ').trim();
  const titleLength = title.length;
  const metaDescription = (
    $('meta[name="description"]').attr('content') ??
    $('meta[name="Description"]').attr('content') ??
    ''
  )
    .replace(/\s+/g, ' ')
    .trim();
  const metaDescriptionLength = metaDescription.length;
  const rawCanonical = ($('link[rel="canonical"]').attr('href') ?? '').trim();
  const canonicalUrl = rawCanonical ? resolveMaybeRelativeUrl(rawCanonical, finalUrl) : '';
  const canonicalMatchesFinal = Boolean(
    canonicalUrl && normalizeUrlForComparison(canonicalUrl) === normalizeUrlForComparison(finalUrl)
  );
  const metaRobots = (
    $('meta[name="robots"]').attr('content') ??
    $('meta[name="googlebot"]').attr('content') ??
    ''
  )
    .trim()
    .toLowerCase();
  const hasNoindex = /\bnoindex\b/i.test(metaRobots);

  if (!title) {
    issues.push({
      code: 'MISSING_TITLE',
      severity: 'CRITICAL',
      category: 'SEO',
      message: 'Missing HTML <title> tag.',
      evidence: 'No <title> element found.'
    });
  } else if (titleLength < 15) {
    issues.push({
      code: 'TITLE_TOO_SHORT',
      severity: 'WARNING',
      category: 'SEO',
      message: 'HTML <title> is shorter than 15 characters.',
      evidence: `Length=${titleLength}: "${title}"`
    });
  } else if (titleLength > 70) {
    issues.push({
      code: 'TITLE_TOO_LONG',
      severity: 'WARNING',
      category: 'SEO',
      message: 'HTML <title> exceeds 70 characters and may truncate in SERPs.',
      evidence: `Length=${titleLength}`
    });
  }

  if (!metaDescription) {
    issues.push({
      code: 'MISSING_META_DESCRIPTION',
      severity: 'WARNING',
      category: 'SEO',
      message: 'Missing <meta name="description"> tag.',
      evidence: 'No meta description element found.'
    });
  } else if (metaDescriptionLength < 50 || metaDescriptionLength > 165) {
    issues.push({
      code: 'META_DESCRIPTION_LENGTH',
      severity: 'WARNING',
      category: 'SEO',
      message: 'Meta description length is outside the 50–165 character range.',
      evidence: `Length=${metaDescriptionLength}`
    });
  }

  if (!canonicalUrl) {
    issues.push({
      code: 'MISSING_CANONICAL',
      severity: 'WARNING',
      category: 'SEO',
      message: 'Missing <link rel="canonical"> tag.',
      evidence: 'No canonical link tag found.'
    });
  } else if (!canonicalMatchesFinal) {
    issues.push({
      code: 'CANONICAL_MISMATCH',
      severity: 'WARNING',
      category: 'SEO',
      message: 'Canonical URL does not match the final resolved URL.',
      evidence: `canonical=${canonicalUrl}, final=${finalUrl}`
    });
  }

  if (hasNoindex) {
    issues.push({
      code: 'META_NOINDEX',
      severity: 'CRITICAL',
      category: 'CRAWLABILITY',
      message: 'Page declares noindex in meta robots directive.',
      evidence: `meta robots="${metaRobots}"`
    });
  }

  // Open Graph & WhatsApp Preview (verify tags inside <head> within first 300 KB of HTML)
  const rawHtmlStr = res.body || '';
  const headSliceBuf = Buffer.from(rawHtmlStr, 'utf8').subarray(0, OG_HEAD_MAX_BYTES);
  const first300KbHtml = headSliceBuf.toString('utf8');
  const headMatch = first300KbHtml.match(/<head\b[^>]*>([\s\S]*?)<\/head>/i);
  const $headFirst300Kb = headMatch ? load(`<head>${headMatch[1]}</head>`) : null;

  const ogTitle = (
    $('meta[property="og:title"]').attr('content') ??
    $('meta[name="og:title"]').attr('content') ??
    ''
  )
    .replace(/\s+/g, ' ')
    .trim();
  const ogDescription = (
    $('meta[property="og:description"]').attr('content') ??
    $('meta[name="og:description"]').attr('content') ??
    ''
  )
    .replace(/\s+/g, ' ')
    .trim();
  const rawOgUrl = (
    $('meta[property="og:url"]').attr('content') ??
    $('meta[name="og:url"]').attr('content') ??
    ''
  ).trim();
  const ogUrl = rawOgUrl ? resolveMaybeRelativeUrl(rawOgUrl, finalUrl) : '';
  const ogImageStandardRaw = (
    $('meta[property="og:image"]').attr('content') ??
    $('meta[name="og:image"]').attr('content') ??
    ''
  ).trim();
  const ogImageSecureRaw = (
    $('meta[property="og:image:secure_url"]').attr('content') ?? ''
  ).trim();
  // Prefer an absolute https:// og:image:secure_url when og:image is http:// (standard Shopify output).
  const ogImageRaw =
    /^https:\/\//i.test(ogImageSecureRaw) && !/^https:\/\//i.test(ogImageStandardRaw)
      ? ogImageSecureRaw
      : (ogImageStandardRaw || ogImageSecureRaw);
  const ogImageIsAbsoluteUrl = /^https?:\/\//i.test(ogImageRaw);
  const ogImage = ogImageRaw ? resolveMaybeRelativeUrl(ogImageRaw, finalUrl) : '';
  const ogImageIsHttps = /^https:\/\//i.test(ogImageRaw);

  const metaWidthRaw = Number(($('meta[property="og:image:width"]').attr('content') ?? '').trim());
  const metaHeightRaw = Number(($('meta[property="og:image:height"]').attr('content') ?? '').trim());
  const metaWidth = Number.isFinite(metaWidthRaw) && metaWidthRaw > 0 ? Math.round(metaWidthRaw) : null;
  const metaHeight = Number.isFinite(metaHeightRaw) && metaHeightRaw > 0 ? Math.round(metaHeightRaw) : null;

  const headHasOgTitle = Boolean(
    $headFirst300Kb &&
      ($headFirst300Kb('meta[property="og:title"]').attr('content') ??
        $headFirst300Kb('meta[name="og:title"]').attr('content') ??
        '')
        .trim()
  );
  const headHasOgDescription = Boolean(
    $headFirst300Kb &&
      ($headFirst300Kb('meta[property="og:description"]').attr('content') ??
        $headFirst300Kb('meta[name="og:description"]').attr('content') ??
        '')
        .trim()
  );
  const headHasOgUrl = Boolean(
    $headFirst300Kb &&
      ($headFirst300Kb('meta[property="og:url"]').attr('content') ??
        $headFirst300Kb('meta[name="og:url"]').attr('content') ??
        '')
        .trim()
  );
  const headHasOgImage = Boolean(
    $headFirst300Kb &&
      ($headFirst300Kb('meta[property="og:image"]').attr('content') ??
        $headFirst300Kb('meta[property="og:image:secure_url"]').attr('content') ??
        $headFirst300Kb('meta[name="og:image"]').attr('content') ??
        '')
        .trim()
  );
  const hasAnyOgTag = Boolean(ogTitle || ogDescription || ogUrl || ogImage);
  const ogTagsInHeadFirst300Kb = hasAnyOgTag
    ? Boolean(
        $headFirst300Kb &&
          (!ogTitle || headHasOgTitle) &&
          (!ogDescription || headHasOgDescription) &&
          (!ogUrl || headHasOgUrl) &&
          (!ogImage || headHasOgImage)
      )
    : false;

  if (hasAnyOgTag && !ogTagsInHeadFirst300Kb) {
    issues.push({
      code: 'OG_TAGS_OUTSIDE_HEAD_OR_AFTER_300KB',
      severity: 'WARNING',
      category: 'OG_WHATSAPP',
      message: 'One or more Open Graph tags are outside <head> or appear past the first 300 KB of HTML.',
      evidence: `headWithin300KB=${Boolean($headFirst300Kb)}, og:title=${headHasOgTitle}, og:description=${headHasOgDescription}, og:url=${headHasOgUrl}, og:image=${headHasOgImage}`
    });
  }

  if (!ogTitle) {
    issues.push({
      code: 'MISSING_OG_TITLE',
      severity: 'WARNING',
      category: 'OG_WHATSAPP',
      message: 'Missing og:title metadata.',
      evidence: 'No <meta property="og:title"> found.'
    });
  }
  if (!ogDescription) {
    issues.push({
      code: 'MISSING_OG_DESCRIPTION',
      severity: 'WARNING',
      category: 'OG_WHATSAPP',
      message: 'Missing og:description metadata.',
      evidence: 'No <meta property="og:description"> found.'
    });
  }
  if (!ogUrl) {
    issues.push({
      code: 'MISSING_OG_URL',
      severity: 'WARNING',
      category: 'OG_WHATSAPP',
      message: 'Missing og:url metadata.',
      evidence: 'No <meta property="og:url"> found.'
    });
  }

  let ogImageStatus: number | null = null;
  let ogImageContentType = '';
  let ogImageBytes: number | null = null;
  let ogImageWidth: number | null = metaWidth;
  let ogImageHeight: number | null = metaHeight;
  let ogImageDimensionsOk: boolean | null = null;
  let ogImageDimensionsStatus: OgImageDimensionsStatus = 'UNKNOWN';
  let ogImageOversizedForWhatsApp = false;

  if (!ogImageRaw) {
    ogImageDimensionsStatus = 'FAILED';
    ogImageDimensionsOk = false;
    issues.push({
      code: 'MISSING_OG_IMAGE',
      severity: 'CRITICAL',
      category: 'OG_WHATSAPP',
      message: 'Missing og:image metadata; WhatsApp and social previews will render without an image.',
      evidence: 'No <meta property="og:image"> found.'
    });
  } else {
    if (!ogImageIsAbsoluteUrl) {
      issues.push({
        code: 'OG_IMAGE_NOT_ABSOLUTE_URL',
        severity: 'WARNING',
        category: 'OG_WHATSAPP',
        message: 'og:image must be an absolute https:// URL; relative or protocol-relative URLs fail preview crawlers.',
        evidence: ogImageRaw
      });
    } else if (!ogImageIsHttps) {
      issues.push({
        code: 'OG_IMAGE_NOT_HTTPS',
        severity: 'WARNING',
        category: 'OG_WHATSAPP',
        message: 'og:image URL does not use HTTPS.',
        evidence: ogImageRaw
      });
    }

    if (options.checkOgImageSize) {
      const probe = await options.client.probeOgImage(ogImage, {
        userAgent: options.userAgent,
        signal: options.signal
      });
      ogImageStatus = probe.status;
      ogImageContentType = probe.contentType;
      ogImageBytes = probe.bytes;
      ogImageWidth = probe.width ?? metaWidth;
      ogImageHeight = probe.height ?? metaHeight;
      ogImageOversizedForWhatsApp =
        probe.oversizedForWhatsApp ||
        (probe.bytes !== null && probe.bytes >= WHATSAPP_MAX_OG_IMAGE_BYTES);

      if (probe.status !== 200) {
        issues.push({
          code: 'OG_IMAGE_BROKEN',
          severity: 'CRITICAL',
          category: 'OG_WHATSAPP',
          message: 'og:image URL could not be fetched with HTTP 200.',
          evidence: probe.error
            ? `${ogImage} (${probe.error})`
            : `${ogImage} returned HTTP ${probe.status ?? 'UNKNOWN'}.`
        });
      } else if (probe.contentType && !probe.contentType.startsWith('image/')) {
        issues.push({
          code: 'OG_IMAGE_BAD_CONTENT_TYPE',
          severity: 'CRITICAL',
          category: 'OG_WHATSAPP',
          message: 'og:image did not return an image/* Content-Type.',
          evidence: `Content-Type: ${probe.contentType}`
        });
      }

      if (ogImageOversizedForWhatsApp) {
        issues.push({
          code: 'OG_IMAGE_OVERSIZED_FOR_WHATSAPP',
          severity: 'WARNING',
          category: 'OG_WHATSAPP',
          message: `og:image must be strictly below 600 KB (${WHATSAPP_MAX_OG_IMAGE_BYTES} bytes) for WhatsApp previews.`,
          evidence: `${probe.bytes ?? '>=' + WHATSAPP_MAX_OG_IMAGE_BYTES} bytes at ${ogImage}`
        });
      }
    }

    // Validate image dimensions when available (>= 300px wide, aspect ratio <= 4:1)
    if (ogImageWidth !== null && ogImageHeight !== null && ogImageHeight > 0 && ogImageWidth > 0) {
      const aspectRatio = Math.max(ogImageWidth / ogImageHeight, ogImageHeight / ogImageWidth);
      const wideEnough = ogImageWidth >= OG_IMAGE_MIN_WIDTH_PX;
      const ratioOk = aspectRatio <= OG_IMAGE_MAX_ASPECT_RATIO;
      ogImageDimensionsOk = wideEnough && ratioOk;
      ogImageDimensionsStatus = ogImageDimensionsOk ? 'VERIFIED_OK' : 'FAILED';
      if (!wideEnough) {
        issues.push({
          code: 'OG_IMAGE_TOO_NARROW',
          severity: 'WARNING',
          category: 'OG_WHATSAPP',
          message: `og:image width (${ogImageWidth}px) is below the ${OG_IMAGE_MIN_WIDTH_PX}px WhatsApp/social preview minimum.`,
          evidence: `${ogImageWidth}x${ogImageHeight}px`
        });
      }
      if (!ratioOk) {
        issues.push({
          code: 'OG_IMAGE_BAD_ASPECT_RATIO',
          severity: 'WARNING',
          category: 'OG_WHATSAPP',
          message: `og:image aspect ratio (${aspectRatio.toFixed(2)}:1) exceeds ${OG_IMAGE_MAX_ASPECT_RATIO}:1 maximum.`,
          evidence: `${ogImageWidth}x${ogImageHeight}px`
        });
      }
    } else {
      ogImageDimensionsOk = null;
      ogImageDimensionsStatus = 'UNKNOWN';
      issues.push({
        code: 'OG_IMAGE_DIMENSIONS_UNKNOWN',
        severity: 'WARNING',
        category: 'OG_WHATSAPP',
        message: 'Could not verify og:image dimensions (unsupported format or missing header/meta width and height).',
        evidence: ogImageContentType ? `Content-Type: ${ogImageContentType}` : ogImageRaw
      });
    }
  }

  const ogImageReachableOk = !options.checkOgImageSize
    ? true
    : ogImageStatus === 200 &&
      (!ogImageContentType || ogImageContentType.startsWith('image/'));
  const hasPreviewFailure = Boolean(
    !ogTitle ||
      !ogDescription ||
      !ogUrl ||
      !ogImageRaw ||
      !ogImageIsAbsoluteUrl ||
      !ogImageIsHttps ||
      !ogTagsInHeadFirst300Kb ||
      !ogImageReachableOk ||
      ogImageOversizedForWhatsApp ||
      ogImageDimensionsStatus === 'FAILED'
  );
  const whatsappPreviewStatus: WhatsappPreviewStatus = hasPreviewFailure
    ? 'NOT_READY'
    : ogImageDimensionsStatus === 'VERIFIED_OK'
      ? 'READY'
      : 'UNKNOWN';
  const whatsappPreviewReady = whatsappPreviewStatus === 'READY';

  // Structured Data (JSON-LD)
  const jsonLdScripts = $('script[type="application/ld+json"]')
    .map((_, el) => $(el).html()?.trim() ?? '')
    .get()
    .filter(Boolean);
  const jsonLdBlockCount = jsonLdScripts.length;
  let jsonLdInvalidCount = 0;
  const parsedNodes: Record<string, unknown>[] = [];
  const typeSet = new Set<string>();

  for (let i = 0; i < jsonLdScripts.length; i++) {
    const raw = jsonLdScripts[i];
    try {
      const parsed = JSON.parse(raw);
      flattenJsonLdNodes(parsed, parsedNodes);
    } catch (err) {
      jsonLdInvalidCount += 1;
      issues.push({
        code: 'JSON_LD_INVALID_SYNTAX',
        severity: 'CRITICAL',
        category: 'SCHEMA',
        message: `JSON-LD block #${i + 1} failed JSON parsing.`,
        evidence: err instanceof Error ? err.message.slice(0, 160) : 'Invalid JSON'
      });
    }
  }

  for (const node of parsedNodes) {
    for (const t of extractNodeTypes(node)) {
      typeSet.add(t);
    }
  }

  const jsonLdTypes = Array.from(typeSet);
  const productInfo = extractProductSchema(parsedNodes);

  if (jsonLdBlockCount === 0) {
    issues.push({
      code: 'JSON_LD_MISSING',
      severity: 'WARNING',
      category: 'SCHEMA',
      message: 'No application/ld+json structured data found on page.',
      evidence: '0 JSON-LD script blocks.'
    });
  } else if (productInfo.hasProductJsonLd) {
    if (productInfo.missingProductSchemaFields.length > 0) {
      issues.push({
        code: 'PRODUCT_SCHEMA_INCOMPLETE',
        severity: 'WARNING',
        category: 'SCHEMA',
        message: 'Product JSON-LD is missing recommended rich-result fields.',
        evidence: `Missing: ${productInfo.missingProductSchemaFields.join(', ')}`
      });
    }
    if (productInfo.invalidGtinRaw) {
      issues.push({
        code: 'PRODUCT_GTIN_INVALID',
        severity: 'WARNING',
        category: 'AGENTIC_COMMERCE',
        message: 'Product JSON-LD GTIN failed GS1 check-digit validation.',
        evidence: productInfo.invalidGtinRaw
      });
    }
    if (productInfo.missingAgenticProductFields.length > 0) {
      issues.push({
        code: 'AGENTIC_PRODUCT_SCHEMA_INCOMPLETE',
        severity: 'WARNING',
        category: 'AGENTIC_COMMERCE',
        message: 'Product JSON-LD is missing deciding agentic-commerce fields.',
        evidence: `Missing: ${productInfo.missingAgenticProductFields.join(', ')}`
      });
    }
  }

  // Domain-level robots.txt, /.well-known/ucp, and /llms.txt (each cached once per origin)
  const [robots, agentic] = await Promise.all([
    options.robotsCache.getForOrigin(parsedFinal.origin, options.client, { signal: options.signal }),
    options.agenticDiscoveryCache
      ? options.agenticDiscoveryCache.getForOrigin(parsedFinal.origin, options.client, { signal: options.signal })
      : Promise.resolve({
          ucpProfileStatus: null,
          hasValidUcpProfile: false,
          ucpCapabilities: [],
          llmsTxtStatus: null,
          hasLlmsTxt: false,
          llmsTxtSource: 'NONE' as const
        })
  ]);
  const pathWithSearch = `${parsedFinal.pathname}${parsedFinal.search}`;
  const allowsGooglebot = isBotAllowedByRobots(robots.parsed, 'Googlebot', pathWithSearch);
  // AI Shopping / Search Agents
  const allowsOaiSearchBot = isBotAllowedByRobots(robots.parsed, 'OAI-SearchBot', pathWithSearch);
  const allowsChatGptUser = isBotAllowedByRobots(robots.parsed, 'ChatGPT-User', pathWithSearch);
  const allowsPerplexityBot = isBotAllowedByRobots(robots.parsed, 'PerplexityBot', pathWithSearch);
  const allowsPerplexityUser = isBotAllowedByRobots(robots.parsed, 'Perplexity-User', pathWithSearch);
  const allowsClaudeSearchBot = isBotAllowedByRobots(robots.parsed, 'Claude-SearchBot', pathWithSearch);
  const allowsClaudeUser = isBotAllowedByRobots(robots.parsed, 'Claude-User', pathWithSearch);
  // AI Training Crawlers
  const allowsGptBot = isBotAllowedByRobots(robots.parsed, 'GPTBot', pathWithSearch);
  const allowsClaudeBot = isBotAllowedByRobots(robots.parsed, 'ClaudeBot', pathWithSearch);
  const allowsGoogleExtended = isBotAllowedByRobots(robots.parsed, 'Google-Extended', pathWithSearch);
  const allowsAmazonbot = isBotAllowedByRobots(robots.parsed, 'Amazonbot', pathWithSearch);

  if (!allowsGooglebot) {
    issues.push({
      code: 'ROBOTS_BLOCKS_GOOGLEBOT',
      severity: 'CRITICAL',
      category: 'CRAWLABILITY',
      message: 'robots.txt blocks Googlebot from crawling this URL.',
      evidence: `Disallowed path: ${pathWithSearch}`
    });
  }

  const blockedDiscoveryAgents: string[] = [];
  if (!allowsOaiSearchBot) blockedDiscoveryAgents.push('OAI-SearchBot');
  if (!allowsPerplexityBot) blockedDiscoveryAgents.push('PerplexityBot');
  if (!allowsClaudeSearchBot) blockedDiscoveryAgents.push('Claude-SearchBot');
  const blockedShoppingAgents: string[] = [...blockedDiscoveryAgents];
  if (!allowsChatGptUser) blockedShoppingAgents.push('ChatGPT-User');
  if (!allowsPerplexityUser) blockedShoppingAgents.push('Perplexity-User');
  if (!allowsClaudeUser) blockedShoppingAgents.push('Claude-User');
  if (blockedShoppingAgents.length > 0) {
    issues.push({
      code: 'ROBOTS_BLOCKS_AI_SHOPPING_AGENTS',
      severity: 'WARNING',
      category: 'AGENTIC_COMMERCE',
      message: `robots.txt blocks AI shopping/search agent(s): ${blockedShoppingAgents.join(', ')}.`,
      evidence: `Disallowed path: ${pathWithSearch}`
    });
  }

  const blockedTrainingCrawlers: string[] = [];
  if (!allowsGptBot) blockedTrainingCrawlers.push('GPTBot');
  if (!allowsClaudeBot) blockedTrainingCrawlers.push('ClaudeBot');
  if (!allowsGoogleExtended) blockedTrainingCrawlers.push('Google-Extended');
  if (!allowsAmazonbot) blockedTrainingCrawlers.push('Amazonbot');
  if (blockedTrainingCrawlers.length > 0) {
    issues.push({
      code: 'ROBOTS_BLOCKS_AI_TRAINING_CRAWLERS',
      severity: 'INFO',
      category: 'CRAWLABILITY',
      message: `robots.txt blocks AI training crawler(s): ${blockedTrainingCrawlers.join(', ')} (informational; no score penalty).`,
      evidence: `Disallowed path: ${pathWithSearch}`
    });
  }

  if (options.agenticDiscoveryCache) {
    if (!agentic.hasValidUcpProfile) {
      issues.push({
        code: 'UCP_PROFILE_MISSING_OR_INVALID',
        severity: 'WARNING',
        category: 'AGENTIC_COMMERCE',
        message: 'Storefront does not expose a valid JSON profile at /.well-known/ucp.',
        evidence: `HTTP ${agentic.ucpProfileStatus ?? 'UNKNOWN'}`
      });
    }
    if (!agentic.hasLlmsTxt) {
      issues.push({
        code: 'LLMS_TXT_MISSING',
        severity: 'INFO',
        category: 'AGENTIC_COMMERCE',
        message: 'Optional /llms.txt file not found (informational; no score penalty).',
        evidence: `HTTP ${agentic.llmsTxtStatus ?? 'UNKNOWN'}`
      });
    } else if (agentic.llmsTxtSource === 'SHOPIFY_DEFAULT') {
      issues.push({
        code: 'LLMS_TXT_SHOPIFY_DEFAULT',
        severity: 'INFO',
        category: 'AGENTIC_COMMERCE',
        message: '/llms.txt matches Shopify’s default auto-generated template instead of custom merchant guidance.',
        evidence: 'llmsTxtSource=SHOPIFY_DEFAULT'
      });
    }
  }

  // Do not fail agenticCommerceReady solely due to optional /llms.txt or user-directed fetchers (ChatGPT-User / Perplexity-User / Claude-User).
  const agenticCommerceReady = Boolean(
    productInfo.hasProductJsonLd &&
      productInfo.missingAgenticProductFields.length === 0 &&
      agentic.hasValidUcpProfile &&
      blockedDiscoveryAgents.length === 0
  );

  const isIndexable = res.status >= 200 && res.status < 300 && !hasNoindex && allowsGooglebot;
  const criticalCount = issues.filter((i) => i.severity === 'CRITICAL').length;
  const warningCount = issues.filter((i) => i.severity === 'WARNING').length;
  const readinessScore = calculateReadinessScore(issues);

  return {
    url: targetUrl,
    finalUrl,
    httpStatus: res.status,
    redirectHops: res.redirectHops,
    responseTimeMs: res.responseTimeMs,
    contentType: res.contentType,
    ogTitle,
    ogDescription,
    ogUrl,
    ogImage,
    ogImageRaw,
    ogImageIsAbsoluteUrl,
    ogImageIsHttps,
    ogImageStatus,
    ogImageContentType,
    ogImageBytes,
    ogImageWidth,
    ogImageHeight,
    ogImageDimensionsOk,
    ogImageDimensionsStatus,
    ogTagsInHeadFirst300Kb,
    ogImageOversizedForWhatsApp,
    whatsappPreviewStatus,
    whatsappPreviewReady,
    jsonLdBlockCount,
    jsonLdInvalidCount,
    jsonLdTypes,
    hasProductJsonLd: productInfo.hasProductJsonLd,
    productName: productInfo.productName,
    productPrice: productInfo.productPrice,
    productCurrency: productInfo.productCurrency,
    productAvailability: productInfo.productAvailability,
    productGtin: productInfo.productGtin,
    productMpn: productInfo.productMpn,
    productSku: productInfo.productSku,
    hasAggregateRating: productInfo.hasAggregateRating,
    hasShippingDetails: productInfo.hasShippingDetails,
    hasReturnPolicy: productInfo.hasReturnPolicy,
    missingProductSchemaFields: productInfo.missingProductSchemaFields,
    missingAgenticProductFields: productInfo.missingAgenticProductFields,
    title,
    titleLength,
    metaDescription,
    metaDescriptionLength,
    canonicalUrl,
    canonicalMatchesFinal,
    metaRobots,
    isIndexable,
    ucpProfileStatus: agentic.ucpProfileStatus,
    hasValidUcpProfile: agentic.hasValidUcpProfile,
    ucpCapabilities: agentic.ucpCapabilities,
    llmsTxtStatus: agentic.llmsTxtStatus,
    hasLlmsTxt: agentic.hasLlmsTxt,
    llmsTxtSource: agentic.llmsTxtSource,
    agenticCommerceReady,
    robotsTxtStatus: robots.status,
    inSitemap,
    allowsGooglebot,
    allowsOaiSearchBot,
    allowsChatGptUser,
    allowsPerplexityBot,
    allowsPerplexityUser,
    allowsClaudeSearchBot,
    allowsClaudeUser,
    allowsGptBot,
    allowsClaudeBot,
    allowsGoogleExtended,
    allowsAmazonbot,
    readinessScore,
    criticalCount,
    warningCount,
    issues,
    issuesSummary: issues.map((i) => `${i.severity}:${i.code}`).join('; ')
  };
}
