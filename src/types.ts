export type IssueSeverity = 'CRITICAL' | 'WARNING' | 'INFO';

export type IssueCategory =
  | 'FETCH'
  | 'OG_WHATSAPP'
  | 'SCHEMA'
  | 'SEO'
  | 'CRAWLABILITY'
  | 'AGENTIC_COMMERCE';

export interface AuditIssue {
  code: string;
  severity: IssueSeverity;
  category: IssueCategory;
  message: string;
  evidence: string;
}

export interface ActorInput {
  sitemapUrl?: string;
  urls?: Array<string | { url: string }>;
  csvUrl?: string;
  maxUrls?: number;
  checkOgImageSize?: boolean;
  concurrency?: number;
  userAgent?: string;
}

export interface NormalizedActorInput {
  sitemapUrl?: string;
  urls: string[];
  csvUrl?: string;
  maxUrls: number;
  checkOgImageSize: boolean;
  concurrency: number;
  userAgent: string;
}

export type OgImageDimensionsStatus = 'VERIFIED_OK' | 'FAILED' | 'UNKNOWN';
export type WhatsappPreviewStatus = 'READY' | 'NOT_READY' | 'UNKNOWN';
export type LlmsTxtSource = 'SHOPIFY_DEFAULT' | 'CUSTOM' | 'NONE';

export interface StorefrontAuditRecord {
  // Fetch & Redirects
  url: string;
  finalUrl: string;
  httpStatus: number | null;
  redirectHops: number;
  responseTimeMs: number;
  contentType: string;

  // Open Graph & WhatsApp Preview
  ogTitle: string;
  ogDescription: string;
  ogUrl: string;
  ogImage: string;
  ogImageRaw: string;
  ogImageIsAbsoluteUrl: boolean;
  ogImageIsHttps: boolean;
  ogImageStatus: number | null;
  ogImageContentType: string;
  ogImageBytes: number | null;
  ogImageWidth: number | null;
  ogImageHeight: number | null;
  ogImageDimensionsOk: boolean | null;
  ogImageDimensionsStatus: OgImageDimensionsStatus;
  ogTagsInHeadFirst300Kb: boolean;
  ogImageOversizedForWhatsApp: boolean;
  whatsappPreviewStatus: WhatsappPreviewStatus;
  whatsappPreviewReady: boolean;

  // Product & Page Structured Data (JSON-LD)
  jsonLdBlockCount: number;
  jsonLdInvalidCount: number;
  jsonLdTypes: string[];
  hasProductJsonLd: boolean;
  productName: string;
  productPrice: string;
  productCurrency: string;
  productAvailability: string;
  productGtin: string;
  productMpn: string;
  productSku: string;
  hasAggregateRating: boolean;
  hasShippingDetails: boolean;
  hasReturnPolicy: boolean;
  missingProductSchemaFields: string[];
  missingAgenticProductFields: string[];

  // Core SEO & Canonical
  title: string;
  titleLength: number;
  metaDescription: string;
  metaDescriptionLength: number;
  canonicalUrl: string;
  canonicalMatchesFinal: boolean;
  metaRobots: string;
  isIndexable: boolean;

  // Agentic Commerce Discovery (cached once per origin)
  ucpProfileStatus: number | null;
  hasValidUcpProfile: boolean;
  ucpCapabilities: string[];
  llmsTxtStatus: number | null;
  hasLlmsTxt: boolean;
  llmsTxtSource: LlmsTxtSource;
  agenticCommerceReady: boolean;

  // Domain-Level Crawl & Split AI Permissions (Shopping/Search vs Training)
  robotsTxtStatus: number | null;
  inSitemap: boolean;
  allowsGooglebot: boolean;
  // AI Shopping / Search Agents
  allowsOaiSearchBot: boolean;
  allowsChatGptUser: boolean;
  allowsPerplexityBot: boolean;
  allowsPerplexityUser: boolean;
  allowsClaudeSearchBot: boolean;
  allowsClaudeUser: boolean;
  // AI Training Crawlers
  allowsGptBot: boolean;
  allowsClaudeBot: boolean;
  allowsGoogleExtended: boolean;
  allowsAmazonbot: boolean;

  // Evidence-Backed Issue Summary
  readinessScore: number;
  criticalCount: number;
  warningCount: number;
  issues: AuditIssue[];
  issuesSummary: string;
}

export interface RunSummary {
  startedAt: string;
  completedAt: string;
  durationMs: number;
  totalUrlsDiscovered: number;
  totalUrlsQueued: number;
  totalUrlsAudited: number;
  totalChargedEvents: number;
  stoppedByChargeLimit: boolean;
  skippedInvalidUrls: number;
  averageReadinessScore: number;
  whatsappReadyCount: number;
  withProductJsonLdCount: number;
  productSchemaCompleteCount: number;
  agenticCommerceReadyCount: number;
  ucpReadyOrigins: number;
  llmsTxtCustomOrigins: number;
  indexableCount: number;
  oversizedOgImageCount: number;
  fetchErrorCount: number;
  topIssueCodes: Array<{ code: string; count: number }>;
}

export const WHATSAPP_MAX_OG_IMAGE_BYTES = 614400; // Strictly < 600 KB (bytes < 614400)
export const OG_HEAD_MAX_BYTES = 307200; // First 300 KB of HTML
export const OG_IMAGE_MIN_WIDTH_PX = 300;
export const OG_IMAGE_MAX_ASPECT_RATIO = 4; // <= 4:1
export const MAX_REQUEST_TIMEOUT_MS = 10000;
export const DEFAULT_USER_AGENT =
  'StorefrontReadinessAuditor/1.0 (+https://apify.com/store)';
