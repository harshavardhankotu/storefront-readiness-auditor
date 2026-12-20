export type IssueSeverity = 'CRITICAL' | 'WARNING';

export type IssueCategory =
  | 'FETCH'
  | 'OG_WHATSAPP'
  | 'SCHEMA'
  | 'SEO'
  | 'CRAWLABILITY';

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
  ogImage: string;
  ogImageIsHttps: boolean;
  ogImageStatus: number | null;
  ogImageContentType: string;
  ogImageBytes: number | null;
  ogImageOversizedForWhatsApp: boolean;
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
  missingProductSchemaFields: string[];

  // Core SEO & Canonical
  title: string;
  titleLength: number;
  metaDescription: string;
  metaDescriptionLength: number;
  canonicalUrl: string;
  canonicalMatchesFinal: boolean;
  metaRobots: string;
  isIndexable: boolean;

  // Domain-Level Crawl & AI-Search Readiness
  robotsTxtStatus: number | null;
  inSitemap: boolean;
  allowsGooglebot: boolean;
  allowsGptBot: boolean;
  allowsPerplexityBot: boolean;
  allowsClaudeBot: boolean;
  allowsOaiSearchBot: boolean;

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
  indexableCount: number;
  oversizedOgImageCount: number;
  fetchErrorCount: number;
  topIssueCodes: Array<{ code: string; count: number }>;
}

export const WHATSAPP_MAX_OG_IMAGE_BYTES = 307200; // 300 KB
export const MAX_REQUEST_TIMEOUT_MS = 10000;
export const DEFAULT_USER_AGENT =
  'StorefrontReadinessAuditor/1.0 (+https://apify.com/store)';
