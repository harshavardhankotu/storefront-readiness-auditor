import crypto from 'node:crypto';
import { Actor, log } from 'apify';
import { AgenticDiscoveryCache } from './agentic-discovery-cache.js';
import { auditStorefrontUrl } from './auditor.js';
import { SafeHttpClient } from './http-client.js';
import { RobotsCache } from './robots-cache.js';
import {
  DEFAULT_USER_AGENT,
  type ActorInput,
  type NormalizedActorInput,
  type RunSummary,
  type StorefrontAuditRecord
} from './types.js';
import { loadTargetUrls } from './url-sources.js';

export function buildChargeIdempotencyKey(url: string): string {
  const hash = crypto.createHash('sha256').update(url).digest('hex').slice(0, 24);
  return `page-audited:${hash}`;
}

export function normalizeActorInput(raw: ActorInput | null | undefined): NormalizedActorInput {
  const input = raw && typeof raw === 'object' ? raw : {};
  const rawUrls = Array.isArray(input.urls) ? input.urls : [];
  const urls: string[] = [];
  for (const item of rawUrls) {
    if (typeof item === 'string' && item.trim()) {
      urls.push(item.trim());
    } else if (item && typeof item === 'object' && typeof item.url === 'string' && item.url.trim()) {
      urls.push(item.url.trim());
    }
  }

  const maxUrls = Math.min(5000, Math.max(1, Math.floor(Number(input.maxUrls ?? 100) || 100)));
  const concurrency = Math.min(15, Math.max(1, Math.floor(Number(input.concurrency ?? 5) || 5)));

  return {
    sitemapUrl: typeof input.sitemapUrl === 'string' && input.sitemapUrl.trim() ? input.sitemapUrl.trim() : undefined,
    urls,
    csvUrl: typeof input.csvUrl === 'string' && input.csvUrl.trim() ? input.csvUrl.trim() : undefined,
    maxUrls,
    checkOgImageSize: input.checkOgImageSize !== false,
    concurrency,
    userAgent: typeof input.userAgent === 'string' && input.userAgent.trim() ? input.userAgent.trim() : DEFAULT_USER_AGENT
  };
}

export interface RunAuditorDependencies {
  client: SafeHttpClient;
  robotsCache: RobotsCache;
  agenticDiscoveryCache?: AgenticDiscoveryCache;
  pushData: (record: StorefrontAuditRecord) => Promise<void>;
  chargePageAudited: (idempotencyKey: string) => Promise<{ eventChargeLimitReached: boolean; chargedCount?: number }>;
  setSummary: (summary: RunSummary) => Promise<void>;
}

export async function runAuditPipeline(
  input: NormalizedActorInput,
  deps: RunAuditorDependencies
): Promise<RunSummary> {
  const startedAtMs = Date.now();
  const startedAt = new Date(startedAtMs).toISOString();

  const batch = await loadTargetUrls(input, deps.client);
  for (const warn of batch.warnings.slice(0, 20)) {
    log.warning(warn);
  }

  const queue = [...batch.urls];
  let nextIndex = 0;
  let stoppedByChargeLimit = false;
  let totalChargedEvents = 0;
  const records: StorefrontAuditRecord[] = [];
  const issueCounts = new Map<string, number>();
  const abortController = new AbortController();

  // Single-flight commit mutex guarantees that when any concurrent worker observes
  // eventChargeLimitReached, no other in-flight worker can push data or call charge().
  let commitQueue: Promise<void> = Promise.resolve();
  const runCommitExclusive = async (fn: () => Promise<void>): Promise<void> => {
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const prev = commitQueue;
    commitQueue = prev.then(() => gate);
    await prev;
    try {
      await fn();
    } finally {
      release();
    }
  };

  const worker = async (): Promise<void> => {
    while (!stoppedByChargeLimit && !abortController.signal.aborted) {
      const idx = nextIndex++;
      if (idx >= queue.length) break;
      const targetUrl = queue[idx];

      let record: StorefrontAuditRecord;
      try {
        record = await auditStorefrontUrl(targetUrl, {
          client: deps.client,
          robotsCache: deps.robotsCache,
          agenticDiscoveryCache: deps.agenticDiscoveryCache,
          checkOgImageSize: input.checkOgImageSize,
          sitemapUrls: batch.sitemapUrls,
          userAgent: input.userAgent,
          signal: abortController.signal
        });
      } catch (err) {
        if (stoppedByChargeLimit || abortController.signal.aborted) break;
        throw err;
      }

      if (stoppedByChargeLimit || abortController.signal.aborted) break;

      await runCommitExclusive(async () => {
        if (stoppedByChargeLimit || abortController.signal.aborted) return;

        // Save data BEFORE charging so push failures never cause an unbacked charge,
        // and non-PPE/free runs (chargedCount: 0, eventChargeLimitReached: false) never drop rows.
        await deps.pushData(record);
        records.push(record);
        for (const issue of record.issues) {
          issueCounts.set(issue.code, (issueCounts.get(issue.code) ?? 0) + 1);
        }

        const idempotencyKey = buildChargeIdempotencyKey(targetUrl);
        const chargeResult = await deps.chargePageAudited(idempotencyKey);
        const charged = typeof chargeResult.chargedCount === 'number' ? chargeResult.chargedCount : 1;

        if (charged > 0) {
          totalChargedEvents += charged;
        }

        if (chargeResult.eventChargeLimitReached) {
          stoppedByChargeLimit = true;
          abortController.abort(new Error('EVENT_CHARGE_LIMIT_REACHED'));
          log.info('Pay-per-event spending cap reached; stopping remaining URLs gracefully.', {
            auditedSoFar: records.length,
            queuedTotal: queue.length
          });
        }
      });
    }
  };

  const workerCount = Math.min(input.concurrency, Math.max(1, queue.length));
  if (queue.length > 0) {
    await Promise.all(Array.from({ length: workerCount }, () => worker()));
  }

  const completedAtMs = Date.now();
  const totalUrlsAudited = records.length;
  const avgScore =
    totalUrlsAudited > 0
      ? Number((records.reduce((sum, r) => sum + r.readinessScore, 0) / totalUrlsAudited).toFixed(1))
      : 0;
  const topIssueCodes = Array.from(issueCounts.entries())
    .map(([code, count]) => ({ code, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 10);

  const ucpReadyOriginSet = new Set<string>();
  const llmsTxtCustomOriginSet = new Set<string>();
  for (const r of records) {
    let originKey = '';
    try {
      originKey = new URL(r.finalUrl || r.url).origin.toLowerCase();
    } catch {
      originKey = '';
    }
    if (!originKey) continue;
    if (r.hasValidUcpProfile) ucpReadyOriginSet.add(originKey);
    if (r.llmsTxtSource === 'CUSTOM') llmsTxtCustomOriginSet.add(originKey);
  }

  const summary: RunSummary = {
    startedAt,
    completedAt: new Date(completedAtMs).toISOString(),
    durationMs: completedAtMs - startedAtMs,
    totalUrlsDiscovered: batch.totalDiscovered,
    totalUrlsQueued: queue.length,
    totalUrlsAudited,
    totalChargedEvents,
    stoppedByChargeLimit,
    skippedInvalidUrls: batch.skippedInvalidUrls,
    averageReadinessScore: avgScore,
    whatsappReadyCount: records.filter((r) => r.whatsappPreviewReady).length,
    withProductJsonLdCount: records.filter((r) => r.hasProductJsonLd).length,
    productSchemaCompleteCount: records.filter(
      (r) => r.hasProductJsonLd && r.missingAgenticProductFields.length === 0
    ).length,
    agenticCommerceReadyCount: records.filter((r) => r.agenticCommerceReady).length,
    ucpReadyOrigins: ucpReadyOriginSet.size,
    llmsTxtCustomOrigins: llmsTxtCustomOriginSet.size,
    indexableCount: records.filter((r) => r.isIndexable).length,
    oversizedOgImageCount: records.filter((r) => r.ogImageOversizedForWhatsApp).length,
    fetchErrorCount: records.filter((r) => r.httpStatus === null || r.httpStatus >= 400).length,
    topIssueCodes
  };

  await deps.setSummary(summary);
  return summary;
}

const isMainModule =
  typeof process !== 'undefined' &&
  Array.isArray(process.argv) &&
  process.argv[1] &&
  process.argv[1].endsWith('main.js');

if (isMainModule) {
  await Actor.init();
  try {
    const rawInput = (await Actor.getInput<ActorInput>()) ?? {};
    const input = normalizeActorInput(rawInput);

    if (!input.sitemapUrl && input.urls.length === 0 && !input.csvUrl) {
      throw new Error('Provide at least one URL source: sitemapUrl, urls, or csvUrl.');
    }

    log.info('Starting Bulk Storefront Readiness Auditor', {
      hasSitemap: Boolean(input.sitemapUrl),
      directUrlsCount: input.urls.length,
      hasCsvUrl: Boolean(input.csvUrl),
      maxUrls: input.maxUrls,
      checkOgImageSize: input.checkOgImageSize,
      concurrency: input.concurrency
    });

    const client = new SafeHttpClient({ defaultUserAgent: input.userAgent });
    const robotsCache = new RobotsCache();
    const agenticDiscoveryCache = new AgenticDiscoveryCache();

    const summary = await runAuditPipeline(input, {
      client,
      robotsCache,
      agenticDiscoveryCache,
      pushData: async (record) => {
        await Actor.pushData(record);
      },
      chargePageAudited: async (idempotencyKey) => {
        const res = await Actor.charge({
          eventName: 'page-audited',
          count: 1,
          idempotencyKey
        });
        return {
          eventChargeLimitReached: Boolean(res?.eventChargeLimitReached),
          chargedCount: typeof res?.chargedCount === 'number' ? res.chargedCount : 1
        };
      },
      setSummary: async (runSummary) => {
        await Actor.setValue('SUMMARY', runSummary);
      }
    });

    log.info('Audit run completed', summary);

    if (summary.stoppedByChargeLimit) {
      await Actor.exit('Reached pay-per-event spending cap; exiting gracefully.');
    } else {
      await Actor.exit();
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    log.error('Actor failed', { error: message });
    await Actor.fail(message);
  }
}
