import crypto from 'node:crypto';
import { Actor, log } from 'apify';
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

  const worker = async (): Promise<void> => {
    while (!stoppedByChargeLimit) {
      const idx = nextIndex++;
      if (idx >= queue.length) break;
      const targetUrl = queue[idx];

      const record = await auditStorefrontUrl(targetUrl, {
        client: deps.client,
        robotsCache: deps.robotsCache,
        checkOgImageSize: input.checkOgImageSize,
        sitemapUrls: batch.sitemapUrls,
        userAgent: input.userAgent
      });

      await deps.pushData(record);
      records.push(record);
      for (const issue of record.issues) {
        issueCounts.set(issue.code, (issueCounts.get(issue.code) ?? 0) + 1);
      }

      const idempotencyKey = buildChargeIdempotencyKey(targetUrl);
      const chargeResult = await deps.chargePageAudited(idempotencyKey);
      if ((chargeResult.chargedCount ?? 1) > 0) {
        totalChargedEvents += chargeResult.chargedCount ?? 1;
      }

      if (chargeResult.eventChargeLimitReached) {
        stoppedByChargeLimit = true;
        log.info('Pay-per-event spending cap reached; stopping remaining URLs gracefully.', {
          auditedSoFar: records.length,
          queuedTotal: queue.length
        });
        break;
      }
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

    const summary = await runAuditPipeline(input, {
      client,
      robotsCache,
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
