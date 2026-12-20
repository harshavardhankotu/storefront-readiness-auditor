# Bulk Storefront Readiness Auditor (Agentic Commerce & Preview Audits)

Fast, lightweight, **browserless** Apify Actor for auditing Shopify, WooCommerce, and D2C storefronts in bulk for **2026 Agentic Commerce & Storefront Readiness**—checking:

- **Universal Commerce Protocol (`/.well-known/ucp`):** HTTP status, valid JSON profile object, and declared capability names (cached once per origin).
- **`/llms.txt` Discovery:** HTTP status, plain-text/markdown validation (rejects HTML soft-404s), and source classification (`CUSTOM` vs `SHOPIFY_DEFAULT` vs `NONE`).
- **Split `robots.txt` Bot Permissions:** Separates **AI Shopping / Search Agents** (`OAI-SearchBot`, `ChatGPT-User`, `PerplexityBot`, `Perplexity-User`, `Claude-SearchBot`, `Claude-User`) from **AI Training Crawlers** (`GPTBot`, `ClaudeBot`, `Google-Extended`, `Amazonbot`) and `Googlebot`.
- **6-Field Agentic Product JSON-LD:** Validates `price`, `availability`, `gtin` (`gtin`/`gtin8`/`gtin12`/`gtin13`/`gtin14`/`mpn`/`sku`), `aggregateRating`, `shippingDetails`, and `hasMerchantReturnPolicy`, alongside core rich-result fields.
- **Open Graph / WhatsApp Previews & SEO:** Absolute `https://` `og:image`, `og:url`, `<head>` within first `300 KB`, verified `>= 300px` / `<= 4:1` dimensions, strictly `< 600 KB` image size (`bytes < 614400`), canonical alignment, and indexability.

Built with Node.js native `fetch` + `undici` IP-pinned networking and `cheerio` (zero Playwright/Chromium, zero proxies, zero LLMs), targeting **256–512 MB RAM**.

---

## Who This Is For

- **Shopify / WooCommerce / D2C Agencies** auditing catalogs for Agentic Commerce discovery (`/.well-known/ucp`, `/llms.txt`, 6-field Product JSON-LD) and WhatsApp/social launches.
- **Technical SEO & AI-Search Teams** separating live AI shopping agent permissions (`OAI-SearchBot`, `ChatGPT-User`, `Perplexity-User`, `Claude-SearchBot`) from AI training crawlers (`GPTBot`, `ClaudeBot`, `Google-Extended`, `Amazonbot`).
- **E-Commerce Operations** verifying bulk sitemaps for missing GTINs, ratings, shipping/return policy markup, broken `og:image` assets, or `noindex` tags.

---

## What It Checks Per URL

Every audited URL produces one flat, CSV/JSON-ready dataset row across 5 Apify Console views (**Overview**, **OG / WhatsApp Issues**, **Schema / SEO**, **Agentic Commerce**, **AI Crawlers**):

- **Fetch & Redirects:** `url`, `finalUrl`, `httpStatus`, `redirectHops`, `responseTimeMs`, `contentType`.
- **Agentic Commerce Discovery (cached once per origin):** `ucpProfileStatus`, `hasValidUcpProfile`, `ucpCapabilities`, `llmsTxtStatus`, `hasLlmsTxt`, `llmsTxtSource` (`SHOPIFY_DEFAULT` | `CUSTOM` | `NONE`), `agenticCommerceReady`.
- **Open Graph & WhatsApp Preview:** `ogTitle`, `ogDescription`, `ogUrl`, `ogImage`, `ogImageRaw`, `ogImageIsAbsoluteUrl`, `ogImageIsHttps`, `ogImageStatus`, `ogImageContentType`, `ogImageBytes`, `ogImageWidth`, `ogImageHeight`, `ogImageDimensionsOk`, `ogImageDimensionsStatus` (`VERIFIED_OK` | `FAILED` | `UNKNOWN`), `ogTagsInHeadFirst300Kb`, `ogImageOversizedForWhatsApp` (`>= 614,400` bytes; images must be strictly `< 600 KB`), `whatsappPreviewStatus` (`READY` | `NOT_READY` | `UNKNOWN`), `whatsappPreviewReady` (`true` only when every check—including verified dimensions—passes).
- **Structured Data (JSON-LD):** `jsonLdBlockCount`, `jsonLdInvalidCount`, `jsonLdTypes`, `hasProductJsonLd`, `productName`, `productPrice`, `productCurrency`, `productAvailability`, `productGtin`, `hasAggregateRating`, `hasShippingDetails`, `hasReturnPolicy`, `missingProductSchemaFields` (`name`, `image`, `offers.price`, `offers.availability`), `missingAgenticProductFields` (`price`, `availability`, `gtin`, `aggregateRating`, `shippingDetails`, `hasMerchantReturnPolicy`).
- **Core SEO & Canonical:** `title`, `titleLength`, `metaDescription`, `metaDescriptionLength`, `canonicalUrl`, `canonicalMatchesFinal`, `metaRobots`, `isIndexable`.
- **Domain-Level Crawl & Split AI Permissions (cached once per origin):** `robotsTxtStatus`, `inSitemap`, `allowsGooglebot`, AI Shopping/Search Agents (`allowsOaiSearchBot`, `allowsChatGptUser`, `allowsPerplexityBot`, `allowsPerplexityUser`, `allowsClaudeSearchBot`, `allowsClaudeUser`), and AI Training Crawlers (`allowsGptBot`, `allowsClaudeBot`, `allowsGoogleExtended`, `allowsAmazonbot`).
- **Evidence-Backed Scoring:** `readinessScore` (0–100 deterministic score), `criticalCount`, `warningCount`, `issues[]`, and semicolon-joined `issuesSummary`.

A run-level **`SUMMARY`** JSON object is also saved to the default Key-Value Store with totals, top recurring issue codes, average readiness score, `ucpReadyOrigins`, `llmsTxtCustomOrigins`, and `agenticProductReadyCount`.

---

## Input Example

Provide at least one URL source (`sitemapUrl`, `urls`, or `csvUrl`):

```json
{
  "sitemapUrl": "https://example.com/sitemap.xml",
  "urls": [
    { "url": "https://example.com/products/sample-item" }
  ],
  "maxUrls": 100,
  "checkOgImageSize": true,
  "concurrency": 5
}
```

### Input Fields

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `sitemapUrl` | string | — | Public XML sitemap URL (supports `<sitemapindex>` and `<urlset>`). |
| `urls` | array | — | Direct list of URLs (`string` or `{ url }` Request List objects). |
| `csvUrl` | string | — | Public CSV URL containing a `url` column. |
| `maxUrls` | integer | `100` | Maximum unique URLs audited per run (`1–5000`). |
| `checkOgImageSize` | boolean | `true` | Probes `og:image` via `HEAD` (with bounded `Range: bytes=0-65535` / capped stream fallback) to verify HTTP 200, `image/*` MIME, dimensions (`>= 300px` wide, aspect ratio `<= 4:1`), and flag `> 614,400` bytes (600 KB). |
| `concurrency` | integer | `5` | Concurrent requests (`1–15`). |
| `userAgent` | string | default | Optional custom `User-Agent` header. |

---

## Output Example

```json
{
  "url": "https://example.com/products/sample-item",
  "finalUrl": "https://example.com/products/sample-item",
  "httpStatus": 200,
  "redirectHops": 0,
  "responseTimeMs": 184,
  "contentType": "text/html; charset=utf-8",
  "ogTitle": "Sample Item",
  "ogDescription": "Lightweight everyday essential.",
  "ogUrl": "https://example.com/products/sample-item",
  "ogImage": "https://example.com/images/sample.jpg",
  "ogImageRaw": "https://example.com/images/sample.jpg",
  "ogImageIsAbsoluteUrl": true,
  "ogImageIsHttps": true,
  "ogImageStatus": 200,
  "ogImageContentType": "image/jpeg",
  "ogImageBytes": 142800,
  "ogImageWidth": 1200,
  "ogImageHeight": 630,
  "ogImageDimensionsOk": true,
  "ogImageDimensionsStatus": "VERIFIED_OK",
  "ogTagsInHeadFirst300Kb": true,
  "ogImageOversizedForWhatsApp": false,
  "whatsappPreviewStatus": "READY",
  "whatsappPreviewReady": true,
  "jsonLdBlockCount": 1,
  "jsonLdInvalidCount": 0,
  "jsonLdTypes": ["Product"],
  "hasProductJsonLd": true,
  "productName": "Sample Item",
  "productPrice": "999",
  "productCurrency": "INR",
  "productAvailability": "InStock",
  "productGtin": "8901234567890",
  "hasAggregateRating": true,
  "hasShippingDetails": true,
  "hasReturnPolicy": true,
  "missingProductSchemaFields": [],
  "missingAgenticProductFields": [],
  "title": "Sample Item | Example Store",
  "titleLength": 27,
  "metaDescription": "Lightweight everyday essential designed for daily comfort.",
  "metaDescriptionLength": 58,
  "canonicalUrl": "https://example.com/products/sample-item",
  "canonicalMatchesFinal": true,
  "metaRobots": "",
  "isIndexable": true,
  "ucpProfileStatus": 200,
  "hasValidUcpProfile": true,
  "ucpCapabilities": ["dev.ucp.shopping.checkout"],
  "llmsTxtStatus": 200,
  "hasLlmsTxt": true,
  "llmsTxtSource": "CUSTOM",
  "agenticCommerceReady": true,
  "robotsTxtStatus": 200,
  "inSitemap": true,
  "allowsGooglebot": true,
  "allowsOaiSearchBot": true,
  "allowsChatGptUser": true,
  "allowsPerplexityBot": true,
  "allowsPerplexityUser": true,
  "allowsClaudeSearchBot": true,
  "allowsClaudeUser": true,
  "allowsGptBot": false,
  "allowsClaudeBot": false,
  "allowsGoogleExtended": false,
  "allowsAmazonbot": false,
  "readinessScore": 100,
  "criticalCount": 0,
  "warningCount": 0,
  "issues": [],
  "issuesSummary": ""
}
```

---

## Pricing (Pay-Per-Event)

- Apify automatically handles Actor start pricing (`apify-actor-start`).
- This Actor charges **strictly 1 `page-audited` event per processed URL** with a deterministic per-URL idempotency key (`page-audited:<sha256>`) so retries never double-charge.
- **Operator Setup Note (Prevent Double-Charging):** In **Apify Console -> Actor -> Monetization**, make sure `apify-default-dataset-item` is **priced at `$0` or removed**, leaving only `page-audited` (plus optional `apify-actor-start`) active so customers are never billed twice for a single audited URL.
- If a user's spending limit is reached (`eventChargeLimitReached`), the Actor stops fetching remaining URLs and exits gracefully.

---

## Security & Limitations

- **SSRF & DNS Rebinding Protection:** Blocks `localhost`, loopback (`127.0.0.0/8`, `::1`), RFC1918 private networks, link-local / cloud metadata (`169.254.169.254`), obfuscated numeric/hex IPs, non-`http`/`https` schemes, embedded credentials, and non-standard ports. Outbound HTTP(S) connections are **pinned directly to the DNS-validated public IP** (via `undici` custom `connect.lookup`, preserving TLS SNI and `Host` header) and every manual redirect hop is revalidated.
- **Full-Body Timeouts & Retries:** Enforces strict `<= 10,000ms` per-request timeouts whose `AbortController` stays active through the entire response body read (preventing stalled streams from hanging), capped response streaming, bounded concurrency, and polite backoff on transient `429`/`5xx` responses.
- **Static HTML Only:** Because no headless browser is used, tags or JSON-LD injected solely via client-side JavaScript after load will not appear—note that search/social preview crawlers (such as WhatsApp) typically inspect static server-rendered HTML as well.
- **No Automatic Edits, Checkout Execution, or Ranking Guarantees:** This Actor produces deterministic read-only diagnostic reports only. It does not edit your storefront, publish `/llms.txt` or `/.well-known/ucp`, execute agentic checkouts, force crawler cache refreshes, or guarantee rankings or sales.
