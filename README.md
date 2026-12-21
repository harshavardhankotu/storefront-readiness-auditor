# Bulk Storefront Readiness Auditor (Agentic Commerce & Preview Audits)

Audit hundreds or thousands of Shopify, WooCommerce, and D2C product pages in **seconds**—without headless browsers, proxies, or LLM bills.

Catch the exact issues that break **AI shopping discovery** (`/.well-known/ucp`, `ProductGroup.hasVariant[]` pricing/GTIN/shipping/returns, `/llms.txt`, shopping vs training bots) and **WhatsApp/social link previews** (`og:image:secure_url`, strict `< 600 KB` size limit, verified dimensions) before spending on ads or launches.

---

## Real Use Cases

- **Shopify / D2C Agencies:** Run pre-launch QA across an entire client sitemap—flag missing `gtin`/`shippingDetails`/`hasMerchantReturnPolicy`, `noindex` leaks, broken `og:image` assets, and oversized WhatsApp thumbnails.
- **AI Shopping & UCP Readiness Teams:** Check which stores expose a structurally valid `/.well-known/ucp` profile (`ucp.version` + declared `services`/`capabilities`), separate automated AI shopping/search agents (`OAI-SearchBot`, `PerplexityBot`, `Claude-SearchBot`) from training crawlers (`GPTBot`, `ClaudeBot`, `Google-Extended`, `Amazonbot`), and spot `CUSTOM` vs `SHOPIFY_DEFAULT` `/llms.txt` files.
- **Catalog & Feed Engineers:** Extract real `price`, `currency`, `availability`, GS1-validated `productGtin`, `productMpn`, and `productSku` cleanly from both flat `Product` and Shopify `ProductGroup.hasVariant[]` JSON-LD.

---

## Sample Output Table

*Real live diagnostic shape produced across 3 distinct public Shopify stores (`maxUrls: 3`, `concurrency: 2`, `< 6s` total):*

| URL | UCP Valid | `llms.txt` | Price / Stock | GTIN (GS1) | SKU | `og:image` HTTPS | WhatsApp Ready |
| :--- | :---: | :---: | :--- | :--- | :--- | :---: | :---: |
| `allbirds.com/products/womens-tree-breezers` | Yes (`17` caps) | `SHOPIFY_DEFAULT` | `105 USD` / `InStock` | *(missing)* | `WOMENS_TREE_BREEZERS` | Yes (`secure_url`) | Yes (`1600×1600`, `276 KB`) |
| `ridge.com/products/aluminum-gunmetal` | Yes (`15` caps) | `SHOPIFY_DEFAULT` | `76.00 USD` / `InStock` | `853444007032` | `A0450` | Yes (`secure_url`) | Yes (`480×480`, `9 KB`) |
| `gymshark.com/products/gymshark-fit-seamless-cropped-leggings-smokey-grey` | No (`404`) | `NONE` (`404`) | `15 USD` / `OutOfStock` | `5063167936273` | `GLLG4276-SMG` | Yes (`secure_url`) | Checked live |

*(Read-only diagnostics only. Zero headless browsers, zero proxies, zero LLMs—targets **256–512 MB RAM**.)*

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
| `checkOgImageSize` | boolean | `true` | Probes `og:image` (`og:image:secure_url` preferred when `https://`) via `HEAD` + bounded `Range` fallback to verify HTTP 200, `image/*` MIME, dimensions (`>= 300px` wide, `<= 4:1`), and strictly `< 614,400` bytes (`< 600 KB`). |
| `concurrency` | integer | `5` | Concurrent requests (`1–15`). |
| `userAgent` | string | default | Optional custom `User-Agent` header. |

---

## What It Checks Per URL (5 Dataset Views)

One flat, CSV/JSON-ready dataset row per audited URL across **Overview**, **OG / WhatsApp Issues**, **Schema / SEO**, **Agentic Commerce**, and **AI Crawlers**:

- **Fetch & Redirects:** `url`, `finalUrl`, `httpStatus`, `redirectHops`, `responseTimeMs`, `contentType`.
- **Agentic Commerce Discovery (cached once per origin):** `ucpProfileStatus`, `hasValidUcpProfile` (requires `ucp.version` + non-empty `services` or `capabilities`), `ucpCapabilities`, `llmsTxtStatus`, `hasLlmsTxt`, `llmsTxtSource` (`CUSTOM` | `SHOPIFY_DEFAULT` | `NONE`), `agenticCommerceReady` (does **not** fail solely on optional `/llms.txt` or user-directed fetchers).
- **Product JSON-LD (`Product` & `ProductGroup.hasVariant[]`):** `jsonLdBlockCount`, `jsonLdInvalidCount`, `jsonLdTypes`, `hasProductJsonLd`, `productName`, `productPrice`, `productCurrency`, `productAvailability`, `productGtin` (GS1 GTIN-8/12/13/14 check-digit validated; never conflated with SKU/MPN), `productMpn`, `productSku`, `hasAggregateRating`, `hasShippingDetails`, `hasReturnPolicy`, `missingProductSchemaFields`, `missingAgenticProductFields`.
- **Open Graph & WhatsApp Preview:** `ogTitle`, `ogDescription`, `ogUrl`, `ogImage` (prefers absolute `https://` `og:image:secure_url` when `og:image` is `http://`), `ogImageRaw`, `ogImageIsAbsoluteUrl`, `ogImageIsHttps`, `ogImageStatus`, `ogImageContentType`, `ogImageBytes`, `ogImageWidth`, `ogImageHeight`, `ogImageDimensionsOk`, `ogImageDimensionsStatus` (`VERIFIED_OK` | `FAILED` | `UNKNOWN`), `ogTagsInHeadFirst300Kb`, `ogImageOversizedForWhatsApp` (`>= 614,400` bytes), `whatsappPreviewStatus` (`READY` | `NOT_READY` | `UNKNOWN`), `whatsappPreviewReady`.
- **Core SEO & Canonical:** `title`, `titleLength`, `metaDescription`, `metaDescriptionLength`, `canonicalUrl`, `canonicalMatchesFinal`, `metaRobots`, `isIndexable`.
- **Split `robots.txt` Bot Permissions (cached once per origin):** `allowsGooglebot`, AI Shopping/Search Agents (`allowsOaiSearchBot`, `allowsChatGptUser`, `allowsPerplexityBot`, `allowsPerplexityUser`, `allowsClaudeSearchBot`, `allowsClaudeUser`), and AI Training Crawlers (`allowsGptBot`, `allowsClaudeBot`, `allowsGoogleExtended`, `allowsAmazonbot` — reported as `INFO` with `0` score penalty).
- **Evidence-Backed Scoring & `SUMMARY`:** `readinessScore` (0–100; `CRITICAL -18`, `WARNING -6`, `INFO 0`), `criticalCount`, `warningCount`, `issues[]`, `issuesSummary`. The Key-Value Store `SUMMARY` reports `totalUrlsAudited`, `totalChargedEvents`, `stoppedByChargeLimit`, `ucpReadyOrigins`, `llmsTxtCustomOrigins`, `productSchemaCompleteCount`, `agenticCommerceReadyCount`, `whatsappReadyCount`, and `topIssueCodes`.

---

## Pricing (Pay-Per-Event)

- Results are saved via `Actor.pushData()` **before** `Actor.charge()` so push failures never cause an unbacked charge, and non-PPE/free runs (`chargedCount: 0, eventChargeLimitReached: false`) keep all audited rows in the dataset.
- In PPE mode, the Actor charges **strictly 1 `page-audited` event per saved URL** with a deterministic per-URL idempotency key (`page-audited:<sha256>`).
- **Operator Setup Note:** In **Apify Console → Actor → Monetization**, price `apify-default-dataset-item` at `$0` or remove it so customers are never double-charged.
- When `eventChargeLimitReached` is returned, a shared commit mutex + `AbortController` stops all concurrent workers from pushing or charging additional URLs and exits gracefully with `stoppedByChargeLimit: true`.

---

## Security & Limitations

- **SSRF & DNS Rebinding Protection:** Blocks `localhost`, loopback, RFC1918, link-local/cloud metadata (`169.254.169.254`), obfuscated numeric/hex IPs, non-`http`/`https` schemes, embedded credentials, and non-standard ports. Outbound sockets are pinned directly to the DNS-validated public IP via `undici` custom `connect.lookup`, preserving TLS SNI and `Host` headers; manual redirect hops are revalidated.
- **Full-Body Timeouts & Retries:** Strict `<= 10,000ms` per-request timeouts whose `AbortController` stays active through full response body reads, capped streaming, bounded concurrency, and backoff on transient `429`/`5xx`.
- **Static HTML Only:** Tags or JSON-LD injected solely via client-side JavaScript after load will not appear.
- **Read-Only Diagnostics:** Does not edit storefronts, publish `/llms.txt` or `/.well-known/ucp`, execute agentic checkouts, force crawler cache refreshes, or guarantee rankings or sales.
