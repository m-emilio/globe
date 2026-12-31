# Multiplayer Globe App

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/cloudflare/templates/tree/main/multiplayer-globe-template)

![Multiplayer Globe Template Preview](https://imagedelivery.net/wSMYJvS3Xw-n339CbDyDIA/43100bd9-8e11-4c20-cc00-3bec86253f00/public)

<!-- dash-content-start -->

Using the power of [Durable Objects](https://developers.cloudflare.com/durable-objects/), this example shows website visitor locations in real-time. Anyone around the world visiting the [demo website](https://multiplayer-globe-template.templates.workers.dev) will be displayed as a dot on the globe! This template is powered by [PartyKit](https://www.partykit.io/).

## How It Works

Each time someone visits the page, a WebSocket connection is opened with a Durable Object that manages the state of the globe. Visitors are placed on the globe based on the geographic location of their IP address, which is exposed as a [property on the initial HTTP request](https://developers.cloudflare.com/workers/runtime-apis/request/#incomingrequestcfproperties) that establishes the WebSocket connection.

The Durable Object instance that manages the state of the globe runs in one location, and handles all incoming WebSocket connections. When a new connection is established, the Durable Object broadcasts the location of the new visitor to all other active visitors, and the client adds the new visitor to the globe visualization. When someone leaves the page and their connection is closed, the Durable Object similarly broadcasts their removal. The Durable Object instance remains active as long as there is at least one open connection. If all open connections are closed, the Durable Object instance is purged from memory and remains inactive until a new visitor lands on the page, opens a connection, and restarts the lifecycle.

## More on Durable Objects

In this template, only one Durable Object instance is created, since all visitors should see updates from all other visitors, everywhere in the world. A more complex version of this application could instead show a map of the country the visitor is located in, and only display markers for other visitors who are located in the same country. In this case, a Durable Object instance would be created for each country, and the client would connect to and receive updates from the Durable Object instance corresponding to the visitor's country.

For this example, Durable Objects are used for synchronizing but not storing state. Since visitor connections are ephemeral, and tied to the in-memory lifespan of the Durable Object instance, there's no need to use persistent storage. However, a more complex version of this application could display the all-time visitor count, which needs to be persisted beyond the in-memory lifespan of the Durable Object. In this case, the Durable Object code would use the [Durable Object Storage API](https://developers.cloudflare.com/durable-objects/api/storage-api/) to persist the value of the counter.

<!-- dash-content-end -->

## Getting Started

Outside of this repo, you can start a new project with this template using [C3](https://developers.cloudflare.com/pages/get-started/c3/) (the `create-cloudflare` CLI):

```
npm create cloudflare@latest -- --template=cloudflare/templates/multiplayer-globe-template
```

A live public deployment of this template is available at [https://multiplayer-globe-template.templates.workers.dev](https://multiplayer-globe-template.templates.workers.dev)

## Setup Steps

1. Install the project dependencies with a package manager of your choice:
   ```bash
   npm install
   ```
2. Copy env template and fill secrets:
   ```bash
   cp .dev.vars.example .dev.vars
   ```
3. Local dev:
   ```bash
   npm run dev
   ```
4. Deploy the project
   ```bash
   npx wrangler deploy
   ```
5. And monitor your workers!
   ```bash
   npx wrangler tail
   ```

## Auth + Local Transit (OpenPGP)

Local Transit requires a **PGP-authenticated session**. No Stripe MCP or payment is required by default.

### How auth works

1. In **Identity → Device key → New here? Create identity**, choose **Create key pair**. The browser saves the private key in IndexedDB, wrapped with a non-extractable AES-GCM key. It fills in the matching public key automatically. You can copy or download the public key and save a passphrase-protected private backup. **Register & stay signed in** asks `POST /api/auth/register-challenge` for a one-time message, signs it with the device key, and sends the public key plus that signature to `POST /api/auth/register`.
2. Worker stores fingerprint + public key only after that signature verifies, then returns a **session token** (opaque server id) + HttpOnly cookie. This token is **not** a PGP private key.
3. **Sign in** uses the device key to sign a one-time challenge locally. The browser sends the signature to `POST /api/auth/login`. On a new device, import your private backup first.
4. **API auth** accepts (in order): `Authorization: Bearer <sessionToken>`, `x-session-token`, cookie, or `?auth_token=` / `?session_token=`. URL tokens are adopted via `POST /api/auth/adopt-token` and stripped from the address bar.
5. `GET /api/transit-nearby` returns **401** until a valid session is present.

**Recover a public key** under **Identity → Device key → Generate public key from private key**. Use the selected device key, choose an ASCII-armored `.asc`, `.pgp` or `.gpg` backup, or paste one armored private key. This works without unlocking encrypted backups. Extraction does not save the input, sign in or register an account. Compare the full fingerprint before sharing. The public key can include names and email addresses.

**Key loss = account loss.** Back up your private key offline.

Optional paid gate (later): set `TRANSIT_REQUIRE_PAYMENT=1` and use Stripe webhook/claim to set `user.transitPaid`.

### Cloudflare KV

| Binding      | Production ID                      | Preview ID                         |
|--------------|------------------------------------|------------------------------------|
| `BILLING_KV` | `351eb0e39a014fb3912e709d85a4a445` | `25476e1f195246afb1bc8cee3d9f8ba8` |

Used for users, sessions, challenges, and optional payment records.

### Auth API

| Route | Purpose |
|-------|---------|
| `POST /api/auth/register-challenge` | `{ publicKeyArmored }` → one-time registration message to sign |
| `POST /api/auth/register` | `{ publicKeyArmored, challengeId, signatureArmored }` → user + `sessionToken` |
| `POST /api/auth/challenge` | `{ fingerprint }` → one-time message to sign |
| `POST /api/auth/pqc/register-challenge` | `{ suite, publicKeyB64 }` → one-time post-quantum registration message to sign. Suites include ML-DSA, SLH-DSA, LMS, and XMSS. |
| `POST /api/auth/pqc/register` | `{ suite, publicKeyB64, challengeId, signatureB64 }` → user + `sessionToken` |
| `POST /api/auth/login` | `{ fingerprint, challengeId, signatureArmored }` → user + `sessionToken` |
| `POST /api/auth/adopt-token` | `{ sessionToken }` → set cookie (URL handoff) |
| `POST /api/auth/logout` | Clear session |
| `GET /api/auth/me` | Current user + `sessionToken` echo |

### CNSA 2.0 suites

NSA CNSA 2.0 asks for ML-KEM-1024, ML-DSA-87, AES-256, and SHA-384 or SHA-512. LMS and XMSS are the approved hash-based signature algorithms for software and firmware. HSS and XMSS^MT are not offered. Existing OpenPGP, ML-DSA, SLH-DSA, and ML-KEM suites stay available. LMS and XMSS keys are stateful: each signature advances the key on this device, and a key stops signing when its tree is used up.

### Rate limits

This Worker is served on `*.workers.dev`, so zone WAF and rate-limit rules do not apply. Credential, admin, and payment-grant routes use the [Workers Rate Limiting binding](https://developers.cloudflare.com/workers/runtime-apis/bindings/rate-limit/). Counters are per Cloudflare location and approximate. Keys use `CF-Connecting-IP` (never `X-Forwarded-For`), plus the route and, for privileged admin actions, the account id.

| Binding | Limit | Period | Routes |
|---------|------:|-------:|--------|
| `AUTH_LIMITER` (`namespace_id` `71001`) | 10 | 60s | `POST /api/auth/register`, `/challenge`, `/login` (OpenPGP, ML-DSA, and lab share a phase key), `/adopt-token`, `/logout`, and other `/api/auth/*` except `GET /api/auth/me`. Also payment-link, checkout, and claim POSTs. |
| `ADMIN_LIMITER` (`namespace_id` `71002`) | 30 | 60s | `/api/admin/*` and `/admin/*` (purple team and red team), keyed by IP. |
| `ELEVATE_LIMITER` (`namespace_id` `71003`) | 8 | 60s | `POST /api/admin/elevate` and `/api/admin/elevate-challenge` (IP key, plus a per-account key). Recon, operations, containment, delete-user, admin membership changes, and the Stripe claim scan use the same binding with their own per-account keys. The claim scan was previously described as 3 requests per 10 minutes; that counter could be bypassed. It is now 8 requests per 60 seconds per account and IP, per location. |

`GET /api/auth/me` is not on these limiters. The globe polls it, and it does not mint a session.

Over the limit, the response is HTTP 429 with `Retry-After: 60` and `{ "error": "rate_limited" }`. If a limiter binding is missing or `limit()` throws, the route returns HTTP 503 with `Retry-After` and `{ "error": "unavailable" }`. The body does not include binding names, keys, or the underlying error. These routes do not fall open through KV.

Public preview routes (`/api/comtrade-preview`, `/api/comtrade-pulse-preview`, `/api/un-global-preview`, `/api/unodc-hotspots-preview`, `/api/pki-vulns-preview`) keep the in-isolate counter and the `BILLING_KV` fallback. A KV error on those routes still allows the read.

Keep the three `namespace_id` values unique in the Cloudflare account. Bindings that share an id share counters.

### Admin allowlist (multiple admins)

Admins are OpenPGP keys whose fingerprint is on the server allowlist. The Worker merges three sources (comma-separated, no spaces): the `ADMIN_FINGERPRINT_SECRET` and `ADMIN_FINGERPRINTS_EXTRA` Worker secrets, plus the legacy `ADMIN_FINGERPRINTS` var. Keep fingerprints in secrets only, never in git.

```bash
# add more admins without touching the original secret
npx wrangler secret put ADMIN_FINGERPRINTS_EXTRA --name globe
```

Each admin must sign in once with their device key (Sign in → Continue with device key) so the site registers that key. Open **Menu → Purple Team** with an admin session and an allowlisted device fingerprint.

### Connection audit

Sign in at `/?admin=connections` and unlock with the allowlisted device key. **Admin → Connection audit** also opens the view. The read-only endpoint `GET /api/admin/audit/connections` requires a current admin session, a valid elevation and an allowlisted fingerprint. Optional 20-second refresh stops when the panel closes, the tab hides or the unlock expires.

- **Online** counts open sockets in Globe’s default room. One person can have several sockets. Session state is checked at connection time. The socket reference is random and independent of the marker ID.
- **HTTP** includes guest and authenticated requests, even from clients without JavaScript. Routine browser asset loads are skipped. **Socket log** records joins and departures. These views keep up to 200 HTTP and 100 socket events for up to 24 hours. Recordings are best effort. A failed history write does not block the visitor.
- **Client hints** come from known request tokens. Clients may disguise their software. A hosting network can indicate a VPS, VPN or proxy. Cloudflare bot verification is labeled separately. The network area is an IP estimate.
- **Menu → Connection privacy** lets visitors share a device snapshot and an optional OS location fix rounded to 0.1° before transmission. The OS chooses its location sources. Map permission alone never shares diagnostics. These snapshots stay in socket memory for at most ten minutes and can be cleared early. The admin view removes them within 30 seconds without another refresh.

Migration `v4` creates the SQLite-backed `CONNECTION_AUDIT` stores, separate from the signed action and login logs. This uses Workers and Durable Objects quotas. No third-party lookup or new secret is needed. If `LOG_HASH_PEPPER` is configured, the first 12 characters of the existing network and account digests allow comparison between logs. Connection history excludes raw IPs, account IDs, user agents, cookies, URLs, bodies and visitor snapshots.

Run `npm run test:connection-audit` for the local Worker checks with disposable keys and isolated storage.

### Optional Stripe (hardened, not required)

Payment Link `client_reference_id` is forced to the **logged-in user id** (not client-supplied). Claim only unlocks when that id matches. Payment-status is read-only (no rebinding). Webhook still requires signature verification.

```bash
# only if enabling payment later
npx wrangler secret put STRIPE_SECRET_KEY
npx wrangler secret put STRIPE_WEBHOOK_SECRET
npx wrangler secret put TRANSIT_PUBLICAPI_V4
```

### Market report subscription and hardware

`/market` keeps the auditing catalog, areas of practice, report templates, and order history. Signed-in members can download 18 editable Word audit templates from `/market#templates` (`/market-reports/*.docx`). The Worker serves those files from `BILLING_KV` keys `market:template:v1:<name>.docx`, then falls back to the matching file in `public/market-reports/` when a key is missing. Rebuild the five food-safety and accessibility templates with `python3 scripts/build-market-templates.py`. Two sections sit between the templates and Your orders:

- **Market Executive Summary Reports** — nightly BTC, ETH, Zcash, MSTR (and MSTR derivatives) and MSTC ETF summary, published at 8:00 PM Eastern. Everyone sees the description. The latest report and the archive open only for an account with `marketReportAccess` or an admin. Links are `/market/executive-reports/:id`; the Worker checks the session and redirects. The destination URL is not included in the public JSON.
- **Hardware** — smart cards, readers, drones, and services stored in `BILLING_KV`. Seed listings are placeholders with no price (“Contact for quote”). Admins add, edit, delete, or hide listings from Menu → Admin (`/?admin=market`).

There was no subscription product before this. Access is a flag on the existing OpenPGP user in `BILLING_KV` (`marketReportAccess`, source `admin` or `stripe`). It does not turn on Transit.

**Grant it by hand (works today):** Menu → Admin → unlock with the device key → Market catalog → Report subscription. Or `POST /api/admin/grant-market-reports` with `{ "userId" }` or `{ "fingerprint" }` and the `x-admin-elevation` header. The same admin gate as grant-transit applies: session, device-key elevation, and an allowlisted fingerprint.

The market sections share one screen and rotate. Arrows, dots, keyboard, and swipe move between them. Rotation pauses on hover or focus, and it stays still when the browser asks for reduced motion.

**Take card payments:** no new Worker binding. Create a Stripe Product with a recurring Price, then either save that `price_...` id in Menu → Admin → Market catalog (stored in `BILLING_KV`, and it overrides the Worker secret) or set the fallback secret:

```bash
npx wrangler secret put STRIPE_REPORTS_PRICE_ID --name globe   # price_...
npx wrangler secret put STRIPE_SECRET_KEY --name globe         # if not already set
npx wrangler secret put STRIPE_WEBHOOK_SECRET --name globe     # if not already set
```

Point the existing webhook at `POST /api/billing/webhook` and include `checkout.session.completed`, `checkout.session.async_payment_succeeded`, `customer.subscription.updated`, and `customer.subscription.deleted`. A paid Checkout with metadata `globe_product=market_reports` sets the flag. `canceled`, `unpaid`, `incomplete_expired`, or a deleted subscription clears a Stripe-sourced flag and leaves an admin grant in place. The Price should collect payment at checkout (a free trial does not grant access). A Price id saved by an admin is used first. `STRIPE_REPORTS_PRICE_ID` applies only when the admin value is empty. The Stripe secret key and webhook secret stay Worker secrets and are not shown or edited in the admin panel. If the secret key is set, saving a Price id checks with Stripe that the price is active and recurring. Until a Price id is saved or the secret is set, Subscribe returns `reports_price_not_configured` and access is admin-granted only.

Priced hardware uses the same Stripe Checkout as auditing (`globe_product=market_hardware`) and is recorded on the existing `MARKET_ORDERS` Durable Object. Quote-only listings create an inquiry on that object, shown under Your orders and in the admin order list. No migration tag and no new KV/D1/R2 binding: the inquiries table is created on the existing SQLite object the first time it runs, and catalogs live in `BILLING_KV` (`market:exec-reports:v1`, `market:hardware:v1`).

### Purple Team tools

**Menu → Purple Team** opens Recon. Enter a public domain and choose **Run recon** to view DNS records, SPF and DMARC policies, and names, issuers, and validity dates from public Certificate Transparency records.

**CA and PKI analysis** summarizes CAA policy, logged certificate validity, issuing CA names, and issuer key fingerprints. For an IP address it checks up to two public reverse-DNS names against forward DNS and shows which logged certificates for those names list the exact address.

**Purple Findings** pairs observed DKIM, DNSSEC, and CAA evidence with blue-team actions and related ATT&CK techniques. Recon checks four common DKIM selectors or the exact selector you supply. DNSSEC findings use the validating resolver's responses, and the CAA check searches the domain and its DNS parents up to the lookup limit.

Enter a public IPv4 or IPv6 address to see RIPEstat routing information and public reverse DNS. **My connection** shows the IP address, network, and TLS negotiation Globe sees. **Certificate inspector** reads one public PEM or DER certificate in the browser and checks its dates, public key, signature algorithm, and match to an optional hostname or IP address.

Choose **Save domain snapshot** to keep a result and compare it with the previous saved run for the same domain. Recon home lists recently saved domains. Saved reports can be downloaded as a print-ready HTML file. **Review mail policy details** follows published SPF policy links, summarizes DMARC report destinations, and can check an exact DKIM selector.

**Menu → Blue Team** opens a SIEM for this Worker. Every request is stored as a normalized event (method, path, status, latency, peppered network hash, country, ASN, colo, browser family, and Ray id). Auth, admin, recon, Stripe webhook verification, CSP reports, and rate-limit denials are stored as their own events. Search uses filters such as `category:auth outcome:fail country:RU`. Detection rules open an alert queue. An elevated admin can pause a network hash for 15, 30, or 60 minutes. That pause uses the existing auth-ban record and applies to routes other than immutable assets. Set `SIEM_ALERT_WEBHOOK` to an https URL to forward high-severity alerts. Leave it unset and nothing is sent. Events are kept in the existing Purple Team directory SQLite object for up to 30 days, capped at 20,000 rows. That object already exists, so branch builds can upload a version without a new Durable Object migration. A stored alarm rechecks the global rules about every 10 minutes.

Open **Globe operations** for the built-in controls.

- **Run Globe checks** verifies four Globe routes, grades the root security headers, checks the cookie flags returned by the root, and verifies a canary receipt and its audit entry. The page also shows a snapshot of the default Live Feed room.
- **Run local drills** exercises session revocation and Live Feed invitation isolation with disposable fixtures. Each run has an entry in the admin audit log.
- **Evaluate recent events** samples recent sign-in and audit records for the alert inbox. Admins can acknowledge, resolve, and reopen alerts.

Website scans and their schedules are retired. Existing report links open saved reports and approved baselines in read-only mode. Live containment remains available in Admin after device-key unlock.
