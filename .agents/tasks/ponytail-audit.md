# Ponytail Audit — auth-api

**What this repo does:** A Node.js/Express REST API for an Indonesian automotive parts e-commerce store (Revo OtoShop). It handles user auth (register/login/JWT), product and category management with Cloudinary image upload, cart management, order checkout with stock decrement, and payment via Midtrans Snap. The front end (revo-otoshop.vercel.app) is a separate app; this is the backend only.

**Load assumed:** Small-to-medium Indonesian e-commerce store — tens to low hundreds of concurrent users. A single Node.js process on one server (Render/Railway style). Postgres hosted on Supabase.

**Env vars required** (never log or commit these):
`DATABASE_URL`, `JWT_SECRET`, `MIDTRANS_SERVER_KEY`, `MIDTRANS_CLIENT_KEY`, `CLOUDINARY_URL`, `FRONTEND_URL`, `PORT`, `NODE_ENV`.  
⚠️ The `.env` file is listed in `.gitignore` but it currently **contains live Midtrans sandbox keys, a live Supabase connection string with the password, a live Cloudinary API secret, and a JWT secret**. All of these should be rotated or treated as compromised if the repo has ever been pushed to a shared remote.

---

## Must Fix

**1. `.env` with real credentials must never reach version control** (`/.gitignore`, `.env`)
- **What this is:** `.gitignore` excludes `.env`, but the file exists on disk with real service credentials.
- **Problem:** If this repo is ever pushed to GitHub (public or private), or cloned to CI, all keys are exposed: Supabase DB password, Midtrans server key, Cloudinary secret, JWT signing secret. Any one of these gives an attacker full control of data, payments, or storage.
- **Fix:** Rotate all five secrets now. Add a pre-commit hook (`git secrets` or `detect-secrets`) to block future commits. Use env injection from your host (Render dashboard, Railway, etc.) — never keep values in a file that travels with the code.
- **If we skip it:** A leaked Midtrans server key can void real transactions and expose customer payment data. A leaked DB password gives full read/write access to all orders and users.

---

**2. Midtrans webhook cancels orders without restoring stock** (`server.js`, payment notification handler, ~line 1960)
- **What this is:** When Midtrans calls the webhook and `transaction_status` is `deny/cancel/expire`, the handler sets `status = 'cancelled'` directly with a raw `UPDATE`.
- **Problem:** Unlike the `/orders/:id/cancel` and `/orders/:id/status` endpoints — which call `restoreOrderStock()` inside a transaction — the webhook handler does a plain `UPDATE orders SET status = 'cancelled'` with no stock restore. Any order cancelled by a Midtrans timeout permanently loses its reserved stock.
- **Fix:** Wrap the webhook's cancellation branch in a client transaction, call `restoreOrderStock(client, dbOrderId)` before the status update (identical pattern to the admin status endpoint), then commit.
- **If we skip it:** Every expired payment leaves products permanently short-stocked. A product with 10 units can appear out-of-stock after just 10 abandoned payments.

---

**3. Race condition: cart stock check is not atomic** (`server.js`, `POST /cart/items` and `PATCH /cart/items/:productId`)
- **What this is:** "Check, then write" — the stock check and the cart upsert are two separate queries with no transaction or lock.
- **Problem:** Two concurrent `POST /cart/items` requests for the last unit of a product both pass the `existingQuantity + quantity > stock` check, then both succeed. The cart ends up holding more units than are in stock. When the user later checks out, the order correctly fails (because checkout locks rows FOR UPDATE), but the cart shows an impossible quantity and the user gets a confusing error.
- **Fix:** Wrap both operations in a transaction with `SELECT ... FOR UPDATE` on the product row, then do the upsert. This is what the checkout already does correctly.
- **If we skip it:** Customers can hold phantom stock in their cart, blocking checkout with a cryptic "insufficient stock" message.

---

**4. Order number collision silently fails checkout** (`server.js`, `generateOrderNumber()`)
- **What this is:** `generateOrderNumber()` uses `Math.random().toString(36).slice(2, 8)` — 6 base-36 characters (~2.2 billion combos) — with no retry on collision.
- **Problem:** When two orders are placed at the exact same millisecond (possible under load or in a retry storm), `INSERT INTO orders` hits the `UNIQUE` constraint on `order_number`. The caller catches this as a `23505` error and returns HTTP 409 "Order number conflict, please try again." The user loses their cart contents (which were already cleared in the same transaction on the success path — but wait, the transaction was rolled back so the cart is safe). However the user still gets an opaque error mid-checkout.
- **Fix:** Add a retry loop (up to 3 attempts) in the checkout handler: catch `23505` for `order_number`, generate a new number, and retry the full transaction. Remove the `23505` catch that surfaces the error to the user.
- **If we skip it:** Under sustained load, some checkouts fail with a confusing error. At low volume this rarely fires, but it is a correctness gap.

---

**5. Webhook updates order status with a stale status check** (`server.js`, payment notification handler)
- **What this is:** The webhook does `UPDATE orders SET status = $1 WHERE order_number = $2 AND status NOT IN ('shipped', 'delivered', 'cancelled')`. The `status NOT IN` guard is not locked — it's a blind update.
- **Problem:** If a concurrent admin is moving the order to `shipped` at the exact same moment a webhook fires, there is a check-then-write race: the webhook reads status is `paid`, proceeds, and overwrites `shipped` with `paid` (or vice-versa). No FOR UPDATE lock is used.
- **Fix:** Process the webhook in a transaction with `SELECT … FOR UPDATE` on the order row, then decide the new status and update. Same pattern as the cancel and status endpoints.
- **If we skip it:** Under coincident admin action + Midtrans retry, an order can flip back to a stale status.

---

## Should Fix

**6. Duplicate dashboard handler — exact copy** (`server.js`, `GET /admin/dashboard` and `GET /dashboard`)
- **What this is:** `GET /admin/dashboard` and `GET /dashboard` are two separate route handlers with identical bodies — same 7 `Promise.all` queries, same response shape, same error handling. Neither calls the other.
- **Problem:** Any future change must be made twice. A bug fixed in one will silently persist in the other.
- **Fix:** Extract the shared logic into one async function `getDashboardData()`. Both routes call it and return the result. Delete ~60 lines.
- **If we skip it:** Maintenance burden doubles for every dashboard change.

---

**7. `graphify` is a production dependency doing nothing** (`package.json`)
- **What this is:** `"graphify": "^1.0.0"` is listed in `dependencies`. It is not imported anywhere in `server.js` or `db.js`.
- **Problem:** It inflates `node_modules`, gets installed on every deploy, and must be kept updated. It appears to be a Kiro IDE knowledge-graph tool accidentally committed.
- **Fix:** `npm uninstall graphify`. One command.
- **If we skip it:** Unnecessary deploy weight and a package you must track for CVEs.

---

**8. No test suite exists** (whole codebase)
- **What this is:** There are zero test files in the repo. `package.json` has no `test` script.
- **Problem:** The riskiest logic — checkout stock decrement, Midtrans signature verification, stock restore on cancel, cart stock check — has no automated verification. A regression in any of these paths won't be caught until a customer hits it.
- **Fix:** Add at minimum three integration tests: (a) checkout decrements stock atomically, (b) webhook signature mismatch returns 403, (c) cancelling a paid order restores stock. Use a test Postgres (or pg-mem) and a mock for Midtrans.
- **If we skip it:** Every deploy is a manual regression test.

---

**9. `GET /categories?all=true` is unauthenticated — exposes inactive items to anyone** (`server.js`, `GET /categories`)
- **What this is:** Any request with `?all=true` bypasses the `WHERE is_active = true` filter and returns all categories, including hidden/draft ones. There is no auth check.
- **Problem:** Public visitors can enumerate unpublished categories (pre-launch promotions, internal categories, etc.).
- **Fix:** Add `if (showAll && req.user?.role !== 'admin') showAll = false;` — or move the `?all` check behind `authenticate, adminOnly`. Two lines.
- **If we skip it:** Unpublished categories are visible to anyone who appends `?all=true`.

---

**10. `GET /products?all=true` same unauthenticated leak** (`server.js`, `GET /products`)
- **What this is:** Same pattern as finding #9 — `?all=true` removes the `is_active = true` filter with no auth gate.
- **Problem:** Anyone can enumerate all inactive/draft products including prices and SKUs before they go live.
- **Fix:** Same fix as #9: ignore `all=true` unless the caller is an authenticated admin.
- **If we skip it:** Draft products are publicly visible.

---

**11. Payment token endpoint makes a redundant DB query** (`server.js`, `POST /payments/token/:orderId`)
- **What this is:** The handler fetches the full order in one query, then — several lines later — makes a second identical query (`SELECT shipping_cost, discount FROM orders WHERE id = $1`) to get shipping/discount for `itemDetails`.
- **Problem:** Both values (`shipping_cost`, `discount`) are already in the first query's result set. This is a free N+1: every token request hits Postgres twice for the same row.
- **Fix:** Add `o.shipping_cost, o.discount` to the first `SELECT` and remove the second query. Four lines changed, one round-trip removed.
- **If we skip it:** One extra DB round-trip per payment initiation. Harmless at low volume, wasteful otherwise.

---

**12. `restoreOrderStock` skips products where `product_id IS NULL`** (`server.js`, `restoreOrderStock`)
- **What this is:** `order_items.product_id` is a nullable FK (`REFERENCES products(id) ON DELETE SET NULL`). `restoreOrderStock` queries `WHERE order_id = $1` and then passes all `product_id` values to `WHERE id = ANY($1::bigint[])`.
- **Problem:** If a product was hard-deleted after the order was placed, `product_id` becomes NULL. `NULL` passed through `ANY(array_of_bigints)` will silently not match, so that item's stock is never restored. No error is raised.
- **Fix:** Filter out NULLs before the FOR UPDATE query: `WHERE product_id IS NOT NULL AND order_id = $1`. One line.
- **If we skip it:** Cancelling orders that contain a deleted product silently skips stock restoration for those items (the stock was already decremented at checkout, it just never comes back).

---

**13. `generateOrderNumber` uses server local time — breaks on UTC hosts** (`server.js`, `generateOrderNumber`)
- **What this is:** The date segment `ORD-YYYYMMDD-XXXXX` is built from `new Date()`, which uses the server's system clock.
- **Problem:** On a Render/Railway/Vercel server in UTC, an order placed at 23:00 WIB (UTC+7) gets the UTC date, one day behind what the customer and admin expect. Order numbers like `ORD-20250101` for a Jakarta midnight order will read as `ORD-20241231` on the server.
- **Fix:** Force the date to the Jakarta zone: `new Date().toLocaleDateString('id-ID', { timeZone: 'Asia/Jakarta', year: 'numeric', month: '2-digit', day: '2-digit' })` and format from there. Or just drop the date from the order number entirely — the timestamp is already in `created_at`.
- **If we skip it:** Order numbers are cosmetically wrong for late-night orders. Accounting reports that group by date prefix will mis-bucket orders.

---

**14. `multer-storage-cloudinary` v4 is incompatible with Cloudinary SDK v2** (`package.json`)
- **What this is:** `multer-storage-cloudinary@4.x` was written for `cloudinary@1.x`. The repo uses `cloudinary@1.41.3`, but the package is pinned to `^1.41.3` which could drift to v2 on a fresh install.
- **Problem:** More immediately: `multer-storage-cloudinary@4.x` does not exist as a released version; the latest stable is `4.0.0-beta.4`. This means `npm install` can fail or pull an unintended version on a clean deploy. Confirm the installed version resolves correctly.
- **Fix:** Pin the exact working version: `"multer-storage-cloudinary": "4.0.0-beta.4"`. Run `npm ci` after to verify.
- **If we skip it:** A fresh `npm install` on a new server or in CI may fail or use a broken version, breaking all image uploads.

---

## Nice to Have

**15. `bcryptjs` can be replaced by `bcrypt` (native) for 2× speed** (`package.json`)
- **What this is:** `bcryptjs` is a pure-JavaScript bcrypt implementation. `bcrypt` uses a native C++ binding.
- **Problem:** At cost factor 12 (what this code uses), `bcryptjs` takes ~300–400 ms per hash/compare on a small server; `bcrypt` takes ~150–200 ms. Under concurrent login load, this blocks the event loop for longer.
- **Fix:** `npm uninstall bcryptjs && npm install bcrypt`. The API is identical, no code changes needed.
- **If we skip it:** Login is slower than it needs to be on a resource-constrained server.

---

**16. The JSON parse-error middleware is registered after `express.json()`** (`server.js`, ~line 50)
- **What this is:** Express 5's error-handling middleware must be placed after the route handlers that can throw, not immediately after `express.json()`. Placing it right after `app.use(express.json())` and before any routes means it fires correctly for body-parse errors, but in Express 5 the error propagation path changed slightly.
- **Problem:** In Express 5, `express.json()` throws synchronously on a bad body, so the four-argument error middleware placed directly after it will catch it correctly. This is actually fine in Express 5. No real bug — but it looks like it was written for Express 4 behavior and happened to work. Worth a comment for clarity.
- **Fix:** Add a comment: `// Express 5: body-parse errors propagate synchronously, this middleware catches them.`
- **If we skip it:** No runtime impact. Future maintainers may move it.

---

**17. `isProduction: false` is hardcoded in Midtrans clients** (`server.js`)
- **What this is:** Both the `Snap` and `CoreApi` Midtrans clients have `isProduction: false` hardcoded.
- **Problem:** When going live, a developer must remember to change two places in code. If only one is updated, `Snap` creates sandbox tokens but `CoreApi` queries production status (or vice versa), causing mismatched responses.
- **Fix:** `isProduction: process.env.NODE_ENV === 'production'` in both constructors. One env var change per deploy.
- **If we skip it:** Going live requires a code change instead of a config change, and it's easy to miss one of the two spots.

---

**Verdict:** The API is well-structured for its size, but has two correctness bugs that affect real users now (webhook doesn't restore stock on payment expiry; cart stock check is not atomic), one serious security issue (live credentials in `.env` on disk), and two information-leak holes in public endpoints. Fix findings 1–5 before going to production.

**Lean:** ~−60 lines (deduplicate dashboard handler), −1 dependency (`graphify`).

**Not checked:** No test suite exists to run. The front-end app (`revo-otoshop.vercel.app`) was not audited. Supabase connection pooler limits and row-level security policies were not inspected. Midtrans production vs. sandbox environment was not verified end-to-end. No load testing or slow-query analysis was run against the live database.
