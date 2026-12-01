# Koshik Business Logic & Variant Analysis Playbook

Static pattern scanners catch syntactic sinks; **business logic, authorization, state integrity, and concurrency bugs** require tracing data flow across routes, helpers, and database boundaries. Use this playbook during **Mode B (Deep Audit)** and **Mode A (Live Review)** on sensitive endpoints.

---

## 1. IDOR / Broken Object Level Authorization (BOLA)

**Where it hides:** `GET / PATCH / DELETE /api/<resource>/[id]`, Server Actions accepting `id` or `orgId`, presigned file download/export routes.

**Audit Protocol:**
1. Enumerate every route/action accepting an object identifier (`params.id`, `searchParams`, `req.json()`).
2. Trace the identifier from entry point to the database query or file lookup.
3. Verify the query scopes by **server-derived** identity (`const { userId } = await getSession()`):
   - **Pass:** `WHERE id = $1 AND user_id = $2` (or parent join `scan_runs.user_id = $2`, or Postgres `FORCE ROW LEVEL SECURITY` with `auth.uid()`).
   - **Fail:** Fetching by `id` alone (`db.findById(id)`) or trusting `body.userId` / `x-user-id` headers from the client.

---

## 2. Auth & Privilege Escalation Boundaries (BFLA)

**Where it hides:** Admin routes, billing/plan upgrades, team invite/role mutations, multi-step onboarding endpoints.

**Audit Protocol:**
1. Never treat client-side route guards or hidden UI buttons as authorization.
2. Verify every privileged server handler checks an **authoritative server-side role** (`session.role === "admin"`, `app_metadata`, or server role table — never `user_metadata`).
3. Check for **mass assignment**: ensure `UPDATE` payloads pick explicit allowlisted fields rather than spreading `await req.json()` directly into ORM `.update(body)` (which can overwrite `role`, `isAdmin`, `planTier`, or `user_id`).

---

## 3. Payment, Pricing & Webhook Integrity

**Where it hides:** Checkout creation, coupon/discount redemption, subscription webhooks, credit top-ups.

**Audit Protocol:**
1. **Authoritative Pricing:** Confirm unit prices, tax, currency, and discounts are looked up from server-side catalog/DB rows — never accept `amount`, `priceCents`, or `discountPercent` from client payloads. Reject negative or zero quantities (`qty <= 0` / non-integer).
2. **Webhook Verification:** Confirm the handler reads the **raw request body** (`await req.text()` / `arrayBuffer`) and verifies the HMAC/Ed25519 signature using `crypto.timingSafeEqual` (matching buffer lengths first) before `JSON.parse`.
3. **Replay / Idempotency:** Verify processed `event.id` / `nonce` values are recorded atomically (unique constraint) so replayed webhooks cannot double-credit accounts.

---

## 4. Race Conditions (TOCTOU — Time-of-Check to Time-of-Use)

**Where it hides:** Wallet/credit withdrawals, single-use promo codes, seat limits, rate limiters, token redemption.

**Audit Protocol:**
1. Flag any `SELECT balance` -> `if (balance >= cost)` -> `UPDATE balance = balance - cost` sequence executed outside an atomic conditional update or `SERIALIZABLE` / row-locked transaction (`SELECT ... FOR UPDATE`).
2. **Safe Pattern:** Collapse check and mutation into a single atomic conditional statement:
   ```sql
   UPDATE wallets
   SET credits = credits - $1
   WHERE user_id = $2 AND credits >= $1
   RETURNING credits;
   ```
   If zero rows return, reject with `409 Conflict` / insufficient balance.

---

## 5. Variant Analysis Protocol (Find 1 -> Sweep All Siblings)

Never stop after finding a single confirmed bug — developers frequently copy-paste the same pattern across sibling endpoints.

1. **Extract the Root Signature:** Once a finding is confirmed (e.g. an unscoped `getScanById(id)` or missing HMAC check or `exec(\`...\`)`), write down the exact structural pattern.
2. **Sweep the Entire Codebase:** Search all route handlers, server actions, SQL migrations, and workers (`grep` / `rg` / Semgrep) for every sibling occurrence.
3. **Verify Each Candidate Independently:** Apply [false-positive-gates.md](./false-positive-gates.md) to every sibling hit so guarded routes are refuted and unguarded ones are fixed together in one cohesive patch set.
