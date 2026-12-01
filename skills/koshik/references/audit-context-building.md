# Koshik Audit Context Building Playbook

Never hunt for vulnerabilities blind. Before auditing code or reviewing a PR, build a concise **architecture and trust-boundary map** so every finding is grounded in real data flow and system invariants.

---

## Step 1 — Inventory Entrypoints & Trust Zones

List every external or cross-boundary entrypoint in the codebase:
- **HTTP / API Routes & Server Actions:** `src/app/api/**`, Next.js Server Actions (`"use server"`), Express/Fastify handlers, webhook receivers.
- **Background Jobs & CLI Entrypoints:** Cron workers, queue consumers, `src/cli/**`, `src/mcp/**`.
- **Database & Storage Boundaries:** SQL migrations, Postgres/Supabase RLS policies, Firestore rules, S3/GCS presigned URL generators.
- **AI / MCP Surfaces:** `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, custom agent tools, system/skill prompt loaders.

Classify each entrypoint by **caller privilege**: `Anonymous`, `Authenticated User`, `Tenant Admin`, `Webhook Provider`, or `Local Operator`.

---

## Step 2 — Map System Invariants

Write down the 3–5 non-negotiable security invariants the application claims to uphold:
1. **Identity Invariant:** Where does `userId` / `orgId` come from? (Must be verified session/token, never request body).
2. **Isolation Invariant:** How are tenant records separated? (Query `WHERE user_id = $1` + Postgres `FORCE ROW LEVEL SECURITY`).
3. **Outbound Boundary Invariant:** Can user input trigger outbound `fetch` / `tls.connect` / `execFile`? (Must enforce SSRF IP pinning or strict argument allowlists).
4. **Approval / State Invariant:** Which operations require atomic transactions, HMAC verification, or human confirmation (`assertPatchApproved`)?

---

## Step 3 — Trace Source-to-Sink Paths

For each high-risk flow (auth, payments, file I/O, shell execution, SQL, AI tool calls):
- Identify **Source** (untrusted request param, header, file content, repo text).
- Identify **Sanitizer / Validator / Auth Gate** (if any).
- Identify **Sink** (DB mutation, filesystem write, subprocess, HTML render, outbound HTTP).

Violations of documented invariants immediately become high-signal audit targets for [business-logic-audit.md](./business-logic-audit.md) and [variant-analysis.md](./variant-analysis.md).
