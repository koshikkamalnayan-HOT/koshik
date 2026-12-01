# Koshik Differential Review Playbook (PR & Commit Audits)

When reviewing a pull request, commit, or working-tree diff, focus on **what changed, what protections were weakened, and what callers are impacted**.

---

## 1. Diff Triage & Blast Radius

1. Run `npx koshik diff --staged` (or `npx koshik diff`) for immediate deterministic signal on changed files.
2. Categorize modified files by risk tier:
   - **Tier 1 (Critical):** Auth middleware, session cookies, RLS SQL migrations, payment/webhook handlers, `execFile`/subprocess wrappers, SSRF guards, `.mcp.json` / AI rules.
   - **Tier 2 (High):** API routes, DB query helpers, CORS/header configs, dependency manifests (`package.json`, lockfiles).
   - **Tier 3 (Standard):** UI components, pure formatters, tests.
3. For every modified helper function, check **all callers** across the repository to ensure changed assumptions (e.g., nullable return values, relaxed validation, removed `userId` parameter) do not silently break caller security.

---

## 2. Regression & Guard-Removal Checks

Explicitly look for **removed or weakened controls** in diff hunks (`-` lines):
- Removed `auth` / `getSession()` / `userId` checks or `AND user_id = ...` query predicates.
- Removed `ENABLE ROW LEVEL SECURITY` / `FORCE ROW LEVEL SECURITY` or widened `CREATE POLICY` conditions (`USING (true)`).
- Weakened CSP/HSTS/CORS headers, newly introduced `rejectUnauthorized: false`, or `ignoreBuildErrors: true`.
- Removed `assertPatchApproved` / `timingSafeEqual` / schema validation checks.
- Newly added `.env*` files or unpinned `*` / `latest` / `http://` dependencies.

---

## 3. Git Blame & Test Coverage Gate

- Inspect `git log -n 5 -p <file>` when a security-critical function changes to verify the diff does not re-introduce a previously fixed vulnerability.
- Confirm every security-relevant code change is accompanied by a negative test (verifying unauthorized callers, malformed inputs, or cross-tenant IDs are rejected).
