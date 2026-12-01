# Koshik False-Positive Verification Gates

Scanners and regex heuristics over-report. Before emitting a **Confirmed** finding, prove the bug against **every** gate below. Candidates that fail a gate are either **Disputed** (if ambiguity remains) or **Refuted (Non-Finding)** and excluded from active vulnerability counts.

---

## Gate 1 — Reachability & Source-to-Sink Proof

1. **Trace the actual execution path**: Confirm an untrusted actor (network client, webhook payload, query parameter, uploaded file, malicious repo content) can actually reach the sink.
2. **Dead / Unreachable / Build-Time Code**: Constant hardcoded build scripts or dead helpers unreachable from request handlers are not runtime RCE unless attacker-controlled arguments flow into them.
3. **Rule of Thumb**: Never claim "SQL injection" or "XSS" solely from seeing a sink name (`eval`, `dangerouslySetInnerHTML`, `$queryRaw`); verify what input variable enters it and trace its origin upstream.

## Gate 2 — Upstream Guards & Sanitization Check

Check the full call chain for existing defenses before reporting:
- Framework type validation / Zod / strict allowlist enums before the sink (e.g., `assertVerifiableDomain`, `ALLOWED_STATUSES.has(...)`).
- Parameterized database bindings (`$1`, `?`, Supabase query builder `.eq("user_id", userId)`).
- Already-enforced Postgres `FORCE ROW LEVEL SECURITY` + `auth.uid()` policy on every migration covering that table.
- Safe `execFile("git", [...args], { shell: false })` arrays — never flag `execFile` just for invoking a CLI when arguments are validated constants/paths.

## Gate 3 — Context & Environment Separation

Classify carefully to prevent alert fatigue:
- **Test Fixtures & Intentional Detectors**: Pattern definitions or test strings inside `tests/`, `__tests__/`, `*.test.ts`, or scanner rule definitions (`regex` literals) are **not** leaked production credentials unless real live tokens were accidentally committed.
- **Template Files**: `.env.example`, `.env.sample`, and `.env.template` containing placeholder variable names (`YOUR_KEY_HERE`) are valid templates, not secret exposures.
- **Ignored Generated/Vendor Artifacts**: Do not report vulnerabilities inside untracked `.next/`, `dist/`, `build/`, or `.koshik-data/`.

## Gate 4 — Threat Model & Privilege Reality Check

- Distinguish **public/anonymous capability** vs **authenticated owner acting strictly on their own data**.
- In single-operator local mode, verify whether an authorization check already exists for multi-tenant mode (`Supabase` RLS / `resolveOperatorUserId`) before assuming broken access control.
- Verify secret prefixes exposed via `NEXT_PUBLIC_` are genuinely privileged secrets vs deliberately public keys (e.g., `NEXT_PUBLIC_SUPABASE_ANON_KEY` or `NEXT_PUBLIC_SUPABASE_URL` are intentionally public when backed by strict RLS, whereas `SERVICE_ROLE` / `SECRET_KEY` / `DATABASE_URL` in `NEXT_PUBLIC_` is **Critical**).

## Verdict Rubric

| Verdict | Criteria | Output Action |
| --- | --- | --- |
| **Confirmed** | Untrusted/improper input reaches sink with missing/bypassable guard; concrete security impact demonstrated. | Report with `file:line`, OWASP 2025 ID, proof trace, and minimal fix. |
| **Disputed** | Guard exists in another layer (e.g., proxy/WAF/DB trigger) that cannot be statically verified inside the repo. | State exact missing verification condition without inflating Critical counts. |
| **Refuted** | Safe upstream validation, safe parameterized/array API, test-only regex, or unreachable dead code proved in source. | Drop from active backlog; mention briefly under Refuted / Non-Findings. |
