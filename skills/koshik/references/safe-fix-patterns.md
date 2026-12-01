# Koshik Safe Remediation Patterns

Apply minimal, idiomatic fixes that resolve the root cause without breaking callers, types, or user workflows. Obtain explicit user approval before modifying files.

---

## 1. Shell-Free Subprocess Execution (Fixing `CWE-78`)

**Vulnerable:**
```ts
import { exec } from "node:child_process";
exec(`git diff ${branchName}`, cb); // Unsafe shell interpolation
```

**Safe (`execFile` + argument array + timeout):**
```ts
import { execFile } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const VALID_BRANCH = /^[a-zA-Z0-9._\/-]+$/;

if (!VALID_BRANCH.test(branchName)) {
  throw new Error("Invalid branch name");
}

const { stdout } = await execFileAsync("git", ["diff", branchName], {
  shell: false,
  windowsHide: true,
  timeout: 15_000,
});
```

---

## 2. User-Scoped API Authorization (Fixing `A01:2025` / IDOR)

**Vulnerable:**
```ts
const body = await req.json();
const item = await db.findScan(body.scanId, body.userId); // Trusts client userId
```

**Safe (Server-derived operator ID + ownership check):**
```ts
const { store, userId } = await getRequestOperatorContext();
const item = await store.getScanRunById(scanId, userId);
if (!item) {
  return NextResponse.json({ error: "Not found" }, { status: 404 });
}
```

---

## 3. Postgres / Supabase Strict RLS Migration Pattern

```sql
ALTER TABLE public.scan_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.scan_findings FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "findings_owner_all" ON public.scan_findings;
CREATE POLICY "findings_owner_all"
  ON public.scan_findings
  FOR ALL
  TO authenticated
  USING (
    EXISTS (
      SELECT 1 FROM public.scan_runs r
      WHERE r.id = scan_findings.scan_run_id
        AND r.user_id = (SELECT auth.uid())
    )
  )
  WITH CHECK (
    EXISTS (
      SELECT 1 FROM public.scan_runs r
      WHERE r.id = scan_findings.scan_run_id
        AND r.user_id = (SELECT auth.uid())
    )
  );
```

---

## 4. Next.js Defensive HTTP Security Headers (`next.config.ts`)

```ts
const securityHeaders = [
  { key: "Strict-Transport-Security", value: "max-age=31536000; includeSubDomains" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
  { key: "Cross-Origin-Opener-Policy", value: "same-origin" },
  {
    key: "Content-Security-Policy",
    value: "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';",
  },
];

const nextConfig = {
  poweredByHeader: false,
  async headers() {
    return [{ source: "/(.*)", headers: securityHeaders }];
  },
};
```

---

## 5. Safe Explicit CORS Allowlist (Fixing `CWE-942`)

```ts
const ALLOWED_ORIGINS = new Set(["https://app.example.com"]);

export function applySafeCorsHeaders(origin: string | null, headers: Headers) {
  headers.append("Vary", "Origin");
  if (origin && ALLOWED_ORIGINS.has(origin)) {
    headers.set("Access-Control-Allow-Origin", origin);
    headers.set("Access-Control-Allow-Credentials", "true");
  }
}
```

---

## 6. Replacing `eval` / `new Function` & Raw HTML Injection

- Replace `eval(expr)` / `new Function(...)` with `JSON.parse()` for structured payloads or an explicit operator dispatch table (`Record<string, (a: number, b: number) => number>`).
- Replace `dangerouslySetInnerHTML` with typed JSX elements; if rich HTML from untrusted users must render, sanitize strictly via vetted sanitizer (`DOMPurify.sanitize(...)`) with restrictive allowed tags/attributes.

---

## 7. Secret Rotation & Safe Env Exposure Hygiene

1. Remove any literal `AKIA...`, `sk_live_...`, `ghp_...`, or PEM key from source, replace with `process.env.SECRET_NAME`, and fail closed (`throw new Error(...)`) if required in production.
2. Rotate the leaked credential immediately in the provider console — deleting from HEAD alone does not clean git history.
3. Never expose service-role or secret env vars via `NEXT_PUBLIC_` / `VITE_` / `REACT_APP_` prefixes.
