# Defensive Static & RLS Verification (Supabase / Firebase / Postgres)

Adapted from `cdmx-in/security-review` (`baas-supabase-firebase.md` and `stack-checks.md`) strictly for **defensive static review and authorized read-only verification**. Do NOT run unauthorized queries against third-party backends.

## 1. Supabase / PostgreSQL Static Migration Checks

Inspect SQL migrations (`supabase/migrations/*.sql`, `prisma/`, `drizzle/`, `db/`), client code, and server configuration for:

1. **Missing RLS or Missing `FORCE`**:
   - Every multi-tenant or user-owned table exposed via PostgREST (`public` schema) must declare both `ALTER TABLE ... ENABLE ROW LEVEL SECURITY;` and `ALTER TABLE ... FORCE ROW LEVEL SECURITY;` (otherwise table owners and `SECURITY DEFINER` owner contexts bypass policies).
   - Flag tables with RLS enabled but zero policies if an agent might later patch with `USING (true)`.
2. **Overly Permissive `pg_policies` Rules**:
   - Flag `USING (true)` or `WITH CHECK (true)` for `{public}`, `{anon}`, or `{authenticated}` roles on sensitive tables.
   - Flag `auth.role() = 'authenticated'` or `auth.uid() IS NOT NULL` when open signup is enabled and tenant/owner equality (`auth.uid() = user_id`) is missing.
   - Flag missing `WITH CHECK` clauses on `INSERT` / `UPDATE` policies.
3. **Mutable `user_metadata` in Policies**:
   - Flag policies referencing `user_metadata` or `raw_user_meta_data` (e.g., `auth.jwt() -> 'user_metadata' ->> 'role' = 'admin'`), because users can edit their own `user_metadata`. Authorization roles must live in server-controlled `app_metadata` or dedicated role tables.
4. **Unsafe `SECURITY DEFINER` Functions & Views**:
   - Flag `SECURITY DEFINER` functions missing `SET search_path = ''` (or `pg_catalog, pg_temp`) or missing `REVOKE EXECUTE ... FROM anon, public`.
   - Flag Postgres 15+ views over RLS-protected tables missing `WITH (security_invoker = on)`.
5. **`service_role` / `sb_secret_` Client Exposure**:
   - Scan source and build artifacts (`.next/`, `dist/`, `out/`) for `service_role`, `sb_secret_`, or `SUPABASE_SERVICE*` inside client-bundled code or `NEXT_PUBLIC_*` / `VITE_*` env vars. A `service_role` key carries `BYPASSRLS` and voids all RLS policies.
6. **Postgres Connection & Auth Hygiene**:
   - Flag `POSTGRES_HOST_AUTH_METHOD=trust`, `sslmode=disable|allow|prefer`, `rejectUnauthorized: false`, or applications connecting as a superuser / `rolbypassrls` role.

## 2. Firebase Rules Static Checks (`firestore.rules` & `storage.rules`)

- Flag `allow read, write: if true;` or timestamp backdoors (`if request.time < timestamp.date(...)`) left in production rules.
- Flag broad `if request.auth != null` rules on user-owned collections or Storage buckets that fail to enforce ownership (`resource.data.ownerId == request.auth.uid`) and field-level validation (`request.resource.data.keys().hasOnly(...)`).
- Note: When editing `firestore.rules` in Antigravity, delegate rules authoring to the specialist `firestore-rules-author` subagent if available.

## 3. Authorized Read-Only Postgres Diagnostic Queries (User-Executed)

When the user connects or inspects their own local/staging database, provide read-only catalog inspection queries (never mutating):

```sql
-- Tables in non-system schemas lacking RLS or FORCE RLS
SELECT n.nspname AS schema, c.relname AS table_name,
       c.relrowsecurity AS rls_enabled, c.relforcerowsecurity AS rls_forced
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('r', 'p')
  AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
  AND (NOT c.relrowsecurity OR NOT c.relforcerowsecurity)
ORDER BY 1, 2;

-- Overly permissive or user_metadata-referencing policies
SELECT schemaname, tablename, policyname, roles, cmd, qual, with_check
FROM pg_policies
WHERE schemaname NOT IN ('pg_catalog', 'information_schema')
  AND (
    qual IN ('true', '(true)')
    OR with_check IN ('true', '(true)')
    OR qual ILIKE '%user_metadata%'
    OR with_check ILIKE '%user_metadata%'
  )
ORDER BY 1, 2;
```
