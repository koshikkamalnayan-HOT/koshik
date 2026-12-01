# Koshik Variant Analysis Playbook

One confirmed vulnerability almost never exists in isolation. Whenever Mode A or Mode B confirms a real security bug, execute this **4-step repo-wide sweep** so every sibling instance is uncovered and fixed together.

---

## Step 1 — Abstract the Root Bug Pattern

Distill the confirmed bug into a structural signature independent of variable names:
- *Example (IDOR):* `store.get<Resource>ById(id)` called without `userId` or ownership check.
- *Example (Command Injection):* `exec(` / `execSync(` with template interpolation instead of `execFile`.
- *Example (RLS Gap):* `CREATE TABLE` in `supabase/*.sql` lacking a matching `ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY`.
- *Example (MCP Risk):* Unpinned `npx -y <pkg>` or literal secret in `.mcp.json` / `.vscode/mcp.json`.

---

## Step 2 — Sweep Every Sibling Location

Search across the entire repository (`rg -n` / `grep` / Opengrep / Semgrep rules):
- All files in `src/app/api/**`, `src/lib/**`, `src/cli/**`, `src/mcp/**`.
- All SQL migrations (`*.sql`), `next.config.*`, and AI/MCP configs.
- Do not stop at the same directory — check background workers, CLI commands, and MCP tools that call shared helpers.

---

## Step 3 — Verify Every Candidate Independently

Apply [false-positive-gates.md](./false-positive-gates.md) to each matched sibling:
- **Guarded:** Upstream middleware/type/RLS blocks exploitation -> mark **Refuted / Protected**.
- **Unguarded:** Missing or bypassable check -> mark **Confirmed Variant** with exact `file:line`.

---

## Step 4 — Remediate Systemically

Prefer **fixing the shared helper or introducing a safe wrapper** (e.g., requiring `userId` as a mandatory parameter on `getRecordById(id, userId)` or routing all outbound HTTP calls through `safeFetchPublicHttps`) rather than patching only one call site.
