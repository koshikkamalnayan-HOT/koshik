<!-- BEGIN:nextjs-agent-rules -->

## This is NOT the Next.js you know

This version has breaking changes — APIs, conventions, and file structure may all differ from your training data. Read the relevant guide in `node_modules/next/dist/docs/` (resolved from this file's directory; in monorepos the `next` package may not be visible from the repo root) before writing any code. Heed deprecation notices.

This block is written and re-added by `next dev` — verify at `node_modules/next/dist/server/lib/generate-agent-files.js`. Removing it from a diff only re-creates the uncommitted change; committing it with your work keeps the tree clean.

<!-- END:nextjs-agent-rules -->

<!-- BEGIN:koshik-security -->
## Koshik Defensive Security Guard

This repository includes **Koshik** (`skills/koshik/`, `src/cli/`, `src/mcp/`):
- **Live Guard:** `npm run koshik:guard -- --file <path> --fail-on high`
- **Full Audit:** `npm run koshik:scan -- . --format table`
- **Safe Patch Preview:** `npm run koshik:fix -- . --dry-run`
- **MCP Server (stdio):** `npm run koshik:mcp`
<!-- END:koshik-security -->
