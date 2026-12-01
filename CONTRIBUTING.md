# Contributing to Koshik

Thank you for helping improve **Koshik** ([`koshikkamalnayan-HOT/koshik`](https://github.com/koshikkamalnayan-HOT/koshik)), created and maintained by **Kamal Nayan**!

## Defensive-Only Contribution Policy

Koshik is a 100% legal, permission-verified **defensive** security platform. Pull requests that introduce any of the following will be rejected:
- Exploit generators, active DAST payloads, fuzzers, brute-forcers, or authentication/CAPTCHA bypass tools.
- Shell string interpolation (`child_process.exec` / `shell: true`) or unsanitized outbound network requests bypassing `src/lib/verify/ssrf-guard.ts`.
- Logging or persisting unredacted credentials/secrets in findings, reports, or telemetry.

## Local Development Setup

```bash
git clone https://github.com/koshikkamalnayan-HOT/koshik.git
cd koshik
npm install
npm test
npm run typecheck
npm run lint
npm run build
```

All checks (`test` — currently `53/53`, `typecheck`, `lint`, `build`) plus `npm run koshik:tools` and `npm run koshik:scan -- . --format table` (`100/100 Grade A`, `0` findings) must pass cleanly before opening a PR.

## Keeping the Skill Bundle in Sync

The canonical distributable skill lives in `skills/koshik/`, mirrored byte-for-byte into `.agents/skills/koshik/` for local IDE usage. When editing `SKILL.md` or `skills/koshik/references/*.md`, update both directories identically.
