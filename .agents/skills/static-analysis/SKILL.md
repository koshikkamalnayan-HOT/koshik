---
name: static-analysis
description: >-
  Umbrella static analysis toolkit coordinating Semgrep pattern scanning,
  CodeQL interprocedural taint/dataflow analysis, and SARIF 2.1.0 parsing and
  deduplication. Use when planning SAST coverage across a repository or deciding
  between Semgrep, CodeQL, and SARIF normalization workflows.
---

# Static Analysis Toolkit

Coordinates deterministic, read-only static application security testing (SAST) and SARIF 2.1.0 normalization across three specialized skills installed in `.agents/skills/`:

| Skill | Purpose | When to Activate |
| --- | --- | --- |
| [`semgrep`](../semgrep/SKILL.md) | Fast single-file/pattern scanning (`--metrics=off`) | First-pass SAST across JS/TS, Python, Go, Java, IaC |
| [`codeql`](../codeql/SKILL.md) | Deep interprocedural taint tracking & dataflow | Complex multi-file source-to-sink taint verification |
| [`sarif-parsing`](../sarif-parsing/SKILL.md) | SARIF 2.1.0 severity resolution & deduplication | Aggregating and normalizing scanner output files |

## Koshik Defensive Guardrails

- **Read-only scanning**: Never run `--autofix` directly inside scanner invocations; route proposed fixes through Koshik's approval-gated patch pipeline.
- **No telemetry**: Always pass `--metrics=off` to Semgrep and disable external upload flags.
- **Verify zero findings**: A zero exit code from Semgrep or CodeQL is not proof of cleanliness; verify rule execution, database extraction quality, and language coverage before reporting.
- **Rule-inherited severity**: When parsing SARIF 2.1.0, resolve severity in standard SARIF order (`kind != "fail"` -> `result.level` -> `rule.defaultConfiguration.level` -> `"warning"`).
