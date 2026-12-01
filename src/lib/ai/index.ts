import type { NormalizedFinding } from "@/lib/types/security";

export type AiMode =
  | "rule-based"
  | "gemini"
  | "openai"
  | "anthropic"
  | "ollama"
  | "openai-compatible";

export interface AiAdapterConfig {
  mode: AiMode;
  apiKey?: string;
  model?: string;
  baseUrl?: string;
}

export interface RemediationGuidance {
  findingId: string;
  modeUsed: AiMode;
  explanation: string;
  recommendedFix: string;
  confidence: "deterministic" | "ai-assisted";
}

export interface AiRemediationAdapter {
  readonly mode: AiMode;
  explainFinding(finding: NormalizedFinding): Promise<RemediationGuidance>;
}

const SUPPORTED_MODES = new Set<AiMode>([
  "rule-based",
  "gemini",
  "openai",
  "anthropic",
  "ollama",
  "openai-compatible",
]);

/**
 * Resolves AI adapter configuration with `AI_MODE=rule-based` as the safe default
 * so the entire Koshik platform operates cleanly without any AI API key until Phase 7.
 */
export function resolveAiConfig(
  env: Record<string, string | undefined> = process.env
): AiAdapterConfig {
  const requested = (env.AI_MODE ?? "rule-based").trim().toLowerCase() as AiMode;
  const mode: AiMode = SUPPORTED_MODES.has(requested) ? requested : "rule-based";
  const apiKey = env.AI_API_KEY?.trim() || undefined;

  // Automatically fall back to deterministic rule-based mode when cloud API keys are absent.
  if (mode !== "rule-based" && mode !== "ollama" && !apiKey) {
    return { mode: "rule-based" };
  }

  return {
    mode,
    ...(apiKey ? { apiKey } : {}),
    ...(env.AI_MODEL?.trim() ? { model: env.AI_MODEL.trim() } : {}),
    ...(env.AI_BASE_URL?.trim() ? { baseUrl: env.AI_BASE_URL.trim() } : {}),
  };
}

/**
 * Deterministic rule-based adapter that requires zero external API keys.
 */
export class RuleBasedRemediationAdapter implements AiRemediationAdapter {
  public readonly mode: AiMode = "rule-based";

  async explainFinding(
    finding: NormalizedFinding
  ): Promise<RemediationGuidance> {
    return {
      findingId: finding.id,
      modeUsed: "rule-based",
      explanation: `[${finding.severity.toUpperCase()}] ${finding.title} at ${finding.location.file}:${finding.location.startLine} (${finding.ruleId}).`,
      recommendedFix:
        finding.remediationSummary ??
        "Apply least-privilege validation, verify upstream security guards, and re-run static verification before opening an approval-gated PR.",
      confidence: "deterministic",
    };
  }
}

/**
 * Factory returning the configured provider-agnostic remediation adapter.
 * External LLM providers are wired in Phase 7; Phase 1–6 always support `rule-based`.
 */
export function createAiAdapter(
  env: Record<string, string | undefined> = process.env
): AiRemediationAdapter {
  const config = resolveAiConfig(env);

  if (config.mode === "rule-based") {
    return new RuleBasedRemediationAdapter();
  }

  // Phase 7 will dispatch provider-specific clients (`gemini`, `openai`, `anthropic`, `ollama`).
  // Until Phase 7 is implemented, preserve deterministic operation without failing builds.
  return new RuleBasedRemediationAdapter();
}
