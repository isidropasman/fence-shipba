import { AnthropicProvider, Workflow, type Budget } from "@immune/ai";

/**
 * One process-wide workflow for vulnerability mitigation proposals: the cache dedups identical prompts and the budget
 * is cumulative for the process. Without ANTHROPIC_API_KEY the Anthropic client is inert and every call degrades to the
 * local deterministic adapter, which never yields a proposal.
 */
let workflow: Workflow | null = null;
export function mitigationWorkflow(): Workflow {
  if (!workflow) {
    const num = (v: string | undefined, d: number) => (v !== undefined && Number.isFinite(Number(v)) ? Number(v) : d);
    const budget: Budget = {
      tokens: num(process.env.IMMUNE_AI_BUDGET_TOKENS, 1_000_000),
      usd: num(process.env.IMMUNE_AI_BUDGET_USD, 20),
      inputUsdPerMillion: num(process.env.IMMUNE_AI_INPUT_USD_PER_MTOK, 3),
      outputUsdPerMillion: num(process.env.IMMUNE_AI_OUTPUT_USD_PER_MTOK, 15),
    };
    workflow = new Workflow("global", new AnthropicProvider(process.env.IMMUNE_AI_MODEL || undefined), budget);
  }
  return workflow;
}
