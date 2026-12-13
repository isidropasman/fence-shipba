import { AnthropicProvider, Workflow, type Budget } from "@immune/ai";

/**
 * One workflow per tenant: the budget is cumulative within the tenant only, so one tenant cannot drain another's AI
 * allowance, and the memo cache cannot leak one tenant's endpoints into another's prompt. Bounded FIFO eviction keeps
 * the map flat; a tenant whose workflow was evicted simply starts a fresh cache and budget window.
 */
const workflows = new Map<string, Workflow>();
const WORKFLOW_CACHE_MAX = 64;

const num = (v: string | undefined, d: number) => (v !== undefined && v !== "" && Number.isFinite(Number(v)) ? Number(v) : d);

function budget(): Budget {
  return {
    tokens: num(process.env.IMMUNE_AI_BUDGET_TOKENS, 1_000_000),
    usd: num(process.env.IMMUNE_AI_BUDGET_USD, 20),
    // Pricing class of the default model (claude-sonnet-4-5); keep both in sync when overriding IMMUNE_AI_MODEL.
    inputUsdPerMillion: num(process.env.IMMUNE_AI_INPUT_USD_PER_MTOK, 3),
    outputUsdPerMillion: num(process.env.IMMUNE_AI_OUTPUT_USD_PER_MTOK, 15),
  };
}

export function mitigationWorkflow(tenantId: string): Workflow {
  const existing = workflows.get(tenantId);
  if (existing) {
    // Refresh the insertion order so the eviction drops the least recently used tenant, not the oldest steady one.
    workflows.delete(tenantId);
    workflows.set(tenantId, existing);
    return existing;
  }
  const workflow = new Workflow(`tenant:${tenantId}`, new AnthropicProvider(
    process.env.IMMUNE_AI_MODEL || "claude-sonnet-4-5",
    process.env.ANTHROPIC_API_KEY,
    undefined,
    process.env.ANTHROPIC_AUTH_TOKEN,
    (message) => console.error(`[immune-ai] ${message}`),
  ), budget());
  if (workflows.size >= WORKFLOW_CACHE_MAX) workflows.delete(workflows.keys().next().value!);
  workflows.set(tenantId, workflow);
  return workflow;
}
