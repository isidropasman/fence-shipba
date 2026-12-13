import Anthropic from "@anthropic-ai/sdk";
import type { Result } from "@immune/shared-types";
import { z } from "zod";

export const recommendation = z
  .object({
    summary: z.string().min(1).max(2000),
    evidence: z.array(z.string().min(1).max(500)).min(1).max(16),
    confidence: z.number().min(0).max(1),
    limitations: z.array(z.string().min(1).max(500)).min(1).max(16),
    requiredVerification: z.array(z.string().min(1).max(500)).min(1).max(16),
    candidate: z.number().int().nonnegative().nullable(),
  })
  .strict();
export interface CompletionRequest {
  system: string;
  prompt: string;
  maxTokens: number;
  /** Structured-answer tool; defaults to the base recommendation shape. The name must match the schema asked for. */
  tool?: {
    name: string;
    description: string;
    input_schema: { type: "object"; properties?: Record<string, unknown>; required?: string[]; additionalProperties?: boolean };
  };
  /** Ask the model to skip extended thinking; structured answers don't need it and it eats the token budget. */
  disableThinking?: boolean;
}
export interface Completion {
  output: unknown;
  inputTokens: number;
  outputTokens: number;
}
export interface LlmProvider {
  readonly name: string;
  complete(req: CompletionRequest): Promise<Result<Completion, string>>;
}
const list = { type: "array", items: { type: "string" } };
/** The default structured answer: a recommendation that may select one supplied candidate. */
export const RECOMMEND_TOOL = {
  name: "recommend",
  description: "Return an advisory recommendation for independent review.",
  input_schema: {
    type: "object",
    additionalProperties: false,
    properties: {
      summary: { type: "string" },
      evidence: list,
      confidence: { type: "number" },
      limitations: list,
      requiredVerification: list,
      candidate: { type: ["integer", "null"] },
    },
    required: Object.keys(recommendation.shape),
  },
} as const;
export class AnthropicProvider implements LlmProvider {
  readonly name: string;
  private client?: Anthropic;
  private onError?: (message: string) => void;
  constructor(
    private model = "claude-opus-5-5",
    apiKey = process.env.ANTHROPIC_API_KEY,
    transport?: typeof fetch,
    authToken = process.env.ANTHROPIC_AUTH_TOKEN,
    onError?: (message: string) => void,
  ) {
    this.name = `anthropic/${model}`;
    this.onError = onError;
    // A bearer-token proxy (ANTHROPIC_AUTH_TOKEN) is as valid as a first-party x-api-key.
    if (apiKey || authToken)
      this.client = new Anthropic({ apiKey, authToken, fetch: transport, maxRetries: 0, timeout: 30000 });
  }
  async complete(req: CompletionRequest): Promise<Result<Completion, string>> {
    if (!this.client) return { ok: false, error: "ANTHROPIC_API_KEY unavailable" };
    const tool = req.tool ?? RECOMMEND_TOOL;
    try {
      const message = await this.client.messages.create({
        model: this.model,
        max_tokens: req.maxTokens,
        system: req.system,
        messages: [{ role: "user", content: req.prompt }],
        ...(req.disableThinking ? { thinking: { type: "disabled" } } : {}),
        tool_choice: { type: "tool", name: tool.name, disable_parallel_tool_use: true },
        tools: [tool as unknown as { name: string; description: string; input_schema: { type: "object" } }],
      });
      const block = message.content.find((b) => b.type === "tool_use");
      if (!block || block.name !== tool.name || message.stop_reason !== "tool_use")
        return { ok: false, error: "Missing structured recommendation" };
      return {
        ok: true,
        value: {
          output: block.input,
          inputTokens:
            message.usage.input_tokens +
            (message.usage.cache_creation_input_tokens ?? 0) +
            (message.usage.cache_read_input_tokens ?? 0),
          outputTokens: message.usage.output_tokens,
        },
      };
    } catch (e) {
      this.onError?.(`Anthropic request failed: ${e instanceof Error ? e.message.slice(0, 300) : String(e)}`);
      return { ok: false, error: "Anthropic request failed" };
    }
  }
}
