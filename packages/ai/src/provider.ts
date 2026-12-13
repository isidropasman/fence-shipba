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
export class AnthropicProvider implements LlmProvider {
  readonly name: string;
  private client?: Anthropic;
  constructor(
    private model = "claude-opus-5-5",
    apiKey = process.env.ANTHROPIC_API_KEY,
    transport?: typeof fetch,
  ) {
    this.name = `anthropic/${model}`;
    if (apiKey) this.client = new Anthropic({ apiKey, fetch: transport, maxRetries: 0, timeout: 30000 });
  }
  async complete(req: CompletionRequest): Promise<Result<Completion, string>> {
    if (!this.client) return { ok: false, error: "ANTHROPIC_API_KEY unavailable" };
    try {
      const list = { type: "array", items: { type: "string" } };
      const message = await this.client.messages.create({
        model: this.model,
        max_tokens: req.maxTokens,
        system: req.system,
        messages: [{ role: "user", content: req.prompt }],
        tool_choice: { type: "tool", name: "recommend", disable_parallel_tool_use: true },
        tools: [
          {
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
          },
        ],
      });
      const block = message.content.find((b) => b.type === "tool_use");
      if (!block || block.name !== "recommend" || message.stop_reason !== "tool_use")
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
    } catch {
      return { ok: false, error: "Anthropic request failed" };
    }
  }
}
