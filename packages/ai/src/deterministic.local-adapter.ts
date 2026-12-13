import type { LlmProvider, CompletionRequest } from "./provider";
export class DeterministicLocalProvider implements LlmProvider {
  readonly name = "local-test-adapter";
  async complete(req: CompletionRequest) {
    return {
      ok: true as const,
      value: {
        output: {
          summary: `${req.system.split("\n")[0]} Manual assessment required.`,
          confidence: 0,
          evidence: ["Submitted data only. No independent corroboration."],
          limitations: ["Local test adapter. No model analysis."],
          requiredVerification: ["Review original evidence and verify scope"],
          candidate: null,
        },
        inputTokens: 0,
        outputTokens: 0,
      },
    };
  }
}
