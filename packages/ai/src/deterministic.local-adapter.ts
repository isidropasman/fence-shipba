import type { LlmProvider, CompletionRequest } from "./provider";

export interface DeterministicLocalOptions {
  /**
   * Candidate index the adapter answers with, for tests of the selection path. Default null: the adapter never
   * selects, which is also what every caller sees when no model is configured.
   */
  candidate?: number | null;
}

export class DeterministicLocalProvider implements LlmProvider {
  readonly name = "local-test-adapter";
  private readonly candidate: number | null;
  constructor(options: DeterministicLocalOptions = {}) {
    this.candidate = options.candidate ?? null;
  }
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
          candidate: this.candidate,
        },
        inputTokens: 0,
        outputTokens: 0,
      },
    };
  }
}
