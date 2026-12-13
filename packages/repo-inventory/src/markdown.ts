import type { Endpoint, ManifestDiff } from "./contract";
import type { RuleProposal } from "./rules";

// Routes and keys come from the scanned repository, which on a pull request is not trusted input.
function code(text: string): string {
  const safe = text.replace(/[`|<>\r\n]/g, " ").slice(0, 200);
  return `\`${safe}\``;
}

function plain(text: string): string {
  return text.replace(/[|<>\r\n]/g, " ").replace(/[`*_[\]]/g, "").slice(0, 400);
}

function endpointRow(endpoint: Endpoint, detail: string): string {
  return `| ${code(endpoint.method)} | ${code(endpoint.route)} | ${endpoint.auth} | ${endpoint.bodyKinds.join(", ")} | ${endpoint.confidence} | ${code(`${endpoint.source.file}:${endpoint.source.line}`)} | ${detail} |`;
}

export function renderDiffMarkdown(diff: ManifestDiff): string {
  const lines = ["### Endpoint changes", ""];
  if (diff.added.length + diff.removed.length + diff.changed.length === 0) {
    lines.push("No endpoint changes detected.", "");
    return lines.join("\n");
  }
  lines.push(
    `${diff.added.length} added, ${diff.removed.length} removed, ${diff.changed.length} changed.`,
    "",
    "| Method | Route | Auth | Body | Confidence | Source | Change |",
    "| --- | --- | --- | --- | --- | --- | --- |",
    ...diff.added.map((endpoint) => endpointRow(endpoint, "added")),
    ...diff.removed.map((endpoint) => endpointRow(endpoint, "removed")),
    ...diff.changed.map(({ endpoint, changes }) => endpointRow(endpoint, changes.map(plain).join("; "))),
    "",
  );
  return lines.join("\n");
}

export function renderRulesMarkdown(proposals: RuleProposal[]): string {
  const lines = ["### Proposed firewall rules", ""];
  if (proposals.length === 0) {
    lines.push("No rules to propose.", "");
    return lines.join("\n");
  }
  lines.push("| Rule | Route | Methods | Content types | Action | Review | Confidence |", "| --- | --- | --- | --- | --- | --- | --- |");
  for (const proposal of proposals) {
    lines.push(
      `| ${proposal.kind} | ${code(proposal.route)} | ${(proposal.methods ?? []).join(", ")} | ${(proposal.contentTypes ?? []).join(", ")} | ${proposal.suggestedAction} | ${proposal.requiresReview ? "required" : "no"} | ${proposal.confidence} |`,
    );
  }
  lines.push("");
  return lines.join("\n");
}
