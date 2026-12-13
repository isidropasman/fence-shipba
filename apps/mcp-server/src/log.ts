/** stdout belongs to the MCP stdio transport; diagnostics go to stderr as JSON lines. Never log tokens or bodies. */
export function log(level: "info" | "warn" | "error", msg: string, fields: Record<string, string | number | boolean | null> = {}): void {
  process.stderr.write(`${JSON.stringify({ level, msg, service: "immune-mcp", at: Date.now(), ...fields })}\n`);
}
