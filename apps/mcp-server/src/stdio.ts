#!/usr/bin/env -S npx tsx
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { log } from "./log";
import { createFenceMcpServer } from "./server";

const token = process.env.FENCE_MCP_TOKEN;
const baseUrl = process.env.FENCE_CONTROL_PLANE_URL ?? "http://localhost:4100";

if (!token) {
  log("error", "FENCE_MCP_TOKEN is not set; refusing to start");
  process.exit(1);
}

const server = createFenceMcpServer({ baseUrl, token });
await server.connect(new StdioServerTransport());
log("info", "fence mcp server ready on stdio", { controlPlane: baseUrl });
