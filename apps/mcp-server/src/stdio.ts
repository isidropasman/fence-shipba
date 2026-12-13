#!/usr/bin/env -S npx tsx
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { log } from "./log";
import { createImmuneMcpServer } from "./server";

const token = process.env.IMMUNE_MCP_TOKEN;
const baseUrl = process.env.IMMUNE_CONTROL_PLANE_URL ?? "http://localhost:4100";

if (!token) {
  log("error", "IMMUNE_MCP_TOKEN is not set; refusing to start");
  process.exit(1);
}

const server = createImmuneMcpServer({ baseUrl, token });
await server.connect(new StdioServerTransport());
log("info", "immune mcp server ready on stdio", { controlPlane: baseUrl });
