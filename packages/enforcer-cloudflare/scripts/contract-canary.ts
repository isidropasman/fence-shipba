import { runCloudflareCanary } from "../contract/canary";

const outcome = await runCloudflareCanary(process.env, fetch);
const stream = outcome.exitCode === 0 ? process.stdout : process.stderr;
stream.write(`${outcome.lines.join("\n")}\n`);
process.exitCode = outcome.exitCode;
