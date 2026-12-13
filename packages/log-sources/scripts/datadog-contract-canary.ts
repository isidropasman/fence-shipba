import { runDatadogCanary } from "../contract/canary";
import { defaultFetch } from "../src/datadog-http";

const outcome = await runDatadogCanary(process.env, defaultFetch);
const stream = outcome.exitCode === 0 ? process.stdout : process.stderr;
stream.write(`${outcome.lines.join("\n")}\n`);
process.exitCode = outcome.exitCode;
