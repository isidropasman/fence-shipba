import { createDb } from "./index";
import { ENV_GENERATED_PATH, seed, writeEnvGenerated } from "./seed";

const handle = createDb();
const result = await seed(handle.db);
writeEnvGenerated(result);
await handle.close();
process.stdout.write(`seeded tenant ${result.FENCE_TENANT_ID} app ${result.FENCE_APP_ID}; wrote ${ENV_GENERATED_PATH}\n`);
