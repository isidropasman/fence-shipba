import { runMigrations } from "./migrate";

await runMigrations();
process.stdout.write("migrations applied\n");
