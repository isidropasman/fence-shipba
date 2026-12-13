ALTER TABLE "log_drains" ADD COLUMN "funnel_state" jsonb;--> statement-breakpoint
ALTER TABLE "log_drains" ADD COLUMN "credentials" jsonb;--> statement-breakpoint
ALTER TABLE "log_drains" ADD COLUMN "pull_state" jsonb;--> statement-breakpoint
ALTER TABLE "log_drains" ADD COLUMN "next_pull_at" bigint;--> statement-breakpoint
CREATE INDEX "log_drains_next_pull" ON "log_drains" USING btree ("next_pull_at");--> statement-breakpoint
CREATE TABLE "code_inventories" (
	"application_id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"publish_id" text NOT NULL,
	"commit" text NOT NULL,
	"ref" text NOT NULL,
	"repository" text NOT NULL,
	"generated_at" bigint NOT NULL,
	"received_at" bigint NOT NULL,
	"manifest" jsonb NOT NULL
);
--> statement-breakpoint
CREATE TABLE "code_inventory_publishes" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"application_id" text NOT NULL,
	"commit" text NOT NULL,
	"ref" text NOT NULL,
	"repository" text NOT NULL,
	"generated_at" bigint NOT NULL,
	"received_at" bigint NOT NULL,
	"applied" boolean NOT NULL,
	"endpoints" integer NOT NULL,
	"unresolved" integer NOT NULL,
	"diff" jsonb NOT NULL,
	"summary" jsonb NOT NULL
);
--> statement-breakpoint
CREATE TABLE "code_inventory_proposals" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"application_id" text NOT NULL,
	"kind" text NOT NULL,
	"route" text NOT NULL,
	"variant" text DEFAULT '' NOT NULL,
	"policy_id" text,
	"revision_policy_id" text,
	"reason" text,
	"edge" jsonb,
	"rule" jsonb NOT NULL,
	"denied_methods" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"stale_since" bigint,
	"stale_reason" text,
	"commit" text NOT NULL,
	"first_seen_at" bigint NOT NULL,
	"last_seen_at" bigint NOT NULL
);
--> statement-breakpoint
CREATE INDEX "code_inventories_tenant" ON "code_inventories" USING btree ("tenant_id");--> statement-breakpoint
CREATE INDEX "code_inventory_publishes_app" ON "code_inventory_publishes" USING btree ("tenant_id","application_id","received_at");--> statement-breakpoint
CREATE UNIQUE INDEX "code_inventory_proposals_rule" ON "code_inventory_proposals" USING btree ("tenant_id","application_id","kind","route","variant");--> statement-breakpoint
CREATE INDEX "code_inventory_proposals_policy" ON "code_inventory_proposals" USING btree ("tenant_id","policy_id");
