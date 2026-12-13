CREATE TABLE "rule_templates" (
	"id" text PRIMARY KEY NOT NULL,
	"rule_class" text NOT NULL,
	"vulnerability_id" text NOT NULL,
	"condition_hash" text NOT NULL,
	"condition" jsonb NOT NULL,
	"tenants_validated" integer DEFAULT 0 NOT NULL,
	"blocked_count" integer DEFAULT 0 NOT NULL,
	"fp_count" integer DEFAULT 0 NOT NULL,
	"confidence" double precision NOT NULL,
	"validator_hashes" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"created_at" bigint NOT NULL,
	"updated_at" bigint NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX "rule_templates_condition" ON "rule_templates" USING btree ("vulnerability_id","condition_hash");--> statement-breakpoint
CREATE INDEX "rule_templates_class" ON "rule_templates" USING btree ("rule_class");
