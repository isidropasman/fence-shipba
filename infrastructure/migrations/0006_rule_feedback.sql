CREATE TABLE "rule_feedback" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"application_id" text NOT NULL,
	"rule_class" text NOT NULL,
	"outcome" text NOT NULL,
	"policy_id" text,
	"source" text NOT NULL,
	"created_by" text NOT NULL,
	"created_at" bigint NOT NULL
);
--> statement-breakpoint
CREATE INDEX "rule_feedback_tenant_class" ON "rule_feedback" USING btree ("tenant_id","rule_class","outcome");--> statement-breakpoint
CREATE INDEX "rule_feedback_tenant_policy" ON "rule_feedback" USING btree ("tenant_id","policy_id");
