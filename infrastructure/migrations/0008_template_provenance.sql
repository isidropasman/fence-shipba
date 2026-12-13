ALTER TABLE "policies" ADD COLUMN "platform_condition_hash" text;--> statement-breakpoint
ALTER TABLE "policies" ADD COLUMN "adopted_from_template_id" text;--> statement-breakpoint
ALTER TABLE "rule_templates" ADD COLUMN "fp_reporter_hashes" jsonb DEFAULT '[]'::jsonb NOT NULL;--> statement-breakpoint
ALTER TABLE "rule_templates" ADD COLUMN "reviewed_at" bigint;
