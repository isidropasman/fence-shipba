CREATE TABLE "log_drains" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"application_id" text NOT NULL,
	"provider" text NOT NULL,
	"label" text NOT NULL,
	"secret" text NOT NULL,
	"settings" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"detector_state" jsonb,
	"window_start" bigint,
	"batches" integer DEFAULT 0 NOT NULL,
	"entries_received" bigint DEFAULT 0 NOT NULL,
	"entries_accepted" bigint DEFAULT 0 NOT NULL,
	"entries_skipped" bigint DEFAULT 0 NOT NULL,
	"findings" integer DEFAULT 0 NOT NULL,
	"last_received_at" bigint,
	"created_by" text NOT NULL,
	"created_at" bigint NOT NULL,
	"deleted_at" bigint
);
--> statement-breakpoint
CREATE TABLE "log_drain_proposals" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"application_id" text NOT NULL,
	"drain_id" text NOT NULL,
	"kind" text NOT NULL,
	"value" text NOT NULL,
	"policy_id" text NOT NULL,
	"rules" jsonb NOT NULL,
	"suggested_action" text NOT NULL,
	"requires_review" boolean NOT NULL,
	"rationale" text NOT NULL,
	"evidence" jsonb NOT NULL,
	"occurrences" integer NOT NULL,
	"last_window_start" bigint NOT NULL,
	"first_seen_at" bigint NOT NULL,
	"last_seen_at" bigint NOT NULL
);
--> statement-breakpoint
CREATE INDEX "log_drains_tenant_app" ON "log_drains" USING btree ("tenant_id","application_id");--> statement-breakpoint
CREATE INDEX "log_drains_open_window" ON "log_drains" USING btree ("window_start","last_received_at");--> statement-breakpoint
CREATE UNIQUE INDEX "log_drain_proposals_origin" ON "log_drain_proposals" USING btree ("tenant_id","application_id","kind","value");--> statement-breakpoint
CREATE INDEX "log_drain_proposals_policy" ON "log_drain_proposals" USING btree ("tenant_id","policy_id");
