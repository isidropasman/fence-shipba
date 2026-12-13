CREATE TABLE "alarm_firings" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"application_id" text NOT NULL,
	"drain_id" text NOT NULL,
	"alarm" text NOT NULL,
	"key" text NOT NULL,
	"key_kind" text NOT NULL,
	"severity" text NOT NULL,
	"trigger_at" bigint NOT NULL,
	"reason" text NOT NULL,
	"goal" text NOT NULL,
	"metrics" jsonb NOT NULL,
	"window_from" bigint NOT NULL,
	"window_to" bigint NOT NULL,
	"window_truncated" integer DEFAULT 0 NOT NULL,
	"window" jsonb NOT NULL,
	"candidates" jsonb NOT NULL,
	"suppressed" integer DEFAULT 0 NOT NULL,
	"last_suppressed_at" bigint,
	"incident_id" text,
	"agent_status" text NOT NULL,
	"agent_attempts" integer DEFAULT 0 NOT NULL,
	"agent_started_at" bigint,
	"agent_called_model" boolean DEFAULT false NOT NULL,
	"agent_tokens" integer DEFAULT 0 NOT NULL,
	"agent" jsonb,
	"policy_id" text,
	"created_at" bigint NOT NULL,
	"updated_at" bigint NOT NULL
);
--> statement-breakpoint
CREATE INDEX "alarm_firings_tenant_created" ON "alarm_firings" USING btree ("tenant_id","created_at","id");--> statement-breakpoint
CREATE INDEX "alarm_firings_cooldown" ON "alarm_firings" USING btree ("tenant_id","application_id","alarm","key","created_at");--> statement-breakpoint
CREATE INDEX "alarm_firings_queue" ON "alarm_firings" USING btree ("agent_status","created_at");--> statement-breakpoint
CREATE INDEX "alarm_firings_budget" ON "alarm_firings" USING btree ("tenant_id","agent_started_at");
