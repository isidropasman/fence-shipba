CREATE TABLE "external_policy_deployments" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"application_id" text NOT NULL,
	"policy_id" text NOT NULL,
	"provider" text NOT NULL,
	"status" text NOT NULL,
	"revision" integer NOT NULL,
	"resource_id" text,
	"reasons" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"approval_id" text,
	"at" bigint NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX "external_deployments_policy_provider" ON "external_policy_deployments" USING btree ("policy_id","provider");--> statement-breakpoint
CREATE INDEX "external_deployments_tenant_app" ON "external_policy_deployments" USING btree ("tenant_id","application_id","status");
