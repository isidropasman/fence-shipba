CREATE TABLE "actors" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"application_id" text NOT NULL,
	"pseudonym" text NOT NULL,
	"role" text,
	"actor_type" text,
	"event_count" bigint DEFAULT 0 NOT NULL,
	"first_seen_at" bigint NOT NULL,
	"last_seen_at" bigint NOT NULL
);
--> statement-breakpoint
CREATE TABLE "runtime_agents" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"application_id" text NOT NULL,
	"deployment_id" text,
	"instance_id" text NOT NULL,
	"info" jsonb NOT NULL,
	"active_bundle_revision" integer DEFAULT 0 NOT NULL,
	"bundle_stale" boolean DEFAULT false NOT NULL,
	"protection_paused" boolean DEFAULT false NOT NULL,
	"queue_depth" integer DEFAULT 0 NOT NULL,
	"dropped_events_total" bigint DEFAULT 0 NOT NULL,
	"eval_p50_us" real,
	"eval_p99_us" real,
	"registered_at" bigint NOT NULL,
	"last_seen_at" bigint NOT NULL
);
--> statement-breakpoint
CREATE TABLE "api_tokens" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"kind" text NOT NULL,
	"token_hash" text NOT NULL,
	"application_id" text,
	"user_id" text,
	"role" text,
	"scopes" jsonb NOT NULL,
	"application_ids" jsonb,
	"label" text NOT NULL,
	"created_at" bigint NOT NULL,
	"last_used_at" bigint,
	"revoked_at" bigint,
	CONSTRAINT "api_tokens_token_hash_unique" UNIQUE("token_hash")
);
--> statement-breakpoint
CREATE TABLE "applications" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"name" text NOT NULL,
	"slug" text NOT NULL,
	"environment" text NOT NULL,
	"protection_paused" boolean DEFAULT false NOT NULL,
	"bundle_revision" integer DEFAULT 0 NOT NULL,
	"created_at" bigint NOT NULL,
	"updated_at" bigint NOT NULL,
	"deleted_at" bigint
);
--> statement-breakpoint
CREATE TABLE "policy_approvals" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"application_id" text NOT NULL,
	"kind" text NOT NULL,
	"action" text NOT NULL,
	"resource_type" text NOT NULL,
	"resource_id" text NOT NULL,
	"policy_id" text,
	"policy_revision" integer,
	"action_hash" text NOT NULL,
	"summary" text NOT NULL,
	"status" text NOT NULL,
	"requested_by" text NOT NULL,
	"decided_by" text,
	"decided_at" bigint,
	"comment" text,
	"expires_at" bigint NOT NULL,
	"created_at" bigint NOT NULL
);
--> statement-breakpoint
CREATE TABLE "audit_events" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"at" bigint NOT NULL,
	"actor_type" text NOT NULL,
	"actor_id" text NOT NULL,
	"action" text NOT NULL,
	"resource_type" text NOT NULL,
	"resource_id" text NOT NULL,
	"application_id" text,
	"request_id" text,
	"outcome" text NOT NULL,
	"detail" jsonb NOT NULL,
	"expires_at" bigint NOT NULL
);
--> statement-breakpoint
CREATE TABLE "authority_grants" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"application_id" text NOT NULL,
	"action" text NOT NULL,
	"mode" text NOT NULL,
	"limits" jsonb NOT NULL,
	"granted_by" text NOT NULL,
	"created_at" bigint NOT NULL,
	"expires_at" bigint,
	"last_used_at" bigint,
	"revoked_at" bigint
);
--> statement-breakpoint
CREATE TABLE "authority_uses" (
	"id" bigserial PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"application_id" text NOT NULL,
	"action" text NOT NULL,
	"at" bigint NOT NULL
);
--> statement-breakpoint
CREATE TABLE "baseline_revisions" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"application_id" text NOT NULL,
	"revision" integer NOT NULL,
	"status" text NOT NULL,
	"event_count" integer NOT NULL,
	"session_count" integer NOT NULL,
	"window_start" bigint NOT NULL,
	"window_end" bigint NOT NULL,
	"excluded" jsonb NOT NULL,
	"profile" jsonb NOT NULL,
	"created_at" bigint NOT NULL,
	"promoted_at" bigint,
	"promoted_by" text
);
--> statement-breakpoint
CREATE TABLE "behavioral_baselines" (
	"application_id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"approved_revision_id" text,
	"last_revision" integer DEFAULT 0 NOT NULL,
	"updated_at" bigint NOT NULL
);
--> statement-breakpoint
CREATE TABLE "behavior_imports" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"application_id" text NOT NULL,
	"format" text NOT NULL,
	"accepted" integer NOT NULL,
	"rejected" integer NOT NULL,
	"quality" jsonb NOT NULL,
	"created_at" bigint NOT NULL
);
--> statement-breakpoint
CREATE TABLE "behavioral_events" (
	"id" bigserial PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"application_id" text NOT NULL,
	"ts" bigint NOT NULL,
	"session_id" text,
	"user_id" text,
	"origin" text NOT NULL,
	"import_id" text,
	"event" jsonb NOT NULL,
	"expires_at" bigint NOT NULL
);
--> statement-breakpoint
CREATE TABLE "dependencies" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"application_id" text NOT NULL,
	"deployment_id" text,
	"name" text NOT NULL,
	"version" text NOT NULL,
	"ecosystem" text DEFAULT 'npm' NOT NULL,
	"direct" boolean,
	"source" text NOT NULL,
	"first_seen_at" bigint NOT NULL,
	"last_seen_at" bigint NOT NULL
);
--> statement-breakpoint
CREATE TABLE "policy_deployment_receipts" (
	"tenant_id" text NOT NULL,
	"application_id" text NOT NULL,
	"revision" integer NOT NULL,
	"agent_id" text NOT NULL,
	"status" text NOT NULL,
	"reason" text,
	"at" bigint NOT NULL,
	CONSTRAINT "policy_deployment_receipts_application_id_revision_agent_id_pk" PRIMARY KEY("application_id","revision","agent_id")
);
--> statement-breakpoint
CREATE TABLE "deployments" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"application_id" text NOT NULL,
	"external_id" text NOT NULL,
	"app_version" text,
	"git_commit" text,
	"container_image" text,
	"first_seen_at" bigint NOT NULL,
	"last_seen_at" bigint NOT NULL
);
--> statement-breakpoint
CREATE TABLE "endpoints" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"application_id" text NOT NULL,
	"method" text NOT NULL,
	"route" text NOT NULL,
	"hits" bigint DEFAULT 0 NOT NULL,
	"sensitivity" text,
	"first_seen_at" bigint NOT NULL,
	"last_seen_at" bigint NOT NULL
);
--> statement-breakpoint
CREATE TABLE "enforcement_records" (
	"id" bigserial PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"application_id" text NOT NULL,
	"agent_id" text NOT NULL,
	"ts" bigint NOT NULL,
	"policy_id" text NOT NULL,
	"policy_revision" integer NOT NULL,
	"mode" text NOT NULL,
	"enforced" boolean NOT NULL,
	"action" text NOT NULL,
	"session_id" text,
	"request_id" text NOT NULL,
	"record" jsonb NOT NULL,
	"expires_at" bigint NOT NULL
);
--> statement-breakpoint
CREATE TABLE "exposure_assessments" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"application_id" text NOT NULL,
	"vulnerability_id" text NOT NULL,
	"package" text NOT NULL,
	"installed_version" text NOT NULL,
	"status" text NOT NULL,
	"data" jsonb NOT NULL,
	"created_at" bigint NOT NULL,
	"updated_at" bigint NOT NULL
);
--> statement-breakpoint
CREATE TABLE "idempotency_keys" (
	"principal_id" text NOT NULL,
	"key" text NOT NULL,
	"tenant_id" text NOT NULL,
	"route" text NOT NULL,
	"body_hash" text NOT NULL,
	"status_code" integer,
	"response" jsonb,
	"created_at" bigint NOT NULL,
	"expires_at" bigint NOT NULL,
	CONSTRAINT "idempotency_keys_principal_id_key_pk" PRIMARY KEY("principal_id","key")
);
--> statement-breakpoint
CREATE TABLE "incident_actions" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"incident_id" text NOT NULL,
	"at" bigint NOT NULL,
	"action" text NOT NULL,
	"actor" text NOT NULL,
	"outcome" text NOT NULL,
	"data" jsonb
);
--> statement-breakpoint
CREATE TABLE "incident_evidence" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"incident_id" text NOT NULL,
	"at" bigint NOT NULL,
	"kind" text NOT NULL,
	"actor" text NOT NULL,
	"summary" text NOT NULL,
	"data" jsonb
);
--> statement-breakpoint
CREATE TABLE "incidents" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"application_id" text NOT NULL,
	"state" text NOT NULL,
	"severity" text NOT NULL,
	"dedup_key" text NOT NULL,
	"data" jsonb NOT NULL,
	"created_at" bigint NOT NULL,
	"updated_at" bigint NOT NULL
);
--> statement-breakpoint
CREATE TABLE "integrations" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"provider" text NOT NULL,
	"connected" boolean NOT NULL,
	"config" jsonb NOT NULL,
	"created_at" bigint NOT NULL,
	"updated_at" bigint NOT NULL
);
--> statement-breakpoint
CREATE TABLE "application_inventories" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"application_id" text NOT NULL,
	"format" text NOT NULL,
	"source" text NOT NULL,
	"imported" integer NOT NULL,
	"created_at" bigint NOT NULL
);
--> statement-breakpoint
CREATE TABLE "memberships" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"user_id" text NOT NULL,
	"role" text NOT NULL,
	"created_at" bigint NOT NULL
);
--> statement-breakpoint
CREATE TABLE "organizations" (
	"id" text PRIMARY KEY NOT NULL,
	"slug" text NOT NULL,
	"name" text NOT NULL,
	"pseudonym_key" text NOT NULL,
	"created_at" bigint NOT NULL,
	CONSTRAINT "organizations_slug_unique" UNIQUE("slug")
);
--> statement-breakpoint
CREATE TABLE "policies" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"application_id" text NOT NULL,
	"status" text NOT NULL,
	"category" text NOT NULL,
	"revision" integer NOT NULL,
	"supersedes" text,
	"data" jsonb NOT NULL,
	"created_at" bigint NOT NULL,
	"updated_at" bigint NOT NULL
);
--> statement-breakpoint
CREATE TABLE "policy_bundles" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"application_id" text NOT NULL,
	"revision" integer NOT NULL,
	"key_id" text NOT NULL,
	"alg" text NOT NULL,
	"issued_at" bigint NOT NULL,
	"expires_at" bigint NOT NULL,
	"policy_ids" jsonb NOT NULL,
	"protection_paused" boolean NOT NULL,
	"baseline_id" text,
	"reason" text NOT NULL,
	"signed" jsonb NOT NULL
);
--> statement-breakpoint
CREATE TABLE "policy_proposals" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"application_id" text NOT NULL,
	"origin" text NOT NULL,
	"proposal" jsonb NOT NULL,
	"policy_id" text,
	"created_by" text NOT NULL,
	"created_at" bigint NOT NULL
);
--> statement-breakpoint
CREATE TABLE "policy_versions" (
	"id" bigserial PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"policy_id" text NOT NULL,
	"revision" integer NOT NULL,
	"status" text NOT NULL,
	"actor" text NOT NULL,
	"at" bigint NOT NULL,
	"data" jsonb NOT NULL
);
--> statement-breakpoint
CREATE TABLE "quarantines" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"application_id" text NOT NULL,
	"incident_id" text NOT NULL,
	"state" text NOT NULL,
	"policy_id" text NOT NULL,
	"bundle_revision" integer,
	"data" jsonb NOT NULL,
	"created_at" bigint NOT NULL,
	"updated_at" bigint NOT NULL
);
--> statement-breakpoint
CREATE TABLE "sandbox_executions" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"job_id" text NOT NULL,
	"status" text NOT NULL,
	"data" jsonb NOT NULL,
	"started_at" bigint NOT NULL,
	"finished_at" bigint
);
--> statement-breakpoint
CREATE TABLE "sessions" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"application_id" text NOT NULL,
	"session_id" text NOT NULL,
	"user_id" text,
	"role" text,
	"risk_level" text DEFAULT 'none' NOT NULL,
	"risk_score" real DEFAULT 0 NOT NULL,
	"signals" jsonb NOT NULL,
	"event_count" bigint DEFAULT 0 NOT NULL,
	"blocked_count" integer DEFAULT 0 NOT NULL,
	"incident_id" text,
	"first_seen_at" bigint NOT NULL,
	"last_seen_at" bigint NOT NULL
);
--> statement-breakpoint
CREATE TABLE "signing_keys" (
	"key_id" text PRIMARY KEY NOT NULL,
	"alg" text NOT NULL,
	"public_key_pem" text NOT NULL,
	"private_key_pem" text NOT NULL,
	"status" text NOT NULL,
	"created_at" bigint NOT NULL,
	"activated_at" bigint,
	"retired_at" bigint
);
--> statement-breakpoint
CREATE TABLE "slack_outbox" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"at" bigint NOT NULL,
	"channel" text NOT NULL,
	"text" text NOT NULL,
	"blocks" jsonb NOT NULL,
	"incident_id" text,
	"approval_id" text
);
--> statement-breakpoint
CREATE TABLE "users" (
	"id" text PRIMARY KEY NOT NULL,
	"email" text NOT NULL,
	"name" text NOT NULL,
	"created_at" bigint NOT NULL,
	CONSTRAINT "users_email_unique" UNIQUE("email")
);
--> statement-breakpoint
CREATE TABLE "verification_jobs" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"application_id" text NOT NULL,
	"incident_id" text,
	"status" text NOT NULL,
	"data" jsonb NOT NULL,
	"created_at" bigint NOT NULL,
	"updated_at" bigint NOT NULL
);
--> statement-breakpoint
CREATE TABLE "verification_results" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"job_id" text NOT NULL,
	"result" text,
	"data" jsonb NOT NULL,
	"at" bigint NOT NULL
);
--> statement-breakpoint
CREATE TABLE "vulnerabilities" (
	"id" text PRIMARY KEY NOT NULL,
	"aliases" jsonb NOT NULL,
	"severity" text,
	"known_exploited" boolean DEFAULT false NOT NULL,
	"replayed" boolean DEFAULT false NOT NULL,
	"packages" jsonb NOT NULL,
	"data" jsonb NOT NULL,
	"created_at" bigint NOT NULL,
	"updated_at" bigint NOT NULL
);
--> statement-breakpoint
CREATE TABLE "vulnerability_sources" (
	"source" text PRIMARY KEY NOT NULL,
	"cursor" text,
	"last_run_at" bigint,
	"last_status" text,
	"ingested" integer DEFAULT 0 NOT NULL
);
--> statement-breakpoint
CREATE TABLE "workflow_models" (
	"id" text PRIMARY KEY NOT NULL,
	"tenant_id" text NOT NULL,
	"application_id" text NOT NULL,
	"event_count" integer NOT NULL,
	"model" jsonb NOT NULL,
	"generated_at" bigint NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX "actors_app_pseudonym" ON "actors" USING btree ("application_id","pseudonym");--> statement-breakpoint
CREATE INDEX "actors_tenant_app" ON "actors" USING btree ("tenant_id","application_id","last_seen_at");--> statement-breakpoint
CREATE UNIQUE INDEX "agents_app_instance" ON "runtime_agents" USING btree ("application_id","instance_id");--> statement-breakpoint
CREATE INDEX "agents_tenant_app_seen" ON "runtime_agents" USING btree ("tenant_id","application_id","last_seen_at");--> statement-breakpoint
CREATE INDEX "api_tokens_tenant" ON "api_tokens" USING btree ("tenant_id","kind");--> statement-breakpoint
CREATE UNIQUE INDEX "applications_tenant_slug" ON "applications" USING btree ("tenant_id","slug");--> statement-breakpoint
CREATE INDEX "applications_tenant_created" ON "applications" USING btree ("tenant_id","created_at");--> statement-breakpoint
CREATE INDEX "approvals_tenant_status" ON "policy_approvals" USING btree ("tenant_id","status","created_at");--> statement-breakpoint
CREATE INDEX "approvals_resource" ON "policy_approvals" USING btree ("tenant_id","resource_type","resource_id");--> statement-breakpoint
CREATE INDEX "audit_tenant_at" ON "audit_events" USING btree ("tenant_id","at");--> statement-breakpoint
CREATE INDEX "audit_tenant_resource" ON "audit_events" USING btree ("tenant_id","resource_type","resource_id","at");--> statement-breakpoint
CREATE INDEX "audit_expires" ON "audit_events" USING btree ("expires_at");--> statement-breakpoint
CREATE INDEX "authority_grants_lookup" ON "authority_grants" USING btree ("tenant_id","application_id","action","created_at");--> statement-breakpoint
CREATE INDEX "authority_uses_lookup" ON "authority_uses" USING btree ("tenant_id","application_id","action","at");--> statement-breakpoint
CREATE UNIQUE INDEX "baseline_revisions_app_rev" ON "baseline_revisions" USING btree ("application_id","revision");--> statement-breakpoint
CREATE INDEX "baseline_revisions_tenant_app" ON "baseline_revisions" USING btree ("tenant_id","application_id","created_at");--> statement-breakpoint
CREATE INDEX "baselines_tenant" ON "behavioral_baselines" USING btree ("tenant_id");--> statement-breakpoint
CREATE INDEX "behavior_imports_tenant_app" ON "behavior_imports" USING btree ("tenant_id","application_id","created_at");--> statement-breakpoint
CREATE INDEX "behavioral_events_tenant_app_ts" ON "behavioral_events" USING btree ("tenant_id","application_id","ts");--> statement-breakpoint
CREATE INDEX "behavioral_events_session" ON "behavioral_events" USING btree ("application_id","session_id","ts");--> statement-breakpoint
CREATE INDEX "behavioral_events_expires" ON "behavioral_events" USING btree ("expires_at");--> statement-breakpoint
CREATE UNIQUE INDEX "dependencies_app_pkg" ON "dependencies" USING btree ("application_id","name","version","source");--> statement-breakpoint
CREATE INDEX "dependencies_tenant_app" ON "dependencies" USING btree ("tenant_id","application_id","name");--> statement-breakpoint
CREATE INDEX "dependencies_pkg" ON "dependencies" USING btree ("ecosystem","name");--> statement-breakpoint
CREATE INDEX "receipts_tenant_app_rev" ON "policy_deployment_receipts" USING btree ("tenant_id","application_id","revision");--> statement-breakpoint
CREATE UNIQUE INDEX "deployments_app_external" ON "deployments" USING btree ("application_id","external_id");--> statement-breakpoint
CREATE INDEX "deployments_tenant_app" ON "deployments" USING btree ("tenant_id","application_id","last_seen_at");--> statement-breakpoint
CREATE UNIQUE INDEX "endpoints_app_method_route" ON "endpoints" USING btree ("application_id","method","route");--> statement-breakpoint
CREATE INDEX "endpoints_tenant_app_hits" ON "endpoints" USING btree ("tenant_id","application_id","hits");--> statement-breakpoint
CREATE INDEX "enforcement_tenant_app_policy_ts" ON "enforcement_records" USING btree ("tenant_id","application_id","policy_id","ts");--> statement-breakpoint
CREATE INDEX "enforcement_tenant_app_ts" ON "enforcement_records" USING btree ("tenant_id","application_id","ts");--> statement-breakpoint
CREATE INDEX "enforcement_expires" ON "enforcement_records" USING btree ("expires_at");--> statement-breakpoint
CREATE UNIQUE INDEX "exposures_app_vuln_pkg" ON "exposure_assessments" USING btree ("application_id","vulnerability_id","package","installed_version");--> statement-breakpoint
CREATE INDEX "exposures_tenant_app_status" ON "exposure_assessments" USING btree ("tenant_id","application_id","status","created_at");--> statement-breakpoint
CREATE INDEX "exposures_tenant_vuln" ON "exposure_assessments" USING btree ("tenant_id","vulnerability_id");--> statement-breakpoint
CREATE INDEX "idempotency_expires" ON "idempotency_keys" USING btree ("expires_at");--> statement-breakpoint
CREATE INDEX "incident_actions_incident" ON "incident_actions" USING btree ("tenant_id","incident_id","at");--> statement-breakpoint
CREATE INDEX "incident_evidence_incident" ON "incident_evidence" USING btree ("tenant_id","incident_id","at");--> statement-breakpoint
CREATE INDEX "incidents_tenant_app_state" ON "incidents" USING btree ("tenant_id","application_id","state","created_at");--> statement-breakpoint
CREATE INDEX "incidents_dedup" ON "incidents" USING btree ("tenant_id","application_id","dedup_key");--> statement-breakpoint
CREATE INDEX "incidents_tenant_created" ON "incidents" USING btree ("tenant_id","created_at");--> statement-breakpoint
CREATE UNIQUE INDEX "integrations_tenant_provider" ON "integrations" USING btree ("tenant_id","provider");--> statement-breakpoint
CREATE INDEX "inventories_tenant_app" ON "application_inventories" USING btree ("tenant_id","application_id","created_at");--> statement-breakpoint
CREATE UNIQUE INDEX "memberships_tenant_user" ON "memberships" USING btree ("tenant_id","user_id");--> statement-breakpoint
CREATE INDEX "policies_tenant_app_status" ON "policies" USING btree ("tenant_id","application_id","status");--> statement-breakpoint
CREATE INDEX "policies_tenant_created" ON "policies" USING btree ("tenant_id","created_at");--> statement-breakpoint
CREATE UNIQUE INDEX "policy_bundles_app_rev" ON "policy_bundles" USING btree ("application_id","revision");--> statement-breakpoint
CREATE INDEX "policy_bundles_tenant_app" ON "policy_bundles" USING btree ("tenant_id","application_id","revision");--> statement-breakpoint
CREATE INDEX "policy_proposals_tenant_app" ON "policy_proposals" USING btree ("tenant_id","application_id","created_at");--> statement-breakpoint
CREATE INDEX "policy_versions_policy" ON "policy_versions" USING btree ("tenant_id","policy_id","id");--> statement-breakpoint
CREATE INDEX "quarantines_tenant_app_state" ON "quarantines" USING btree ("tenant_id","application_id","state","created_at");--> statement-breakpoint
CREATE INDEX "quarantines_incident" ON "quarantines" USING btree ("tenant_id","incident_id");--> statement-breakpoint
CREATE INDEX "quarantines_policy" ON "quarantines" USING btree ("policy_id");--> statement-breakpoint
CREATE INDEX "sandbox_executions_job" ON "sandbox_executions" USING btree ("tenant_id","job_id");--> statement-breakpoint
CREATE UNIQUE INDEX "sessions_app_session" ON "sessions" USING btree ("application_id","session_id");--> statement-breakpoint
CREATE INDEX "sessions_tenant_app_risk" ON "sessions" USING btree ("tenant_id","application_id","risk_level","last_seen_at");--> statement-breakpoint
CREATE INDEX "slack_outbox_tenant_at" ON "slack_outbox" USING btree ("tenant_id","at");--> statement-breakpoint
CREATE INDEX "verification_jobs_tenant_app" ON "verification_jobs" USING btree ("tenant_id","application_id","created_at");--> statement-breakpoint
CREATE INDEX "verification_jobs_status" ON "verification_jobs" USING btree ("status","created_at");--> statement-breakpoint
CREATE INDEX "verification_results_job" ON "verification_results" USING btree ("tenant_id","job_id","at");--> statement-breakpoint
CREATE INDEX "vulnerabilities_updated" ON "vulnerabilities" USING btree ("updated_at");--> statement-breakpoint
CREATE INDEX "vulnerabilities_kev" ON "vulnerabilities" USING btree ("known_exploited","updated_at");--> statement-breakpoint
CREATE INDEX "workflow_models_tenant_app" ON "workflow_models" USING btree ("tenant_id","application_id","generated_at");