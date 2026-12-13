DROP INDEX "incidents_dedup";--> statement-breakpoint
ALTER TABLE "incidents" ADD COLUMN "version" integer DEFAULT 1 NOT NULL;--> statement-breakpoint
CREATE UNIQUE INDEX "incidents_open_dedup" ON "incidents" USING btree ("tenant_id","dedup_key") WHERE state NOT IN ('RESOLVED', 'DISMISSED');