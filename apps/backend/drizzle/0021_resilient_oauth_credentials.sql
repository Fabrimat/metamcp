CREATE TYPE "public"."oauth_authorization_state" AS ENUM('PENDING', 'AUTHORIZED', 'REAUTHORIZATION_REQUIRED', 'REVOKED');--> statement-breakpoint
ALTER TABLE "oauth_sessions" ADD COLUMN "authorization_state" "oauth_authorization_state" DEFAULT 'PENDING' NOT NULL;--> statement-breakpoint
ALTER TABLE "oauth_sessions" ADD COLUMN "token_generation" integer DEFAULT 0 NOT NULL;--> statement-breakpoint
ALTER TABLE "oauth_sessions" ADD COLUMN "auth_surface_revision" integer DEFAULT 0 NOT NULL;--> statement-breakpoint
ALTER TABLE "oauth_sessions" ADD COLUMN "authorization_epoch" uuid;--> statement-breakpoint
ALTER TABLE "oauth_sessions" ADD COLUMN "provider_subject" text;--> statement-breakpoint
ALTER TABLE "oauth_sessions" ADD COLUMN "tokens_issued_at" timestamp with time zone;--> statement-breakpoint
UPDATE "oauth_sessions" SET
  "authorization_state" = (CASE WHEN "tokens" IS NULL THEN 'PENDING' ELSE 'AUTHORIZED' END)::"oauth_authorization_state",
  "token_generation" = CASE WHEN "tokens" IS NULL THEN 0 ELSE 1 END,
  "auth_surface_revision" = CASE
    WHEN "tokens" IS NOT NULL OR "client_information" <> '{}'::jsonb THEN 1 ELSE 0 END,
  "authorization_epoch" = CASE WHEN "tokens" IS NULL THEN NULL ELSE gen_random_uuid() END,
  "tokens_issued_at" = CASE WHEN "tokens" IS NULL THEN NULL ELSE "updated_at" END;
