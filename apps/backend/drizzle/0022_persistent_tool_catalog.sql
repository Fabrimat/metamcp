CREATE TYPE "public"."tool_catalog_state" AS ENUM('fresh', 'stale', 'expired', 'invalidated', 'missing');--> statement-breakpoint
CREATE TABLE "tool_catalogs" (
	"uuid" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"user_id" text,
	"principal_key" text NOT NULL,
	"namespace_uuid" uuid NOT NULL,
	"mcp_server_uuid" uuid NOT NULL,
	"tools" jsonb,
	"state" "tool_catalog_state" DEFAULT 'missing' NOT NULL,
	"catalog_hash" text,
	"last_success_at" timestamp with time zone,
	"last_attempt_at" timestamp with time zone,
	"server_config_revision" text NOT NULL,
	"auth_surface_revision" bigint NOT NULL,
	"authorization_epoch" text NOT NULL,
	"credential_generation" bigint NOT NULL,
	"failure_count" integer DEFAULT 0 NOT NULL,
	"next_refresh_at" timestamp with time zone,
	"row_version" bigint DEFAULT 0 NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "tool_catalogs_identity_unique" UNIQUE("namespace_uuid","mcp_server_uuid","principal_key"),
	CONSTRAINT "tool_catalogs_payload_state_check" CHECK ((
      (state = 'missing' AND tools IS NULL AND last_success_at IS NULL) OR
      (state IN ('fresh','stale','expired') AND tools IS NOT NULL AND last_success_at IS NOT NULL) OR
      state = 'invalidated'
    ))
);
--> statement-breakpoint
ALTER TABLE "mcp_servers" ADD COLUMN "config_revision" integer DEFAULT 0 NOT NULL;--> statement-breakpoint
ALTER TABLE "namespace_server_mappings" ADD COLUMN "config_revision" integer DEFAULT 0 NOT NULL;--> statement-breakpoint
ALTER TABLE "tools" ADD COLUMN "title" text;--> statement-breakpoint
ALTER TABLE "tools" ADD COLUMN "output_schema" jsonb;--> statement-breakpoint
ALTER TABLE "tools" ADD COLUMN "annotations" jsonb;--> statement-breakpoint
ALTER TABLE "tool_catalogs" ADD CONSTRAINT "tool_catalogs_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "tool_catalogs" ADD CONSTRAINT "tool_catalogs_namespace_uuid_namespaces_uuid_fk" FOREIGN KEY ("namespace_uuid") REFERENCES "public"."namespaces"("uuid") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "tool_catalogs" ADD CONSTRAINT "tool_catalogs_mcp_server_uuid_mcp_servers_uuid_fk" FOREIGN KEY ("mcp_server_uuid") REFERENCES "public"."mcp_servers"("uuid") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "tool_catalogs_namespace_idx" ON "tool_catalogs" USING btree ("namespace_uuid");--> statement-breakpoint
CREATE INDEX "tool_catalogs_server_idx" ON "tool_catalogs" USING btree ("mcp_server_uuid");--> statement-breakpoint
CREATE INDEX "tool_catalogs_user_idx" ON "tool_catalogs" USING btree ("user_id");--> statement-breakpoint
CREATE INDEX "tool_catalogs_namespace_state_idx" ON "tool_catalogs" USING btree ("namespace_uuid","state");