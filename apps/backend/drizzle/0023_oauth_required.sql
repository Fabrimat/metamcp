ALTER TABLE "mcp_servers" ADD COLUMN "oauth_required" boolean DEFAULT false NOT NULL;
--> statement-breakpoint
UPDATE "mcp_servers" AS server
SET "oauth_required" = true
WHERE EXISTS (
  SELECT 1 FROM "oauth_sessions" AS session
  WHERE session."mcp_server_uuid" = server."uuid"
);
