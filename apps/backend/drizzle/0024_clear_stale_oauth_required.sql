-- 0023 marked every server with any oauth_sessions row as OAuth-required,
-- including rows left by an authorization attempt that never completed
-- (no token, no registered client_id). For a server with static auth that
-- marker makes MetaMCP ignore its bearer token and demand an OAuth flow the
-- upstream may not support. Clear it where nothing ever completed OAuth.
UPDATE "mcp_servers" AS server
SET "oauth_required" = false
WHERE server."oauth_required"
  AND (
    COALESCE(server."bearer_token", '') <> ''
    OR EXISTS (
      SELECT 1 FROM jsonb_object_keys(COALESCE(server."headers", '{}'::jsonb)) AS header_name
      WHERE lower(header_name) = 'authorization'
    )
  )
  AND COALESCE(server."redirect_uri", '') = ''
  AND NOT EXISTS (
    SELECT 1 FROM "oauth_sessions" AS session
    WHERE session."mcp_server_uuid" = server."uuid"
      AND (session."tokens" IS NOT NULL OR session."client_information" ? 'client_id')
  );
