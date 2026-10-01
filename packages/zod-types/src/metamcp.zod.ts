import { z } from "zod";

import { McpServerTypeEnum } from "./mcp-servers.zod";
import { OAuthAuthorizationStateSchema, OAuthTokensSchema } from "./oauth.zod";

export const IOTypeSchema = z.enum(["overlapped", "pipe", "ignore", "inherit"]);

export const ServerParametersSchema = z.object({
  uuid: z.string(),
  name: z.string(),
  description: z.string(),
  type: McpServerTypeEnum.optional().default(McpServerTypeEnum.enum.STDIO),
  command: z.string().nullable().optional(),
  args: z.array(z.string()).nullable().optional(),
  env: z.record(z.string(), z.string()).nullable().optional(),
  stderr: IOTypeSchema.optional().default(IOTypeSchema.enum.ignore),
  url: z.string().nullable().optional(),
  created_at: z.string(),
  status: z.string(),
  error_status: z.string().optional(),
  oauth_tokens: OAuthTokensSchema.nullable().optional(),
  oauth_user_id: z.string().optional(),
  oauth_credential_uuid: z.string().uuid().optional(),
  oauth_token_generation: z.number().int().nonnegative().optional(),
  oauth_authorization_state: OAuthAuthorizationStateSchema.optional(),
  oauth_required: z.boolean().optional(),
  bearerToken: z.string().nullable().optional(),
  headers: z.record(z.string(), z.string()).nullable().optional(),
  forward_headers: z.record(z.string(), z.string()).optional(),
});

export type ServerParameters = z.infer<typeof ServerParametersSchema>;
