// Only these local values may cross an OAuth execution or logging boundary.
export type KnownOAuthErrorCode =
  | "invalid_request"
  | "invalid_client"
  | "invalid_grant"
  | "unauthorized_client"
  | "unsupported_grant_type"
  | "invalid_scope"
  | "invalid_token"
  | "expired_token"
  | "insufficient_scope"
  | "temporarily_unavailable"
  | "server_error"
  | "unknown_oauth_error";

export type OAuthExecutionFailureCode =
  | "reauthorization_required"
  | "temporary_upstream_failure"
  | "timeout"
  | "invalid_configuration"
  | "protocol_error";

export const FIXED_OAUTH_MESSAGES: Record<OAuthExecutionFailureCode, string> = {
  reauthorization_required: "Authorization must be renewed.",
  temporary_upstream_failure: "The upstream service is temporarily unavailable.",
  timeout: "The upstream operation timed out.",
  invalid_configuration: "The OAuth client configuration is incomplete.",
  protocol_error: "The upstream service returned an invalid protocol response.",
};

export interface SafeOAuthDiagnostic {
  httpStatus?: number;
  mediaType?: string;
  oauthCode?: KnownOAuthErrorCode;
  correlationId?: string;
}

const knownCodes = new Set<KnownOAuthErrorCode>([
  "invalid_request", "invalid_client", "invalid_grant", "unauthorized_client",
  "unsupported_grant_type", "invalid_scope", "invalid_token", "expired_token",
  "insufficient_scope", "temporarily_unavailable", "server_error",
]);

export function normalizeOAuthCode(value: unknown): KnownOAuthErrorCode {
  return typeof value === "string" && knownCodes.has(value as KnownOAuthErrorCode)
    ? value as KnownOAuthErrorCode
    : "unknown_oauth_error";
}

export function safeOAuthDiagnostic(response: Response, payload: unknown): SafeOAuthDiagnostic {
  const diagnostic: SafeOAuthDiagnostic = { httpStatus: response.status };
  const mediaType = response.headers.get("content-type")?.split(";", 1)[0]?.trim().toLowerCase();
  if (mediaType && /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/.test(mediaType)) {
    diagnostic.mediaType = mediaType;
  }
  const code = payload && typeof payload === "object" && !Array.isArray(payload)
    ? (payload as Record<string, unknown>).error : undefined;
  diagnostic.oauthCode = normalizeOAuthCode(code);
  for (const header of ["x-request-id", "x-correlation-id"]) {
    const id = response.headers.get(header);
    if (id && /^[A-Za-z0-9._:-]{1,128}$/.test(id)) {
      diagnostic.correlationId = id;
      break;
    }
  }
  return diagnostic;
}

export class OAuthExecutionError extends Error {
  readonly failureCode: OAuthExecutionFailureCode;
  readonly diagnostic: SafeOAuthDiagnostic;

  constructor(failureCode: OAuthExecutionFailureCode, diagnostic: SafeOAuthDiagnostic = {}) {
    super(FIXED_OAUTH_MESSAGES[failureCode]);
    this.name = "OAuthExecutionError";
    this.failureCode = failureCode;
    this.diagnostic = diagnostic;
  }
}

// Deliberately inspect fields only. SDK error messages can contain raw bodies.
export function isStructuredUnauthorized(error: unknown): boolean {
  if (!error || typeof error !== "object") return false;
  const record = error as Record<string, unknown>;
  const diagnostic = record.diagnostic && typeof record.diagnostic === "object"
    ? record.diagnostic as Record<string, unknown> : null;
  const status = diagnostic?.httpStatus ?? record.status ?? record.statusCode;
  if (status === 401) return true;
  return status === 403 && ["invalid_token", "expired_token", "invalid_grant", "insufficient_scope"]
    .includes(String(diagnostic?.oauthCode ?? record.oauthCode ?? ""));
}
