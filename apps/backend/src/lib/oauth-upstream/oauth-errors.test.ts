import { describe, expect, it, vi } from "vitest";

import {
  isStructuredUnauthorized,
  OAuthExecutionError,
  safeOAuthDiagnostic,
} from "./oauth-errors";
import { refreshAccessToken } from "./token-exchange";

async function captureTokenError(response: Response): Promise<OAuthExecutionError> {
  const error = await refreshAccessToken({
    tokenEndpoint: "https://example.test/token",
    refreshToken: "refresh-token-sentinel",
    clientId: "client",
    clientSecret: "client-secret-sentinel",
    authMethod: "client_secret_basic",
    fetchImpl: vi.fn<typeof fetch>().mockResolvedValue(response),
  }).catch((caught: unknown) => caught);
  expect(error).toBeInstanceOf(OAuthExecutionError);
  return error as OAuthExecutionError;
}

describe("safe OAuth diagnostics", () => {
  it("maps unknown provider codes and discards descriptions", async () => {
    const error = await captureTokenError(
      new Response(
        JSON.stringify({
          error: "vendor_secret_code",
          error_description: "client_secret=do-not-log",
        }),
        {
          status: 400,
          headers: {
            "content-type": "application/json; charset=utf-8",
            "x-request-id": "req_123",
          },
        },
      ),
    );
    expect(error.diagnostic).toEqual({
      httpStatus: 400,
      mediaType: "application/json",
      oauthCode: "unknown_oauth_error",
      correlationId: "req_123",
    });
    expect(JSON.stringify(error)).not.toContain("do-not-log");
  });

  it("does not infer authentication from message text", () => {
    expect(isStructuredUnauthorized(new Error("HTTP 401 Unauthorized"))).toBe(false);
    expect(isStructuredUnauthorized({ status: 401 })).toBe(true);
    expect(isStructuredUnauthorized({ status: 403 })).toBe(false);
    expect(isStructuredUnauthorized({ status: 403, oauthCode: "invalid_token" })).toBe(true);
    expect(isStructuredUnauthorized({ diagnostic: { httpStatus: 403, oauthCode: "invalid_client" } })).toBe(false);
  });

  it("uses only valid media types and correlation headers", () => {
    const response = new Response("{}", {
      status: 429,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "x-request-id": "bad id with spaces",
        "x-correlation-id": "safe-id:123",
      },
    });
    expect(safeOAuthDiagnostic(response, { error: "temporarily_unavailable", error_description: "secret" }))
      .toEqual({
        httpStatus: 429,
        mediaType: "application/json",
        oauthCode: "temporarily_unavailable",
        correlationId: "safe-id:123",
      });
    const malicious = new Response("{}", {
      status: 400,
      headers: {
        "content-type": "text/html?token=secret",
        "x-request-id": "x".repeat(129),
      },
    });
    expect(safeOAuthDiagnostic(malicious, { error: "secret" })).toEqual({
      httpStatus: 400,
      oauthCode: "unknown_oauth_error",
    });
  });

  it("never serializes raw response or request values", async () => {
    const sentinels = [
      "refresh-token-sentinel",
      "client-secret-sentinel",
      "authorization-header-sentinel",
      "raw-html-sentinel",
      "provider-description-sentinel",
      "raw-error-object-sentinel",
      "tool-arguments-sentinel",
    ];
    const error = await captureTokenError(
      new Response(
        `<html>raw-html-sentinel provider-description-sentinel raw-error-object-sentinel tool-arguments-sentinel</html>`,
        {
          status: 502,
          headers: {
            "content-type": "text/html; authorization-header-sentinel",
            "x-request-id": "authorization-header-sentinel tool-arguments-sentinel",
          },
        },
      ),
    );
    const serialized = JSON.stringify(error);
    for (const sentinel of sentinels) expect(serialized).not.toContain(sentinel);
    expect(error.message).toBe("The upstream service is temporarily unavailable.");
  });
});
