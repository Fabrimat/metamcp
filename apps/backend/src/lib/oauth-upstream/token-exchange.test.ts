import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  discoverAuthorizationServerMetadata,
  exchangeAuthorizationCode,
  refreshAccessToken,
  resolveTokenEndpoint,
  resolveTokenEndpointAuthMethod,
  UpstreamTokenError,
  withExpiresAt,
} from "./token-exchange";

type FetchImpl = typeof fetch;

const jsonResponse = (status: number, body: unknown): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });

const textResponse = (status: number, body: string): Response =>
  new Response(body, {
    status,
    headers: { "Content-Type": "text/plain" },
  });

describe("exchangeAuthorizationCode", () => {
  const baseInput = {
    tokenEndpoint: "https://login.salesforce.com/services/oauth2/token",
    code: "AUTH_CODE_FROM_REDIRECT",
    codeVerifier: "VERIFIER_FROM_SESSION",
    redirectUri: "https://metamcp.example.com/fe-oauth/callback",
    clientId: "3MVG9.Salesforce",
    authMethod: "none" as const,
  };

  it.each([
    undefined,
    "https://resource.example/mcp",
    new URL("https://resource.example/mcp"),
  ])("sends resource only when supplied: %s", async (resource) => {
    const fetchImpl = vi.fn<FetchImpl>(async (_url, init) => {
      const body = init?.body as URLSearchParams;
      expect(body.get("resource")).toBe(
        resource ? "https://resource.example/mcp" : null,
      );
      if (resource)
        expect(body.toString()).toContain(
          "resource=https%3A%2F%2Fresource.example%2Fmcp",
        );
      return jsonResponse(200, { access_token: "AT", token_type: "Bearer" });
    });
    await exchangeAuthorizationCode({ ...baseInput, resource, fetchImpl });
  });

  it("POSTs the expected form-encoded body and persists tokens", async () => {
    const fetchImpl = vi.fn<FetchImpl>(async (url, init) => {
      expect(String(url)).toBe(baseInput.tokenEndpoint);
      expect(init?.method).toBe("POST");
      const body = init?.body as URLSearchParams;
      expect(body.get("grant_type")).toBe("authorization_code");
      expect(body.get("code")).toBe(baseInput.code);
      expect(body.get("code_verifier")).toBe(baseInput.codeVerifier);
      expect(body.get("redirect_uri")).toBe(baseInput.redirectUri);
      expect(body.get("client_id")).toBe(baseInput.clientId);
      const headers = init?.headers as Headers;
      expect(headers.get("Content-Type")).toBe(
        "application/x-www-form-urlencoded",
      );
      return jsonResponse(200, {
        access_token: "AT_xyz",
        token_type: "Bearer",
        expires_in: 3600,
        refresh_token: "RT_abc",
        scope: "api refresh_token",
      });
    });

    const tokens = await exchangeAuthorizationCode({ ...baseInput, fetchImpl });
    expect(tokens.access_token).toBe("AT_xyz");
    expect(tokens.token_type).toBe("Bearer");
    expect(tokens.expires_in).toBe(3600);
    expect(tokens.refresh_token).toBe("RT_abc");
    expect(tokens.scope).toBe("api refresh_token");
    expect(fetchImpl).toHaveBeenCalledOnce();
  });

  it("uses HTTP Basic auth for client_secret_basic", async () => {
    const fetchImpl = vi.fn<FetchImpl>(async (_url, init) => {
      const headers = init?.headers as Headers;
      const auth = headers.get("Authorization");
      expect(auth).toMatch(/^Basic /);
      // base64("3MVG9.Salesforce:shh") -> M01WRzkuU2FsZXNmb3JjZTpzaGg=
      const decoded = Buffer.from(
        (auth ?? "").replace("Basic ", ""),
        "base64",
      ).toString("utf8");
      expect(decoded).toBe("3MVG9.Salesforce:shh");
      // client_secret must NOT be in the body when using Basic
      const body = init?.body as URLSearchParams;
      expect(body.get("client_secret")).toBeNull();
      return jsonResponse(200, { access_token: "x", token_type: "Bearer" });
    });

    await exchangeAuthorizationCode({
      ...baseInput,
      authMethod: "client_secret_basic",
      clientSecret: "shh",
      fetchImpl,
    });
    expect(fetchImpl).toHaveBeenCalledOnce();
  });

  it("puts secret in body for client_secret_post", async () => {
    const fetchImpl = vi.fn<FetchImpl>(async (_url, init) => {
      const headers = init?.headers as Headers;
      expect(headers.get("Authorization")).toBeNull();
      const body = init?.body as URLSearchParams;
      expect(body.get("client_id")).toBe(baseInput.clientId);
      expect(body.get("client_secret")).toBe("shh");
      return jsonResponse(200, { access_token: "x", token_type: "Bearer" });
    });

    await exchangeAuthorizationCode({
      ...baseInput,
      authMethod: "client_secret_post",
      clientSecret: "shh",
      fetchImpl,
    });
  });

  it("throws a safe diagnostic on 400", async () => {
    const fetchImpl = vi.fn<FetchImpl>(async () =>
      jsonResponse(400, {
        error: "invalid_grant",
        error_description: "authentication failure",
      }),
    );

    const err = await exchangeAuthorizationCode({
      ...baseInput,
      fetchImpl,
    }).catch((e: unknown) => e);

    expect(err).toBeInstanceOf(UpstreamTokenError);
    expect((err as UpstreamTokenError).diagnostic.httpStatus).toBe(400);
    expect((err as UpstreamTokenError).diagnostic.oauthCode).toBe(
      "invalid_grant",
    );
    expect(JSON.stringify(err)).not.toContain("authentication failure");
  });

  it("throws UpstreamTokenError on 401 without parseable body", async () => {
    const fetchImpl = vi.fn<FetchImpl>(async () => textResponse(401, "nope"));
    const err = await exchangeAuthorizationCode({
      ...baseInput,
      fetchImpl,
    }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(UpstreamTokenError);
    expect((err as UpstreamTokenError).diagnostic.httpStatus).toBe(401);
    expect((err as UpstreamTokenError).diagnostic.oauthCode).toBe(
      "unknown_oauth_error",
    );
  });

  it("rejects 2xx responses missing access_token", async () => {
    const fetchImpl = vi.fn<FetchImpl>(async () =>
      jsonResponse(200, { token_type: "Bearer" }),
    );
    await expect(
      exchangeAuthorizationCode({ ...baseInput, fetchImpl }),
    ).rejects.toThrow(
      "The upstream service returned an invalid protocol response.",
    );
  });

  it("rejects 2xx responses missing token_type", async () => {
    const fetchImpl = vi.fn<FetchImpl>(async () =>
      jsonResponse(200, { access_token: "x" }),
    );
    await expect(
      exchangeAuthorizationCode({ ...baseInput, fetchImpl }),
    ).rejects.toThrow(
      "The upstream service returned an invalid protocol response.",
    );
  });

  it("rejects when client_secret_basic is selected without a secret", async () => {
    const fetchImpl = vi.fn<FetchImpl>(async () =>
      jsonResponse(200, { access_token: "x", token_type: "Bearer" }),
    );
    await expect(
      exchangeAuthorizationCode({
        ...baseInput,
        authMethod: "client_secret_basic",
        fetchImpl,
      }),
    ).rejects.toThrow("The OAuth client configuration is incomplete.");
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it("caps token POST time at 10 seconds and uses the shorter deadline", async () => {
    const timeout = vi.spyOn(AbortSignal, "timeout");
    const fetchImpl = vi.fn<FetchImpl>(async () =>
      jsonResponse(200, { access_token: "AT", token_type: "Bearer" }),
    );
    try {
      await exchangeAuthorizationCode({
        ...baseInput,
        deadlineAt: Date.now() + 60_000,
        fetchImpl,
      });
      expect(timeout).toHaveBeenLastCalledWith(10_000);
      expect(fetchImpl.mock.calls[0]?.[1]?.signal).toBeInstanceOf(AbortSignal);
      await exchangeAuthorizationCode({
        ...baseInput,
        deadlineAt: Date.now() - 1,
        fetchImpl,
      });
      expect(timeout).toHaveBeenLastCalledWith(1);
    } finally {
      timeout.mockRestore();
    }
  });

  it("maps an aborted POST to a fixed timeout without retaining fetch error", async () => {
    const fetchImpl = vi
      .fn<FetchImpl>()
      .mockRejectedValue(
        new DOMException("secret-failure-sentinel", "TimeoutError"),
      );
    const error = await exchangeAuthorizationCode({
      ...baseInput,
      fetchImpl,
    }).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(UpstreamTokenError);
    expect((error as UpstreamTokenError).failureCode).toBe("timeout");
    expect(JSON.stringify(error)).not.toContain("secret-failure-sentinel");
  });
});

describe("refreshAccessToken", () => {
  it.each([
    undefined,
    "https://resource.example/mcp",
    new URL("https://resource.example/mcp"),
  ])("sends resource only when supplied: %s", async (resource) => {
    const fetchImpl = vi.fn<FetchImpl>(async (_url, init) => {
      const body = init?.body as URLSearchParams;
      expect(body.get("resource")).toBe(
        resource ? "https://resource.example/mcp" : null,
      );
      if (resource)
        expect(body.toString()).toContain(
          "resource=https%3A%2F%2Fresource.example%2Fmcp",
        );
      return jsonResponse(200, { access_token: "AT", token_type: "Bearer" });
    });
    await refreshAccessToken({
      tokenEndpoint: "https://auth.example/token",
      refreshToken: "RT",
      clientId: "client",
      authMethod: "none",
      resource,
      fetchImpl,
    });
  });
  it("preserves the original refresh_token when the upstream omits it", async () => {
    const fetchImpl = vi.fn<FetchImpl>(async (_url, init) => {
      const body = init?.body as URLSearchParams;
      expect(body.get("grant_type")).toBe("refresh_token");
      expect(body.get("refresh_token")).toBe("RT_original");
      return jsonResponse(200, {
        access_token: "AT_new",
        token_type: "Bearer",
        expires_in: 3600,
      });
    });

    const tokens = await refreshAccessToken({
      tokenEndpoint: "https://example.com/token",
      refreshToken: "RT_original",
      clientId: "client-1",
      authMethod: "none",
      fetchImpl,
    });
    expect(tokens.access_token).toBe("AT_new");
    expect(tokens.refresh_token).toBe("RT_original");
  });

  it("uses the new refresh_token when the upstream rotates it", async () => {
    const fetchImpl = vi.fn<FetchImpl>(async () =>
      jsonResponse(200, {
        access_token: "AT_new",
        token_type: "Bearer",
        refresh_token: "RT_rotated",
      }),
    );

    const tokens = await refreshAccessToken({
      tokenEndpoint: "https://example.com/token",
      refreshToken: "RT_original",
      clientId: "client-1",
      authMethod: "none",
      fetchImpl,
    });
    expect(tokens.refresh_token).toBe("RT_rotated");
  });

  it("surfaces 400 invalid_grant for revoked refresh tokens", async () => {
    const fetchImpl = vi.fn<FetchImpl>(async () =>
      jsonResponse(400, {
        error: "invalid_grant",
        error_description: "Refresh token revoked",
      }),
    );

    const err = await refreshAccessToken({
      tokenEndpoint: "https://example.com/token",
      refreshToken: "RT_revoked",
      clientId: "client-1",
      authMethod: "none",
      fetchImpl,
    }).catch((e: unknown) => e);

    expect(err).toBeInstanceOf(UpstreamTokenError);
    expect((err as UpstreamTokenError).diagnostic.oauthCode).toBe(
      "invalid_grant",
    );
  });
});

describe("withExpiresAt", () => {
  it("computes an absolute expiry from expires_in at the current moment", () => {
    const before = Date.now();
    const result = withExpiresAt({
      access_token: "AT",
      token_type: "Bearer",
      expires_in: 3600,
    });
    const after = Date.now();
    expect(result.expires_at).toBeDefined();
    expect(result.expires_at as number).toBeGreaterThanOrEqual(
      before + 3600 * 1000,
    );
    expect(result.expires_at as number).toBeLessThanOrEqual(
      after + 3600 * 1000,
    );
  });

  it("leaves expires_at unset when expires_in is omitted (RFC 6749: OPTIONAL)", () => {
    const result = withExpiresAt({
      access_token: "AT",
      token_type: "Bearer",
    });
    expect(result.expires_at).toBeUndefined();
    expect("expires_at" in result).toBe(false);
  });

  it("does not mutate the input object", () => {
    const input = { access_token: "AT", token_type: "Bearer", expires_in: 60 };
    const result = withExpiresAt(input);
    expect(input).not.toHaveProperty("expires_at");
    expect(result).not.toBe(input);
  });
});

describe("discoverAuthorizationServerMetadata", () => {
  it("returns the metadata on 2xx", async () => {
    const fetchImpl = vi.fn<FetchImpl>(async (url) => {
      expect(String(url)).toBe(
        "https://api.example.com/.well-known/oauth-authorization-server",
      );
      return jsonResponse(200, {
        issuer: "https://api.example.com",
        token_endpoint: "https://api.example.com/oauth/token",
        authorization_endpoint: "https://api.example.com/oauth/authorize",
      });
    });

    const metadata = await discoverAuthorizationServerMetadata(
      "https://api.example.com/mcp",
      fetchImpl,
    );
    expect(metadata?.token_endpoint).toBe(
      "https://api.example.com/oauth/token",
    );
  });

  it("returns null on 404", async () => {
    const fetchImpl = vi.fn<FetchImpl>(async () => textResponse(404, ""));
    const metadata = await discoverAuthorizationServerMetadata(
      "https://api.example.com/mcp",
      fetchImpl,
    );
    expect(metadata).toBeNull();
  });

  it("returns null when fetch throws (CORS, DNS, ...)", async () => {
    const fetchImpl = vi.fn<FetchImpl>(async () => {
      throw new Error("network error");
    });
    const metadata = await discoverAuthorizationServerMetadata(
      "https://api.example.com",
      fetchImpl,
    );
    expect(metadata).toBeNull();
  });

  it("THROWS on 2xx with non-JSON body (real upstream bug, not absence)", async () => {
    const fetchImpl = vi.fn<FetchImpl>(
      async () => new Response("<html>not json</html>", { status: 200 }),
    );
    await expect(
      discoverAuthorizationServerMetadata(
        "https://api.example.com/mcp",
        fetchImpl,
      ),
    ).rejects.toThrow(
      "The upstream service returned an invalid protocol response.",
    );
  });

  it("THROWS on 2xx with a JSON primitive (not an object)", async () => {
    const fetchImpl = vi.fn<FetchImpl>(async () => jsonResponse(200, "string"));
    await expect(
      discoverAuthorizationServerMetadata(
        "https://api.example.com/mcp",
        fetchImpl,
      ),
    ).rejects.toThrow(
      "The upstream service returned an invalid protocol response.",
    );
  });
});

describe("resolveTokenEndpoint", () => {
  it("prefers client_information.token_endpoint when set", () => {
    expect(
      resolveTokenEndpoint({
        clientInformation: { token_endpoint: "https://upstream/oauth/token" },
        discovered: { token_endpoint: "https://discovered/token" },
        serverUrl: "https://server/mcp",
      }),
    ).toBe("https://upstream/oauth/token");
  });

  it("falls back to discovered token_endpoint when client_information lacks it", () => {
    expect(
      resolveTokenEndpoint({
        clientInformation: { client_id: "x" },
        discovered: { token_endpoint: "https://discovered/token" },
        serverUrl: "https://server/mcp",
      }),
    ).toBe("https://discovered/token");
  });

  it("falls back to <serverUrl>/token when neither source has an endpoint", () => {
    expect(
      resolveTokenEndpoint({
        clientInformation: null,
        discovered: null,
        serverUrl: "https://server.example.com/mcp",
      }),
    ).toBe("https://server.example.com/token");
  });
});

describe("resolveTokenEndpointAuthMethod", () => {
  beforeEach(() => {});
  afterEach(() => {});

  it("honors explicit client_information.token_endpoint_auth_method", () => {
    expect(
      resolveTokenEndpointAuthMethod({
        clientInformation: {
          token_endpoint_auth_method: "client_secret_post",
        },
        discovered: null,
        hasSecret: true,
      }),
    ).toBe("client_secret_post");
  });

  it("falls back to server-supported when client_information is silent", () => {
    expect(
      resolveTokenEndpointAuthMethod({
        clientInformation: null,
        discovered: {
          token_endpoint_auth_methods_supported: ["client_secret_basic"],
        },
        hasSecret: true,
      }),
    ).toBe("client_secret_basic");
  });

  it("falls back to none for public PKCE clients", () => {
    expect(
      resolveTokenEndpointAuthMethod({
        clientInformation: null,
        discovered: null,
        hasSecret: false,
      }),
    ).toBe("none");
  });

  it("rejects advertised confidential authentication without a saved secret", () => {
    expect(() =>
      resolveTokenEndpointAuthMethod({
        clientInformation: { client_id: "registered" },
        discovered: {
          token_endpoint_auth_methods_supported: ["client_secret_basic"],
        },
        hasSecret: false,
      }),
    ).toThrowError(
      expect.objectContaining({ failureCode: "invalid_configuration" }),
    );
  });

  it("prefers advertised Basic over post when a secret is present", () => {
    expect(
      resolveTokenEndpointAuthMethod({
        clientInformation: { client_id: "registered" },
        discovered: {
          token_endpoint_auth_methods_supported: [
            "client_secret_post",
            "client_secret_basic",
          ],
        },
        hasSecret: true,
      }),
    ).toBe("client_secret_basic");
  });

  it("rejects unsupported advertised authentication rather than inventing Basic", () => {
    expect(() =>
      resolveTokenEndpointAuthMethod({
        clientInformation: { client_id: "registered" },
        discovered: {
          token_endpoint_auth_methods_supported: ["private_key_jwt"],
        },
        hasSecret: true,
      }),
    ).toThrowError(
      expect.objectContaining({ failureCode: "invalid_configuration" }),
    );
  });
});
