import {
  auth,
  type OAuthDiscoveryState,
} from "@modelcontextprotocol/sdk/client/auth.js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { resolveOAuthTokenContext } from "./token-exchange";

const { catalogInvalidate, emitChanged } = vi.hoisted(() => ({
  catalogInvalidate: vi.fn().mockResolvedValue(undefined),
  emitChanged: vi.fn(),
}));
vi.mock("../../db", () => ({
  db: { transaction: (work: (tx: object) => Promise<unknown>) => work({}) },
}));
vi.mock("../../db/repositories/namespace-mappings.repo", () => ({
  namespaceMappingsRepository: {
    findNamespacesByServerUuid: vi.fn().mockResolvedValue(["namespace"]),
  },
}));
vi.mock("../../db/repositories/tool-catalogs.repo", () => ({
  ToolCatalogRepository: class {
    invalidateByServerAndUser = catalogInvalidate;
  },
}));
vi.mock("../metamcp/tool-catalog/events", () => ({
  toolCatalogEvents: { emitChanged },
}));

vi.mock("../../db/repositories", () => ({
  oauthSessionsRepository: {
    findCredential: vi.fn(),
    findByMcpServerAndUser: vi.fn(),
    upsert: vi.fn(),
    saveDynamicClientInformation: vi.fn(),
    saveAuthorizationArtifacts: vi.fn(),
  },
}));

vi.mock("../../utils/logger", () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
}));

const SERVER = "00000000-0000-4000-8000-000000000003";
const USER = "user-a";
const ORIGINAL_METADATA_URL = process.env.OAUTH_CLIENT_METADATA_URL;

describe("OAuthUpstreamClientProvider user-scoped persistence", () => {
  beforeEach(() => {
    delete process.env.OAUTH_CLIENT_METADATA_URL;
    vi.clearAllMocks();
    vi.spyOn(globalThis, "fetch").mockImplementation(
      async () => new Response("No resource metadata", { status: 404 }),
    );
  });
  afterEach(() => {
    if (ORIGINAL_METADATA_URL === undefined)
      delete process.env.OAUTH_CLIENT_METADATA_URL;
    else process.env.OAUTH_CLIENT_METADATA_URL = ORIGINAL_METADATA_URL;
    vi.restoreAllMocks();
  });

  const load = async (
    redirectUriOverride: string | null = "http://127.0.0.1:3456/callback",
    serverUrl = "https://mcp.example.com/mcp",
  ) => {
    const repositories = await import("../../db/repositories");
    const { OAuthUpstreamClientProvider } = await import("./provider");
    const saveDynamicClientInformation = repositories.oauthSessionsRepository
      .saveDynamicClientInformation as ReturnType<typeof vi.fn>;
    saveDynamicClientInformation.mockResolvedValue(true);
    vi.mocked(
      repositories.oauthSessionsRepository.findCredential,
    ).mockResolvedValue(undefined);
    return {
      provider: new OAuthUpstreamClientProvider({
        mcpServerUuid: SERVER,
        userId: USER,
        serverUrl,
        redirectUriOverride,
      }),
      findByMcpServerAndUser: repositories.oauthSessionsRepository
        .findByMcpServerAndUser as ReturnType<typeof vi.fn>,
      upsert: repositories.oauthSessionsRepository
        .saveAuthorizationArtifacts as ReturnType<typeof vi.fn>,
      saveDynamicClientInformation,
    };
  };

  it("exposes CIMD as both client metadata URL and redirect URL", async () => {
    process.env.OAUTH_CLIENT_METADATA_URL =
      "https://oauth.example/oauth/client-metadata";
    const { provider } = await load(null);

    expect(provider.clientMetadataUrl).toBe(
      "https://oauth.example/oauth/client-metadata",
    );
    expect(provider.redirectUrl).toBe(
      "https://oauth.example/oauth/client-metadata",
    );
    expect(provider.clientMetadata.redirect_uris).toEqual([
      "https://oauth.example/oauth/client-metadata",
    ]);
  });

  it("honors an explicit Reclaim public method over the confidential compatibility default", async () => {
    const { provider, findByMcpServerAndUser } = await load(
      "http://127.0.0.1:3456/callback",
      "https://mcp.reclaim.ai/",
    );
    findByMcpServerAndUser.mockResolvedValue({
      discovery_state: {
        authorizationServerUrl: "https://mcp.reclaim.ai",
        authorizationServerMetadata: {
          issuer: "https://mcp.reclaim.ai",
          authorization_endpoint: "https://mcp.reclaim.ai/authorize",
          token_endpoint: "https://mcp.reclaim.ai/token",
          response_types_supported: ["code"],
          token_endpoint_auth_methods_supported: ["none"],
        },
      },
    });
    await provider.discoveryState();
    expect(provider.clientMetadata.token_endpoint_auth_method).toBe("none");
  });

  it("rejects unsupported Reclaim DCR authentication before registration", async () => {
    const { provider, findByMcpServerAndUser } = await load(
      "http://127.0.0.1:3456/callback",
      "https://mcp.reclaim.ai/",
    );
    findByMcpServerAndUser.mockResolvedValue({
      discovery_state: {
        authorizationServerUrl: "https://mcp.reclaim.ai",
        authorizationServerMetadata: {
          issuer: "https://mcp.reclaim.ai",
          authorization_endpoint: "https://mcp.reclaim.ai/authorize",
          token_endpoint: "https://mcp.reclaim.ai/token",
          registration_endpoint: "https://mcp.reclaim.ai/register",
          response_types_supported: ["code"],
          token_endpoint_auth_methods_supported: ["private_key_jwt"],
        },
      },
    });
    await provider.discoveryState();
    expect(() => provider.clientMetadata).toThrowError(
      expect.objectContaining({ failureCode: "invalid_configuration" }),
    );
  });

  it("does not reuse a matching URL-based client after discovery refuses CIMD", async () => {
    const metadataUrl = "https://oauth.example/oauth/client-metadata";
    process.env.OAUTH_CLIENT_METADATA_URL = metadataUrl;
    const { provider, findByMcpServerAndUser } = await load(
      null,
      "https://api.elevenlabs.io/v1/mcp",
    );
    findByMcpServerAndUser.mockResolvedValue({
      client_information: {
        client_id: metadataUrl,
        _metamcp_registration: "url_based",
      },
      discovery_state: {
        authorizationServerUrl: "https://api.elevenlabs.io",
        authorizationServerMetadata: {
          issuer: "https://api.elevenlabs.io",
          authorization_endpoint: "https://api.elevenlabs.io/oauth/authorize",
          token_endpoint: "https://api.elevenlabs.io/oauth/token",
          registration_endpoint: "https://api.elevenlabs.io/register",
          response_types_supported: ["code"],
          client_id_metadata_document_supported: false,
        },
      },
    });
    await provider.discoveryState();
    await expect(provider.clientInformation()).resolves.toBeUndefined();
  });

  it("disables CIMD when the server has a redirect override", async () => {
    process.env.OAUTH_CLIENT_METADATA_URL =
      "https://oauth.example/oauth/client-metadata";
    const { provider } = await load("http://127.0.0.1:4567/callback");

    expect(provider.clientMetadataUrl).toBeUndefined();
    expect(provider.redirectUrl).toBe("http://127.0.0.1:4567/callback");
  });

  it("persists URL-based client information with byte-identical identifiers", async () => {
    const metadataUrl = "https://oauth.example/oauth/client-metadata";
    process.env.OAUTH_CLIENT_METADATA_URL = metadataUrl;
    const { provider, saveDynamicClientInformation } = await load(null);

    await provider.saveClientInformation({ client_id: metadataUrl });

    expect(saveDynamicClientInformation).toHaveBeenCalledWith(
      SERVER,
      USER,
      {
        client_id: metadataUrl,
        _metamcp_registration: "url_based",
        redirect_uris: [metadataUrl],
        token_endpoint_auth_method: "none",
      },
      expect.any(Object),
    );
    expect(catalogInvalidate).toHaveBeenCalledExactlyOnceWith(SERVER, USER);
    expect(emitChanged).toHaveBeenCalledExactlyOnceWith("namespace");
  });

  it("does not invalidate when dynamic client information is unchanged", async () => {
    const { provider } = await load();
    const { oauthSessionsRepository } = await import("../../db/repositories");
    vi.mocked(oauthSessionsRepository.findCredential).mockResolvedValue({
      client_information: {
        client_id: "client",
        _metamcp_registration: "dynamic",
        redirect_uris: [provider.redirectUrl],
      },
    } as never);
    await provider.saveClientInformation({ client_id: "client" });
    expect(catalogInvalidate).not.toHaveBeenCalled();
    expect(emitChanged).not.toHaveBeenCalled();
  });

  it("does not emit when dynamic registration invalidation fails", async () => {
    const { provider } = await load();
    catalogInvalidate.mockRejectedValueOnce(new Error("catalog unavailable"));
    await expect(
      provider.saveClientInformation({ client_id: "new-client" }),
    ).rejects.toThrow("catalog unavailable");
    expect(emitChanged).not.toHaveBeenCalled();
  });

  it("treats a URL-based registration for an old metadata URL as stale", async () => {
    process.env.OAUTH_CLIENT_METADATA_URL =
      "https://new.example/oauth/client-metadata";
    const { provider, findByMcpServerAndUser } = await load(null);
    findByMcpServerAndUser.mockResolvedValue({
      client_information: {
        client_id: "https://old.example/oauth/client-metadata",
        _metamcp_registration: "url_based",
      },
    });

    await expect(provider.clientInformation()).resolves.toBeUndefined();
  });

  it("keeps existing manual client information authoritative over CIMD", async () => {
    process.env.OAUTH_CLIENT_METADATA_URL =
      "https://oauth.example/oauth/client-metadata";
    const { provider, findByMcpServerAndUser } = await load(null);
    findByMcpServerAndUser.mockResolvedValue({
      client_information: {
        client_id: "manual-client",
        _metamcp_registration: "manual",
        redirect_uris: ["https://manual.example/callback"],
      },
      discovery_state: {
        authorizationServerUrl: "https://mcp.example.com",
        authorizationServerMetadata: {
          issuer: "https://mcp.example.com",
          authorization_endpoint: "https://mcp.example.com/authorize",
          token_endpoint: "https://mcp.example.com/token",
          response_types_supported: ["code"],
          client_id_metadata_document_supported: false,
        },
      },
    });

    await provider.discoveryState();
    await expect(provider.clientInformation()).resolves.toMatchObject({
      client_id: "manual-client",
      _metamcp_registration: "manual",
    });
  });

  it("loads client information with the composite server and user key", async () => {
    const { provider, findByMcpServerAndUser } = await load();
    findByMcpServerAndUser.mockResolvedValueOnce({
      client_information: { client_id: "caller-client" },
    });
    await expect(provider.clientInformation()).resolves.toMatchObject({
      client_id: "caller-client",
    });
    expect(findByMcpServerAndUser).toHaveBeenCalledWith(SERVER, USER);
  });

  it("does not expose quarantined legacy client information to the SDK", async () => {
    const { provider, findByMcpServerAndUser } = await load();
    findByMcpServerAndUser.mockResolvedValueOnce({
      client_information: {
        client_id: "legacy-client",
        client_secret: "legacy-secret",
        _metamcp_registration: "legacy_unconfirmed",
      },
    });

    await expect(provider.clientInformation()).resolves.toBeUndefined();
  });

  it("does not derive or reuse discovery for quarantined legacy clients", async () => {
    const { provider, findByMcpServerAndUser } = await load();
    findByMcpServerAndUser.mockResolvedValue({
      client_information: {
        client_id: "legacy-client",
        authorization_endpoint: "https://configured.example/authorize",
        token_endpoint: "https://configured.example/token",
        _metamcp_registration: "legacy_unconfirmed",
      },
      discovery_state: { authorizationServerUrl: "https://stale.example" },
    });

    await expect(provider.discoveryState()).resolves.toBeUndefined();
  });

  it("fails closed when redirect invalidation quarantines during DCR", async () => {
    const { provider, saveDynamicClientInformation, upsert } = await load();
    saveDynamicClientInformation.mockResolvedValue(false);

    await expect(
      provider.saveClientInformation({ client_id: "late-dcr-client" }),
    ).rejects.toMatchObject({
      code: "oauth_client_confirmation_required",
    });
    expect(upsert).not.toHaveBeenCalled();
  });

  it("writes verifier state with the caller user id", async () => {
    const { provider, upsert } = await load();
    const state = await provider.state();
    await provider.saveCodeVerifier("pkce-verifier");

    expect(upsert).toHaveBeenCalledWith({
      mcp_server_uuid: SERVER,
      user_id: USER,
      codeVerifier: "pkce-verifier",
      expectedState: state,
    });
  });

  it("persists a self-identifying state for the current server", async () => {
    const { provider, upsert } = await load();
    const state = await provider.state();
    expect(state).toMatch(
      new RegExp(`^upstream\\.${SERVER}\\.[0-9]{13}\\.[A-Za-z0-9_-]{43}$`),
    );
    expect(upsert).not.toHaveBeenCalled();
  });

  it("interleaved starts publish each state only with its own verifier", async () => {
    const { provider: first, upsert } = await load();
    const { provider: second } = await load();
    const writes: Record<string, unknown>[] = [];
    upsert.mockImplementation(async (input) => {
      writes.push(input);
      return input;
    });
    const stateA = await first.state();
    const stateB = await second.state();
    await second.saveCodeVerifier("verifier-B");
    await first.saveCodeVerifier("verifier-A");
    expect(writes.filter((row) => row.expectedState)).toEqual([
      {
        mcp_server_uuid: SERVER,
        user_id: USER,
        expectedState: stateB,
        codeVerifier: "verifier-B",
      },
      {
        mcp_server_uuid: SERVER,
        user_id: USER,
        expectedState: stateA,
        codeVerifier: "verifier-A",
      },
    ]);
  });

  it("prefers complete pre-registered endpoints over stale discovery", async () => {
    const { provider, findByMcpServerAndUser } = await load();
    findByMcpServerAndUser.mockResolvedValue({
      client_information: {
        client_id: "client",
        authorization_endpoint: "https://configured.example/authorize",
        token_endpoint: "https://configured.example/token",
      },
      discovery_state: { authorizationServerUrl: "https://stale.example" },
    });
    expect(await provider.discoveryState()).toMatchObject({
      authorizationServerUrl: "https://configured.example",
      authorizationServerMetadata: {
        token_endpoint: "https://configured.example/token",
      },
    });
    expect((await provider.discoveryState())?.resourceMetadata).toBeUndefined();
  });

  it("persists pre-registered discovery when preparing an authorization redirect", async () => {
    const { provider, findByMcpServerAndUser, upsert } = await load();
    findByMcpServerAndUser.mockResolvedValue({
      client_information: {
        client_id: "client",
        authorization_endpoint: "https://configured.example/authorize",
        token_endpoint: "https://configured.example/token",
      },
    });
    await auth(provider, { serverUrl: "https://mcp.example.com/mcp" });
    expect(provider.authorizationUrl?.searchParams.get("resource")).toBe(null);
    expect(upsert).toHaveBeenCalledWith({
      mcp_server_uuid: SERVER,
      user_id: USER,
      discoveryState: expect.objectContaining({
        authorizationServerUrl: "https://configured.example",
      }),
    });
    const persisted = upsert.mock.calls.find(
      ([input]) => input.discoveryState,
    )?.[0].discoveryState;
    expect(persisted.resourceMetadata).toBeUndefined();
  });

  it("preserves genuine persisted resource metadata when overriding authorization endpoints", async () => {
    const { provider, findByMcpServerAndUser, upsert } = await load();
    const resourceMetadata = {
      resource: "https://mcp.example.com/",
      scopes_supported: ["read"],
    };
    findByMcpServerAndUser.mockResolvedValue({
      client_information: {
        client_id: "client",
        authorization_endpoint: "https://configured.example/authorize",
        token_endpoint: "https://configured.example/token",
      },
      discovery_state: {
        authorizationServerUrl: "https://stale.example",
        resourceMetadata,
        resourceMetadataUrl:
          "https://mcp.example.com/.well-known/oauth-protected-resource",
      },
    });
    await auth(provider, { serverUrl: "https://mcp.example.com/mcp" });
    expect(provider.authorizationUrl?.searchParams.get("resource")).toBe(
      "https://mcp.example.com/",
    );
    expect(upsert).toHaveBeenCalledWith({
      mcp_server_uuid: SERVER,
      user_id: USER,
      discoveryState: expect.objectContaining({
        authorizationServerUrl: "https://configured.example",
        resourceMetadata,
        resourceMetadataUrl:
          "https://mcp.example.com/.well-known/oauth-protected-resource",
      }),
    });
    expect(fetch).not.toHaveBeenCalled();
  });

  it("fails SDK authorization when cached protected resource metadata is incompatible", async () => {
    const { provider, findByMcpServerAndUser } = await load();
    findByMcpServerAndUser.mockResolvedValue({
      client_information: { client_id: "client" },
      discovery_state: {
        authorizationServerUrl: "https://auth.example.com",
        authorizationServerMetadata: {
          issuer: "https://auth.example.com",
          authorization_endpoint: "https://auth.example.com/authorize",
          token_endpoint: "https://auth.example.com/token",
          response_types_supported: ["code"],
        },
        resourceMetadata: { resource: "https://wrong.example.com/mcp" },
      },
    });
    await expect(
      auth(provider, { serverUrl: "https://mcp.example.com/mcp" }),
    ).rejects.toThrow(/Protected resource/);
  });

  it("keeps Reclaim-style same-origin resource metadata when the MCP URL is root", async () => {
    const { provider, findByMcpServerAndUser } = await load(
      "http://127.0.0.1:3456/callback",
      "https://mcp.example.com",
    );
    findByMcpServerAndUser.mockResolvedValue({
      discovery_state: {
        authorizationServerUrl: "https://auth.example.com",
        authorizationServerMetadata: {
          issuer: "https://auth.example.com",
          authorization_endpoint: "https://auth.example.com/authorize",
          token_endpoint: "https://auth.example.com/token",
          response_types_supported: ["code"],
        },
        resourceMetadata: { resource: "https://mcp.example.com/mcp" },
      },
      client_information: { client_id: "client" },
    });

    await expect(provider.discoveryState()).resolves.toMatchObject({
      resourceMetadata: { resource: "https://mcp.example.com/mcp" },
    });
    await auth(provider, { serverUrl: "https://mcp.example.com" });
    expect(provider.authorizationUrl?.searchParams.get("resource")).toBe(
      "https://mcp.example.com/mcp",
    );
  });

  it("refreshes a root MCP URL using its saved same-origin /mcp resource", async () => {
    const { provider } = await load(
      "http://127.0.0.1:3456/callback",
      "https://mcp.example.com",
    );
    const result = await resolveOAuthTokenContext({
      serverUrl: "https://mcp.example.com",
      clientInformation: { client_id: "client" },
      provider,
      discoveryState: {
        authorizationServerUrl: "https://auth.example.com",
        authorizationServerMetadata: {
          token_endpoint: "https://auth.example.com/token",
        },
        resourceMetadata: { resource: "https://mcp.example.com/mcp" },
      },
    });
    expect(result.tokenEndpoint).toBe("https://auth.example.com/token");
    expect(result.resource?.href).toBe("https://mcp.example.com/mcp");
  });

  it("persists and reloads serializable OAuth discovery state", async () => {
    const { provider, findByMcpServerAndUser, upsert } = await load();
    const discoveryState: OAuthDiscoveryState = {
      authorizationServerUrl: "https://auth.example.com",
      resourceMetadataUrl:
        "https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
      authorizationServerMetadata: {
        issuer: "https://auth.example.com",
        authorization_endpoint: "https://auth.example.com/authorize",
        token_endpoint: "https://auth.example.com/token",
        response_types_supported: ["code"],
      },
      resourceMetadata: {
        resource: "https://mcp.example.com/mcp",
        authorization_servers: ["https://auth.example.com"],
        scopes_supported: ["tools:read"],
      },
    };

    await provider.saveDiscoveryState(discoveryState);
    expect(upsert).toHaveBeenCalledWith({
      mcp_server_uuid: SERVER,
      user_id: USER,
      discoveryState,
    });

    findByMcpServerAndUser.mockResolvedValue({
      discovery_state: discoveryState,
      client_information: null,
    });
    await expect(provider.discoveryState()).resolves.toEqual(discoveryState);
  });
});
