import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const {
  coordinatorRefresh,
  coordinatorMarkTerminal,
  catalogInvalidate,
  serverCatalogInvalidate,
  emitChanged,
  transaction,
} = vi.hoisted(() => ({
  coordinatorRefresh: vi.fn(),
  coordinatorMarkTerminal: vi.fn(),
  catalogInvalidate: vi.fn().mockResolvedValue(undefined),
  serverCatalogInvalidate: vi.fn().mockResolvedValue(undefined),
  emitChanged: vi.fn(),
  transaction: vi.fn((work: (tx: object) => Promise<unknown>) => work({})),
}));

vi.mock("../db", () => ({
  db: { transaction },
}));
vi.mock("../db/repositories/namespace-mappings.repo", () => ({
  namespaceMappingsRepository: {
    findNamespacesByServerUuid: vi.fn().mockResolvedValue([]),
  },
}));
vi.mock("../db/repositories/tool-catalogs.repo", () => ({
  ToolCatalogRepository: class {
    invalidateByServerAndUser = catalogInvalidate;
    invalidateByServer = serverCatalogInvalidate;
  },
  toolCatalogsRepository: { invalidateByServerAndUser: vi.fn() },
}));
vi.mock("../lib/metamcp/tool-catalog/events", () => ({
  toolCatalogEvents: { emitChanged },
}));
vi.mock("../lib/metamcp/tool-catalog/authorization-lifecycle", () => ({
  catalogAuthorizationLifecycleFor: (coordinator: {
    markTerminal: unknown;
  }) => ({
    markTerminal: coordinator.markTerminal,
    afterTerminalResult: vi.fn().mockResolvedValue(undefined),
  }),
}));

vi.mock("../lib/oauth-upstream/refresh-coordinator", () => ({
  OAuthRefreshCoordinator: class {
    refresh = coordinatorRefresh;
    markTerminal = coordinatorMarkTerminal;
  },
}));

// vitest hoists vi.mock() to before imports, so the repository mocks fire
// before oauth.impl loads and grabs the real repositories. The mock
// factories return fresh vi.fn() instances we can grab via dynamic import
// inside each test.
//
// `mcpServersRepository.findByUuid` is mocked because exchange/refresh
// resolve the upstream URL from the DB (NOT from the caller) as the SSRF
// guard for the OAuth token-exchange path.
vi.mock("../db/repositories", () => ({
  oauthSessionsRepository: {
    findByMcpServerAndUser: vi.fn(),
    upsert: vi.fn(),
    commitAuthorizationGrant: vi.fn(),
    saveDynamicClientInformation: vi.fn(),
    saveAuthorizationArtifacts: vi.fn(),
    findCredential: vi.fn(),
    compareAndSetExpectedState: vi.fn(),
  },
  mcpServersRepository: {
    findByUuid: vi.fn(),
    markOAuthRequired: vi.fn(),
  },
}));

// Logger writes to stdout otherwise.
vi.mock("../utils/logger", () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
}));

const ORIGINAL_APP_URL = process.env.APP_URL;
const ORIGINAL_METADATA_URL = process.env.OAUTH_CLIENT_METADATA_URL;
const TEST_STATE_TIME = Date.now();
const stateFor = (uuid: string) =>
  `upstream.${uuid}.${TEST_STATE_TIME}.${"a".repeat(43)}`;

beforeEach(async () => {
  const { oauthSessionsRepository } = await import("../db/repositories");
  vi.mocked(
    oauthSessionsRepository.saveAuthorizationArtifacts,
  ).mockImplementation(async (input) => {
    return oauthSessionsRepository.upsert({
      mcp_server_uuid: input.mcp_server_uuid,
      user_id: input.user_id,
      ...(input.codeVerifier !== undefined && {
        code_verifier: input.codeVerifier,
      }),
      ...(input.expectedState !== undefined && {
        expected_state: input.expectedState,
      }),
      ...(input.discoveryState !== undefined && {
        discovery_state: input.discoveryState,
      }),
    } as never);
  });
  vi.mocked(
    oauthSessionsRepository.compareAndSetExpectedState,
  ).mockResolvedValue(true);
  vi.mocked(oauthSessionsRepository.commitAuthorizationGrant).mockResolvedValue(
    { uuid: "committed" } as never,
  );
  coordinatorRefresh.mockReset().mockResolvedValue({
    kind: "refreshed",
    credential: { token_generation: 2 },
  });
  coordinatorMarkTerminal.mockReset();
});

describe("persisted OAuth protocol context", () => {
  const serverUuid = "00000000-0000-4000-8000-000000000003";
  const state = stateFor(serverUuid);
  const discovery = {
    authorizationServerUrl: "https://identity.example/tenant",
    authorizationServerMetadata: {
      issuer: "https://identity.example/tenant",
      authorization_endpoint: "https://identity.example/authorize",
      token_endpoint: "https://tokens.example/exchange",
      response_types_supported: ["code"],
    },
    resourceMetadata: {
      resource: "https://resource.example/mcp",
      authorization_servers: ["https://identity.example/tenant"],
    },
  };
  const setup = async () => {
    const { oauthSessionsRepository, mcpServersRepository } =
      await import("../db/repositories");
    const { oauthImplementations } = await import("./oauth.impl");
    const session = {
      expected_state: state as string | null,
      code_verifier: "verifier",
      client_information: {
        client_id: "client",
        redirect_uris: ["https://metamcp.example/fe-oauth/callback"],
      } as Record<string, unknown>,
      discovery_state: structuredClone(discovery) as Record<string, unknown>,
      tokens: {
        access_token: "OLD",
        token_type: "Bearer",
        refresh_token: "RT",
      },
    };
    vi.mocked(mcpServersRepository.findByUuid).mockResolvedValue({
      uuid: serverUuid,
      user_id: null,
      type: "STREAMABLE_HTTP",
      url: "https://resource.example/mcp",
    } as never);
    vi.mocked(
      oauthSessionsRepository.findByMcpServerAndUser,
    ).mockImplementation(async (_server, user) =>
      user === "user-a" ? (structuredClone(session) as never) : undefined,
    );
    vi.mocked(oauthSessionsRepository.findCredential).mockImplementation(
      async (key) =>
        key.user_id === "user-a"
          ? ({
              ...structuredClone(session),
              uuid: "00000000-0000-4000-8000-000000000001",
              user_id: "user-a",
              authorization_state: "AUTHORIZED",
              token_generation: 1,
            } as never)
          : undefined,
    );

    vi.mocked(
      oauthSessionsRepository.compareAndSetExpectedState,
    ).mockImplementation(async (_server, user, expected, next) => {
      if (user !== "user-a" || session.expected_state !== expected)
        return false;
      session.expected_state = next;
      return true;
    });
    vi.mocked(
      oauthSessionsRepository.commitAuthorizationGrant,
    ).mockImplementation(async (input) => {
      session.tokens = input.tokens as typeof session.tokens;
      return {
        ...session,
        uuid: "session",
        token_generation: 1,
      } as never;
    });
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(
      async () =>
        new Response(
          JSON.stringify({
            access_token: "NEW",
            refresh_token: "NEXT_RT",
            token_type: "Bearer",
          }),
          { status: 200 },
        ),
    );
    return { oauthImplementations, oauthSessionsRepository, session, fetchSpy };
  };
  beforeEach(() => vi.clearAllMocks());
  afterEach(() => vi.restoreAllMocks());

  it("invalidates the user's catalogs when a new authorization epoch commits", async () => {
    const { oauthImplementations } = await setup();
    const result = await oauthImplementations.exchangeToken(
      { code: "C", state },
      "user-a",
    );
    expect(result.success).toBe(true);
    expect(catalogInvalidate).toHaveBeenCalledExactlyOnceWith(
      serverUuid,
      "user-a",
    );
  });

  it("fails the grant when catalog invalidation fails and emits no change", async () => {
    const { oauthImplementations, oauthSessionsRepository } = await setup();
    let persistedEpoch = "old";
    transaction.mockImplementationOnce(async (work) => {
      let pendingEpoch = persistedEpoch;
      const result = await work({
        recordEpoch: (epoch: string) => {
          pendingEpoch = epoch;
        },
      });
      persistedEpoch = pendingEpoch;
      return result;
    });
    vi.mocked(
      oauthSessionsRepository.commitAuthorizationGrant,
    ).mockImplementationOnce(async (input, executor) => {
      (executor as unknown as { recordEpoch(epoch: string): void }).recordEpoch(
        input.authorizationEpoch,
      );
      return { uuid: "committed" } as never;
    });
    catalogInvalidate.mockRejectedValueOnce(new Error("catalog unavailable"));
    await expect(
      oauthImplementations.exchangeToken({ code: "C", state }, "user-a"),
    ).rejects.toThrow("catalog unavailable");
    expect(persistedEpoch).toBe("old");
    expect(emitChanged).not.toHaveBeenCalled();
  });

  it("consumes a callback when advertised confidential auth lacks its persisted secret", async () => {
    const { oauthImplementations, session, fetchSpy } = await setup();
    (
      session.discovery_state.authorizationServerMetadata as Record<
        string,
        unknown
      >
    ).token_endpoint_auth_methods_supported = ["client_secret_basic"];
    const result = await oauthImplementations.exchangeToken(
      { code: "C", state },
      "user-a",
    );
    expect(result).toMatchObject({
      success: false,
      error: "invalid_configuration",
    });
    expect(session.expected_state).toBeNull();
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("posts exchange and refresh only to the persisted authorization server with the same resource", async () => {
    const { oauthImplementations, fetchSpy } = await setup();
    expect(
      await oauthImplementations.exchangeToken({ code: "C", state }, "user-a"),
    ).toMatchObject({ success: true, data: { mcp_server_uuid: serverUuid } });
    expect(
      await oauthImplementations.refreshToken(
        { mcp_server_uuid: serverUuid },
        "user-a",
      ),
    ).toMatchObject({ success: true });
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    for (const [url, init] of fetchSpy.mock.calls) {
      expect(url).toBe("https://tokens.example/exchange");
      expect(init?.method).toBe("POST");
      expect((init?.body as URLSearchParams).get("resource")).toBe(
        "https://resource.example/mcp",
      );
    }
  });

  it("rejects expired state before claim or outbound exchange even after a recent row update", async () => {
    const { oauthImplementations, oauthSessionsRepository, session, fetchSpy } =
      await setup();
    const expired = `upstream.${serverUuid}.${Date.now() - 600001}.${"a".repeat(43)}`;
    session.expected_state = expired;
    Object.assign(session, { updated_at: new Date() });
    expect(
      await oauthImplementations.exchangeToken(
        { code: "C", state: expired },
        "user-a",
      ),
    ).toMatchObject({ success: false, error: "invalid_state" });
    expect(
      oauthSessionsRepository.compareAndSetExpectedState,
    ).not.toHaveBeenCalled();
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("carries freshly discovered authorization server and resource through authorize, exchange and refresh", async () => {
    const { oauthImplementations, oauthSessionsRepository, session, fetchSpy } =
      await setup();
    session.discovery_state = null as never;
    vi.mocked(oauthSessionsRepository.upsert).mockImplementation(
      async (input) => {
        Object.assign(session, input);
        return session as never;
      },
    );
    fetchSpy.mockImplementation(async (url) => {
      if (String(url).includes("/.well-known/oauth-protected-resource"))
        return jsonResponse(200, discovery.resourceMetadata);
      if (String(url).includes("/.well-known/oauth-authorization-server"))
        return jsonResponse(200, discovery.authorizationServerMetadata);
      if (String(url) === "https://tokens.example/exchange")
        return jsonResponse(200, {
          access_token: "NEW",
          token_type: "Bearer",
          refresh_token: "RT",
        });
      throw new Error(`Unexpected OAuth request: ${String(url)}`);
    });
    process.env.APP_URL = "https://metamcp.example";
    try {
      const started = await oauthImplementations.startAuthorization(
        { mcp_server_uuid: serverUuid },
        "user-a",
      );
      expect(started.success).toBe(true);
      if (!started.success) throw new Error("Authorization did not start");
      const authorizationUrl = new URL(started.data.authorization_url);
      expect(authorizationUrl.origin).toBe("https://identity.example");
      expect(authorizationUrl.searchParams.get("resource")).toBe(
        "https://resource.example/mcp",
      );
      expect(session.discovery_state).toMatchObject(discovery);
      fetchSpy.mockClear();
      const callbackState = authorizationUrl.searchParams.get("state");
      if (!callbackState) throw new Error("Authorization state missing");
      expect(
        await oauthImplementations.exchangeToken(
          { code: "C", state: callbackState },
          "user-a",
        ),
      ).toMatchObject({ success: true });
      expect(
        await oauthImplementations.refreshToken(
          { mcp_server_uuid: serverUuid },
          "user-a",
        ),
      ).toMatchObject({ success: true });
      expect(fetchSpy).toHaveBeenCalledTimes(1);
      for (const [url, init] of fetchSpy.mock.calls) {
        expect(url).toBe("https://tokens.example/exchange");
        expect((init?.body as URLSearchParams).get("resource")).toBe(
          "https://resource.example/mcp",
        );
      }
    } finally {
      if (ORIGINAL_APP_URL === undefined) delete process.env.APP_URL;
      else process.env.APP_URL = ORIGINAL_APP_URL;
    }
  });

  it.each([undefined, "https://resource.example/"])(
    "pre-registered authorize/exchange/refresh preserve actual resource %s",
    async (resource) => {
      const {
        oauthImplementations,
        oauthSessionsRepository,
        session,
        fetchSpy,
      } = await setup();
      session.client_information.authorization_endpoint =
        "https://configured.example/authorize";
      session.client_information.token_endpoint =
        "https://configured.example/token";
      session.discovery_state = resource
        ? { ...discovery, resourceMetadata: { resource } }
        : (null as never);
      vi.mocked(oauthSessionsRepository.upsert).mockImplementation(
        async (input) => {
          Object.assign(session, input);
          return session as never;
        },
      );
      fetchSpy.mockImplementation(async (url) => {
        if (String(url).includes("/.well-known/oauth-protected-resource"))
          return new Response("absent", { status: 404 });
        if (String(url) === "https://configured.example/token")
          return jsonResponse(200, {
            access_token: "NEW",
            token_type: "Bearer",
            refresh_token: "RT",
          });
        throw new Error(`Unexpected request ${String(url)}`);
      });
      process.env.APP_URL = "https://metamcp.example";
      try {
        const started = await oauthImplementations.startAuthorization(
          { mcp_server_uuid: serverUuid },
          "user-a",
        );
        if (!started.success) throw new Error(started.error);
        const authorizationUrl = new URL(started.data.authorization_url);
        expect(authorizationUrl.origin).toBe("https://configured.example");
        expect(authorizationUrl.searchParams.get("resource")).toBe(
          resource ?? null,
        );
        const callbackState = authorizationUrl.searchParams.get("state");
        if (!callbackState) throw new Error("Missing state");
        fetchSpy.mockClear();
        expect(
          await oauthImplementations.exchangeToken(
            { code: "C", state: callbackState },
            "user-a",
          ),
        ).toMatchObject({ success: true });
        expect(
          await oauthImplementations.refreshToken(
            { mcp_server_uuid: serverUuid },
            "user-a",
          ),
        ).toMatchObject({ success: true });
        expect(fetchSpy).toHaveBeenCalledTimes(1);
        for (const [url, init] of fetchSpy.mock.calls) {
          expect(url).toBe("https://configured.example/token");
          expect((init?.body as URLSearchParams).get("resource")).toBe(
            resource ?? null,
          );
        }
      } finally {
        if (ORIGINAL_APP_URL === undefined) delete process.env.APP_URL;
        else process.env.APP_URL = ORIGINAL_APP_URL;
      }
    },
  );

  it("uses the persisted authorization server for the /token fallback", async () => {
    const { oauthImplementations, session, fetchSpy } = await setup();
    delete session.discovery_state.authorizationServerMetadata;
    expect(
      await oauthImplementations.exchangeToken({ code: "C", state }, "user-a"),
    ).toMatchObject({ success: true });
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    expect(fetchSpy.mock.calls[0]?.[0]).toBe("https://identity.example/token");
  });

  it("honors a pre-registered token endpoint over persisted metadata", async () => {
    const { oauthImplementations, session, fetchSpy } = await setup();
    session.client_information.token_endpoint =
      "https://configured.example/token";
    expect(
      await oauthImplementations.exchangeToken({ code: "C", state }, "user-a"),
    ).toMatchObject({ success: true });
    expect(fetchSpy.mock.calls[0]?.[0]).toBe(
      "https://configured.example/token",
    );
  });

  it.each([
    null,
    `upstream.${serverUuid}.${"b".repeat(43)}`,
    "short",
    "é".repeat(state.length),
  ])(
    "fails closed for a missing or mismatched stored state: %s",
    async (expected) => {
      const { oauthImplementations, session, fetchSpy } = await setup();
      session.expected_state = expected;
      expect(
        await oauthImplementations.exchangeToken(
          { code: "C", state },
          "user-a",
        ),
      ).toMatchObject({ success: false, error: "invalid_state" });
      expect(fetchSpy).not.toHaveBeenCalled();
    },
  );

  it("does not use another user's state on a public server", async () => {
    const { oauthImplementations, oauthSessionsRepository, fetchSpy } =
      await setup();
    expect(
      await oauthImplementations.exchangeToken({ code: "C", state }, "user-b"),
    ).toMatchObject({ success: false });
    expect(oauthSessionsRepository.findByMcpServerAndUser).toHaveBeenCalledWith(
      serverUuid,
      "user-b",
    );
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("rejects replay after a successful exchange without another fetch", async () => {
    const { oauthImplementations, fetchSpy } = await setup();
    await oauthImplementations.exchangeToken({ code: "C", state }, "user-a");
    fetchSpy.mockClear();
    expect(
      await oauthImplementations.exchangeToken({ code: "C", state }, "user-a"),
    ).toMatchObject({ success: false, error: "invalid_state" });
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("claims simultaneous callbacks so only one reaches the upstream", async () => {
    const { oauthImplementations, oauthSessionsRepository, fetchSpy } =
      await setup();
    const results = await Promise.all([
      oauthImplementations.exchangeToken({ code: "C", state }, "user-a"),
      oauthImplementations.exchangeToken({ code: "C", state }, "user-a"),
    ]);
    expect(results.filter((result) => result.success)).toHaveLength(1);
    expect(results.filter((result) => !result.success)).toEqual([
      expect.objectContaining({ error: "invalid_state" }),
    ]);
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    const competingClaims = vi
      .mocked(oauthSessionsRepository.compareAndSetExpectedState)
      .mock.calls.filter((call) => call[2] === state);
    expect(competingClaims).toHaveLength(2);
  });

  it.each([200, 400, 503])(
    "old callback finishing with HTTP %s leaves a newer authorize state intact",
    async (status) => {
      const { oauthImplementations, session, fetchSpy } = await setup();
      const newerState = `upstream.${serverUuid}.${"b".repeat(43)}`;
      fetchSpy.mockImplementation(async () => {
        // A new authorize call persists a fresh state while this POST is pending.
        session.expected_state = newerState;
        return jsonResponse(
          status,
          status === 200
            ? { access_token: "NEW", token_type: "Bearer" }
            : {
                error:
                  status === 400 ? "invalid_grant" : "temporarily_unavailable",
              },
        );
      });
      const result = await oauthImplementations.exchangeToken(
        { code: "C", state },
        "user-a",
      );
      expect(result.success).toBe(status === 200);
      expect(session.expected_state).toBe(newerState);
    },
  );

  it("never accepts an internal claim marker as callback state", async () => {
    const { oauthImplementations, session, fetchSpy } = await setup();
    fetchSpy.mockImplementation(async () => {
      expect(session.expected_state).not.toBe(state);
      const claimedState = session.expected_state;
      if (!claimedState) throw new Error("Missing claim");
      expect(
        await oauthImplementations.exchangeToken(
          { code: "C", state: claimedState },
          "user-a",
        ),
      ).toMatchObject({ success: false, error: "invalid_state" });
      return jsonResponse(200, { access_token: "NEW", token_type: "Bearer" });
    });
    await oauthImplementations.exchangeToken({ code: "C", state }, "user-a");
    expect(fetchSpy).toHaveBeenCalledTimes(1);
  });

  it("restores the original state when a network failure leaves the claim current", async () => {
    const { oauthImplementations, session, fetchSpy } = await setup();
    fetchSpy.mockImplementation(async () => {
      expect(session.expected_state).not.toBe(state);
      throw new TypeError("network unavailable");
    });
    expect(
      await oauthImplementations.exchangeToken({ code: "C", state }, "user-a"),
    ).toEqual({
      success: false,
      error: "temporary_upstream_failure",
      error_description: "The upstream service is temporarily unavailable.",
      upstream_status: 0,
    });
    expect(session.expected_state).toBe(state);
  });

  it("keeps request and provider sentinels out of every OAuth logger argument", async () => {
    const { oauthImplementations, oauthSessionsRepository, session, fetchSpy } =
      await setup();
    const logger = (await import("../utils/logger")).default;
    const accessToken = "access-token-sentinel";
    const refreshToken = "refresh-token-sentinel";
    const clientSecret = "client-secret-sentinel";
    const authorizationHeader = `Basic ${Buffer.from(`client:${clientSecret}`).toString("base64")}`;
    const rawHtml = "raw-html-sentinel";
    const providerDescription = "provider-description-sentinel";
    const rawError = "raw-error-object-sentinel";
    const toolArguments = "tool-arguments-sentinel";
    const sentinels = [
      accessToken,
      refreshToken,
      clientSecret,
      authorizationHeader,
      rawHtml,
      providerDescription,
      rawError,
      toolArguments,
    ];
    session.client_information.client_secret = clientSecret;
    fetchSpy.mockImplementationOnce(async (_url, init) => {
      expect(new Headers(init?.headers).get("Authorization")).toBe(
        authorizationHeader,
      );
      expect((init?.body as URLSearchParams).get("code")).toBe(toolArguments);
      return jsonResponse(200, {
        access_token: accessToken,
        refresh_token: refreshToken,
        token_type: "Bearer",
      });
    });
    const success = await oauthImplementations.exchangeToken(
      { code: toolArguments, state },
      "user-a",
    );
    expect(success).toMatchObject({ success: true });
    expect(
      oauthSessionsRepository.commitAuthorizationGrant,
    ).toHaveBeenCalledWith(
      expect.objectContaining({
        tokens: expect.objectContaining({
          access_token: accessToken,
          refresh_token: refreshToken,
        }),
      }),
      expect.any(Object),
    );
    session.expected_state = state;
    fetchSpy.mockResolvedValueOnce(
      jsonResponse(503, {
        error: "temporarily_unavailable",
        error_description: providerDescription,
        html: `<html>${rawHtml}</html>`,
        tool_arguments: toolArguments,
      }),
    );
    const providerFailure = await oauthImplementations.exchangeToken(
      { code: toolArguments, state },
      "user-a",
    );
    expect(providerFailure).toMatchObject({
      success: false,
      error: "temporary_upstream_failure",
      error_description: "The upstream service is temporarily unavailable.",
    });
    fetchSpy.mockResolvedValueOnce(
      new Response(`<html>${rawHtml}</html>`, { status: 502 }),
    );
    const htmlFailure = await oauthImplementations.exchangeToken(
      { code: toolArguments, state },
      "user-a",
    );
    expect(htmlFailure).toMatchObject({
      success: false,
      error: "temporary_upstream_failure",
    });
    const thrown = new Error(rawError);
    Object.assign(thrown, { headers: { Authorization: authorizationHeader } });
    fetchSpy.mockRejectedValueOnce(thrown);
    const networkFailure = await oauthImplementations.exchangeToken(
      { code: toolArguments, state },
      "user-a",
    );
    expect(networkFailure).toMatchObject({
      success: false,
      error: "temporary_upstream_failure",
    });
    const logged = JSON.stringify([
      ...vi.mocked(logger.info).mock.calls,
      ...vi.mocked(logger.warn).mock.calls,
      ...vi.mocked(logger.error).mock.calls,
    ]);
    expect(vi.mocked(logger.info)).toHaveBeenCalled();
    expect(vi.mocked(logger.warn)).toHaveBeenCalled();
    for (const output of [
      success,
      providerFailure,
      htmlFailure,
      networkFailure,
      logged,
    ]) {
      const serialized = JSON.stringify(output);
      for (const sentinel of sentinels) {
        expect(serialized).not.toContain(sentinel);
      }
    }
  });

  it.each([429, 503])(
    "returns a retryable local code for HTTP %s even when the body says invalid_grant",
    async (status) => {
      const { oauthImplementations, session, fetchSpy } = await setup();
      fetchSpy.mockResolvedValueOnce(
        jsonResponse(status, { error: "invalid_grant" }),
      );
      expect(
        await oauthImplementations.exchangeToken(
          { code: "C", state },
          "user-a",
        ),
      ).toEqual({
        success: false,
        error: "temporary_upstream_failure",
        error_description: "The upstream service is temporarily unavailable.",
        upstream_status: status,
      });
      expect(session.expected_state).toBe(state);
    },
  );

  it.each([
    [400, "invalid_grant", null, "invalid_grant"],
    [400, "invalid_client", null, "invalid_client"],
    [503, "temporarily_unavailable", state, "temporary_upstream_failure"],
    [429, "slow_down", state, "temporary_upstream_failure"],
    [408, "request_timeout", state, "timeout"],
  ])(
    "handles terminal versus retryable upstream failure %s %s",
    async (status, error, remaining, expectedError) => {
      const { oauthImplementations, session, fetchSpy } = await setup();
      fetchSpy.mockResolvedValue(
        new Response(JSON.stringify({ error }), { status }),
      );
      expect(
        await oauthImplementations.exchangeToken(
          { code: "C", state },
          "user-a",
        ),
      ).toMatchObject({
        success: false,
        error: expectedError,
      });
      expect(session.expected_state).toBe(remaining);
    },
  );

  it.each([
    {},
    { authorizationServerUrl: "file:///tmp/token" },
    {
      ...discovery,
      authorizationServerMetadata: {
        ...discovery.authorizationServerMetadata,
        token_endpoint: "javascript:alert(1)",
      },
    },
    {
      ...discovery,
      resourceMetadata: { resource: "https://wrong.example/mcp" },
    },
    { ...discovery, resourceMetadata: { resource: 42 } },
  ])(
    "rejects corrupt discovery before outbound exchange or refresh: %j",
    async (corrupt) => {
      const { oauthImplementations, session, fetchSpy } = await setup();
      session.discovery_state = corrupt;
      expect(
        await oauthImplementations.exchangeToken(
          { code: "C", state },
          "user-a",
        ),
      ).toMatchObject({ success: false, error: "invalid_configuration" });
      expect(fetchSpy).not.toHaveBeenCalled();
    },
  );
});

const jsonResponse = (status: number, body: unknown): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });

describe("frontend OAuth router user scoping", () => {
  it("forwards ctx.user.id to get, upsert and revoke", async () => {
    const { createOAuthRouter } = await import("@repo/trpc");
    const get = vi.fn().mockResolvedValue({
      success: false as const,
      error: "session_not_found",
      message: "OAuth session not found",
    });
    const upsert = vi.fn().mockResolvedValue({
      success: false as const,
      error: "not_saved",
    });
    const revokeCredential = vi.fn().mockResolvedValue({
      success: true as const,
      message: "revoked",
    });
    const implementations = {
      get,
      upsert,
      exchangeToken: vi.fn(),
      refreshToken: vi.fn(),
      revokeCredential,
      startAuthorization: vi.fn(),
    };
    const caller = createOAuthRouter(implementations).createCaller({
      user: { id: "user-a" },
      session: { id: "session-a" },
    });
    const input = {
      mcp_server_uuid: "00000000-0000-4000-8000-000000000001",
    };

    await caller.get(input);
    await caller.upsert(input);
    await caller.revokeCredential(input);

    expect(get).toHaveBeenCalledWith(input, "user-a");
    expect(upsert).toHaveBeenCalledWith(input, "user-a");
    expect(revokeCredential).toHaveBeenCalledWith(input, "user-a");
  });
});

describe("oauthImplementations get/upsert authorization", () => {
  const serverUuid = "00000000-0000-0000-0000-000000000002";
  const userId = "user-a";
  const sessionFor = (owner: string, secret: string) => ({
    uuid: `00000000-0000-0000-0000-0000000000${owner === userId ? "0a" : "0b"}`,
    mcp_server_uuid: serverUuid,
    user_id: owner,
    client_information: {
      client_id: secret,
      client_secret: `${secret}-client-secret`,
    },
    tokens: { access_token: `${secret}-access-token`, token_type: "Bearer" },
    code_verifier: `${secret}-verifier`,
    expected_state: `${secret}-state`,
    discovery_state: null,
    created_at: new Date(),
    updated_at: new Date(),
  });

  beforeEach(() => vi.clearAllMocks());

  const loadModule = async () => {
    const repos = await import("../db/repositories");
    const impl = await import("./oauth.impl");
    return {
      oauthImplementations: impl.oauthImplementations,
      findByMcpServerAndUser: repos.oauthSessionsRepository
        .findByMcpServerAndUser as ReturnType<typeof vi.fn>,
      findCredential: repos.oauthSessionsRepository
        .findCredential as ReturnType<typeof vi.fn>,
      upsert: repos.oauthSessionsRepository.upsert as ReturnType<typeof vi.fn>,
      findServerByUuid: repos.mcpServersRepository.findByUuid as ReturnType<
        typeof vi.fn
      >,
    };
  };

  it("returns access_denied before reading or serializing another user's session", async () => {
    const { oauthImplementations, findByMcpServerAndUser, findServerByUuid } =
      await loadModule();
    findServerByUuid.mockResolvedValue({
      uuid: serverUuid,
      user_id: "user-b",
      type: "STREAMABLE_HTTP",
      url: "https://mcp.example.com",
    });
    const result = await oauthImplementations.get(
      { mcp_server_uuid: serverUuid },
      userId,
    );

    expect(result).toMatchObject({ success: false, error: "access_denied" });
    expect(findByMcpServerAndUser).not.toHaveBeenCalled();
    expect(JSON.stringify(result)).not.toContain("OTHER-USER");
  });

  it("allows a public server but reads only the caller's session", async () => {
    const { oauthImplementations, findByMcpServerAndUser, findServerByUuid } =
      await loadModule();
    findServerByUuid.mockResolvedValue({
      uuid: serverUuid,
      user_id: null,
      type: "STREAMABLE_HTTP",
      url: "https://mcp.example.com",
    });
    findByMcpServerAndUser.mockImplementation(
      async (_server: string, requestedUser: string) =>
        requestedUser === userId
          ? sessionFor(userId, "CALLER")
          : sessionFor("user-b", "OTHER-USER"),
    );

    const result = await oauthImplementations.get(
      { mcp_server_uuid: serverUuid },
      userId,
    );

    expect(findByMcpServerAndUser).toHaveBeenCalledWith(serverUuid, userId);
    expect(result.success).toBe(true);
    expect(JSON.stringify(result)).toContain("CALLER-access-token");
    expect(JSON.stringify(result)).not.toContain("OTHER-USER");
  });

  it("rejects upsert for another user's private server before persistence", async () => {
    const { oauthImplementations, upsert, findServerByUuid } =
      await loadModule();
    findServerByUuid.mockResolvedValue({
      uuid: serverUuid,
      user_id: "user-b",
      type: "STREAMABLE_HTTP",
      url: "https://mcp.example.com",
    });

    const result = await oauthImplementations.upsert(
      { mcp_server_uuid: serverUuid, code_verifier: "do-not-save" },
      userId,
    );

    expect(result).toMatchObject({ success: false, error: "access_denied" });
    expect(upsert).not.toHaveBeenCalled();
  });

  it("permits upsert for a public server and writes the caller's user id", async () => {
    const { oauthImplementations, upsert, findServerByUuid } =
      await loadModule();
    findServerByUuid.mockResolvedValue({
      uuid: serverUuid,
      user_id: null,
      type: "STREAMABLE_HTTP",
      url: "https://mcp.example.com",
    });
    upsert.mockResolvedValue(sessionFor(userId, "CALLER"));

    const result = await oauthImplementations.upsert(
      { mcp_server_uuid: serverUuid, code_verifier: "verifier-a" },
      userId,
    );

    expect(result.success).toBe(true);
    expect(upsert).toHaveBeenCalledWith(
      {
        mcp_server_uuid: serverUuid,
        user_id: userId,
        code_verifier: "verifier-a",
      },
      expect.any(Object),
    );
  });

  it("keeps identical client registration from invalidating catalogs", async () => {
    const {
      oauthImplementations,
      findByMcpServerAndUser,
      upsert,
      findServerByUuid,
    } = await loadModule();
    const { mcpServersRepository } = await import("../db/repositories");
    findServerByUuid.mockResolvedValue({
      uuid: serverUuid,
      user_id: null,
      type: "STREAMABLE_HTTP",
      url: "https://mcp.example.com",
    });
    vi.mocked(mcpServersRepository.markOAuthRequired).mockResolvedValue(false);
    findByMcpServerAndUser.mockResolvedValue({
      client_information: { client_id: "same" },
      auth_surface_revision: 7,
    });
    upsert.mockResolvedValue({
      ...sessionFor(userId, "CALLER"),
      client_information: { client_id: "same" },
      auth_surface_revision: 7,
    });

    const result = await oauthImplementations.upsert(
      {
        mcp_server_uuid: serverUuid,
        client_information: { client_id: "same" },
      },
      userId,
    );
    expect(result.success).toBe(true);
    expect(catalogInvalidate).not.toHaveBeenCalled();
    expect(emitChanged).not.toHaveBeenCalled();
  });

  it("invalidates every principal when upsert first requires OAuth", async () => {
    const { oauthImplementations, upsert, findServerByUuid } =
      await loadModule();
    const { mcpServersRepository } = await import("../db/repositories");
    findServerByUuid.mockResolvedValue({
      uuid: serverUuid,
      user_id: null,
      type: "STREAMABLE_HTTP",
      url: "https://mcp.example.com",
    });
    vi.mocked(mcpServersRepository.markOAuthRequired).mockResolvedValue(true);
    upsert.mockResolvedValue(sessionFor(userId, "CALLER"));

    expect(
      (
        await oauthImplementations.upsert(
          { mcp_server_uuid: serverUuid, code_verifier: "verifier" },
          userId,
        )
      ).success,
    ).toBe(true);
    expect(serverCatalogInvalidate).toHaveBeenCalledExactlyOnceWith(serverUuid);
    expect(catalogInvalidate).not.toHaveBeenCalled();
  });

  it("rolls back client registration when catalog invalidation fails", async () => {
    const {
      oauthImplementations,
      findByMcpServerAndUser,
      upsert,
      findServerByUuid,
    } = await loadModule();
    const { mcpServersRepository } = await import("../db/repositories");
    findServerByUuid.mockResolvedValue({
      uuid: serverUuid,
      user_id: null,
      type: "STREAMABLE_HTTP",
      url: "https://mcp.example.com",
    });
    vi.mocked(mcpServersRepository.markOAuthRequired).mockResolvedValue(false);
    let persistedClientId = "old";
    transaction.mockImplementationOnce(async (work) => {
      let pendingClientId = persistedClientId;
      const result = await work({
        recordClientId: (id: string) => {
          pendingClientId = id;
        },
      });
      persistedClientId = pendingClientId;
      return result;
    });
    findByMcpServerAndUser.mockResolvedValue({
      client_information: { client_id: "old" },
      auth_surface_revision: 7,
    });
    upsert.mockImplementationOnce(async (_input, executor) => {
      (executor as { recordClientId(id: string): void }).recordClientId("new");
      return {
        ...sessionFor(userId, "CALLER"),
        client_information: { client_id: "new" },
        auth_surface_revision: 8,
      };
    });
    catalogInvalidate.mockRejectedValueOnce(new Error("catalog unavailable"));

    const result = await oauthImplementations.upsert(
      { mcp_server_uuid: serverUuid, client_information: { client_id: "new" } },
      userId,
    );
    expect(result.success).toBe(false);
    expect(persistedClientId).toBe("old");
    expect(catalogInvalidate).toHaveBeenCalledExactlyOnceWith(
      serverUuid,
      userId,
    );
    expect(emitChanged).not.toHaveBeenCalled();
  });
});

describe("oauthImplementations.exchangeToken", () => {
  beforeEach(() => {
    process.env.APP_URL = "https://metamcp.example.com";
    vi.clearAllMocks();
  });
  afterEach(() => {
    process.env.APP_URL = ORIGINAL_APP_URL;
  });

  const loadModule = async () => {
    const repos = await import("../db/repositories");
    const impl = await import("./oauth.impl");
    return {
      oauthImplementations: impl.oauthImplementations,
      findByMcpServerAndUser: repos.oauthSessionsRepository
        .findByMcpServerAndUser as ReturnType<typeof vi.fn>,
      upsert: repos.oauthSessionsRepository
        .commitAuthorizationGrant as ReturnType<typeof vi.fn>,
      compareAndSetExpectedState: repos.oauthSessionsRepository
        .compareAndSetExpectedState as ReturnType<typeof vi.fn>,
      findServerByUuid: repos.mcpServersRepository.findByUuid as ReturnType<
        typeof vi.fn
      >,
    };
  };

  // Helper: a server row the resolver will accept (owned, HTTP, valid URL).
  const ownedServer = (uuid: string, url: string, userId = "user-1") => ({
    uuid,
    name: "test-server",
    type: "STREAMABLE_HTTP" as const,
    url,
    user_id: userId,
    description: null,
    command: null,
    args: [] as string[],
    env: {},
    error_status: "NONE" as const,
    created_at: new Date(),
    bearerToken: null,
    headers: {},
  });

  const USER_ID = "user-1";

  const SERVER_UUID = "00000000-0000-0000-0000-000000000abc";

  it("loads the session, POSTs to the upstream token endpoint, and persists the tokens", async () => {
    const {
      oauthImplementations,
      findByMcpServerAndUser,
      upsert,
      findServerByUuid,
    } = await loadModule();

    findServerByUuid.mockResolvedValue(
      ownedServer(SERVER_UUID, "https://api.salesforce.com/platform/mcp/v1"),
    );
    findByMcpServerAndUser.mockResolvedValue({
      expected_state: stateFor(SERVER_UUID),
      uuid: "sess",
      token_generation: 3,
      mcp_server_uuid: SERVER_UUID,
      code_verifier: "PKCE_VERIFIER",
      client_information: {
        client_id: "3MVG9.Salesforce",
        token_endpoint: "https://login.salesforce.com/services/oauth2/token",
      },
      tokens: null,
    });
    upsert.mockResolvedValue({ uuid: "sess" });

    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (url, init) => {
        const urlStr = typeof url === "string" ? url : (url as URL).toString();
        if (urlStr.includes("/.well-known/oauth-authorization-server")) {
          return new Response("not found", { status: 404 });
        }
        expect(urlStr).toBe(
          "https://login.salesforce.com/services/oauth2/token",
        );
        const body = init?.body as URLSearchParams;
        expect(body.get("grant_type")).toBe("authorization_code");
        expect(body.get("code")).toBe("CODE_FROM_REDIRECT");
        expect(body.get("code_verifier")).toBe("PKCE_VERIFIER");
        expect(body.get("redirect_uri")).toBe(
          "https://metamcp.example.com/fe-oauth/callback",
        );
        expect(body.get("client_id")).toBe("3MVG9.Salesforce");
        return jsonResponse(200, {
          access_token: "AT_xyz",
          token_type: "Bearer",
          expires_in: 3600,
          refresh_token: "RT_abc",
        });
      });

    const result = await oauthImplementations.exchangeToken(
      { state: stateFor(SERVER_UUID), code: "CODE_FROM_REDIRECT" },
      USER_ID,
    );

    expect(result.success).toBe(true);
    expect(upsert).toHaveBeenCalledTimes(1);
    expect(upsert).toHaveBeenCalledWith(
      {
        credentialUuid: "sess",
        observedGeneration: 3,
        authorizationEpoch: expect.any(String),
        tokens: expect.objectContaining({
          access_token: "AT_xyz",
          token_type: "Bearer",
          expires_in: 3600,
          refresh_token: "RT_abc",
        }),
      },
      expect.any(Object),
    );
    fetchSpy.mockRestore();
  });

  it("persists expires_at computed from expires_in", async () => {
    const {
      oauthImplementations,
      findByMcpServerAndUser,
      upsert,
      findServerByUuid,
    } = await loadModule();

    findServerByUuid.mockResolvedValue(
      ownedServer(SERVER_UUID, "https://api.reclaim.ai/mcp"),
    );
    findByMcpServerAndUser.mockResolvedValue({
      expected_state: stateFor(SERVER_UUID),
      uuid: "sess",
      token_generation: 3,
      mcp_server_uuid: SERVER_UUID,
      code_verifier: "PKCE_VERIFIER",
      client_information: {
        client_id: "client-1",
        token_endpoint: "https://api.reclaim.ai/oauth/token",
      },
      tokens: null,
    });
    upsert.mockResolvedValue({ uuid: "sess" });

    const before = Date.now();
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (url) => {
        const urlStr = typeof url === "string" ? url : (url as URL).toString();
        if (urlStr.includes("/.well-known/")) {
          return new Response("not found", { status: 404 });
        }
        return jsonResponse(200, {
          access_token: "AT_reclaim",
          token_type: "Bearer",
          expires_in: 3600,
          refresh_token: "RT_reclaim",
        });
      });

    const result = await oauthImplementations.exchangeToken(
      { state: stateFor(SERVER_UUID), code: "CODE" },
      USER_ID,
    );

    expect(result.success).toBe(true);
    const persisted = upsert.mock.calls[0][0] as {
      tokens: { expires_at?: number };
    };
    expect(persisted.tokens.expires_at).toBeGreaterThanOrEqual(
      before + 3600 * 1000,
    );
    fetchSpy.mockRestore();
  });

  it("does not persist expires_at when the upstream omits expires_in", async () => {
    const {
      oauthImplementations,
      findByMcpServerAndUser,
      upsert,
      findServerByUuid,
    } = await loadModule();

    findServerByUuid.mockResolvedValue(
      ownedServer(SERVER_UUID, "https://api.example.com/mcp"),
    );
    findByMcpServerAndUser.mockResolvedValue({
      expected_state: stateFor(SERVER_UUID),
      uuid: "sess",
      token_generation: 3,
      mcp_server_uuid: SERVER_UUID,
      code_verifier: "PKCE_VERIFIER",
      client_information: { client_id: "client-1" },
      tokens: null,
    });
    upsert.mockResolvedValue({ uuid: "sess" });

    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (url) => {
        const urlStr = typeof url === "string" ? url : (url as URL).toString();
        if (urlStr.includes("/.well-known/")) {
          return new Response("not found", { status: 404 });
        }
        return jsonResponse(200, {
          access_token: "AT_no_expiry",
          token_type: "Bearer",
        });
      });

    const result = await oauthImplementations.exchangeToken(
      { state: stateFor(SERVER_UUID), code: "CODE" },
      USER_ID,
    );

    expect(result.success).toBe(true);
    const persisted = upsert.mock.calls[0][0] as {
      tokens: Record<string, unknown>;
    };
    expect(persisted.tokens).not.toHaveProperty("expires_at");
    fetchSpy.mockRestore();
  });

  it("returns the upstream OAuth error envelope on 400 instead of throwing", async () => {
    const {
      oauthImplementations,
      findByMcpServerAndUser,
      upsert,
      findServerByUuid,
    } = await loadModule();

    findServerByUuid.mockResolvedValue(
      ownedServer(SERVER_UUID, "https://api.salesforce.com/mcp"),
    );
    findByMcpServerAndUser.mockResolvedValue({
      expected_state: stateFor(SERVER_UUID),
      mcp_server_uuid: SERVER_UUID,
      code_verifier: "PKCE_VERIFIER",
      client_information: {
        client_id: "3MVG9",
        token_endpoint: "https://login.salesforce.com/services/oauth2/token",
      },
      tokens: null,
    });

    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (url) => {
        const urlStr = typeof url === "string" ? url : (url as URL).toString();
        if (urlStr.includes("/.well-known/")) {
          return new Response("nope", { status: 404 });
        }
        return jsonResponse(400, {
          error: "invalid_grant",
          error_description: "authentication failure",
        });
      });

    const result = await oauthImplementations.exchangeToken(
      { state: stateFor(SERVER_UUID), code: "BAD" },
      USER_ID,
    );

    expect(result).toEqual({
      success: false,
      error: "invalid_grant",
      error_description: "Authorization must be renewed.",
      upstream_status: 400,
    });
    expect(JSON.stringify(result)).not.toContain("authentication failure");
    expect(upsert).not.toHaveBeenCalled();
    fetchSpy.mockRestore();
  });

  it("returns server_not_found when the MCP server does not exist", async () => {
    const { oauthImplementations, findServerByUuid } = await loadModule();
    findServerByUuid.mockResolvedValue(undefined);
    const result = await oauthImplementations.exchangeToken(
      { state: stateFor(SERVER_UUID), code: "C" },
      USER_ID,
    );
    expect(result.success).toBe(false);
    if (!result.success) expect(result.error).toBe("server_not_found");
  });

  it("returns access_denied when a different user owns the server", async () => {
    const { oauthImplementations, findServerByUuid } = await loadModule();
    findServerByUuid.mockResolvedValue(
      ownedServer(SERVER_UUID, "https://api.example.com/mcp", "other-user"),
    );
    const result = await oauthImplementations.exchangeToken(
      { state: stateFor(SERVER_UUID), code: "C" },
      USER_ID,
    );
    expect(result.success).toBe(false);
    if (!result.success) expect(result.error).toBe("access_denied");
  });

  it("returns session_not_found when the OAuth session is missing", async () => {
    const { oauthImplementations, findByMcpServerAndUser, findServerByUuid } =
      await loadModule();
    findServerByUuid.mockResolvedValue(
      ownedServer(SERVER_UUID, "https://api.example.com/mcp"),
    );
    findByMcpServerAndUser.mockResolvedValue(undefined);

    const result = await oauthImplementations.exchangeToken(
      { state: stateFor(SERVER_UUID), code: "C" },
      USER_ID,
    );
    expect(result.success).toBe(false);
    if (!result.success) expect(result.error).toBe("session_not_found");
  });

  it("returns code_verifier_missing when the session has no PKCE verifier", async () => {
    const { oauthImplementations, findByMcpServerAndUser, findServerByUuid } =
      await loadModule();
    findServerByUuid.mockResolvedValue(
      ownedServer(SERVER_UUID, "https://api.example.com/mcp"),
    );
    findByMcpServerAndUser.mockResolvedValue({
      expected_state: stateFor(SERVER_UUID),
      mcp_server_uuid: SERVER_UUID,
      code_verifier: null,
      client_information: { client_id: "x" },
      tokens: null,
    });

    const result = await oauthImplementations.exchangeToken(
      { state: stateFor(SERVER_UUID), code: "C" },
      USER_ID,
    );
    expect(result.success).toBe(false);
    if (!result.success) expect(result.error).toBe("code_verifier_missing");
  });

  it("returns client_information_missing when client_id is absent", async () => {
    const { oauthImplementations, findByMcpServerAndUser, findServerByUuid } =
      await loadModule();
    findServerByUuid.mockResolvedValue(
      ownedServer(SERVER_UUID, "https://api.example.com/mcp"),
    );
    findByMcpServerAndUser.mockResolvedValue({
      expected_state: stateFor(SERVER_UUID),
      mcp_server_uuid: SERVER_UUID,
      code_verifier: "verifier",
      client_information: {},
      tokens: null,
    });

    const result = await oauthImplementations.exchangeToken(
      { state: stateFor(SERVER_UUID), code: "C" },
      USER_ID,
    );
    expect(result.success).toBe(false);
    if (!result.success)
      expect(result.error).toBe("client_information_missing");
  });
});

// Regression test for redirect_uri byte-match. The frontend builds the
// redirect_uri as `getAppUrl() + "/fe-oauth/callback"` with no
// normalization (apps/frontend/lib/oauth-provider.ts), so the backend
// MUST mirror that exactly. Diverging normalization (e.g. stripping the
// trailing slash) silently re-introduces the upstream `invalid_grant`
// failure mode we are fixing.
describe("exchangeToken redirect_uri byte-match", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });
  afterEach(() => {
    process.env.APP_URL = ORIGINAL_APP_URL;
  });

  const loadModule = async () => {
    const repos = await import("../db/repositories");
    const impl = await import("./oauth.impl");
    return {
      oauthImplementations: impl.oauthImplementations,
      findByMcpServerAndUser: repos.oauthSessionsRepository
        .findByMcpServerAndUser as ReturnType<typeof vi.fn>,
      findCredential: repos.oauthSessionsRepository
        .findCredential as ReturnType<typeof vi.fn>,
      upsert: repos.oauthSessionsRepository.upsert as ReturnType<typeof vi.fn>,
      compareAndSetExpectedState: repos.oauthSessionsRepository
        .compareAndSetExpectedState as ReturnType<typeof vi.fn>,
      findServerByUuid: repos.mcpServersRepository.findByUuid as ReturnType<
        typeof vi.fn
      >,
    };
  };

  // Helper: a server row the resolver will accept (owned, HTTP, valid URL).
  const ownedServer = (uuid: string, url: string, userId = "user-1") => ({
    uuid,
    name: "test-server",
    type: "STREAMABLE_HTTP" as const,
    url,
    user_id: userId,
    description: null,
    command: null,
    args: [] as string[],
    env: {},
    error_status: "NONE" as const,
    created_at: new Date(),
    bearerToken: null,
    headers: {},
  });

  const USER_ID = "user-1";

  it.each([
    [
      "no trailing slash",
      "https://metamcp.example.com",
      "https://metamcp.example.com/fe-oauth/callback",
    ],
    [
      "trailing slash preserved (matches frontend's verbatim concatenation)",
      "https://metamcp.example.com/",
      "https://metamcp.example.com//fe-oauth/callback",
    ],
  ])("uses APP_URL+%s verbatim", async (_label, appUrl, expectedRedirect) => {
    process.env.APP_URL = appUrl;

    const {
      oauthImplementations,
      findByMcpServerAndUser,
      upsert,
      findServerByUuid,
    } = await loadModule();
    findServerByUuid.mockResolvedValue(
      ownedServer(
        "00000000-0000-0000-0000-000000000fff",
        "https://upstream/mcp",
      ),
    );
    findByMcpServerAndUser.mockResolvedValue({
      expected_state: stateFor("00000000-0000-0000-0000-000000000fff"),
      mcp_server_uuid: "00000000-0000-0000-0000-000000000fff",
      code_verifier: "v",
      client_information: {
        client_id: "c",
        token_endpoint: "https://upstream/token",
      },
      tokens: null,
    });
    upsert.mockResolvedValue({});

    let observedRedirect: string | null = null;
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (url, init) => {
        const urlStr = typeof url === "string" ? url : (url as URL).toString();
        if (urlStr.includes("/.well-known/")) {
          return new Response("nope", { status: 404 });
        }
        const body = init?.body as URLSearchParams;
        observedRedirect = body.get("redirect_uri");
        return new Response(
          JSON.stringify({ access_token: "x", token_type: "Bearer" }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      });

    await oauthImplementations.exchangeToken(
      { state: stateFor("00000000-0000-0000-0000-000000000fff"), code: "C" },
      USER_ID,
    );

    expect(observedRedirect).toBe(expectedRedirect);
    fetchSpy.mockRestore();
  });
});

// Per-server redirect_uri override (Brief A). oauth.impl reads
// client_information.redirect_uris[0] — the value actually sent at
// registration/authorize — rather than recomputing a redirect_uri, so the
// token-exchange request is byte-identical to what the upstream already
// saw regardless of any per-server override. Falls back to the APP_URL
// derivation only when redirect_uris is absent (e.g. a session predating
// this field).
describe("exchangeToken redirect_uri source", () => {
  beforeEach(() => {
    process.env.APP_URL = "https://metamcp.example.com";
    vi.clearAllMocks();
  });
  afterEach(() => {
    process.env.APP_URL = ORIGINAL_APP_URL;
  });

  const loadModule = async () => {
    const repos = await import("../db/repositories");
    const impl = await import("./oauth.impl");
    return {
      oauthImplementations: impl.oauthImplementations,
      findByMcpServerAndUser: repos.oauthSessionsRepository
        .findByMcpServerAndUser as ReturnType<typeof vi.fn>,
      upsert: repos.oauthSessionsRepository.upsert as ReturnType<typeof vi.fn>,
      findServerByUuid: repos.mcpServersRepository.findByUuid as ReturnType<
        typeof vi.fn
      >,
    };
  };

  const ownedServer = (uuid: string, url: string) => ({
    uuid,
    name: "test-server",
    type: "STREAMABLE_HTTP" as const,
    url,
    user_id: "user-1",
    description: null,
    command: null,
    args: [] as string[],
    env: {},
    error_status: "NONE" as const,
    created_at: new Date(),
    bearerToken: null,
    headers: {},
  });

  const USER_ID = "user-1";
  const SERVER_UUID = "00000000-0000-0000-0000-0000000000cc";

  it("uses client_information.redirect_uris[0] when present (per-server override)", async () => {
    const {
      oauthImplementations,
      findByMcpServerAndUser,
      upsert,
      findServerByUuid,
    } = await loadModule();
    findServerByUuid.mockResolvedValue(
      ownedServer(SERVER_UUID, "https://upstream.example.com/mcp"),
    );
    findByMcpServerAndUser.mockResolvedValue({
      expected_state: stateFor(SERVER_UUID),
      mcp_server_uuid: SERVER_UUID,
      code_verifier: "v",
      client_information: {
        client_id: "c",
        token_endpoint: "https://upstream.example.com/token",
        redirect_uris: ["http://127.0.0.1:33418/callback"],
      },
      tokens: null,
    });
    upsert.mockResolvedValue({});

    let observedRedirect: string | null = null;
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (url, init) => {
        const urlStr = typeof url === "string" ? url : (url as URL).toString();
        if (urlStr.includes("/.well-known/")) {
          return new Response("nope", { status: 404 });
        }
        const body = init?.body as URLSearchParams;
        observedRedirect = body.get("redirect_uri");
        return jsonResponse(200, { access_token: "x", token_type: "Bearer" });
      });

    await oauthImplementations.exchangeToken(
      { state: stateFor(SERVER_UUID), code: "C" },
      USER_ID,
    );

    expect(observedRedirect).toBe("http://127.0.0.1:33418/callback");
    fetchSpy.mockRestore();
  });

  it("falls back to the APP_URL derivation when redirect_uris is absent", async () => {
    const {
      oauthImplementations,
      findByMcpServerAndUser,
      upsert,
      findServerByUuid,
    } = await loadModule();
    findServerByUuid.mockResolvedValue(
      ownedServer(SERVER_UUID, "https://upstream.example.com/mcp"),
    );
    findByMcpServerAndUser.mockResolvedValue({
      expected_state: stateFor(SERVER_UUID),
      mcp_server_uuid: SERVER_UUID,
      code_verifier: "v",
      client_information: {
        client_id: "c",
        token_endpoint: "https://upstream.example.com/token",
      },
      tokens: null,
    });
    upsert.mockResolvedValue({});

    let observedRedirect: string | null = null;
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (url, init) => {
        const urlStr = typeof url === "string" ? url : (url as URL).toString();
        if (urlStr.includes("/.well-known/")) {
          return new Response("nope", { status: 404 });
        }
        const body = init?.body as URLSearchParams;
        observedRedirect = body.get("redirect_uri");
        return jsonResponse(200, { access_token: "x", token_type: "Bearer" });
      });

    await oauthImplementations.exchangeToken(
      { state: stateFor(SERVER_UUID), code: "C" },
      USER_ID,
    );

    expect(observedRedirect).toBe(
      "https://metamcp.example.com/fe-oauth/callback",
    );
    fetchSpy.mockRestore();
  });
});

describe("oauthImplementations.refreshToken", () => {
  beforeEach(() => {
    process.env.APP_URL = "https://metamcp.example.com";
    vi.clearAllMocks();
  });
  afterEach(() => {
    process.env.APP_URL = ORIGINAL_APP_URL;
  });

  const loadModule = async () => {
    const repos = await import("../db/repositories");
    const impl = await import("./oauth.impl");
    return {
      oauthImplementations: impl.oauthImplementations,
      findByMcpServerAndUser: repos.oauthSessionsRepository
        .findByMcpServerAndUser as ReturnType<typeof vi.fn>,
      findCredential: repos.oauthSessionsRepository
        .findCredential as ReturnType<typeof vi.fn>,
      upsert: repos.oauthSessionsRepository.upsert as ReturnType<typeof vi.fn>,
      compareAndSetExpectedState: repos.oauthSessionsRepository
        .compareAndSetExpectedState as ReturnType<typeof vi.fn>,
      findServerByUuid: repos.mcpServersRepository.findByUuid as ReturnType<
        typeof vi.fn
      >,
    };
  };

  // Helper: a server row the resolver will accept (owned, HTTP, valid URL).
  const ownedServer = (uuid: string, url: string, userId = "user-1") => ({
    uuid,
    name: "test-server",
    type: "STREAMABLE_HTTP" as const,
    url,
    user_id: userId,
    description: null,
    command: null,
    args: [] as string[],
    env: {},
    error_status: "NONE" as const,
    created_at: new Date(),
    bearerToken: null,
    headers: {},
  });

  const USER_ID = "user-1";

  const SERVER_UUID = "00000000-0000-0000-0000-000000000def";

  it("delegates manual refresh to the coordinator with the observed generation", async () => {
    const { refreshCredentialWithCoordinator } = await import("./oauth.impl");
    const refresh = vi.fn().mockResolvedValue({
      kind: "refreshed",
      credential: { token_generation: 8 },
    });
    const credential = {
      uuid: "00000000-0000-4000-8000-000000000001",
      mcp_server_uuid: SERVER_UUID,
      user_id: USER_ID,
      token_generation: 7,
    };

    await expect(
      refreshCredentialWithCoordinator(
        credential as never,
        Date.now() + 5_000,
        { refresh } as never,
      ),
    ).resolves.toMatchObject({ kind: "refreshed" });
    expect(refresh).toHaveBeenCalledExactlyOnceWith({
      key: { mcp_server_uuid: SERVER_UUID, user_id: USER_ID },
      expectedGeneration: 7,
      deadlineAt: expect.any(Number),
      reason: "manual",
    });
  });

  it.each([
    ["refreshed", { kind: "refreshed" }, { success: true }],
    ["already_current", { kind: "already_current" }, { success: true }],
    [
      "terminal",
      {
        kind: "terminal",
        error: {
          failureCode: "reauthorization_required",
          message: "OAuth authorization is required.",
          diagnostic: {},
        },
      },
      { success: false, error: "reauthorization_required" },
    ],
    [
      "not_oauth",
      { kind: "not_oauth" },
      { success: false, error: "session_not_found" },
    ],
    [
      "temporary_failure",
      {
        kind: "temporary_failure",
        error: {
          failureCode: "temporary_upstream_failure",
          message: "The upstream service is temporarily unavailable.",
          diagnostic: { httpStatus: 503 },
        },
      },
      {
        success: false,
        error: "temporary_upstream_failure",
        upstream_status: 503,
      },
    ],
  ] as const)(
    "maps public manual refresh outcome %s",
    async (_name, outcome, expected) => {
      const { oauthImplementations, findCredential, findServerByUuid } =
        await loadModule();
      findServerByUuid.mockResolvedValue(
        ownedServer(SERVER_UUID, "https://example.com/mcp"),
      );
      const credential = {
        uuid: "00000000-0000-4000-8000-000000000001",
        mcp_server_uuid: SERVER_UUID,
        user_id: USER_ID,
        token_generation: 7,
      };
      findCredential.mockResolvedValue(credential);
      coordinatorRefresh.mockResolvedValue({ ...outcome, credential });

      const result = await oauthImplementations.refreshToken(
        { mcp_server_uuid: SERVER_UUID },
        USER_ID,
      );
      expect(result).toMatchObject(expected);
      expect(coordinatorRefresh).toHaveBeenCalledExactlyOnceWith({
        key: { mcp_server_uuid: SERVER_UUID, user_id: USER_ID },
        expectedGeneration: 7,
        deadlineAt: expect.any(Number),
        reason: "manual",
      });
    },
  );

  it("returns session_not_found without coordinating when the credential is absent", async () => {
    const { oauthImplementations, findCredential, findServerByUuid } =
      await loadModule();
    findServerByUuid.mockResolvedValue(
      ownedServer(SERVER_UUID, "https://example.com/mcp"),
    );
    findCredential.mockResolvedValue(undefined);

    await expect(
      oauthImplementations.refreshToken(
        { mcp_server_uuid: SERVER_UUID },
        USER_ID,
      ),
    ).resolves.toMatchObject({ success: false, error: "session_not_found" });
    expect(coordinatorRefresh).not.toHaveBeenCalled();
  });
});

// RFC 6749 §10.12: exact state verification is mandatory. Consumed or missing
// state fails closed, and terminal authorization errors require a fresh flow.
describe("exchangeToken state CSRF validation", () => {
  beforeEach(() => {
    process.env.APP_URL = "https://metamcp.example.com";
    vi.clearAllMocks();
  });
  afterEach(() => {
    process.env.APP_URL = ORIGINAL_APP_URL;
  });

  const loadModule = async () => {
    const repos = await import("../db/repositories");
    const impl = await import("./oauth.impl");
    return {
      oauthImplementations: impl.oauthImplementations,
      findByMcpServerAndUser: repos.oauthSessionsRepository
        .findByMcpServerAndUser as ReturnType<typeof vi.fn>,
      upsert: repos.oauthSessionsRepository.upsert as ReturnType<typeof vi.fn>,
      compareAndSetExpectedState: repos.oauthSessionsRepository
        .compareAndSetExpectedState as ReturnType<typeof vi.fn>,
      findServerByUuid: repos.mcpServersRepository.findByUuid as ReturnType<
        typeof vi.fn
      >,
    };
  };

  const ownedServer = (uuid: string, url: string) => ({
    uuid,
    name: "test-server",
    type: "STREAMABLE_HTTP" as const,
    url,
    user_id: "user-1",
    description: null,
    command: null,
    args: [] as string[],
    env: {},
    error_status: "NONE" as const,
    created_at: new Date(),
    bearerToken: null,
    headers: {},
  });

  const SERVER_UUID = "00000000-0000-0000-0000-0000000000aa";
  const USER_ID = "user-1";

  const upstreamSuccess = vi.fn(async (url: string, init?: RequestInit) => {
    const urlStr = url;
    if (urlStr.includes("/.well-known/")) {
      return new Response("nope", { status: 404 });
    }
    void init;
    return new Response(
      JSON.stringify({
        access_token: "AT",
        token_type: "Bearer",
        expires_in: 3600,
      }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  });

  it.each([
    {
      name: "omits iss when the authorization server requires it",
      inputIssuer: undefined,
      metadataIssuer: "https://identity.example/tenant",
      supported: true,
    },
    {
      name: "uses a non-byte-identical iss for the persisted issuer",
      inputIssuer: "https://identity.example/tenant/",
      metadataIssuer: "https://identity.example/tenant",
      supported: true,
    },
    {
      name: "supplies iss when persisted discovery has no issuer",
      inputIssuer: "https://identity.example/tenant",
      metadataIssuer: undefined,
      supported: false,
    },
  ])(
    "rejects when callback $name before claim or fetch",
    async ({ inputIssuer, metadataIssuer, supported }) => {
      const {
        oauthImplementations,
        findByMcpServerAndUser,
        compareAndSetExpectedState,
        findServerByUuid,
      } = await loadModule();
      findServerByUuid.mockResolvedValue(
        ownedServer(SERVER_UUID, "https://upstream.example.com/mcp"),
      );
      findByMcpServerAndUser.mockResolvedValue({
        mcp_server_uuid: SERVER_UUID,
        code_verifier: "v",
        client_information: {
          client_id: "c",
          token_endpoint: "https://identity.example/token",
        },
        discovery_state: {
          authorizationServerUrl: "https://identity.example/tenant",
          authorizationServerMetadata: {
            ...(metadataIssuer ? { issuer: metadataIssuer } : {}),
            authorization_response_iss_parameter_supported: supported,
            token_endpoint: "https://identity.example/token",
          },
        },
        tokens: null,
        expected_state: stateFor(SERVER_UUID),
      });
      const fetchSpy = vi.spyOn(globalThis, "fetch");

      const result = await oauthImplementations.exchangeToken(
        {
          code: "C",
          state: stateFor(SERVER_UUID),
          ...(inputIssuer ? { iss: inputIssuer } : {}),
        },
        USER_ID,
      );

      expect(result).toEqual({
        success: false,
        error: "invalid_issuer",
        error_description: "OAuth authorization response issuer is invalid.",
      });
      expect(compareAndSetExpectedState).not.toHaveBeenCalled();
      expect(fetchSpy).not.toHaveBeenCalled();
    },
  );

  it.each([
    {
      name: "matches the required persisted issuer byte-for-byte",
      inputIssuer: "https://identity.example/tenant",
      supported: true,
    },
    {
      name: "is omitted for a provider without RFC 9207 support",
      inputIssuer: undefined,
      supported: false,
    },
  ])(
    "continues exchange when callback issuer $name",
    async ({ inputIssuer, supported }) => {
      const {
        oauthImplementations,
        findByMcpServerAndUser,
        compareAndSetExpectedState,
        findServerByUuid,
      } = await loadModule();
      findServerByUuid.mockResolvedValue(
        ownedServer(SERVER_UUID, "https://upstream.example.com/mcp"),
      );
      findByMcpServerAndUser.mockResolvedValue({
        mcp_server_uuid: SERVER_UUID,
        code_verifier: "v",
        client_information: {
          client_id: "c",
          token_endpoint: "https://identity.example/token",
        },
        discovery_state: {
          authorizationServerUrl: "https://identity.example/tenant",
          authorizationServerMetadata: {
            issuer: "https://identity.example/tenant",
            authorization_response_iss_parameter_supported: supported,
            token_endpoint: "https://identity.example/token",
          },
        },
        tokens: null,
        expected_state: stateFor(SERVER_UUID),
      });
      const fetchSpy = vi
        .spyOn(globalThis, "fetch")
        .mockImplementation(upstreamSuccess as unknown as typeof fetch);

      const result = await oauthImplementations.exchangeToken(
        {
          code: "C",
          state: stateFor(SERVER_UUID),
          ...(inputIssuer ? { iss: inputIssuer } : {}),
        },
        USER_ID,
      );

      expect(result.success).toBe(true);
      expect(compareAndSetExpectedState).toHaveBeenCalled();
      expect(fetchSpy).toHaveBeenCalled();
    },
  );

  it("expected_state null in DB fails closed before fetching", async () => {
    const {
      oauthImplementations,
      findByMcpServerAndUser,
      upsert,
      compareAndSetExpectedState,
      findServerByUuid,
    } = await loadModule();
    findServerByUuid.mockResolvedValue(
      ownedServer(SERVER_UUID, "https://upstream.example.com/mcp"),
    );
    findByMcpServerAndUser.mockResolvedValue({
      uuid: "sess",
      mcp_server_uuid: SERVER_UUID,
      code_verifier: "v",
      client_information: {
        client_id: "c",
        token_endpoint: "https://upstream.example.com/token",
      },
      tokens: null,
      expected_state: null,
    });
    upsert.mockResolvedValue({});
    compareAndSetExpectedState.mockResolvedValue(true);

    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(upstreamSuccess as unknown as typeof fetch);

    const result = await oauthImplementations.exchangeToken(
      { code: "C", state: stateFor(SERVER_UUID) },
      USER_ID,
    );

    expect(result).toMatchObject({ success: false, error: "invalid_state" });
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(upsert).not.toHaveBeenCalled();
    expect(compareAndSetExpectedState).not.toHaveBeenCalled();
    fetchSpy.mockRestore();
  });

  it("expected_state matches input.state → exchange proceeds, compareAndSetExpectedState called once", async () => {
    const {
      oauthImplementations,
      findByMcpServerAndUser,
      upsert,
      compareAndSetExpectedState,
      findServerByUuid,
    } = await loadModule();
    findServerByUuid.mockResolvedValue(
      ownedServer(SERVER_UUID, "https://upstream.example.com/mcp"),
    );
    findByMcpServerAndUser.mockResolvedValue({
      mcp_server_uuid: SERVER_UUID,
      code_verifier: "v",
      client_information: {
        client_id: "c",
        token_endpoint: "https://upstream.example.com/token",
      },
      tokens: null,
      expected_state: stateFor(SERVER_UUID),
    });
    upsert.mockResolvedValue({});
    compareAndSetExpectedState.mockResolvedValue(true);

    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(upstreamSuccess as unknown as typeof fetch);

    const result = await oauthImplementations.exchangeToken(
      { code: "C", state: stateFor(SERVER_UUID) },
      USER_ID,
    );

    expect(result.success).toBe(true);
    expect(compareAndSetExpectedState).toHaveBeenLastCalledWith(
      SERVER_UUID,
      USER_ID,
      expect.stringMatching(/^upstream-claim\./),
      null,
    );
    expect(compareAndSetExpectedState).toHaveBeenCalledTimes(2);
    fetchSpy.mockRestore();
  });

  it("expected_state mismatches input.state → returns invalid_state, no upstream POST, no clear", async () => {
    const {
      oauthImplementations,
      findByMcpServerAndUser,
      upsert,
      compareAndSetExpectedState,
      findServerByUuid,
    } = await loadModule();
    findServerByUuid.mockResolvedValue(
      ownedServer(SERVER_UUID, "https://upstream.example.com/mcp"),
    );
    findByMcpServerAndUser.mockResolvedValue({
      mcp_server_uuid: SERVER_UUID,
      code_verifier: "v",
      client_information: { client_id: "c" },
      tokens: null,
      expected_state: stateFor(SERVER_UUID),
    });

    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const result = await oauthImplementations.exchangeToken(
      { code: "C", state: "different-value" },
      USER_ID,
    );

    expect(result.success).toBe(false);
    if (!result.success) {
      expect(result.error).toBe("invalid_state");
    }
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(upsert).not.toHaveBeenCalled();
    expect(compareAndSetExpectedState).not.toHaveBeenCalled();
    fetchSpy.mockRestore();
  });

  it("expected_state present but input.state empty returns invalid_state", async () => {
    const {
      oauthImplementations,
      findByMcpServerAndUser,
      upsert,
      compareAndSetExpectedState,
      findServerByUuid,
    } = await loadModule();
    findServerByUuid.mockResolvedValue(
      ownedServer(SERVER_UUID, "https://upstream.example.com/mcp"),
    );
    findByMcpServerAndUser.mockResolvedValue({
      mcp_server_uuid: SERVER_UUID,
      code_verifier: "v",
      client_information: { client_id: "c" },
      tokens: null,
      expected_state: stateFor(SERVER_UUID),
    });

    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const result = await oauthImplementations.exchangeToken(
      { state: "", code: "C" },
      USER_ID,
    );

    expect(result.success).toBe(false);
    if (!result.success) {
      expect(result.error).toBe("invalid_state");
    }
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(upsert).not.toHaveBeenCalled();
    expect(compareAndSetExpectedState).not.toHaveBeenCalled();
    fetchSpy.mockRestore();
  });

  it("expected_state matches but invalid_grant consumes the state", async () => {
    const {
      oauthImplementations,
      findByMcpServerAndUser,
      upsert,
      compareAndSetExpectedState,
      findServerByUuid,
    } = await loadModule();
    findServerByUuid.mockResolvedValue(
      ownedServer(SERVER_UUID, "https://upstream.example.com/mcp"),
    );
    findByMcpServerAndUser.mockResolvedValue({
      mcp_server_uuid: SERVER_UUID,
      code_verifier: "v",
      client_information: {
        client_id: "c",
        token_endpoint: "https://upstream.example.com/token",
      },
      tokens: null,
      expected_state: stateFor(SERVER_UUID),
    });

    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (url) => {
        const urlStr = typeof url === "string" ? url : (url as URL).toString();
        if (urlStr.includes("/.well-known/")) {
          return new Response("nope", { status: 404 });
        }
        return new Response(
          JSON.stringify({
            error: "invalid_grant",
            error_description: "the code was already used",
          }),
          { status: 400, headers: { "Content-Type": "application/json" } },
        );
      });

    const result = await oauthImplementations.exchangeToken(
      { code: "C", state: stateFor(SERVER_UUID) },
      USER_ID,
    );

    expect(result.success).toBe(false);
    if (!result.success) {
      expect(result.error).toBe("invalid_grant");
    }
    expect(upsert).not.toHaveBeenCalled();
    expect(compareAndSetExpectedState).toHaveBeenLastCalledWith(
      SERVER_UUID,
      USER_ID,
      expect.stringMatching(/^upstream-claim\./),
      null,
    );
    fetchSpy.mockRestore();
  });

  // Regression test for the persistence bug found in code review: the
  // tRPC `upsert` must forward expected_state for legacy session-upsert callers.
  it("frontend.oauth.upsert forwards expected_state to the repository", async () => {
    const { oauthImplementations, upsert, findServerByUuid } =
      await loadModule();
    findServerByUuid.mockResolvedValue(
      ownedServer(SERVER_UUID, "https://mcp.example.com"),
    );
    upsert.mockResolvedValue({
      uuid: "sess",
      mcp_server_uuid: SERVER_UUID,
      client_information: null,
      tokens: null,
      code_verifier: null,
      created_at: new Date(),
      updated_at: new Date(),
    });

    await oauthImplementations.upsert(
      {
        mcp_server_uuid: SERVER_UUID,
        expected_state: "the-csrf-nonce",
      },
      USER_ID,
    );

    expect(upsert).toHaveBeenCalledWith(
      expect.objectContaining({
        mcp_server_uuid: SERVER_UUID,
        user_id: USER_ID,
        expected_state: "the-csrf-nonce",
      }),
      expect.any(Object),
    );
  });
});

// Server-side authorize-URL construction (Brief E). `auth()` is the real
// MCP SDK orchestrator — only `fetch` is mocked, per the "mock the
// upstream HTTP calls, don't hit anything live" requirement. This
// exercises OAuthUpstreamClientProvider (provider.ts) end to end through
// the SDK's actual discovery/DCR/PKCE/state code paths.
describe("oauthImplementations.startAuthorization", () => {
  beforeEach(async () => {
    process.env.APP_URL = "https://metamcp.example.com";
    delete process.env.OAUTH_CLIENT_METADATA_URL;
    vi.clearAllMocks();
    const { oauthSessionsRepository } = await import("../db/repositories");
    vi.mocked(
      oauthSessionsRepository.saveDynamicClientInformation,
    ).mockResolvedValue(true);
    vi.spyOn(globalThis, "fetch").mockImplementation(
      async () => new Response("No resource metadata", { status: 404 }),
    );
  });
  afterEach(() => {
    process.env.APP_URL = ORIGINAL_APP_URL;
    if (ORIGINAL_METADATA_URL === undefined)
      delete process.env.OAUTH_CLIENT_METADATA_URL;
    else process.env.OAUTH_CLIENT_METADATA_URL = ORIGINAL_METADATA_URL;
    vi.restoreAllMocks();
  });

  const loadModule = async () => {
    const repos = await import("../db/repositories");
    const impl = await import("./oauth.impl");
    return {
      oauthImplementations: impl.oauthImplementations,
      findByMcpServerAndUser: repos.oauthSessionsRepository
        .findByMcpServerAndUser as ReturnType<typeof vi.fn>,
      upsert: repos.oauthSessionsRepository.upsert as ReturnType<typeof vi.fn>,
      saveDynamicClientInformation: repos.oauthSessionsRepository
        .saveDynamicClientInformation as ReturnType<typeof vi.fn>,
      findServerByUuid: repos.mcpServersRepository.findByUuid as ReturnType<
        typeof vi.fn
      >,
    };
  };

  // Helper: a server row the resolver will accept (owned, HTTP, valid
  // URL), with an optional per-server redirect_uri override.
  const ownedServer = (
    uuid: string,
    url: string,
    opts?: { redirectUri?: string | null; userId?: string },
  ) => ({
    uuid,
    name: "test-server",
    type: "STREAMABLE_HTTP" as const,
    url,
    user_id: opts?.userId ?? "user-1",
    description: null,
    command: null,
    args: [] as string[],
    env: {},
    error_status: "NONE" as const,
    created_at: new Date(),
    bearerToken: null,
    headers: {},
    redirect_uri: opts?.redirectUri ?? null,
  });

  const USER_ID = "user-1";
  const SERVER_UUID = "00000000-0000-0000-0000-0000000000e1";
  const SERVER_URL = "https://mcp.example.com/mcp";

  it("adds Railway offline consent exactly once after SDK authorization", async () => {
    const { oauthImplementations, findServerByUuid, findByMcpServerAndUser } =
      await loadModule();
    findServerByUuid.mockResolvedValue(
      ownedServer(SERVER_UUID, "https://transport.example/mcp"),
    );
    findByMcpServerAndUser.mockResolvedValue({
      client_information: {
        client_id: "railway-client",
        scope: "openid workspace:viewer",
      },
      discovery_state: {
        authorizationServerUrl: "https://backboard.railway.com",
        authorizationServerMetadata: {
          issuer: "https://backboard.railway.com",
          authorization_endpoint: "https://backboard.railway.com/oauth/auth",
          token_endpoint: "https://backboard.railway.com/oauth/token",
          response_types_supported: ["code"],
        },
      },
    });
    const result = await oauthImplementations.startAuthorization(
      { mcp_server_uuid: SERVER_UUID },
      USER_ID,
    );
    expect(result.success).toBe(true);
    const { mcpServersRepository } = await import("../db/repositories");
    expect(mcpServersRepository.markOAuthRequired).toHaveBeenCalledWith(
      SERVER_UUID,
      expect.any(Object),
    );
    if (!result.success) throw new Error("unreachable");
    const url = new URL(result.data.authorization_url);
    expect(url.searchParams.get("scope")?.split(" ")).toEqual([
      "openid",
      "workspace:viewer",
      "offline_access",
    ]);
    expect(url.searchParams.get("prompt")).toBe("consent");
  });

  it("uses ElevenLabs HTTPS CIMD without DCR when discovery omits registration", async () => {
    const metadataUrl =
      "https://mimir.ermine-city.ts.net/oauth/client-metadata";
    process.env.OAUTH_CLIENT_METADATA_URL = metadataUrl;
    const {
      oauthImplementations,
      findServerByUuid,
      findByMcpServerAndUser,
      saveDynamicClientInformation,
    } = await loadModule();
    findServerByUuid.mockResolvedValue(
      ownedServer(SERVER_UUID, "https://api.elevenlabs.io/v1/mcp"),
    );
    findByMcpServerAndUser.mockResolvedValue(undefined);
    const registrationFetch = vi.fn(
      async () => new Response("unexpected registration", { status: 500 }),
    );
    vi.mocked(fetch).mockImplementation(async (url) => {
      const value = String(url);
      if (value.includes("/.well-known/oauth-protected-resource"))
        return jsonResponse(200, {
          resource: "https://api.elevenlabs.io/v1/mcp",
          authorization_servers: ["https://api.elevenlabs.io"],
          scopes_supported: ["mcp:read"],
        });
      if (value.includes("/.well-known/oauth-authorization-server"))
        return jsonResponse(200, {
          issuer: "https://api.elevenlabs.io",
          authorization_endpoint: "https://api.elevenlabs.io/oauth/authorize",
          token_endpoint: "https://api.elevenlabs.io/oauth/token",
          response_types_supported: ["code"],
        });
      return registrationFetch();
    });
    const result = await oauthImplementations.startAuthorization(
      { mcp_server_uuid: SERVER_UUID },
      USER_ID,
    );
    expect(result.success).toBe(true);
    if (!result.success) throw new Error("unreachable");
    const url = new URL(result.data.authorization_url);
    expect(url.searchParams.get("client_id")).toBe(metadataUrl);
    expect(url.searchParams.get("resource")).toBe(
      "https://api.elevenlabs.io/v1/mcp",
    );
    expect(url.searchParams.get("code_challenge_method")).toBe("S256");
    expect(registrationFetch).not.toHaveBeenCalled();
    expect(saveDynamicClientInformation.mock.calls[0]?.[2]).toMatchObject({
      client_id: metadataUrl,
      _metamcp_registration: "url_based",
    });
  });

  it("registers Reclaim confidentially and preserves its secret and /mcp resource", async () => {
    const {
      oauthImplementations,
      findServerByUuid,
      findByMcpServerAndUser,
      saveDynamicClientInformation,
    } = await loadModule();
    findServerByUuid.mockResolvedValue(
      ownedServer(SERVER_UUID, "https://mcp.reclaim.ai/"),
    );
    findByMcpServerAndUser.mockResolvedValue(undefined);
    let requestedAuthMethod: unknown;
    vi.mocked(fetch).mockImplementation(async (url, init) => {
      const value = String(url);
      if (value.includes("/.well-known/oauth-protected-resource"))
        return jsonResponse(200, {
          resource: "https://mcp.reclaim.ai/mcp",
          authorization_servers: ["https://mcp.reclaim.ai"],
        });
      if (value.includes("/.well-known/oauth-authorization-server"))
        return jsonResponse(200, {
          issuer: "https://mcp.reclaim.ai",
          authorization_endpoint: "https://mcp.reclaim.ai/authorize",
          token_endpoint: "https://mcp.reclaim.ai/token",
          registration_endpoint: "https://mcp.reclaim.ai/register",
          response_types_supported: ["code"],
          token_endpoint_auth_methods_supported: [
            "client_secret_post",
            "client_secret_basic",
          ],
        });
      if (value === "https://mcp.reclaim.ai/register") {
        requestedAuthMethod = JSON.parse(
          String(init?.body),
        ).token_endpoint_auth_method;
        return jsonResponse(201, {
          client_id: "reclaim-client",
          client_secret: "reclaim-secret",
          client_secret_expires_at: 0,
          token_endpoint_auth_method: "client_secret_basic",
          redirect_uris: ["https://metamcp.example.com/fe-oauth/callback"],
          grant_types: ["authorization_code", "refresh_token"],
          response_types: ["code"],
        });
      }
      throw new Error(`unexpected fetch in test: ${value}`);
    });
    const result = await oauthImplementations.startAuthorization(
      { mcp_server_uuid: SERVER_UUID },
      USER_ID,
    );
    expect(result.success).toBe(true);
    if (!result.success) throw new Error("unreachable");
    expect(requestedAuthMethod).toBe("client_secret_basic");
    expect(
      new URL(result.data.authorization_url).searchParams.get("resource"),
    ).toBe("https://mcp.reclaim.ai/mcp");
    expect(saveDynamicClientInformation.mock.calls[0]?.[2]).toMatchObject({
      client_id: "reclaim-client",
      client_secret: "reclaim-secret",
      client_secret_expires_at: 0,
      token_endpoint_auth_method: "client_secret_basic",
    });
  });

  it("returns safe invalid_configuration when Reclaim advertises only unsupported DCR auth", async () => {
    const { oauthImplementations, findServerByUuid, findByMcpServerAndUser } =
      await loadModule();
    findServerByUuid.mockResolvedValue(
      ownedServer(SERVER_UUID, "https://mcp.reclaim.ai/"),
    );
    findByMcpServerAndUser.mockResolvedValue(undefined);
    const registrationFetch = vi.fn();
    vi.mocked(fetch).mockImplementation(async (url) => {
      const value = String(url);
      if (value.includes("/.well-known/oauth-protected-resource"))
        return jsonResponse(200, {
          resource: "https://mcp.reclaim.ai/mcp",
          authorization_servers: ["https://mcp.reclaim.ai"],
        });
      if (value.includes("/.well-known/oauth-authorization-server"))
        return jsonResponse(200, {
          issuer: "https://mcp.reclaim.ai",
          authorization_endpoint: "https://mcp.reclaim.ai/authorize",
          token_endpoint: "https://mcp.reclaim.ai/token",
          registration_endpoint: "https://mcp.reclaim.ai/register",
          response_types_supported: ["code"],
          token_endpoint_auth_methods_supported: ["private_key_jwt"],
        });
      registrationFetch(value);
      return new Response("unexpected registration", { status: 500 });
    });
    const result = await oauthImplementations.startAuthorization(
      { mcp_server_uuid: SERVER_UUID },
      USER_ID,
    );
    expect(result).toMatchObject({
      success: false,
      error: "invalid_configuration",
    });
    const { mcpServersRepository } = await import("../db/repositories");
    expect(mcpServersRepository.markOAuthRequired).not.toHaveBeenCalled();
    expect(serverCatalogInvalidate).not.toHaveBeenCalled();
    expect(registrationFetch).not.toHaveBeenCalled();
  });

  it("replaces saved URL-based ElevenLabs client when discovery explicitly refuses CIMD", async () => {
    const metadataUrl =
      "https://mimir.ermine-city.ts.net/oauth/client-metadata";
    process.env.OAUTH_CLIENT_METADATA_URL = metadataUrl;
    const {
      oauthImplementations,
      findServerByUuid,
      findByMcpServerAndUser,
      saveDynamicClientInformation,
    } = await loadModule();
    findServerByUuid.mockResolvedValue(
      ownedServer(SERVER_UUID, "https://api.elevenlabs.io/v1/mcp"),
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
        resourceMetadata: {
          resource: "https://api.elevenlabs.io/v1/mcp",
          authorization_servers: ["https://api.elevenlabs.io"],
        },
      },
    });
    const registrationFetch = vi.fn(async () =>
      jsonResponse(201, {
        client_id: "dcr-client",
        token_endpoint_auth_method: "none",
        redirect_uris: [metadataUrl],
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
      }),
    );
    vi.mocked(fetch).mockImplementation(async (url) => {
      if (String(url) === "https://api.elevenlabs.io/register")
        return registrationFetch();
      throw new Error(`unexpected fetch in test: ${String(url)}`);
    });
    const result = await oauthImplementations.startAuthorization(
      { mcp_server_uuid: SERVER_UUID },
      USER_ID,
    );
    expect(result.success).toBe(true);
    if (!result.success) throw new Error("unreachable");
    expect(
      new URL(result.data.authorization_url).searchParams.get("client_id"),
    ).toBe("dcr-client");
    expect(registrationFetch).toHaveBeenCalledOnce();
    expect(saveDynamicClientInformation.mock.calls[0]?.[2]).toMatchObject({
      client_id: "dcr-client",
      _metamcp_registration: "dynamic",
    });
  });

  it("sanitizes malformed DCR response bodies in API and logs", async () => {
    const { oauthImplementations, findServerByUuid, findByMcpServerAndUser } =
      await loadModule();
    findServerByUuid.mockResolvedValue(ownedServer(SERVER_UUID, SERVER_URL));
    findByMcpServerAndUser.mockResolvedValue(undefined);
    vi.mocked(fetch).mockImplementation(async (url) => {
      if (String(url).includes("oauth-authorization-server"))
        return jsonResponse(200, {
          issuer: "https://mcp.example.com",
          authorization_endpoint: "https://mcp.example.com/authorize",
          token_endpoint: "https://mcp.example.com/token",
          registration_endpoint: "https://mcp.example.com/register",
          response_types_supported: ["code"],
        });
      if (String(url).endsWith("/register"))
        return new Response("<html>client_secret=fixture_value</html>", {
          status: 400,
        });
      return new Response("not found", { status: 404 });
    });
    const response = await oauthImplementations.startAuthorization(
      { mcp_server_uuid: SERVER_UUID },
      USER_ID,
    );
    expect(response.success).toBe(false);
    expect(JSON.stringify(response)).not.toContain("fixture_value");
    const { default: logger } = await import("../utils/logger");
    expect(
      JSON.stringify([
        vi.mocked(logger.warn).mock.calls,
        vi.mocked(logger.error).mock.calls,
      ]),
    ).not.toContain("fixture_value");
  });

  it("requires confirmation for quarantined legacy credentials before SDK authorization", async () => {
    const {
      oauthImplementations,
      findByMcpServerAndUser,
      upsert,
      findServerByUuid,
    } = await loadModule();
    findServerByUuid.mockResolvedValue(ownedServer(SERVER_UUID, SERVER_URL));
    findByMcpServerAndUser.mockResolvedValue({
      mcp_server_uuid: SERVER_UUID,
      client_information: {
        client_id: "legacy-client",
        client_secret: "legacy-secret",
        _metamcp_registration: "legacy_unconfirmed",
      },
      discovery_state: null,
    });
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const result = await oauthImplementations.startAuthorization(
      { mcp_server_uuid: SERVER_UUID },
      USER_ID,
    );

    expect(result).toEqual({
      success: false,
      error: "oauth_client_confirmation_required",
      error_description:
        "Confirm the saved OAuth client configuration before authorizing.",
    });
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(upsert).not.toHaveBeenCalled();
    fetchSpy.mockRestore();
  });

  it("returns confirmation-required when quarantine wins the DCR persistence race", async () => {
    const { oauthImplementations, findByMcpServerAndUser, findServerByUuid } =
      await loadModule();
    const { oauthSessionsRepository } = await import("../db/repositories");
    findServerByUuid.mockResolvedValue(ownedServer(SERVER_UUID, SERVER_URL));
    findByMcpServerAndUser.mockResolvedValue(undefined);
    vi.mocked(
      oauthSessionsRepository.saveDynamicClientInformation,
    ).mockResolvedValue(false);
    vi.mocked(fetch).mockImplementation(async (url) => {
      if (String(url).includes("oauth-authorization-server"))
        return jsonResponse(200, {
          issuer: "https://mcp.example.com",
          authorization_endpoint: "https://mcp.example.com/authorize",
          token_endpoint: "https://mcp.example.com/token",
          registration_endpoint: "https://mcp.example.com/register",
          response_types_supported: ["code"],
        });
      if (String(url).endsWith("/register"))
        return jsonResponse(201, {
          client_id: "late-dcr-client",
          redirect_uris: ["https://metamcp.example.com/fe-oauth/callback"],
          token_endpoint_auth_method: "none",
          grant_types: ["authorization_code", "refresh_token"],
          response_types: ["code"],
        });
      return new Response("not found", { status: 404 });
    });

    await expect(
      oauthImplementations.startAuthorization(
        { mcp_server_uuid: SERVER_UUID },
        USER_ID,
      ),
    ).resolves.toMatchObject({
      success: false,
      error: "oauth_client_confirmation_required",
    });
  });

  it("uses CIMD without DCR and persists URL-based client information", async () => {
    const metadataUrl = "https://oauth.example/oauth/client-metadata";
    process.env.OAUTH_CLIENT_METADATA_URL = metadataUrl;
    const {
      oauthImplementations,
      findByMcpServerAndUser,
      findServerByUuid,
      saveDynamicClientInformation,
    } = await loadModule();
    findServerByUuid.mockResolvedValue(ownedServer(SERVER_UUID, SERVER_URL));
    findByMcpServerAndUser.mockResolvedValue(undefined);
    vi.mocked(fetch).mockImplementation(async (url) => {
      const value = String(url);
      if (value.includes("/.well-known/oauth-protected-resource"))
        return new Response("not found", { status: 404 });
      if (value.includes("/.well-known/oauth-authorization-server"))
        return jsonResponse(200, {
          issuer: "https://mcp.example.com",
          authorization_endpoint: "https://mcp.example.com/authorize",
          token_endpoint: "https://mcp.example.com/token",
          response_types_supported: ["code"],
          client_id_metadata_document_supported: true,
        });
      throw new Error(`unexpected fetch in test: ${value}`);
    });

    const result = await oauthImplementations.startAuthorization(
      { mcp_server_uuid: SERVER_UUID },
      USER_ID,
    );

    expect(result.success).toBe(true);
    if (!result.success) throw new Error("unreachable");
    const authorizationUrl = new URL(result.data.authorization_url);
    expect(authorizationUrl.searchParams.get("client_id")).toBe(metadataUrl);
    expect(authorizationUrl.searchParams.get("redirect_uri")).toBe(metadataUrl);
    expect(saveDynamicClientInformation).toHaveBeenCalledWith(
      SERVER_UUID,
      USER_ID,
      {
        client_id: metadataUrl,
        _metamcp_registration: "url_based",
        redirect_uris: [metadataUrl],
        token_endpoint_auth_method: "none",
      },
      expect.any(Object),
    );
    expect(
      vi
        .mocked(fetch)
        .mock.calls.some(([url]) => String(url).endsWith("/register")),
    ).toBe(false);
  });

  it("replaces a persisted URL-based registration when the metadata URL changes", async () => {
    const metadataUrl = "https://new.example/oauth/client-metadata";
    process.env.OAUTH_CLIENT_METADATA_URL = metadataUrl;
    const {
      oauthImplementations,
      findByMcpServerAndUser,
      findServerByUuid,
      saveDynamicClientInformation,
    } = await loadModule();
    findServerByUuid.mockResolvedValue(ownedServer(SERVER_UUID, SERVER_URL));
    findByMcpServerAndUser.mockResolvedValue({
      mcp_server_uuid: SERVER_UUID,
      user_id: USER_ID,
      client_information: {
        client_id: "https://old.example/oauth/client-metadata",
        redirect_uris: ["https://old.example/oauth/client-metadata"],
        token_endpoint_auth_method: "none",
        _metamcp_registration: "url_based",
      },
      discovery_state: {
        authorizationServerUrl: "https://mcp.example.com",
        authorizationServerMetadata: {
          issuer: "https://mcp.example.com",
          authorization_endpoint: "https://mcp.example.com/authorize",
          token_endpoint: "https://mcp.example.com/token",
          response_types_supported: ["code"],
          client_id_metadata_document_supported: true,
        },
      },
    });

    const result = await oauthImplementations.startAuthorization(
      { mcp_server_uuid: SERVER_UUID },
      USER_ID,
    );

    expect(result.success).toBe(true);
    if (!result.success) throw new Error("unreachable");
    expect(
      new URL(result.data.authorization_url).searchParams.get("client_id"),
    ).toBe(metadataUrl);
    expect(saveDynamicClientInformation).toHaveBeenCalledWith(
      SERVER_UUID,
      USER_ID,
      expect.objectContaining({
        client_id: metadataUrl,
        redirect_uris: [metadataUrl],
        _metamcp_registration: "url_based",
      }),
      expect.any(Object),
    );
  });

  it.each(["manual", "dynamic"] as const)(
    "keeps an existing %s registration's persisted redirect byte-identical when CIMD is configured",
    async (registrationKind) => {
      const metadataUrl = "https://oauth.example/oauth/client-metadata";
      const persistedRedirect = `https://legacy.example/${registrationKind}/callback`;
      process.env.OAUTH_CLIENT_METADATA_URL = metadataUrl;
      const {
        oauthImplementations,
        findByMcpServerAndUser,
        findServerByUuid,
        saveDynamicClientInformation,
        upsert,
      } = await loadModule();
      findServerByUuid.mockResolvedValue(
        ownedServer(SERVER_UUID, SERVER_URL, {
          redirectUri: "http://127.0.0.1:9999/new-callback",
        }),
      );
      const session = {
        mcp_server_uuid: SERVER_UUID,
        user_id: USER_ID,
        client_information: {
          client_id: `${registrationKind}-client`,
          _metamcp_registration: registrationKind,
          redirect_uris: [persistedRedirect],
          token_endpoint_auth_method: "none",
        },
        discovery_state: {
          authorizationServerUrl: "https://mcp.example.com",
          authorizationServerMetadata: {
            issuer: "https://mcp.example.com",
            authorization_endpoint: "https://mcp.example.com/authorize",
            token_endpoint: "https://mcp.example.com/token",
            response_types_supported: ["code"],
            client_id_metadata_document_supported: true,
          },
        },
        code_verifier: null,
        expected_state: null,
        tokens: null,
      };
      findByMcpServerAndUser.mockResolvedValue(session);
      upsert.mockImplementation(async (input) => {
        Object.assign(session, input);
        return session;
      });
      let tokenBody: URLSearchParams | undefined;
      vi.mocked(fetch).mockImplementation(async (url, init) => {
        const value = String(url);
        if (value === "https://mcp.example.com/token") {
          tokenBody = init?.body as URLSearchParams;
          return jsonResponse(200, {
            access_token: "access-token",
            token_type: "Bearer",
          });
        }
        throw new Error(`unexpected fetch in test: ${value}`);
      });

      const result = await oauthImplementations.startAuthorization(
        { mcp_server_uuid: SERVER_UUID },
        USER_ID,
      );

      expect(result.success).toBe(true);
      if (!result.success) throw new Error("unreachable");
      const authorizationUrl = new URL(result.data.authorization_url);
      expect(authorizationUrl.searchParams.get("client_id")).toBe(
        `${registrationKind}-client`,
      );
      expect(authorizationUrl.searchParams.get("redirect_uri")).toBe(
        persistedRedirect,
      );
      expect(saveDynamicClientInformation).not.toHaveBeenCalled();
      const state = authorizationUrl.searchParams.get("state");
      if (!state) throw new Error("state missing");

      const exchanged = await oauthImplementations.exchangeToken(
        { code: "authorization-code", state },
        USER_ID,
      );

      expect(exchanged.success).toBe(true);
      expect(tokenBody?.get("client_id")).toBe(`${registrationKind}-client`);
      expect(tokenBody?.get("redirect_uri")).toBe(persistedRedirect);
    },
  );

  it("disables CIMD for a redirect override and retains DCR behavior", async () => {
    process.env.OAUTH_CLIENT_METADATA_URL =
      "https://oauth.example/oauth/client-metadata";
    const {
      oauthImplementations,
      findByMcpServerAndUser,
      findServerByUuid,
      saveDynamicClientInformation,
    } = await loadModule();
    const override = "http://127.0.0.1:5555/callback";
    findServerByUuid.mockResolvedValue(
      ownedServer(SERVER_UUID, SERVER_URL, { redirectUri: override }),
    );
    findByMcpServerAndUser.mockResolvedValue(undefined);
    vi.mocked(fetch).mockImplementation(async (url) => {
      const value = String(url);
      if (value.includes("/.well-known/oauth-protected-resource"))
        return new Response("not found", { status: 404 });
      if (value.includes("/.well-known/oauth-authorization-server"))
        return jsonResponse(200, {
          issuer: "https://mcp.example.com",
          authorization_endpoint: "https://mcp.example.com/authorize",
          token_endpoint: "https://mcp.example.com/token",
          registration_endpoint: "https://mcp.example.com/register",
          response_types_supported: ["code"],
          client_id_metadata_document_supported: true,
        });
      if (value === "https://mcp.example.com/register")
        return jsonResponse(201, {
          client_id: "dynamic-client",
          redirect_uris: [override],
          token_endpoint_auth_method: "none",
          grant_types: ["authorization_code", "refresh_token"],
          response_types: ["code"],
        });
      throw new Error(`unexpected fetch in test: ${value}`);
    });

    const result = await oauthImplementations.startAuthorization(
      { mcp_server_uuid: SERVER_UUID },
      USER_ID,
    );

    expect(result.success).toBe(true);
    if (!result.success) throw new Error("unreachable");
    const authorizationUrl = new URL(result.data.authorization_url);
    expect(authorizationUrl.searchParams.get("client_id")).toBe(
      "dynamic-client",
    );
    expect(authorizationUrl.searchParams.get("redirect_uri")).toBe(override);
    expect(saveDynamicClientInformation).toHaveBeenCalledWith(
      SERVER_UUID,
      USER_ID,
      expect.objectContaining({
        client_id: "dynamic-client",
        _metamcp_registration: "dynamic",
        redirect_uris: [override],
      }),
      expect.any(Object),
    );
  });

  it("returns an actionable sanitized error when neither CIMD nor DCR is supported", async () => {
    process.env.OAUTH_CLIENT_METADATA_URL =
      "https://oauth.example/oauth/client-metadata";
    const { oauthImplementations, findByMcpServerAndUser, findServerByUuid } =
      await loadModule();
    findServerByUuid.mockResolvedValue(ownedServer(SERVER_UUID, SERVER_URL));
    findByMcpServerAndUser.mockResolvedValue(undefined);
    vi.mocked(fetch).mockImplementation(async (url) => {
      const value = String(url);
      if (value.includes("/.well-known/oauth-protected-resource"))
        return new Response("not found", { status: 404 });
      if (value.includes("/.well-known/oauth-authorization-server"))
        return jsonResponse(200, {
          issuer: "https://mcp.example.com",
          authorization_endpoint: "https://mcp.example.com/authorize",
          token_endpoint: "https://mcp.example.com/token",
          response_types_supported: ["code"],
          client_id_metadata_document_supported: false,
        });
      throw new Error(`unexpected fetch in test: ${value}`);
    });

    const result = await oauthImplementations.startAuthorization(
      { mcp_server_uuid: SERVER_UUID },
      USER_ID,
    );

    expect(result).toEqual({
      success: false,
      error: "client_registration_unsupported",
      error_description:
        "The upstream OAuth server supports neither URL-based client IDs nor dynamic client registration. Configure a manual OAuth client and retry.",
    });
    expect(JSON.stringify(result)).not.toContain("client_secret");
  });

  it("sends the persisted CIMD client ID and redirect URI byte-identically at token exchange", async () => {
    const metadataUrl = "https://oauth.example:8443/oauth/client-metadata";
    process.env.OAUTH_CLIENT_METADATA_URL = metadataUrl;
    const {
      oauthImplementations,
      findByMcpServerAndUser,
      findServerByUuid,
      saveDynamicClientInformation,
      upsert,
    } = await loadModule();
    findServerByUuid.mockResolvedValue(ownedServer(SERVER_UUID, SERVER_URL));
    findByMcpServerAndUser.mockResolvedValue(undefined);
    let tokenBody: URLSearchParams | undefined;
    vi.mocked(fetch).mockImplementation(async (url, init) => {
      const value = String(url);
      if (value.includes("/.well-known/oauth-protected-resource"))
        return new Response("not found", { status: 404 });
      if (value.includes("/.well-known/oauth-authorization-server"))
        return jsonResponse(200, {
          issuer: "https://mcp.example.com",
          authorization_endpoint: "https://mcp.example.com/authorize",
          token_endpoint: "https://mcp.example.com/token",
          response_types_supported: ["code"],
          client_id_metadata_document_supported: true,
        });
      if (value === "https://mcp.example.com/token") {
        tokenBody = init?.body as URLSearchParams;
        return jsonResponse(200, {
          access_token: "access-token",
          token_type: "Bearer",
        });
      }
      throw new Error(`unexpected fetch in test: ${value}`);
    });

    const started = await oauthImplementations.startAuthorization(
      { mcp_server_uuid: SERVER_UUID },
      USER_ID,
    );
    expect(started.success).toBe(true);
    if (!started.success) throw new Error("unreachable");
    const state = new URL(started.data.authorization_url).searchParams.get(
      "state",
    );
    if (!state) throw new Error("state missing");
    const persisted = saveDynamicClientInformation.mock.calls[0]?.[2];
    const discovery = upsert.mock.calls.find(
      ([input]) => input.discovery_state,
    )?.[0].discovery_state;
    findByMcpServerAndUser.mockResolvedValue({
      mcp_server_uuid: SERVER_UUID,
      user_id: USER_ID,
      client_information: persisted,
      discovery_state: discovery,
      code_verifier: "verifier",
      expected_state: state,
      tokens: null,
    });

    const exchanged = await oauthImplementations.exchangeToken(
      { code: "authorization-code", state },
      USER_ID,
    );

    expect(exchanged.success).toBe(true);
    expect(tokenBody?.get("client_id")).toBe(metadataUrl);
    expect(tokenBody?.get("redirect_uri")).toBe(metadataUrl);
  });

  it("returns access_denied when a different user owns the server (same ownership gate as exchangeToken/refreshToken)", async () => {
    const { oauthImplementations, findServerByUuid } = await loadModule();
    findServerByUuid.mockResolvedValue(
      ownedServer(SERVER_UUID, SERVER_URL, { userId: "other-user" }),
    );

    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const result = await oauthImplementations.startAuthorization(
      { mcp_server_uuid: SERVER_UUID },
      USER_ID,
    );

    expect(result.success).toBe(false);
    if (!result.success) expect(result.error).toBe("access_denied");
    expect(fetchSpy).not.toHaveBeenCalled();
    fetchSpy.mockRestore();
  });

  // THE byte-match test. A redirect_uri-only configuration (per-server
  // override set, NO pre-registered client_id) forces DCR to run. The
  // mocked DCR response deliberately echoes back a DIFFERENT redirect_uris
  // than what MetaMCP sent, to prove OAuthUpstreamClientProvider.
  // saveClientInformation() actively corrects it rather than trusting the
  // upstream's echo. A subsequent exchangeToken call (fed the persisted
  // client_information) must then send that same, corrected redirect_uri
  // — this is the exact "invalid_grant from a mismatched redirect_uri"
  // failure mode the CRITICAL requirement in the brief describes.
  it("byte-matches the redirect_uri override through DCR into a subsequent exchangeToken", async () => {
    const {
      oauthImplementations,
      findByMcpServerAndUser,
      upsert,
      saveDynamicClientInformation,
      findServerByUuid,
    } = await loadModule();

    const REDIRECT_OVERRIDE = "http://127.0.0.1:5555/callback";
    findServerByUuid.mockResolvedValue(
      ownedServer(SERVER_UUID, SERVER_URL, {
        redirectUri: REDIRECT_OVERRIDE,
      }),
    );
    // No session yet: clientInformation() and discoveryState() both see
    // nothing, forcing full discovery + DCR.
    findByMcpServerAndUser.mockResolvedValue(undefined);
    upsert.mockResolvedValue({});

    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (url, init) => {
        const urlStr = typeof url === "string" ? url : (url as URL).toString();
        if (urlStr.includes("/.well-known/oauth-protected-resource")) {
          return new Response("not found", { status: 404 });
        }
        if (urlStr.includes("/.well-known/oauth-authorization-server")) {
          return jsonResponse(200, {
            issuer: "https://mcp.example.com",
            authorization_endpoint: "https://mcp.example.com/authorize",
            token_endpoint: "https://mcp.example.com/token",
            registration_endpoint: "https://mcp.example.com/register",
            response_types_supported: ["code"],
          });
        }
        if (urlStr === "https://mcp.example.com/register") {
          // Deliberately WRONG redirect_uris — proves the provider
          // overrides it rather than trusting the upstream's echo.
          return jsonResponse(201, {
            client_id: "dcr-client-xyz",
            redirect_uris: ["https://mismatched.example/would-fail"],
            token_endpoint_auth_method: "none",
            grant_types: ["authorization_code", "refresh_token"],
            response_types: ["code"],
          });
        }
        if (urlStr === "https://mcp.example.com/token") {
          const body = init?.body as URLSearchParams;
          return jsonResponse(200, {
            access_token: "AT",
            token_type: "Bearer",
            _observed_redirect_uri: body.get("redirect_uri"),
          });
        }
        throw new Error(`unexpected fetch in test: ${urlStr}`);
      });

    const startResult = await oauthImplementations.startAuthorization(
      { mcp_server_uuid: SERVER_UUID },
      USER_ID,
    );

    expect(startResult.success).toBe(true);
    if (!startResult.success) throw new Error("unreachable");
    expect(startResult.data.authorization_url).toContain(
      "https://mcp.example.com/authorize",
    );
    expect(startResult.data.authorization_url).toContain(
      `redirect_uri=${encodeURIComponent(REDIRECT_OVERRIDE)}`,
    );

    // Find the upsert call that persisted client_information and assert
    // the CRITICAL invariant: redirect_uris[0] is the override, NOT the
    // upstream's mismatched echo.
    const clientInfoCall = saveDynamicClientInformation.mock.calls[0];
    expect(clientInfoCall).toBeDefined();
    if (!clientInfoCall) throw new Error("unreachable");
    const persistedClientInfo = clientInfoCall[2];
    expect(persistedClientInfo.redirect_uris).toEqual([REDIRECT_OVERRIDE]);
    expect(persistedClientInfo.client_id).toBe("dcr-client-xyz");

    // Now feed that persisted client_information into exchangeToken, as
    // if the browser had come back with an authorization code, and assert
    // the token POST sends the exact same redirect_uri byte-for-byte.
    const callbackState = new URL(
      startResult.data.authorization_url,
    ).searchParams.get("state");
    if (!callbackState) throw new Error("Authorization state missing");
    const persistedDiscovery = upsert.mock.calls.find(
      (call) => call[0]?.discovery_state,
    )?.[0].discovery_state;
    findByMcpServerAndUser.mockResolvedValue({
      mcp_server_uuid: SERVER_UUID,
      code_verifier: "PKCE_VERIFIER",
      client_information: persistedClientInfo,
      tokens: null,
      expected_state: callbackState,
      discovery_state: persistedDiscovery,
    });

    const exchangeResult = await oauthImplementations.exchangeToken(
      { state: callbackState, code: "AUTH_CODE" },
      USER_ID,
    );

    expect(exchangeResult.success).toBe(true);
    const tokenCallBody = fetchSpy.mock.calls.find(([callUrl]) => {
      const urlStr =
        typeof callUrl === "string" ? callUrl : (callUrl as URL).toString();
      return urlStr === "https://mcp.example.com/token";
    });
    expect(tokenCallBody).toBeDefined();

    fetchSpy.mockRestore();
  });

  // Pre-registered endpoints bypass AS discovery; optional PRM discovery
  // remains available and an absent PRM must not create a resource indicator.
  it("uses pre-registered endpoints without authorization-server discovery", async () => {
    const {
      oauthImplementations,
      findByMcpServerAndUser,
      upsert,
      findServerByUuid,
    } = await loadModule();

    findServerByUuid.mockResolvedValue(ownedServer(SERVER_UUID, SERVER_URL));
    findByMcpServerAndUser.mockResolvedValue({
      mcp_server_uuid: SERVER_UUID,
      code_verifier: null,
      client_information: {
        client_id: "preset-client-id",
        authorization_endpoint: "https://as.example.com/authorize",
        token_endpoint: "https://as.example.com/token",
        token_endpoint_auth_method: "none",
      },
      tokens: null,
      expected_state: null,
    });
    upsert.mockResolvedValue({});
    const { mcpServersRepository } = await import("../db/repositories");
    const { namespaceMappingsRepository } =
      await import("../db/repositories/namespace-mappings.repo");
    vi.mocked(mcpServersRepository.markOAuthRequired)
      .mockResolvedValueOnce(true)
      .mockResolvedValueOnce(false);
    vi.mocked(
      namespaceMappingsRepository.findNamespacesByServerUuid,
    ).mockResolvedValueOnce(["namespace"]);

    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const result = await oauthImplementations.startAuthorization(
      { mcp_server_uuid: SERVER_UUID },
      USER_ID,
    );

    for (const [url] of fetchSpy.mock.calls)
      expect(String(url)).toContain("/.well-known/oauth-protected-resource");
    expect(result.success).toBe(true);
    if (!result.success) throw new Error("unreachable");
    expect(
      result.data.authorization_url.startsWith(
        "https://as.example.com/authorize",
      ),
    ).toBe(true);
    expect(result.data.authorization_url).toContain(
      "client_id=preset-client-id",
    );
    expect(mcpServersRepository.markOAuthRequired).toHaveBeenCalledWith(
      SERVER_UUID,
      expect.any(Object),
    );
    expect(serverCatalogInvalidate).toHaveBeenCalledExactlyOnceWith(
      SERVER_UUID,
    );
    expect(emitChanged).toHaveBeenCalledExactlyOnceWith("namespace");
    expect(serverCatalogInvalidate.mock.invocationCallOrder[0]).toBeLessThan(
      emitChanged.mock.invocationCallOrder[0],
    );

    const again = await oauthImplementations.startAuthorization(
      { mcp_server_uuid: SERVER_UUID },
      USER_ID,
    );
    expect(again.success).toBe(true);
    expect(serverCatalogInvalidate).toHaveBeenCalledTimes(1);
    expect(emitChanged).toHaveBeenCalledTimes(1);

    fetchSpy.mockRestore();
  });

  it("rolls back the OAuth-required transition if catalog invalidation fails", async () => {
    const {
      oauthImplementations,
      findByMcpServerAndUser,
      upsert,
      findServerByUuid,
    } = await loadModule();
    const { mcpServersRepository } = await import("../db/repositories");
    findServerByUuid.mockResolvedValue(ownedServer(SERVER_UUID, SERVER_URL));
    findByMcpServerAndUser.mockResolvedValue({
      mcp_server_uuid: SERVER_UUID,
      client_information: {
        client_id: "preset-client-id",
        authorization_endpoint: "https://as.example.com/authorize",
        token_endpoint: "https://as.example.com/token",
        token_endpoint_auth_method: "none",
      },
      tokens: null,
    });
    upsert.mockResolvedValue({});
    let persistedRequired = false;
    transaction.mockImplementationOnce(async (work) => {
      let pendingRequired = persistedRequired;
      const result = await work({
        recordRequired: () => {
          pendingRequired = true;
        },
      });
      persistedRequired = pendingRequired;
      return result;
    });
    vi.mocked(mcpServersRepository.markOAuthRequired).mockImplementationOnce(
      async (_uuid, executor) => {
        (executor as unknown as { recordRequired(): void }).recordRequired();
        return true;
      },
    );
    serverCatalogInvalidate.mockRejectedValueOnce(
      new Error("catalog unavailable"),
    );

    const result = await oauthImplementations.startAuthorization(
      { mcp_server_uuid: SERVER_UUID },
      USER_ID,
    );
    expect(result.success).toBe(false);
    expect(persistedRequired).toBe(false);
    expect(emitChanged).not.toHaveBeenCalled();
  });

  // SECURITY regression: an authorization_endpoint controlled by whoever
  // configured the mcp_servers row must not be able to hand the frontend a
  // `javascript:` URL — the frontend assigns `authorization_url` directly
  // to `window.location.href`. Uses the pre-registered-endpoints
  // short-circuit (discoveryState()); PRM discovery is mocked absent. The SDK's
  // startAuthorization() does `new URL(metadata.authorization_endpoint)`,
  // which happily parses `javascript:alert(1)` since it's a syntactically
  // valid URL — the scheme guard is the only thing that stops it.
  it("rejects a javascript: authorization_endpoint and returns no URL", async () => {
    const { oauthImplementations, findByMcpServerAndUser, findServerByUuid } =
      await loadModule();

    findServerByUuid.mockResolvedValue(ownedServer(SERVER_UUID, SERVER_URL));
    findByMcpServerAndUser.mockResolvedValue({
      mcp_server_uuid: SERVER_UUID,
      code_verifier: null,
      client_information: {
        client_id: "preset-client-id",
        authorization_endpoint: "javascript:alert(1)",
        token_endpoint: "https://as.example.com/token",
        token_endpoint_auth_method: "none",
      },
      tokens: null,
      expected_state: null,
    });

    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const result = await oauthImplementations.startAuthorization(
      { mcp_server_uuid: SERVER_UUID },
      USER_ID,
    );

    expect(result.success).toBe(false);
    if (!result.success) {
      expect(result.error).toBe("unsafe_authorization_url");
    }
    const { mcpServersRepository } = await import("../db/repositories");
    expect(mcpServersRepository.markOAuthRequired).not.toHaveBeenCalled();
    expect(serverCatalogInvalidate).not.toHaveBeenCalled();
    expect(emitChanged).not.toHaveBeenCalled();
    expect(result).not.toHaveProperty("data");
    for (const [url] of fetchSpy.mock.calls)
      expect(String(url)).toContain("/.well-known/oauth-protected-resource");

    fetchSpy.mockRestore();
  });

  // state() persists expected_state, and exchangeToken's CSRF validation
  // (RFC 6749 §10.12) accepts the resulting round trip.
  it("state() persists expected_state and exchangeToken accepts the round trip", async () => {
    const {
      oauthImplementations,
      findByMcpServerAndUser,
      upsert,
      findServerByUuid,
    } = await loadModule();

    const presetClientInfo = {
      client_id: "preset-client-id",
      authorization_endpoint: "https://as.example.com/authorize",
      token_endpoint: "https://as.example.com/token",
      token_endpoint_auth_method: "none",
    };

    findServerByUuid.mockResolvedValue(ownedServer(SERVER_UUID, SERVER_URL));
    findByMcpServerAndUser.mockResolvedValue({
      mcp_server_uuid: SERVER_UUID,
      code_verifier: null,
      client_information: presetClientInfo,
      tokens: null,
      expected_state: null,
    });
    upsert.mockResolvedValue({});

    const startResult = await oauthImplementations.startAuthorization(
      { mcp_server_uuid: SERVER_UUID },
      USER_ID,
    );
    expect(startResult.success).toBe(true);

    const stateCall = upsert.mock.calls.find((call) => call[0]?.expected_state);
    expect(stateCall).toBeDefined();
    if (!stateCall) throw new Error("unreachable");
    const persistedState: string = stateCall[0].expected_state;
    expect(persistedState.length).toBeGreaterThan(10);

    // Round trip: the upstream echoes the same state back on redirect.
    findByMcpServerAndUser.mockResolvedValue({
      mcp_server_uuid: SERVER_UUID,
      code_verifier: "PKCE_VERIFIER",
      client_information: presetClientInfo,
      tokens: null,
      expected_state: persistedState,
    });

    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (url) => {
        const urlStr = typeof url === "string" ? url : (url as URL).toString();
        if (urlStr.includes("/.well-known/")) {
          return new Response("nope", { status: 404 });
        }
        return jsonResponse(200, { access_token: "AT", token_type: "Bearer" });
      });

    const exchangeResult = await oauthImplementations.exchangeToken(
      { code: "C", state: persistedState },
      USER_ID,
    );

    expect(exchangeResult.success).toBe(true);
    fetchSpy.mockRestore();
  });
});

describe("explicit upstream credential revoke", () => {
  const credential = (generation: number, state = "AUTHORIZED") =>
    ({
      uuid: "credential",
      mcp_server_uuid: "server",
      user_id: "user",
      token_generation: generation,
      authorization_state: state,
    }) as never;

  it("retries concurrent refresh generations and returns only terminal state", async () => {
    const { revokeCredentialWithCoordinator } = await import("./oauth.impl");
    const markTerminal = vi
      .fn()
      .mockResolvedValueOnce({
        kind: "already_current",
        credential: credential(6),
      })
      .mockResolvedValueOnce({
        kind: "terminal",
        credential: credential(7, "REAUTHORIZATION_REQUIRED"),
      });
    await expect(
      revokeCredentialWithCoordinator(credential(5), Date.now() + 5_000, {
        markTerminal,
      } as never),
    ).resolves.toMatchObject({ token_generation: 7 });
    expect(
      markTerminal.mock.calls.map(([input]) => input.observedGeneration),
    ).toEqual([5, 6]);
  });

  it("fails temporarily after three authorized generation conflicts", async () => {
    const { revokeCredentialWithCoordinator } = await import("./oauth.impl");
    const markTerminal = vi
      .fn()
      .mockResolvedValueOnce({
        kind: "already_current",
        credential: credential(6),
      })
      .mockResolvedValueOnce({
        kind: "already_current",
        credential: credential(7),
      })
      .mockResolvedValueOnce({
        kind: "already_current",
        credential: credential(8),
      })
      .mockResolvedValueOnce({
        kind: "already_current",
        credential: credential(9),
      });
    await expect(
      revokeCredentialWithCoordinator(credential(5), Date.now() + 5_000, {
        markTerminal,
      } as never),
    ).rejects.toMatchObject({ failureCode: "temporary_upstream_failure" });
    expect(markTerminal).toHaveBeenCalledTimes(4);
    expect(
      markTerminal.mock.calls.map(([input]) => input.observedGeneration),
    ).toEqual([5, 6, 7, 8]);
  });
});
