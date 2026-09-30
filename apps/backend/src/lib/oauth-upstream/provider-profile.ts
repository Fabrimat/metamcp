export interface OAuthProviderProfile {
  kind: "standard" | "railway" | "reclaim" | "elevenlabs";
  requiredScopes: readonly string[];
  authorizationParams: Readonly<Record<string, string>>;
  requireCimdWithoutDcr: boolean;
}

interface ProviderProfileInput {
  authorizationUrl?: URL;
  serverUrl?: string | URL;
  discovered?: {
    registration_endpoint?: string;
    client_id_metadata_document_supported?: boolean;
  } | null;
}

const standard: OAuthProviderProfile = {
  kind: "standard",
  requiredScopes: [],
  authorizationParams: {},
  requireCimdWithoutDcr: false,
};

export function resolveOAuthProviderProfile(
  input: ProviderProfileInput,
): OAuthProviderProfile {
  if (input.authorizationUrl?.origin === "https://backboard.railway.com") {
    return {
      kind: "railway",
      requiredScopes: ["offline_access"],
      authorizationParams: { prompt: "consent" },
      requireCimdWithoutDcr: false,
    };
  }

  let server: URL;
  try {
    if (!input.serverUrl) return standard;
    server = new URL(input.serverUrl);
  } catch {
    return standard;
  }
  if (
    server.protocol === "https:" &&
    server.hostname === "mcp.reclaim.ai" &&
    input.discovered
  ) {
    return { ...standard, kind: "reclaim" };
  }
  if (
    server.protocol === "https:" &&
    server.hostname.endsWith(".elevenlabs.io") &&
    server.pathname === "/v1/mcp"
  ) {
    return {
      ...standard,
      kind: "elevenlabs",
      requireCimdWithoutDcr:
        Boolean(input.discovered) &&
        !input.discovered?.registration_endpoint &&
        input.discovered?.client_id_metadata_document_supported !== false,
    };
  }
  return standard;
}

export function applyAuthorizationProfile(
  url: URL,
  profile: OAuthProviderProfile,
): void {
  if (profile.requiredScopes.length) {
    const scopes = new Set(
      (url.searchParams.get("scope") ?? "").split(/\s+/).filter(Boolean),
    );
    for (const scope of profile.requiredScopes) scopes.add(scope);
    url.searchParams.set("scope", [...scopes].join(" "));
  }
  for (const [name, value] of Object.entries(profile.authorizationParams)) {
    url.searchParams.set(name, value);
  }
}
