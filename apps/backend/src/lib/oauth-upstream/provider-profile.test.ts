import { describe, expect, it } from "vitest";

import {
  applyAuthorizationProfile,
  resolveOAuthProviderProfile,
} from "./provider-profile";

describe("OAuth provider profiles", () => {
  it("adds durable Railway consent without duplicating scopes", () => {
    const url = new URL(
      "https://backboard.railway.com/oauth/auth?scope=openid+workspace%3Aviewer+offline_access",
    );
    applyAuthorizationProfile(
      url,
      resolveOAuthProviderProfile({ authorizationUrl: url }),
    );
    applyAuthorizationProfile(
      url,
      resolveOAuthProviderProfile({ authorizationUrl: url }),
    );
    expect(url.searchParams.get("scope")?.split(" ")).toEqual([
      "openid",
      "workspace:viewer",
      "offline_access",
    ]);
    expect(url.searchParams.get("prompt")).toBe("consent");
  });

  it("does not recognize lookalike Railway authorization origins", () => {
    for (const origin of [
      "https://backboard.railway.com.evil.test",
      "http://backboard.railway.com",
      "https://api.railway.com",
    ]) {
      const url = new URL(`${origin}/oauth/auth?scope=openid`);
      applyAuthorizationProfile(
        url,
        resolveOAuthProviderProfile({ authorizationUrl: url }),
      );
      expect(url.searchParams.get("scope")).toBe("openid");
      expect(url.searchParams.get("prompt")).toBeNull();
    }
  });

  it("uses CIMD compatibility only for official ElevenLabs MCP endpoints without explicit discovery", () => {
    expect(
      resolveOAuthProviderProfile({
        serverUrl: "https://api.elevenlabs.io/v1/mcp",
        discovered: {},
      }).requireCimdWithoutDcr,
    ).toBe(true);
    expect(
      resolveOAuthProviderProfile({
        serverUrl: "https://eu.elevenlabs.io/v1/mcp",
        discovered: { client_id_metadata_document_supported: false },
      }).requireCimdWithoutDcr,
    ).toBe(false);
    expect(
      resolveOAuthProviderProfile({
        serverUrl: "https://api.elevenlabs.io/v1/mcp",
        discovered: {
          registration_endpoint: "https://api.elevenlabs.io/register",
        },
      }).requireCimdWithoutDcr,
    ).toBe(false);
    expect(
      resolveOAuthProviderProfile({
        serverUrl: "https://api.elevenlabs.io.evil.test/v1/mcp",
        discovered: {},
      }).kind,
    ).toBe("standard");
    expect(
      resolveOAuthProviderProfile({
        serverUrl: "https://api.elevenlabs.io/other",
        discovered: {},
      }).kind,
    ).toBe("standard");
  });
});
