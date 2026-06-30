import { test, expect } from "@playwright/test";

const REAL_OA_BASE_URL =
  process.env.OA_SSO_BASE_URL || "http://10.100.12.56:30007";
const OA_SYSID = process.env.OA_SSO_SYSID || "ehr";

test.describe("OA SSO real test environment smoke", () => {
  test("OIDC adapter redirects to configured real OA test environment", async ({
    request,
  }) => {
    const authTypeResponse = await request.get("/api/auth/type");
    expect(authTypeResponse.ok()).toBe(true);
    const authType = (await authTypeResponse.json()) as { auth_type: string };
    expect(authType.auth_type).toBe("oidc");

    const discoveryResponse = await request.get(
      "/api/auth/oa-sso/.well-known/openid-configuration"
    );
    expect(discoveryResponse.ok()).toBe(true);
    const discovery = (await discoveryResponse.json()) as {
      authorization_endpoint: string;
      token_endpoint: string;
      userinfo_endpoint: string;
    };
    expect(discovery.authorization_endpoint).toBe(
      "http://localhost:3000/api/auth/oa-sso/authorize"
    );
    expect(discovery.token_endpoint).toBe(
      "http://localhost:3000/api/auth/oa-sso/token"
    );
    expect(discovery.userinfo_endpoint).toBe(
      "http://localhost:3000/api/auth/oa-sso/userinfo"
    );

    const adapterAuthorizeUrl = new URL(
      "/api/auth/oa-sso/authorize",
      "http://localhost:3000"
    );
    adapterAuthorizeUrl.searchParams.set("client_id", "onyx");
    adapterAuthorizeUrl.searchParams.set(
      "redirect_uri",
      "http://localhost:3000/api/auth/oidc/callback"
    );
    adapterAuthorizeUrl.searchParams.set("response_type", "code");
    adapterAuthorizeUrl.searchParams.set("scope", "openid profile email");
    adapterAuthorizeUrl.searchParams.set("state", "oa-real-smoke-state");

    const authorizeResponse = await request.get(adapterAuthorizeUrl.toString(), {
      maxRedirects: 0,
    });
    expect(authorizeResponse.status()).toBe(302);

    const location = authorizeResponse.headers()["location"];
    expect(location).toBeTruthy();
    const oaUrl = new URL(location!);
    expect(`${oaUrl.protocol}//${oaUrl.host}`).toBe(REAL_OA_BASE_URL);
    expect(oaUrl.pathname).toBe("/sys/oa/authorize.do");
    expect(oaUrl.searchParams.get("method")).toBe("ssoserve");
    expect(oaUrl.searchParams.get("sysid")).toBe(OA_SYSID);
    expect(oaUrl.searchParams.get("callback")).toContain(
      "/api/auth/oa-sso/callback/"
    );
  });

  test("real OA authorize endpoint is reachable from this machine", async ({
    request,
  }) => {
    const callback = new URL(
      "/api/auth/oa-sso/callback/network-probe",
      "http://localhost:3000"
    );
    const oaAuthorizeUrl = new URL(
      "/sys/oa/authorize.do",
      REAL_OA_BASE_URL
    );
    oaAuthorizeUrl.searchParams.set("method", "ssoserve");
    oaAuthorizeUrl.searchParams.set("sysid", OA_SYSID);
    oaAuthorizeUrl.searchParams.set("callback", callback.toString());

    const response = await request.get(oaAuthorizeUrl.toString(), {
      maxRedirects: 0,
      timeout: 15_000,
    });

    expect([200, 302]).toContain(response.status());
  });
});
