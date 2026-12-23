import { createHmac, generateKeyPairSync, sign } from "node:crypto";
import { createServer } from "node:http";
import { inspect } from "node:util";
import {
  createManagedFetch,
  DEFAULT_NETWORK_POLICY,
  formatError,
  type ManagedFetch,
  PiShipError,
  SecretValue,
} from "@piship/contracts";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
// @ts-expect-error The deterministic fixture is plain JavaScript.
import { startLocalServices } from "../../../examples/demo-company/fixtures/local-services.mjs";
import {
  identityMetadata,
  identitySecret,
  OidcPkceIdentityProvider,
  restoreIdentitySession,
} from "./index.js";

type Services = Awaited<ReturnType<typeof startLocalServices>>;
let services: Services;
beforeEach(async () => {
  services = await startLocalServices();
});
afterEach(async () => {
  await services.close();
});

function provider(overrides: Record<string, unknown> = {}) {
  return new OidcPkceIdentityProvider({
    issuer: services.issuer,
    clientId: services.clientId,
    scopes: ["openid", "profile", "email"],
    redirectUri: "http://127.0.0.1/callback",
    fetch: createManagedFetch(DEFAULT_NETWORK_POLICY),
    ...overrides,
  });
}
const approve = (url: string) => {
  void services.approve(url);
};

describe("OIDC Authorization Code + PKCE (deterministic fixture, not live evidence)", () => {
  it("signs in with S256, state, and nonce, and keeps tokens secret", async () => {
    const identity = provider();
    const session = await identity.login({ openUrl: approve });
    expect(session).toMatchObject({
      subject: "demo-user-1",
      issuer: services.issuer,
      displayName: "Demo Developer",
      email: "developer@demo.example",
    });
    expect(session.accessToken).toBeInstanceOf(SecretValue);
    expect(JSON.stringify(session)).not.toContain(
      session.accessToken?.reveal() ?? "missing",
    );
    const authorization = services.state.authorizations[0];
    expect(authorization).toMatchObject({
      response_type: "code",
      code_challenge_method: "S256",
      client_id: services.clientId,
    });
    expect(authorization.state).toMatch(/^[\w-]{20,}$/);
    expect(authorization.nonce).toMatch(/^[\w-]{20,}$/);
    expect(authorization.code_challenge).toMatch(/^[\w-]{43}$/);
    expect(Object.keys(authorization)).not.toContain("client_secret");
    const tokenRequest = services.state.requests.find(
      (item: { path: string }) => item.path === "/idp/token",
    );
    expect(tokenRequest.body).toContain("code_verifier=");
    expect(tokenRequest.body).not.toContain("client_secret");
    const metadata = identityMetadata(session, "piship:acme:identity#1");
    expect(JSON.stringify(metadata)).not.toContain(
      session.accessToken?.reveal(),
    );
    expect(JSON.stringify(metadata)).not.toContain(
      session.refreshToken?.reveal(),
    );
    const restored = restoreIdentitySession(metadata, identitySecret(session));
    expect(restored.refreshToken?.reveal()).toBe(
      session.refreshToken?.reveal(),
    );
  });

  it.each([1e300, 1e13])(
    "refuses a token lifetime no date can hold (%s s) instead of a session that never expires",
    async (ttl) => {
      services.knobs.accessTokenTtl = ttl;
      const identity = provider();
      const error = await identity
        .login({ openUrl: approve })
        .catch((caught: unknown) => caught);
      expect(error).toMatchObject({ code: "IDENTITY_INVALID" });
      expect((error as Error).message).toContain("expires_in");
      // The same on refresh: the stored session is not replaced by one that never expires.
      services.knobs.accessTokenTtl = 3600;
      const session = await identity.login({ openUrl: approve });
      services.knobs.accessTokenTtl = ttl;
      await expect(identity.refresh(session)).rejects.toMatchObject({
        code: "IDENTITY_INVALID",
      });
    },
  );

  it("refreshes the same subject and revokes tokens on logout", async () => {
    const identity = provider();
    const session = await identity.login({ openUrl: approve });
    const refreshed = await identity.refresh(session);
    expect(refreshed.subject).toBe(session.subject);
    expect(refreshed.accessToken?.reveal()).not.toBe(
      session.accessToken?.reveal(),
    );
    await expect(identity.refresh(session)).rejects.toMatchObject({
      code: "IDENTITY_EXPIRED",
    });
    await identity.logout(refreshed);
    expect(services.state.revokedTokens).toHaveLength(2);
    await expect(identity.refresh(refreshed)).rejects.toMatchObject({
      code: "IDENTITY_EXPIRED",
    });
    // A session without a refresh token never reaches the token endpoint.
    const { refreshToken: _, ...noRefresh } = refreshed;
    await expect(identity.refresh(noRefresh)).rejects.toMatchObject({
      code: "IDENTITY_EXPIRED",
      message: "Identity session has no refresh token",
      userAction: expect.stringMatching(/login/),
    });
  });

  it("rejects a refresh whose ID token names another subject or issuer", async () => {
    const identity = provider();
    const session = await identity.login({ openUrl: approve });
    services.knobs.refreshSubject = "someone-else";
    await expect(identity.refresh(session)).rejects.toMatchObject({
      code: "IDENTITY_INVALID",
      message: expect.stringContaining("does not match the signed-in subject"),
      userAction: "Run login again",
    });
    services.knobs.refreshSubject = undefined;
    // The same subject under another issuer is another principal.
    const other = await identity.login({ openUrl: approve });
    await expect(
      identity.refresh({ ...other, issuer: "https://other.example/idp" }),
    ).rejects.toMatchObject({
      code: "IDENTITY_INVALID",
      message: expect.stringContaining("does not match the signed-in subject"),
    });
  });

  it("refuses a provider without PKCE S256 and says who can enable it", async () => {
    const managed = createManagedFetch(DEFAULT_NETWORK_POLICY);
    const fetch: ManagedFetch = async (url, init) => {
      const response = await managed(url, init);
      if (!url.toString().endsWith("/.well-known/openid-configuration"))
        return response;
      const body = {
        ...((await response.json()) as Record<string, unknown>),
        code_challenge_methods_supported: ["plain"],
      };
      return new Response(JSON.stringify(body), {
        headers: { "content-type": "application/json" },
      });
    };
    await expect(
      provider({ fetch }).login({ openUrl: approve }),
    ).rejects.toMatchObject({
      code: "IDENTITY_INVALID",
      message: expect.stringContaining("does not support PKCE S256"),
      userAction: expect.stringContaining("administrator to enable PKCE S256"),
    });
  });

  it.each([
    ["idTokenIssuer", "https://evil.example/idp", "IDENTITY_INVALID", /iss/],
    ["idTokenAudience", "another-client", "IDENTITY_INVALID", /aud/],
    ["idTokenNonce", "replayed-nonce", "IDENTITY_INVALID", /nonce/],
    [
      "signWithRogueKey",
      true,
      "IDENTITY_INVALID",
      /signature verification failed/,
    ],
    ["idTokenExpired", true, "IDENTITY_EXPIRED", /exp/],
    ["idTokenNotBefore", true, "IDENTITY_EXPIRED", /nbf/],
  ])("rejects a response with %s", async (knob, value, code, message) => {
    services.knobs[knob] = value;
    const error = await provider()
      .login({ openUrl: approve })
      .catch((caught: unknown) => caught);
    expect(error).toMatchObject({ code });
    expect((error as Error).message).toMatch(message);
  });

  it("refuses a callback with another state and never exchanges its code", async () => {
    // The callback is refused, not trusted to end the sign-in: it keeps
    // waiting for the genuine one and names the refusal when it ends.
    services.knobs.stateOverride = "attacker-state";
    const error = await provider()
      .login({ openUrl: approve, timeoutMs: 1_000 })
      .catch((caught: unknown) => caught);
    expect(error).toMatchObject({
      code: "IDENTITY_REQUIRED",
      message: expect.stringMatching(
        /^Sign-in timed out; refused 1 callback without this sign-in's state$/,
      ),
    });
    expect(
      services.state.requests.filter(
        (item: { path: string }) => item.path === "/idp/token",
      ),
    ).toEqual([]);
  });

  it("reports an identity provider that does not answer in time as retryable", async () => {
    const timedOut = provider({
      fetch: (async () => {
        throw new DOMException("The operation timed out", "TimeoutError");
      }) as ManagedFetch,
    });
    await expect(timedOut.configuration()).rejects.toMatchObject({
      code: "GATEWAY_UNREACHABLE",
      retryable: true,
      component: "identity",
      message:
        "OIDC discovery failed: the identity provider did not respond in time",
    });
  });
  it("names an identity provider that refuses the connection and what to do", async () => {
    // Regression: login printed the managed fetch's "access request to
    // <host> failed" with no action, as if the gateway were down.
    const down = provider({ issuer: "http://127.0.0.1:9/idp" });
    await expect(down.configuration()).rejects.toMatchObject({
      code: "GATEWAY_UNREACHABLE",
      retryable: true,
      component: "identity",
      message: expect.stringMatching(
        /^OIDC discovery failed: the identity provider could not be reached \(.*127\.0\.0\.1:9.*\)$/,
      ),
      userAction: expect.stringContaining(
        "ask your administrator whether the identity provider is up",
      ),
    });
    // The identity action replaces the network layer's generic one: login
    // prints exactly one Action line, and it names the identity provider.
    const printed = formatError(
      await down.configuration().catch((error: unknown) => error),
    );
    expect(printed.match(/^Action:/gm)).toHaveLength(1);
    expect(printed).toMatch(/^Action: .*the identity provider is up$/m);
  });
  describe("token endpoint failures", () => {
    const PAGE_SENTINEL = "proxy-page-sentinel-0123456789";
    /** No token in the message, action, detail, cause, or any rendering. */
    function expectNoSecret(error: unknown, secrets: readonly string[]): void {
      const rendered = [
        String(error),
        JSON.stringify(error),
        inspect(error, { depth: 10, showHidden: true }),
        String((error as { cause?: unknown }).cause ?? ""),
      ].join("\n");
      for (const secret of [...secrets, PAGE_SENTINEL])
        expect(rendered).not.toContain(secret);
    }
    const inThirtySeconds = () => new Date(Date.now() + 30_000);

    // Regression: a transient 5xx or 429 used to map to the non-retryable
    // IDENTITY_INVALID ("contact your administrator").
    it.each([
      [{ status: 503, retryAfter: 7 }, "GATEWAY_UNREACHABLE", 7_000],
      [{ status: 500 }, "GATEWAY_UNREACHABLE", undefined],
      [
        {
          status: 502,
          body: `<html><body>${PAGE_SENTINEL} Bad gateway</body></html>`,
          retryAfter: 3,
        },
        "GATEWAY_UNREACHABLE",
        3_000,
      ],
      [{ status: 429, retryAfter: 4 }, "GATEWAY_RATE_LIMITED", 4_000],
      [{ status: 429, retryAfter: "date" }, "GATEWAY_RATE_LIMITED", "date"],
      [
        { status: 400, body: { error: "temporarily_unavailable" } },
        "GATEWAY_UNREACHABLE",
        undefined,
      ],
    ] as const)(
      "refresh: maps %j to retryable %s",
      async (fault, code, wait) => {
        const identity = provider();
        const session = await identity.login({ openUrl: approve });
        services.knobs.tokenFaults.push({
          ...fault,
          ...("retryAfter" in fault && fault.retryAfter === "date"
            ? { retryAfter: inThirtySeconds() }
            : {}),
        });
        const error = (await identity
          .refresh(session)
          .catch((caught: unknown) => caught)) as PiShipError;
        expect(error).toBeInstanceOf(PiShipError);
        expect(error).toMatchObject({
          code,
          retryable: true,
          component: "identity",
          message: expect.stringContaining(`HTTP ${fault.status}`),
        });
        if (wait === "date") {
          expect(error.retryAfterMs).toBeGreaterThan(20_000);
          expect(error.retryAfterMs).toBeLessThanOrEqual(30_000);
        } else expect(error.retryAfterMs).toBe(wait);
        expectNoSecret(error, [
          session.accessToken?.reveal() ?? "missing",
          session.refreshToken?.reveal() ?? "missing",
        ]);
        // The refresh token was not spent, so the next refresh succeeds.
        await expect(identity.refresh(session)).resolves.toMatchObject({
          subject: session.subject,
        });
      },
    );

    it.each([
      [{ status: 400, body: { error: "invalid_grant" } }, "IDENTITY_EXPIRED"],
      [{ status: 401, body: { error: "invalid_client" } }, "IDENTITY_INVALID"],
      [
        { status: 404, body: `<html>${PAGE_SENTINEL}</html>` },
        "IDENTITY_INVALID",
      ],
    ] as const)(
      "refresh: keeps %j non-retryable as %s",
      async (fault, code) => {
        const identity = provider();
        const session = await identity.login({ openUrl: approve });
        services.knobs.tokenFaults.push(fault);
        const error = await identity
          .refresh(session)
          .catch((caught: unknown) => caught);
        expect(error).toMatchObject({ code, retryable: false });
        expectNoSecret(error, [
          session.accessToken?.reveal() ?? "missing",
          session.refreshToken?.reveal() ?? "missing",
        ]);
      },
    );

    /** The fixture's token endpoint errors, sent with a WWW-Authenticate header. */
    const challenged = (
      challenge: string,
      consume = false,
      contentType?: string,
    ) => {
      const managed = createManagedFetch(DEFAULT_NETWORK_POLICY);
      const fetch: ManagedFetch = async (url, init) => {
        const response = await managed(url, init);
        if (response.ok || !url.toString().endsWith("/idp/token"))
          return response;
        const headers = new Headers(response.headers);
        headers.set("www-authenticate", challenge);
        if (contentType) headers.set("content-type", contentType);
        const copy = new Response(await response.text(), {
          status: response.status,
          headers,
        });
        if (consume) await copy.text();
        return copy;
      };
      return provider({ fetch });
    };
    const WELL_FORMED = 'Bearer realm="idp", error="invalid_token"';
    // Not RFC 9110, but oauth4webapi 3.8.9 parses it.
    const MALFORMED = 'Bearer , Basic realm="idp"';

    describe.each([
      ["well-formed", WELL_FORMED],
      ["malformed", MALFORMED],
      ["unparseable", "???"],
    ])("with a %s WWW-Authenticate header", (_, challenge) => {
      it.each([
        [{ status: 503, retryAfter: 7 }, "GATEWAY_UNREACHABLE", true, 7_000],
        [{ status: 429, retryAfter: 4 }, "GATEWAY_RATE_LIMITED", true, 4_000],
        [
          {
            status: 400,
            body: {
              error: "invalid_grant",
              error_description: PAGE_SENTINEL,
            },
          },
          "IDENTITY_EXPIRED",
          false,
          undefined,
        ],
      ] as const)("refresh: maps %j to %s", async (...row) => {
        const [fault, code, retryable, retryAfterMs] = row;
        const identity = challenged(challenge);
        const session = await identity.login({ openUrl: approve });
        services.knobs.tokenFaults.push(fault);
        const error = (await identity
          .refresh(session)
          .catch((caught: unknown) => caught)) as PiShipError;
        expect(error).toMatchObject({ code, retryable });
        expect(error.retryAfterMs).toBe(retryAfterMs);
        expectNoSecret(error, [session.refreshToken?.reveal() ?? "missing"]);
      });
    });

    it.each([
      [{ status: 401, body: { error: "invalid_client" } }, false],
      [{ status: 400, body: { error: "invalid_client" } }, false],
      [{ status: 401, body: { error: PAGE_SENTINEL } }, false],
      [{ status: 403, body: { error: "invalid_client" } }, false],
      [{ status: 408, body: `<html>${PAGE_SENTINEL}</html>` }, false],
      [{ status: 401, body: { error: "invalid_grant" } }, true],
      [{ status: 400, body: { error: PAGE_SENTINEL } }, false],
      [{ status: 400, body: `<html>${PAGE_SENTINEL}</html>` }, false],
      [{ status: 400, body: "" }, false],
      [{ status: 400, body: { error: "invalid_grant" } }, true],
    ] as const)(
      "refresh: a challenged %j (body consumed: %s) stays IDENTITY_INVALID",
      async (fault, consume) => {
        const identity = challenged(WELL_FORMED, consume);
        const session = await identity.login({ openUrl: approve });
        services.knobs.tokenFaults.push(fault);
        const error = await identity
          .refresh(session)
          .catch((caught: unknown) => caught);
        expect(error).toBeInstanceOf(PiShipError);
        expect(error).toMatchObject({
          code: "IDENTITY_INVALID",
          retryable: false,
        });
        expectNoSecret(error, [session.refreshToken?.reveal() ?? "missing"]);
      },
    );

    /** The code and retryable a fault maps to on refresh or at sign-in. */
    const outcome = async (
      identity: OidcPkceIdentityProvider,
      step: "refresh" | "login",
      fault: { status: number; body: { error: string } },
    ) => {
      const session =
        step === "refresh"
          ? await identity.login({ openUrl: approve })
          : undefined;
      services.knobs.tokenFaults.push(fault);
      const { code, retryable } = (await (session
        ? identity.refresh(session)
        : identity.login({ openUrl: approve })
      ).catch((caught: unknown) => caught)) as PiShipError;
      return { code, retryable };
    };

    it.each([
      ["refresh", "server_error", "GATEWAY_UNREACHABLE", true],
      ["refresh", "temporarily_unavailable", "GATEWAY_UNREACHABLE", true],
      ["login", "invalid_grant", "IDENTITY_EXPIRED", false],
    ] as const)(
      "%s: a challenged 400 %s maps as it does without the header",
      async (step, error, code, retryable) => {
        const fault = { status: 400, body: { error } };
        const plain = await outcome(provider(), step, fault);
        expect(plain).toEqual({ code, retryable });
        expect(await outcome(challenged(WELL_FORMED), step, fault)).toEqual(
          plain,
        );
      },
    );

    it.each(
      [401, 403, 408].flatMap((status) =>
        (
          [
            ["invalid_grant", "IDENTITY_EXPIRED", false],
            ["server_error", "GATEWAY_UNREACHABLE", true],
            ["temporarily_unavailable", "GATEWAY_UNREACHABLE", true],
          ] as const
        ).flatMap(([error, code, retryable]) =>
          (["refresh", "login"] as const).map(
            (step) => [step, status, error, code, retryable] as const,
          ),
        ),
      ),
    )(
      "%s: a challenged %i %s maps as it does without the header",
      async (step, status, error, code, retryable) => {
        const fault = { status, body: { error } };
        const plain = await outcome(provider(), step, fault);
        expect(plain).toEqual({ code, retryable });
        expect(await outcome(challenged(WELL_FORMED), step, fault)).toEqual(
          plain,
        );
      },
    );

    it.each(["text/html", "application/problem+json"])(
      "refresh: a %s refusal is read neither with nor without the header",
      async (type) => {
        for (const identity of [
          challenged(WELL_FORMED, false, type),
          challenged("???", false, type),
        ]) {
          const session = await identity.login({ openUrl: approve });
          services.knobs.tokenFaults.push({
            status: 400,
            body: { error: "invalid_grant" },
          });
          await expect(identity.refresh(session)).rejects.toMatchObject({
            code: "IDENTITY_INVALID",
            retryable: false,
          });
        }
      },
    );

    it.each(
      [400, 401].flatMap((status) =>
        [false, true].map((header) => [status, header] as const),
      ),
    )(
      "a %i body that stalls (challenged: %s) is retryable once the timeout passes",
      async (status, header) => {
        const server = createServer((_request, response) => {
          response.writeHead(status, {
            "content-type": "application/json",
            ...(header ? { "www-authenticate": WELL_FORMED } : {}),
          });
          response.write("{");
        });
        await new Promise<void>((resolve) =>
          server.listen(0, "127.0.0.1", resolve),
        );
        const { port } = server.address() as { port: number };
        const managed = createManagedFetch(DEFAULT_NETWORK_POLICY);
        let stall = false;
        const identity = provider({
          timeoutSeconds: 1,
          fetch: ((url, init) =>
            managed(
              stall && url.toString().endsWith("/idp/token")
                ? `http://127.0.0.1:${port}/`
                : url,
              init,
            )) satisfies ManagedFetch,
        });
        try {
          const session = await identity.login({ openUrl: approve });
          stall = true;
          for (const step of [
            () => identity.refresh(session),
            () => identity.login({ openUrl: approve }),
          ]) {
            const started = Date.now();
            await expect(step()).rejects.toMatchObject({
              code: "GATEWAY_UNREACHABLE",
              retryable: true,
              message: expect.stringContaining("did not respond in time"),
            });
            expect(Date.now() - started).toBeGreaterThan(900);
          }
        } finally {
          server.closeAllConnections();
          server.close();
        }
      },
    );

    it.each([
      [429, "GATEWAY_RATE_LIMITED"],
      [503, "GATEWAY_UNREACHABLE"],
    ] as const)(
      "a challenged %i is retryable at sign-in and at revocation",
      async (status, code) => {
        services.knobs.tokenFaults.push({ status });
        await expect(
          challenged(WELL_FORMED).login({ openUrl: approve }),
        ).rejects.toMatchObject({ code, retryable: true });

        const managed = createManagedFetch(DEFAULT_NETWORK_POLICY);
        const identity = provider({
          fetch: ((url, init) =>
            url.toString().endsWith("/idp/revoke")
              ? Promise.resolve(
                  new Response(PAGE_SENTINEL, {
                    status,
                    headers: { "www-authenticate": WELL_FORMED },
                  }),
                )
              : managed(url, init)) satisfies ManagedFetch,
        });
        const session = await identity.login({ openUrl: approve });
        const error = await identity
          .logout(session)
          .catch((caught: unknown) => caught);
        expect(error).toMatchObject({
          retryable: true,
          message: expect.stringContaining(`(HTTP ${status})`),
        });
        expectNoSecret(error, [session.refreshToken?.reveal() ?? "missing"]);
      },
    );

    it.each([400, 401])(
      "refresh: a %i with an unregistered error code does not print it",
      async (status) => {
        const identity = provider();
        const session = await identity.login({ openUrl: approve });
        services.knobs.tokenFaults.push({
          status,
          body: { error: PAGE_SENTINEL },
        });
        const error = await identity
          .refresh(session)
          .catch((caught: unknown) => caught);
        expect(error).toMatchObject({
          code: "IDENTITY_INVALID",
          message:
            "Identity refresh failed: token endpoint returned an unrecognized error code",
        });
        expectNoSecret(error, []);
      },
    );

    it("sign-in: an unregistered authorization error code is not printed", async () => {
      const error = await provider()
        .login({
          openUrl: (url) => {
            const asked = new URL(url).searchParams;
            const back = new URL(asked.get("redirect_uri") ?? "");
            back.searchParams.set("state", asked.get("state") ?? "");
            back.searchParams.set("error", PAGE_SENTINEL);
            void globalThis.fetch(back);
          },
        })
        .catch((caught: unknown) => caught);
      expect(error).toMatchObject({
        code: "IDENTITY_INVALID",
        message: expect.stringContaining("(an unrecognized error code)"),
      });
      expectNoSecret(error, []);
    });

    it("refresh: an invalid_grant names the branded login command, or plain login without one", async () => {
      for (const [command, action] of [
        ["acmecode", "Run acmecode login"],
        [undefined, "Run login"],
      ] as const) {
        const identity = provider(command ? { command } : {});
        const session = await identity.login({ openUrl: approve });
        services.knobs.tokenFaults.push({
          status: 400,
          body: { error: "invalid_grant" },
        });
        await expect(identity.refresh(session)).rejects.toMatchObject({
          code: "IDENTITY_EXPIRED",
          message:
            "Your sign-in has expired; the identity provider no longer accepts it (invalid_grant)",
          userAction: action,
        });
      }
    });

    it("sign-in: a refused code sends the user to the administrator after one retry", async () => {
      services.knobs.tokenFaults.push({
        status: 400,
        body: { error: "invalid_grant" },
      });
      await expect(
        provider({ command: "acmecode" }).login({ openUrl: approve }),
      ).rejects.toMatchObject({
        code: "IDENTITY_EXPIRED",
        message: "Sign-in failed: token endpoint returned invalid_grant",
        userAction:
          "Run acmecode login once more; if it fails again, contact your administrator",
      });
    });

    it("sign-in: a token endpoint outage is retryable", async () => {
      services.knobs.tokenFaults.push({ status: 503, retryAfter: 2 });
      const error = await provider()
        .login({ openUrl: approve })
        .catch((caught: unknown) => caught);
      expect(error).toMatchObject({
        code: "GATEWAY_UNREACHABLE",
        retryable: true,
        retryAfterMs: 2_000,
        message: expect.stringMatching(/^Sign-in failed:/),
      });
      expectNoSecret(error, []);
    });

    it("refresh: a token endpoint that never answers times out retryably", async () => {
      const identity = provider({ timeoutSeconds: 1 });
      const session = await identity.login({ openUrl: approve });
      services.knobs.tokenFaults.push({ timeoutMs: 5_000 });
      const started = Date.now();
      const error = await identity
        .refresh(session)
        .catch((caught: unknown) => caught);
      expect(Date.now() - started).toBeLessThan(4_000);
      expect(error).toMatchObject({
        code: "GATEWAY_UNREACHABLE",
        retryable: true,
      });
      expectNoSecret(error, [
        session.accessToken?.reveal() ?? "missing",
        session.refreshToken?.reveal() ?? "missing",
      ]);
    });
  });

  it("keeps waiting through a stray callback and signs in with the genuine one", async () => {
    const statuses: number[] = [];
    const session = await provider().login({
      openUrl: async (url) => {
        const redirect = new URL(
          new URL(url).searchParams.get("redirect_uri") ?? "",
        );
        for (const query of ["?code=stale&state=other", "?code=stale", ""]) {
          const stray = new URL(redirect);
          stray.search = query;
          if (!query) stray.pathname = "/favicon.ico";
          statuses.push((await fetch(stray)).status);
        }
        approve(url);
      },
      timeoutMs: 10_000,
    });
    expect(statuses).toEqual([400, 400, 404]);
    expect(session.subject).toBe("demo-user-1");
  });

  describe("paste fallback", () => {
    /** Act as the browser up to the redirect, without delivering it. */
    const redirectFor = async (url: string) => {
      const first = await fetch(url, { redirect: "manual" });
      return new URL(first.headers.get("location") ?? "");
    };
    const never = (signal: AbortSignal) =>
      new Promise<string>((_resolve, reject) =>
        signal.addEventListener("abort", () => reject(new Error("aborted"))),
      );
    let pasted = "";
    let wrongLines: string[] = [];
    const tokenRequests = () =>
      services.state.requests.filter(
        (item: { path: string }) => item.path === "/idp/token",
      ).length;

    it("signs in from a pasted redirect URL and frees the port", async () => {
      let target = new URL("http://x");
      let redirect = "";
      const session = await provider().login({
        openUrl: async (url) => {
          target = await redirectFor(url);
          redirect = new URL(url).searchParams.get("redirect_uri") ?? "";
        },
        readRedirectUrl: async () => ` ${target.toString()} \n`,
      });
      expect(session.subject).toBe("demo-user-1");
      await expect(fetch(redirect)).rejects.toThrow();
    });

    const exchanged = () =>
      new URLSearchParams(
        services.state.requests.find(
          (item: { path: string }) => item.path === "/idp/token",
        ).body,
      );

    it("sends the registered redirect_uri when the pasted URL carries userinfo or a fragment", async () => {
      for (const decorate of [
        (u: URL) => {
          u.username = "u";
          u.password = "p";
        },
        (u: URL) => {
          u.hash = "frag";
        },
      ]) {
        services.state.requests.length = 0;
        let redirect = "";
        const session = await provider().login({
          openUrl: async (url) => {
            const target = await redirectFor(url);
            redirect = new URL(url).searchParams.get("redirect_uri") ?? "";
            decorate(target);
            pasted = target.toString();
          },
          readRedirectUrl: async () => pasted,
        });
        expect(session.subject).toBe("demo-user-1");
        expect(exchanged().get("redirect_uri")).toBe(redirect);
      }
    });

    it("refuses a wrong path with the right state and code", async () => {
      const notices: (string | undefined)[] = [];
      const session = await provider().login({
        openUrl: async (url) => {
          const target = await redirectFor(url);
          const other = new URL(target);
          other.pathname = "/other";
          wrongLines = [other.toString()];
          setTimeout(() => void fetch(target), 150);
        },
        readRedirectUrl: (signal, notice) => {
          notices.push(notice);
          const line = wrongLines.shift();
          return line === undefined ? never(signal) : Promise.resolve(line);
        },
        timeoutMs: 10_000,
      });
      expect(session.subject).toBe("demo-user-1");
      expect(tokenRequests()).toBe(1);
      expect(notices[1]).toContain("not this sign-in's redirect");
    });

    it("refuses a repeated state or code, then the loopback completes", async () => {
      const notices: (string | undefined)[] = [];
      const session = await provider().login({
        openUrl: async (url) => {
          const target = await redirectFor(url);
          const dupState = new URL(target);
          dupState.searchParams.append("state", "x");
          const dupCode = new URL(target);
          dupCode.searchParams.append("code", "x");
          wrongLines = [dupState.toString(), dupCode.toString()];
          setTimeout(() => void fetch(target), 150);
        },
        readRedirectUrl: (signal, notice) => {
          notices.push(notice);
          const line = wrongLines.shift();
          return line === undefined ? never(signal) : Promise.resolve(line);
        },
        timeoutMs: 10_000,
      });
      expect(session.subject).toBe("demo-user-1");
      expect(tokenRequests()).toBe(1);
      expect(notices[1]).toContain("repeats");
      expect(notices[2]).toContain("repeats");
    });

    it("signs in from a bare code, relying on PKCE", async () => {
      let code = "";
      const session = await provider().login({
        openUrl: async (url) => {
          code = (await redirectFor(url)).searchParams.get("code") ?? "";
        },
        readRedirectUrl: async () => code,
      });
      expect(session.subject).toBe("demo-user-1");
    });

    it("refuses another state or a foreign address, keeps waiting, and never exchanges them", async () => {
      let target = new URL("http://x");
      const notices: (string | undefined)[] = [];
      const lines = () => {
        const wrong = new URL(target);
        wrong.searchParams.set("state", "someone-elses-state");
        const foreign = new URL(target);
        foreign.host = "evil.example";
        return [wrong.toString(), foreign.toString(), "two words", ""];
      };
      let index = 0;
      const session = await provider().login({
        openUrl: async (url) => {
          target = await redirectFor(url);
          // The browser still reaches the loopback listener in the end.
          setTimeout(() => void fetch(target), 150);
        },
        readRedirectUrl: (signal, notice) => {
          notices.push(notice);
          const line = lines()[index++];
          return line === undefined ? never(signal) : Promise.resolve(line);
        },
        timeoutMs: 10_000,
      });
      expect(session.subject).toBe("demo-user-1");
      expect(tokenRequests()).toBe(1);
      expect(notices[0]).toBeUndefined();
      expect(notices[1]).toContain("state");
      expect(notices[2]).toContain("not this sign-in's redirect");
      const shown = notices.join("\n");
      expect(shown).not.toContain("evil.example");
      expect(shown).not.toContain(target.searchParams.get("code") ?? "missing");
    });

    it("maps an error in a pasted URL as the loopback callback does, without echoing it", async () => {
      let state = "";
      let redirect = "";
      const error = await provider()
        .login({
          openUrl: (url) => {
            state = new URL(url).searchParams.get("state") ?? "";
            redirect = new URL(url).searchParams.get("redirect_uri") ?? "";
          },
          readRedirectUrl: async () => {
            const url = new URL(redirect);
            url.searchParams.set("error", "invalid_scope");
            url.searchParams.set("error_description", "SECRETDESC");
            url.searchParams.set("code", "SECRETCODE");
            url.searchParams.set("state", state);
            return url.toString();
          },
        })
        .catch((caught: unknown) => caught);
      expect(error).toMatchObject({
        code: "IDENTITY_INVALID",
        message: expect.stringContaining(
          "rejected the request (invalid_scope)",
        ),
      });
      const rendered = `${String(error)}${JSON.stringify(error)}${inspect(error, { depth: 10 })}`;
      expect(rendered).not.toContain("SECRETCODE");
      expect(rendered).not.toContain("SECRETDESC");
    });

    it("lets the loopback callback win and aborts the reader", async () => {
      let readerSignal: AbortSignal | undefined;
      const session = await provider().login({
        openUrl: approve,
        readRedirectUrl: (signal) => {
          readerSignal = signal;
          return never(signal);
        },
      });
      expect(session.subject).toBe("demo-user-1");
      expect(readerSignal?.aborted).toBe(true);
    });

    it("keeps the loopback working when the reader fails", async () => {
      const session = await provider().login({
        openUrl: approve,
        readRedirectUrl: () => Promise.reject(new Error("stdin closed")),
      });
      expect(session.subject).toBe("demo-user-1");
    });

    it("still times out and cancels with a reader waiting", async () => {
      await expect(
        provider().login({
          openUrl: () => {},
          readRedirectUrl: never,
          timeoutMs: 50,
        }),
      ).rejects.toMatchObject({
        message: expect.stringContaining("timed out"),
      });
      const controller = new AbortController();
      await expect(
        provider().login({
          openUrl: () => controller.abort(),
          readRedirectUrl: never,
          signal: controller.signal,
        }),
      ).rejects.toMatchObject({
        message: expect.stringContaining("cancelled"),
      });
    });
  });

  it.each([
    "unauthorized_client",
    "invalid_client",
    "invalid_scope",
    "invalid_request",
  ])(
    "fails at once when the provider redirects with %s, naming the client registration",
    async (code) => {
      const started = Date.now();
      const error = await provider()
        .login({
          openUrl: async (url) => {
            const authorization = new URL(url);
            const callback = new URL(
              authorization.searchParams.get("redirect_uri") ?? "",
            );
            callback.searchParams.set("error", code);
            callback.searchParams.set(
              "state",
              authorization.searchParams.get("state") ?? "",
            );
            await fetch(callback);
          },
        })
        .catch((caught: unknown) => caught);
      expect(Date.now() - started).toBeLessThan(5_000);
      expect(error).toMatchObject({
        code: "IDENTITY_INVALID",
        message: expect.stringContaining(`rejected the request (${code})`),
        userAction: expect.stringContaining("client ID"),
      });
    },
  );

  it("reports a denied sign-in, cancellation, and timeout visibly", async () => {
    services.knobs.denyLogin = true;
    await expect(provider().login({ openUrl: approve })).rejects.toMatchObject({
      code: "IDENTITY_INVALID",
      message: expect.stringContaining("denied"),
    });
    const controller = new AbortController();
    await expect(
      provider().login({
        openUrl: () => controller.abort(),
        signal: controller.signal,
      }),
    ).rejects.toMatchObject({
      code: "IDENTITY_REQUIRED",
      message: expect.stringContaining("cancelled"),
    });
    await expect(
      provider().login({ openUrl: () => {}, timeoutMs: 50 }),
    ).rejects.toMatchObject({
      code: "IDENTITY_REQUIRED",
      message: expect.stringContaining("timed out"),
    });
  });

  it("refuses discovery from a non-loopback plain-HTTP issuer and undeclared private-only hosts", async () => {
    await expect(
      provider({ issuer: "http://idp.example" }).login({ openUrl: approve }),
    ).rejects.toThrow(/HTTPS/);
    const privateOnly = createManagedFetch({
      ...DEFAULT_NETWORK_POLICY,
      privateOnly: true,
      allowHosts: ["idp.internal.example"],
    });
    await expect(
      provider({ fetch: privateOnly }).login({ openUrl: approve }),
    ).rejects.toMatchObject({
      code: "NETWORK_DENIED",
    });
  });
});

describe("ID token time and algorithm checks (deterministic fixture, not live evidence)", () => {
  // Re-signs the fixture's ID token with claims patched, or with a forged
  // header, and serves the matching key as the provider's JWKS.
  function forging(options: {
    claims?: (claims: Record<string, unknown>) => void;
    token?: (
      header: Record<string, unknown>,
      claims: Record<string, unknown>,
      key: {
        privateKey: ReturnType<typeof generateKeyPairSync>["privateKey"];
        jwk: Record<string, unknown>;
      },
    ) => string;
  }) {
    const { privateKey, publicKey } = generateKeyPairSync("rsa", {
      modulusLength: 2048,
    });
    const jwk = {
      ...publicKey.export({ format: "jwk" }),
      kid: "forge",
      alg: "RS256",
      use: "sig",
    };
    const base = createManagedFetch(DEFAULT_NETWORK_POLICY);
    const fetch: ManagedFetch = async (url, init) => {
      const response = await base(url, init);
      const path = new URL(String(url)).pathname;
      if (path === "/idp/jwks") return Response.json({ keys: [jwk] });
      if (path !== "/idp/token" || !response.ok) return response;
      const body = (await response.json()) as { id_token: string };
      const claims = JSON.parse(
        Buffer.from(body.id_token.split(".")[1] ?? "", "base64url").toString(
          "utf8",
        ),
      ) as Record<string, unknown>;
      options.claims?.(claims);
      const encode = (value: unknown) =>
        Buffer.from(JSON.stringify(value)).toString("base64url");
      const header = { alg: "RS256", kid: "forge", typ: "JWT" };
      const token =
        options.token?.(header, claims, { privateKey, jwk }) ??
        (() => {
          const signed = `${encode(header)}.${encode(claims)}`;
          return `${signed}.${sign("sha256", Buffer.from(signed), privateKey).toString("base64url")}`;
        })();
      return Response.json({ ...body, id_token: token });
    };
    return provider({ fetch });
  }
  const now = () => Math.floor(Date.now() / 1000);

  it.each([
    [
      "expired a minute ago",
      (c: Record<string, unknown>) => {
        c.exp = now() - 60;
      },
      "IDENTITY_EXPIRED",
    ],
    [
      "not valid for another minute",
      (c: Record<string, unknown>) => {
        c.nbf = now() + 60;
      },
      "IDENTITY_EXPIRED",
    ],
    [
      "without an expiry",
      (c: Record<string, unknown>) => {
        delete c.exp;
      },
      "IDENTITY_INVALID",
    ],
    [
      "without a subject",
      (c: Record<string, unknown>) => {
        delete c.sub;
      },
      "IDENTITY_INVALID",
    ],
  ])("refuses an ID token %s", async (_name, patch, code) => {
    const error = await forging({ claims: patch })
      .login({ openUrl: approve })
      .catch((caught: unknown) => caught);
    expect(error).toMatchObject({ code });
  });

  it("accepts an ID token expired a few seconds ago, within the 30 s tolerance", async () => {
    const session = await forging({
      claims: (claims) => {
        claims.exp = now() - 10;
      },
    }).login({ openUrl: approve });
    expect(session.subject).toBe("demo-user-1");
  });

  it("refuses an unsigned ID token (alg none)", async () => {
    const error = await forging({
      token: (header, claims) => {
        const encode = (value: unknown) =>
          Buffer.from(JSON.stringify(value)).toString("base64url");
        return `${encode({ ...header, alg: "none" })}.${encode(claims)}.`;
      },
    })
      .login({ openUrl: approve })
      .catch((caught: unknown) => caught);
    expect(error).toMatchObject({ code: "IDENTITY_INVALID" });
  });

  it("refuses an ID token signed with HS256 using the public key as the secret", async () => {
    const error = await forging({
      token: (header, claims, key) => {
        const encode = (value: unknown) =>
          Buffer.from(JSON.stringify(value)).toString("base64url");
        const signed = `${encode({ ...header, alg: "HS256" })}.${encode(claims)}`;
        const secret = Buffer.from(JSON.stringify(key.jwk));
        return `${signed}.${createHmac("sha256", secret).update(signed).digest("base64url")}`;
      },
    })
      .login({ openUrl: approve })
      .catch((caught: unknown) => caught);
    expect(error).toMatchObject({ code: "IDENTITY_INVALID" });
  });
});

describe("ID token authorized party (deterministic fixture, not live evidence)", () => {
  // The fixture signs ID tokens with a single audience. To exercise the
  // authorized-party rules, this test re-signs the fixture's ID token with its
  // own key and serves that key as the provider's JWKS, through the managed
  // fetch the provider already uses for every OIDC request.
  function resigning(patch: (claims: Record<string, unknown>) => void) {
    const { privateKey, publicKey } = generateKeyPairSync("rsa", {
      modulusLength: 2048,
    });
    const kid = "azp-test";
    const jwk = {
      ...publicKey.export({ format: "jwk" }),
      kid,
      alg: "RS256",
      use: "sig",
    };
    const base = createManagedFetch(DEFAULT_NETWORK_POLICY);
    const fetch: ManagedFetch = async (url, init) => {
      const response = await base(url, init);
      const path = new URL(String(url)).pathname;
      if (path === "/idp/jwks") return Response.json({ keys: [jwk] });
      if (path !== "/idp/token" || !response.ok) return response;
      const body = (await response.json()) as { id_token: string };
      const claims = JSON.parse(
        Buffer.from(body.id_token.split(".")[1] ?? "", "base64url").toString(
          "utf8",
        ),
      ) as Record<string, unknown>;
      patch(claims);
      const header = Buffer.from(
        JSON.stringify({ alg: "RS256", kid, typ: "JWT" }),
      ).toString("base64url");
      const payload = Buffer.from(JSON.stringify(claims)).toString("base64url");
      const signature = sign(
        "sha256",
        Buffer.from(`${header}.${payload}`),
        privateKey,
      ).toString("base64url");
      return Response.json({
        ...body,
        id_token: `${header}.${payload}.${signature}`,
      });
    };
    return provider({ fetch });
  }

  it("rejects multiple audiences with a wrong authorized party", async () => {
    const error = await resigning((claims) => {
      claims.aud = [services.clientId, "api://other-service"];
      claims.azp = "another-client";
    })
      .login({ openUrl: approve })
      .catch((caught: unknown) => caught);
    expect(error).toMatchObject({ code: "IDENTITY_INVALID" });
    expect((error as Error).message).toMatch(/azp/);
  });

  it("rejects multiple audiences without an authorized party", async () => {
    const error = await resigning((claims) => {
      claims.aud = [services.clientId, "api://other-service"];
    })
      .login({ openUrl: approve })
      .catch((caught: unknown) => caught);
    expect(error).toMatchObject({ code: "IDENTITY_INVALID" });
    expect((error as Error).message).toMatch(/aud/);
  });

  it("accepts multiple audiences when this client is the authorized party", async () => {
    const session = await resigning((claims) => {
      claims.aud = [services.clientId, "api://other-service"];
      claims.azp = services.clientId;
    }).login({ openUrl: approve });
    expect(session.subject).toBe("demo-user-1");
    expect(session.claims?.azp).toBe(services.clientId);
  });
});
