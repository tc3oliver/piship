import {
  type IdentityProvider,
  type IdentitySession,
  isLoopbackHost,
  isPrivateNetworkHost,
  type LoginContext,
  type ManagedFetch,
  PiShipError,
  parseRetryAfter,
  SecretValue,
} from "@piship/contracts";
import * as client from "openid-client";
import { retainClaims } from "./claims.js";
import { errorName, startLoopbackReceiver } from "./loopback.js";

export interface OidcIdentityOptions {
  readonly issuer: string;
  readonly clientId: string;
  readonly scopes: readonly string[];
  readonly audience?: string;
  /** Registered loopback redirect; port 0/omitted selects an ephemeral port. */
  readonly redirectUri: string;
  /** Managed fetch honoring proxy, CA, and private-only policy. */
  readonly fetch: ManagedFetch;
  /**
   * Unless `identity.oidc.httpTransport: https`: the issuer and the
   * endpoints its discovery document names may use plain HTTP to a private
   * or internal host. `fetch` must admit those requests; this provider
   * refuses a plain-HTTP endpoint on any other host, including the
   * authorization endpoint the browser opens.
   */
  readonly plainHttp?: boolean;
  /**
   * With `plainHttp`: called after discovery with the endpoints it names
   * (each `*_endpoint` and `jwks_uri`), so the caller's fetch can admit
   * plain HTTP to exactly those origins.
   */
  readonly onDiscoveredEndpoints?: (urls: readonly string[]) => void;
  readonly timeoutSeconds?: number;
  readonly clockToleranceSeconds?: number;
  /** The branded command, so a next step names `<command> login`. */
  readonly command?: string;
}

const REFRESH_FAILED = "Identity refresh failed";

// The only statuses and codes a challenged response's body may change the
// mapping with.
const BODY_STATUSES = [400, 401, 403, 408];
const BODY_CODES = ["invalid_grant", "server_error", "temporarily_unavailable"];

/**
 * openid-client throws on a WWW-Authenticate header before it reads the body,
 * and reports a 4xx body that could not be read as a non-conforming response,
 * hiding a deadline. Read that body here, by the same content-type rule. An
 * unreadable or unlisted one leaves the error as it was.
 */
async function readErrorBody(error: unknown): Promise<unknown> {
  const challenged = error instanceof client.WWWAuthenticateChallengeError;
  const { code, cause } = error as { code?: string; cause?: unknown };
  if (!challenged && code !== "OAUTH_RESPONSE_IS_NOT_CONFORM") return error;
  const response = (challenged ? error.response : cause) as Response;
  const type = response.headers.get("content-type")?.split(";")[0];
  if (
    response.status < 400 ||
    response.status >= 500 ||
    response.status === 429 ||
    type?.trim().toLowerCase() !== "application/json"
  )
    return error;
  try {
    const body = (await response.json()) as { error?: unknown } | null;
    const known = BODY_CODES.find((value) => value === body?.error);
    if (challenged && known && BODY_STATUSES.includes(response.status))
      return new client.ResponseBodyError(error.message, {
        cause: { error: known },
        response,
      });
  } catch (failure) {
    if ((failure as Error)?.name === "TimeoutError") return failure;
    // Missing, not JSON, or already consumed.
  }
  return error;
}

async function mapError(
  thrown: unknown,
  action: string,
  login = "login",
): Promise<PiShipError> {
  const error = await readErrorBody(thrown);
  for (
    let current: unknown = error;
    current;
    current = (current as { cause?: unknown }).cause
  )
    if (current instanceof PiShipError) {
      // The managed fetch's direct connection failure does not name the
      // identity provider and has only a generic action; a proxy failure
      // keeps its own proxy action.
      if (
        current.code === "GATEWAY_UNREACHABLE" &&
        current.sanitizedDetail?.hop === "target"
      )
        return new PiShipError(
          "GATEWAY_UNREACHABLE",
          `${action}: the identity provider could not be reached (${current.message})`,
          {
            component: "identity",
            retryable: true,
            ...(current.sanitizedDetail
              ? { sanitizedDetail: current.sanitizedDetail }
              : {}),
            userAction:
              "Check the network connection (and VPN, if your company uses one), then try again; if it keeps failing, ask your administrator whether the identity provider is up",
          },
        );
      return current;
    }
  // A deadline is an unavailable identity provider, not an invalid identity.
  for (
    let current: unknown = error;
    current;
    current = (current as { cause?: unknown }).cause
  )
    if ((current as Error)?.name === "TimeoutError")
      return new PiShipError(
        "GATEWAY_UNREACHABLE",
        `${action}: the identity provider did not respond in time`,
        {
          component: "identity",
          retryable: true,
          userAction: "Check the network connection, then try again",
        },
      );
  const code = (error as { code?: string })?.code ?? "";
  const cause = (error as { cause?: unknown })?.cause;
  // A provider outage or rate limit, including a proxy's HTML error page in
  // front of it, is retryable with the server's wait. It says nothing about
  // the identity, so it is never IDENTITY_INVALID or IDENTITY_EXPIRED. The
  // managed fetch may return another realm's Response, so match its shape.
  const answer = (
    error instanceof client.ResponseBodyError ||
    error instanceof client.WWWAuthenticateChallengeError
      ? error.response
      : cause
  ) as Partial<Response> | undefined;
  const status =
    typeof answer?.status === "number" &&
    typeof answer.headers?.get === "function"
      ? answer.status
      : undefined;
  if (
    status !== undefined &&
    (status >= 500 ||
      status === 429 ||
      (error instanceof client.ResponseBodyError &&
        (error.error === "server_error" ||
          error.error === "temporarily_unavailable")))
  ) {
    const limited = status === 429;
    const retryAfterMs = parseRetryAfter(answer?.headers?.get("retry-after"));
    return new PiShipError(
      limited ? "GATEWAY_RATE_LIMITED" : "GATEWAY_UNREACHABLE",
      `${action}: the identity provider ${limited ? "is rate limiting requests" : "is temporarily unavailable"} (HTTP ${status})`,
      {
        component: "identity",
        retryable: true,
        ...(retryAfterMs === undefined ? {} : { retryAfterMs }),
        userAction: "Try again later",
      },
    );
  }
  // oauth4webapi puts the precise failed check (claim, state, signature) in the cause.
  const detail =
    cause instanceof Error && cause.message
      ? cause.message
      : ((error as Error)?.message ?? String(error));
  if (error instanceof client.AuthorizationResponseError) {
    const denied = error.error === "access_denied";
    // These name the request PiShip built from the configuration, not the
    // person signing in: a wrong client ID, redirect URI, or scope.
    const registration = [
      "unauthorized_client",
      "invalid_client",
      "invalid_request",
      "invalid_scope",
      "unsupported_response_type",
    ].includes(error.error);
    return new PiShipError(
      "IDENTITY_INVALID",
      `${action}: the identity provider ${denied ? "denied" : "rejected"} the request (${errorName(error.error)})`,
      {
        component: "identity",
        userAction: registration
          ? `Ask your administrator to check the configured client ID, its registered redirect URI, and the requested scopes, then run ${login} again`
          : `Run ${login} again or contact your administrator`,
      },
    );
  }
  if (error instanceof client.ResponseBodyError) {
    if (error.error !== "invalid_grant")
      return new PiShipError(
        "IDENTITY_INVALID",
        `${action}: token endpoint returned ${errorName(error.error)}`,
        { component: "identity", userAction: "Contact your administrator" },
      );
    // A refused refresh is an expired sign-in; a refused sign-in code is not
    // fixed by signing in again and again.
    return action === REFRESH_FAILED
      ? new PiShipError(
          "IDENTITY_EXPIRED",
          "Your sign-in has expired; the identity provider no longer accepts it (invalid_grant)",
          { component: "identity", userAction: `Run ${login}` },
        )
      : new PiShipError(
          "IDENTITY_EXPIRED",
          `${action}: token endpoint returned invalid_grant`,
          {
            component: "identity",
            userAction: `Run ${login} once more; if it fails again, contact your administrator`,
          },
        );
  }
  if (code === "OAUTH_JWT_TIMESTAMP_CHECK_FAILED")
    return new PiShipError("IDENTITY_EXPIRED", `${action}: ${detail}`, {
      component: "identity",
      userAction: `Check the system clock, then run ${login} again`,
    });
  return new PiShipError("IDENTITY_INVALID", `${action}: ${detail}`, {
    component: "identity",
    userAction: `Run ${login} again; if it fails again, check the configured issuer and client registration or contact your administrator`,
  });
}

function session(
  tokens: client.TokenEndpointResponse & client.TokenEndpointResponseHelpers,
  previous?: IdentitySession,
  login = "login",
): IdentitySession {
  const claims = tokens.claims();
  if (!claims) {
    if (!previous)
      throw new PiShipError(
        "IDENTITY_INVALID",
        "The identity provider returned no ID token",
        {
          component: "identity",
        },
      );
  } else if (
    previous &&
    (claims.sub !== previous.subject || claims.iss !== previous.issuer)
  )
    throw new PiShipError(
      "IDENTITY_INVALID",
      "Refreshed identity does not match the signed-in subject",
      { component: "identity", userAction: `Run ${login} again` },
    );
  const retained = retainClaims(claims);
  const expiresIn = tokens.expiresIn();
  const expiresAt =
    expiresIn === undefined
      ? undefined
      : new Date(Date.now() + expiresIn * 1000);
  // A lifetime too large for a date would otherwise be an expiry that never
  // arrives (every comparison with an invalid date is false).
  if (expiresAt && !Number.isFinite(expiresAt.getTime()))
    throw new PiShipError(
      "IDENTITY_INVALID",
      "The identity provider returned an unusable token lifetime (expires_in)",
      { component: "identity", userAction: "Contact your administrator" },
    );
  const displayName =
    (claims?.name as string | undefined) ??
    (claims?.preferred_username as string | undefined) ??
    previous?.displayName;
  const email = (claims?.email as string | undefined) ?? previous?.email;
  const refreshToken = tokens.refresh_token ?? previous?.refreshToken?.reveal();
  return {
    subject: claims?.sub ?? previous?.subject ?? "",
    issuer: claims?.iss ?? previous?.issuer ?? "",
    ...(displayName ? { displayName } : {}),
    ...(email ? { email } : {}),
    accessToken: new SecretValue(tokens.access_token),
    ...(tokens.id_token
      ? { idToken: new SecretValue(tokens.id_token) }
      : previous?.idToken
        ? { idToken: previous.idToken }
        : {}),
    ...(refreshToken ? { refreshToken: new SecretValue(refreshToken) } : {}),
    ...(expiresAt ? { expiresAt } : {}),
    claims: Object.keys(retained).length ? retained : (previous?.claims ?? {}),
  };
}

/**
 * With plain HTTP permitted, every endpoint the discovery document names is https,
 * or plain HTTP to loopback or a private or internal host. The managed fetch
 * checks the endpoints PiShip requests; this also covers the authorization
 * and end-session endpoints, which the browser opens.
 */
function refusePublicPlainHttp(metadata: client.ServerMetadata): string[] {
  const endpoints: string[] = [];
  for (const [key, value] of Object.entries(metadata)) {
    if (
      typeof value !== "string" ||
      !(key.endsWith("_endpoint") || key === "jwks_uri")
    )
      continue;
    let url: URL;
    try {
      url = new URL(value);
    } catch {
      continue;
    }
    if (url.protocol === "http:" && !isPrivateNetworkHost(url.hostname))
      throw new PiShipError(
        "CONFIG_INVALID",
        `The identity provider's ${key} is plain HTTP to ${url.hostname}, which is public; plain HTTP is accepted only to a private or internal host`,
        {
          component: "identity",
          userAction:
            "Ask your administrator to have the identity provider publish https endpoints in its discovery document",
        },
      );
    endpoints.push(value);
  }
  return endpoints;
}

/**
 * Turn one pasted line into the callback URL the loopback listener would have
 * received: the full redirect URL (same origin and path as the redirect, and
 * this sign-in's state), or the bare code. A string is returned for a line that
 * is refused, naming why without echoing it.
 */
export function pastedCallback(
  text: string,
  redirectUri: string,
  state: string,
): URL | string {
  const input = text.trim();
  const redirect = new URL(redirectUri);
  if (!input) return "Nothing was pasted.";
  if (/^[^\s/?&=#:]+$/.test(input)) {
    redirect.search = "";
    redirect.searchParams.set("code", input);
    redirect.searchParams.set("state", state);
    return redirect;
  }
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    return "That is not the address the browser was sent to: paste the full address from the browser's address bar, or just the code.";
  }
  if (url.origin !== redirect.origin || url.pathname !== redirect.pathname)
    return `That address is not this sign-in's redirect (${redirect.origin}${redirect.pathname}).`;
  if (
    url.searchParams.getAll("state").length > 1 ||
    url.searchParams.getAll("code").length > 1
  )
    return "That address repeats a parameter (state or code); paste the address exactly as the browser shows it.";
  if (url.searchParams.get("state") !== state)
    return "That address does not belong to the sign-in in progress (its state differs). Paste the address from the browser tab of this login.";
  // Rebuilt from the expected redirect: no pasted userinfo or fragment survives.
  redirect.search = url.search;
  return redirect;
}

/** Ask for pasted lines until one is acceptable; a failing reader ends the wait. */
async function pasteCallback(
  read: NonNullable<LoginContext["readRedirectUrl"]>,
  signal: AbortSignal,
  redirectUri: string,
  state: string,
): Promise<URL> {
  let notice: string | undefined;
  for (;;) {
    let line: string;
    try {
      line = await read(signal, notice);
    } catch {
      // The reader is gone (input closed, cancelled): the loopback keeps going.
      return new Promise<URL>(() => {});
    }
    if (signal.aborted) return new Promise<URL>(() => {});
    const result = pastedCallback(line, redirectUri, state);
    if (typeof result !== "string") return result;
    notice = result;
  }
}

/**
 * Native public-client OIDC login with Authorization Code + PKCE (S256), state,
 * nonce, and ID token issuer/audience/authorized-party/signature/time checks,
 * implemented with the maintained openid-client library.
 */
export class OidcPkceIdentityProvider implements IdentityProvider {
  readonly kind = "oidc";
  #config: Promise<client.Configuration> | undefined;
  get #login(): string {
    return this.options.command ? `${this.options.command} login` : "login";
  }

  constructor(readonly options: OidcIdentityOptions) {
    if (options.scopes.indexOf("openid") < 0)
      throw new PiShipError(
        "CONFIG_INVALID",
        "OIDC login requires the openid scope",
      );
  }

  configuration(): Promise<client.Configuration> {
    this.#config ??= (async () => {
      const issuer = new URL(this.options.issuer);
      const plainHttp = this.options.plainHttp === true;
      const insecureLoopback =
        issuer.protocol === "http:" && isLoopbackHost(issuer.hostname);
      try {
        const config = await client.discovery(
          issuer,
          this.options.clientId,
          {
            redirect_uris: [this.options.redirectUri],
            response_types: ["code"],
            token_endpoint_auth_method: "none",
            [client.clockTolerance]: this.options.clockToleranceSeconds ?? 30,
          },
          client.None(),
          {
            [client.customFetch]: (url, init) =>
              this.options.fetch(url, init as RequestInit),
            timeout: this.options.timeoutSeconds ?? 30,
            execute: [
              client.enableNonRepudiationChecks,
              ...(insecureLoopback || plainHttp
                ? [client.allowInsecureRequests]
                : []),
            ],
          },
        );
        if (plainHttp) {
          // Checked whether or not anyone is told the endpoints.
          const endpoints = refusePublicPlainHttp(config.serverMetadata());
          this.options.onDiscoveredEndpoints?.(endpoints);
        }
        const methods =
          config.serverMetadata().code_challenge_methods_supported;
        if (Array.isArray(methods) && !methods.includes("S256"))
          throw new PiShipError(
            "IDENTITY_INVALID",
            "The identity provider does not support PKCE S256",
            {
              component: "identity",
              userAction:
                "Ask your administrator to enable PKCE S256 for this client at the identity provider",
            },
          );
        return config;
      } catch (error) {
        this.#config = undefined;
        throw await mapError(error, "OIDC discovery failed", this.#login);
      }
    })();
    return this.#config;
  }

  async login(ctx: LoginContext): Promise<IdentitySession> {
    const config = await this.configuration();
    // The listener refuses a callback without this state and keeps waiting,
    // so a stray request cannot end the sign-in; the state is still checked
    // again below with the code exchange.
    const state = client.randomState();
    const receiver = await startLoopbackReceiver(this.options.redirectUri, {
      state,
      ...(ctx.signal ? { signal: ctx.signal } : {}),
      ...(ctx.timeoutMs ? { timeoutMs: ctx.timeoutMs } : {}),
    });
    try {
      const verifier = client.randomPKCECodeVerifier();
      const nonce = client.randomNonce();
      const parameters: Record<string, string> = {
        redirect_uri: receiver.redirectUri,
        scope: this.options.scopes.join(" "),
        code_challenge: await client.calculatePKCECodeChallenge(verifier),
        code_challenge_method: "S256",
        state,
        nonce,
      };
      if (this.options.audience) parameters.audience = this.options.audience;
      await ctx.openUrl(
        client.buildAuthorizationUrl(config, parameters).toString(),
      );
      // Whoever finishes first ends the other: the reader is aborted when the
      // loopback answers, and the listener is closed below when a paste wins.
      const stopReading = new AbortController();
      let callback: URL;
      try {
        callback = await Promise.race([
          receiver.callback,
          ...(ctx.readRedirectUrl
            ? [
                pasteCallback(
                  ctx.readRedirectUrl,
                  stopReading.signal,
                  receiver.redirectUri,
                  state,
                ),
              ]
            : []),
        ]);
      } finally {
        stopReading.abort();
      }
      try {
        const tokens = await client.authorizationCodeGrant(config, callback, {
          pkceCodeVerifier: verifier,
          expectedState: state,
          expectedNonce: nonce,
          idTokenExpected: true,
        });
        return session(tokens);
      } catch (error) {
        throw await mapError(error, "Sign-in failed", this.#login);
      }
    } finally {
      await receiver.close();
    }
  }

  async refresh(current: IdentitySession): Promise<IdentitySession> {
    if (!current.refreshToken)
      throw new PiShipError(
        "IDENTITY_EXPIRED",
        "Identity session has no refresh token",
        {
          component: "identity",
          userAction: `Run ${this.#login} again`,
        },
      );
    const config = await this.configuration();
    try {
      return session(
        await client.refreshTokenGrant(config, current.refreshToken.reveal()),
        current,
        this.#login,
      );
    } catch (error) {
      throw await mapError(error, REFRESH_FAILED, this.#login);
    }
  }

  async logout(current: IdentitySession): Promise<void> {
    const config = await this.configuration();
    if (!config.serverMetadata().revocation_endpoint) return;
    const failures: string[] = [];
    for (const [hint, token] of [
      ["refresh_token", current.refreshToken],
      ["access_token", current.accessToken],
    ] as const) {
      if (!token) continue;
      try {
        await client.tokenRevocation(config, token.reveal(), {
          token_type_hint: hint,
        });
      } catch (error) {
        const { message } = await mapError(error, "revocation");
        failures.push(`${hint}: ${message}`);
      }
    }
    if (failures.length)
      throw new PiShipError(
        "IDENTITY_INVALID",
        `Token revocation failed (${failures.join("; ")})`,
        {
          component: "identity",
          retryable: true,
        },
      );
  }
}
