# revetsec-soklet

Revetsec helpers for [Soklet](https://www.soklet.com) applications.

Version 1.2.0 requires Revetsec core 1.2.0 or later, Soklet 4.2.0 and Java 21 or newer. Before upgrading, review the [adapter changes](CHANGELOG.md#migration-notes) and [core migration notes](https://github.com/revetsec/revetsec/blob/main/CHANGELOG.md#migration-notes).

See the [Javadoc](https://soklet.javadoc.revetsec.com) for the API reference.

### What Is It?

[Revetsec](https://github.com/revetsec/revetsec) is a zero-dependency Java library for OAuth 2.0 clients and resource servers, OpenID Connect relying parties, JOSE, SAML 2.0 service providers (SPs) and SCIM 2.0 servers. Its core has no framework dependency: it parses raw query strings, form bodies and header values.

This adapter connects the two. Its helpers pass a Soklet `Request` to Revetsec core as raw input, and turn Revetsec results into Soklet responses. They contain no protocol logic, and every validation decision is made by Revetsec core.

Implemented static helpers:

- `SokletOAuth`: the authorization response of an OAuth or OpenID Connect callback, from a GET query or a POST form, and redirect responses with `Cache-Control: no-store` and `Referrer-Policy: no-referrer`
- `SokletBearer`: a request's bearer parse result (absent, unverified present or malformed), for resource servers such as MCP endpoints
- `SokletDpop`: a request's DPoP-bound access token and its proof, checked by core, for resource servers
- `SokletOAuthAuthorizationServer`: raw authorization, token, revocation and introspection input and exact-byte core response mapping
- `SokletBrowserRequestOrigins`: method plus materialized `Sec-Fetch-Site`/`Origin` extraction for core's browser request-origin policy

`SokletSaml` passes the original ACS POST body, Content-Type header multiplicity and raw
Redirect query to core result parsers. Its outbound Redirect helpers take core-prepared
authentication or logout results; the application supplies browser cookies and owns its
sessions. `postFormResponse` renders a core-prepared authentication or logout form. A runnable SAML
Playground is available in the core repository's unpublished `examples/playground/`.
SCIM helpers translate raw query/body data, conditional headers and core-prepared responses.

### Usage

```java
SokletOAuthCallbackResult callback =
  SokletOAuth.authorizationResponseResultFor(request);
BearerTokenResult bearerResult = SokletBearer.bearerTokenResultFor(request);
Response redirect = SokletOAuth.redirect(authorizationUri, responseCookies);
```

The callback helper accepts GET or form POST and preserves a POST query alongside its raw body. Other methods, including HEAD, return `Rejected` before callback input is inspected, even when a body was discarded. Soklet may dispatch HEAD to a GET route. Return 405 with `Allow: GET, POST` from an explicit route guard when that is the application's method policy; the parser result itself is not an HTTP response. Do not load, consume or clear pending login state for unsupported methods. Configure trusted callback/provider URLs in the application. Handle a rejected parse as malformed input and an oversized outcome as a discarded request body. Pass the callback from a successful parse and the bound pending reference to the configured OAuth/OIDC client. The bearer parser exposes absent, malformed and present outcomes directly. A parsed bearer still requires access-token validation and an application permission check.

### DPoP-bound access tokens (1.2.0)

An API whose clients use DPoP checks the access token and its proof with `SokletDpop` instead of `SokletBearer`. This needs Revetsec core 1.2.0 or later. Build the validator once, at startup:

<!-- compile-example: dpop-validator -->
```java
// Share these thread-safe validators across requests.
var accessTokens = JwtAccessTokenValidator.withIssuer("https://login.example.com")
    .expectedAudiences(Set.of("https://api.example.com")).build();
var dpop = DpopAccessTokenValidator.withAccessTokenValidator(accessTokens)
    .publicBaseUri(URI.create("https://api.example.com")) // what clients call, from your configuration
    .replayCache(replayCache)                             // shared by every node that serves this API
    .build();
```

Then check each request once. This API accepts DPoP only: it has no bearer validator, and answers any request without a DPoP credential with a 401 and a DPoP challenge.

<!-- compile-example: dpop-request -->
```java
DpopAccessTokenResult result = SokletDpop.accessTokenResultFor(dpop, request);
if (result instanceof DpopAccessTokenResult.Succeeded success) {
    return serveReport(success.getAccessToken()); // checks the scopes, the tenant and the object first
}
if (result instanceof DpopAccessTokenResult.RejectedEndpoint) {
    return MarshaledResponse.withStatusCode(503).build(); // the provider refused your introspection client
}
var challenge = DpopChallenge.withAlgorithms(dpop.getAllowedAlgorithms());
int status = 401; // NotPresented: the request has no DPoP credential
if (result instanceof DpopAccessTokenResult.Rejected rejected) {
    challenge.error(rejected.getError());
    status = rejected.getError().getStatusCode();
}
return MarshaledResponse.withStatusCode(status)
    .headers(Map.of("WWW-Authenticate", List.of(challenge.build().getHeaderValue()))).build();
```

The helper passes the method, the undecoded path and both headers, duplicates included. It never uses the request's host or forwarding headers: the API's public address is `publicBaseUri`. Answer 503 when the check throws because signing keys, introspection or the replay cache are unavailable. The [guide](https://www.revetsec.com/docs/protect-an-api#accept-dpop-bound-tokens) covers replay storage for several nodes, proxies and browser clients.

### Provider-initiated OIDC logout (1.1.0)

On the configured server-to-server logout route, use `SokletOAuth.backChannelLogoutResponseFor(client, request, sessions::endMatching)`.
Supply the OIDC client associated with this endpoint. At sign-in, record the verified issuer,
subject and optional provider session ID alongside the local session and client registration.
The callback receives verified selectors. Match the issuer and every supplied selector in this
client's session index. End all matching sessions and arrange revocation of their stored refresh
tokens without `offline_access`. Return true after this work succeeds, including when no sessions
match. A failed callback returns HTTP 400. The [session matching example](https://github.com/revetsec/revetsec/blob/main/docs/oidc-logout.md#receive-a-provider-initiated-logout)
shows the transaction and the scope of each selector.

### SAML HTTP-POST logout

Use `SokletSaml.postLogoutBindingResultFor(request)` on logout POST routes. It preserves the original form body, every Content-Type value and the raw query and delegates binding checks to core. The existing `postBindingResultFor` ACS helper remains response-only. A parsed logout message's kind selects core's `acceptLogoutRequestResult` or `completeLogoutResult`; parsing never authenticates a message.

Configure `postSingleLogoutServiceUrl` on the SP and `postSingleLogoutService` on the approved identity provider (IdP) explicitly. Emit `beginPostLogoutResult` prepared requests with `logoutPostFormResponse(prepared, cspNonce)` and `respondToPostLogoutRequestResult` prepared responses with `logoutResponsePostFormResponse(prepared, cspNonce)`. The generic `postFormResponse` also accepts both logout forms. These helpers retain core's exact UTF-8 form and no-store response headers. The application sets CSP and cookies before delivery, persists browser-bound pending state for SP logout, and owns IdP selection and local session cleanup. A pending cookie on a cross-site POST callback requires Secure, HttpOnly and SameSite=None; a server-side pending store still requires a browser-specific binding secret.

Only core-accepted logout requests release checked session selectors, and only completed responses establish protocol success. Handle rejected, unavailable and indeterminate results. Clear pending browser state after a verified terminal status or expiry; a rejected callback does not cancel a valid pending attempt. Custom pending stores must implement conditional atomic `consumeIfMatches`; the default fails closed without consuming. RelayState stays opaque and is never a redirect destination.

### Browser request-origin admission

Use `SokletBrowserRequestOrigins.browserRequestOriginResultFor(policy, request)` on browser-facing mutation routes.
The helper installs no filter and changes no state. Core's policy is one admission layer, not a replacement for trusted
host routing, current sessions, action/synchronizer tokens or authorization. Soklet exposes materialized header lists;
if the trusted edge collapses physically identical duplicate fields before Soklet receives them, reject those at the
edge.

### Installation

The 1.2.0 adapter requires Revetsec core 1.2.0 or later and Java 21 or newer. Revetsec core retains its Java 17 baseline. ML-DSA signing and verification need a Java runtime that provides ML-DSA; see the core [post-quantum guide](https://github.com/revetsec/revetsec/blob/main/docs/post-quantum.md).

Revetsec core and Soklet are `provided` dependencies of this adapter, so your
application declares all three coordinates below. This adapter targets the
published Soklet 4.2.0 release.

See [available adapter versions on Maven Central](https://central.sonatype.com/artifact/com.revetsec/revetsec-soklet/versions).

#### Maven

```xml
<dependency>
  <groupId>com.revetsec</groupId>
  <artifactId>revetsec-soklet</artifactId>
  <version>1.2.0</version>
</dependency>
<dependency>
  <groupId>com.revetsec</groupId>
  <artifactId>revetsec</artifactId>
  <version>1.2.0</version>
</dependency>
<dependency>
  <groupId>com.soklet</groupId>
  <artifactId>soklet</artifactId>
  <version>4.2.0</version>
</dependency>
```

#### Gradle

```groovy
repositories {
  mavenCentral()
}

dependencies {
  implementation 'com.revetsec:revetsec-soklet:1.2.0'
  implementation 'com.revetsec:revetsec:1.2.0'
  implementation 'com.soklet:soklet:4.2.0'
}
```

### Shared authoritative-store integration

Use matching core and adapter versions for store-backed workflows. Implement
core's store and recovery contracts in your application, including authoritative
time, atomic transitions and recovery admission. Adapters translate HTTP input
and prepared responses; they do not provide durable storage or a recovery controller.

Handle an uncertain write separately from a confirmed transition whose output
cannot be released. Both outcomes withhold credentials and authentication proof;
neither permits replaying the operation to recover lost output. See the
[shared-store contracts](https://github.com/revetsec/revetsec/blob/main/docs/shared-clock-stores.md)
for result handling and coordinated recovery.

### Status

Version 1.0.0 establishes this adapter's public compatibility baseline. The helpers use only public Revetsec APIs. OAuth callbacks retain raw query/body text and every distinct materialized Content-Type value. Bearer parsing retains every distinct materialized Authorization value and rejects ambiguity in core; it grants no identity or permission. Applications select validators and make scope/authorization decisions.

Soklet 4 represents header values as lists. These helpers collect every materialized occurrence, including identical duplicates and differently cased names, so core can reject ambiguous Authorization and Content-Type fields. The OAuth callback helper returns its explicit `TooLarge` outcome when Soklet discarded a body. The issuer, SAML POST and SCIM body helpers return `SokletRequestResult<T>`: handle `TooLarge` before continuing, then inspect `Completed.getResult()` for the actual core protocol outcome. A discarded body never invokes the core operation. Map it to the application's oversized-request response. The trusted HTTP edge remains responsible for framing, complete-request and header limits before materialization.

Soklet removes outer HTTP field-value spaces and tabs before exposing headers, and rejects repeated Content-Type charset parameters during request construction. The adapter forwards the remaining materialized values unchanged; core's raw-input validation is also available without Soklet.

Redirect helpers accept an absolute HTTP(S) URI without userinfo, reject unsafe URI text, and return 302 with no-store/no-referrer headers and optional application cookies. The app supplies the redirect URI. Core chooses and validates provider endpoints.

Revetsec has not been independently audited. That includes this adapter.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

### Development Verification

This adapter builds against Revetsec core and the published Soklet 4.2.0 artifact. With `JAVA_HOME` pointing at JDK 21 or newer and the core repository checked out next to this one:

```shell
$ mvn -B -ntp -f ../revetsec/pom.xml -DskipTests -Dmaven.javadoc.skip=true install
$ mvn -B -ntp -Dmaven.javadoc.skip=true verify
$ python3 scripts/verify-core-drift.py --core-directory ../revetsec
```

[CONTRIBUTING.md](CONTRIBUTING.md) lists every check that CI runs, and explains how CI pins the core commit it builds against.

### License

[Apache 2.0](https://www.apache.org/licenses/LICENSE-2.0)

### OAuth issuance

`SokletOAuthAuthorizationServer` is stateless transport glue for an application-routed core `OAuthAuthorizationServer`. The application owns route/issuer association, TLS, physical duplicate rejection/framing limits, browser sessions, authentication, CSRF, consent and persistence. Core retains protocol/state rules. Helpers preserve raw query/body bytes and every distinct materialized header occurrence.

Each route receives a transport result. For example, a token endpoint can return the server's prepared response after reading the complete request:

<!-- compile-example: token -->
```java
var read = SokletOAuthAuthorizationServer.tokenResultFor(server, request);
if (!(read instanceof SokletRequestResult.Completed<OAuthTokenResult> completed)) {
    return MarshaledResponse.withStatusCode(413).headers(Map.of("Cache-Control", List.of("no-store"))).build();
}
return switch (completed.getResult()) {
    case OAuthTokenResult.Succeeded success -> SokletOAuthAuthorizationServer.responseFor(success.getResponse());
    case OAuthTokenResult.Rejected rejection -> SokletOAuthAuthorizationServer.responseFor(rejection.getResponse());
    default -> MarshaledResponse.withStatusCode(500).headers(Map.of("Cache-Control", List.of("no-store"))).build();
};
```

The authorization, revocation and introspection routes use the same wrapper. Each line below belongs to its own route.

<!-- compile-example: routes -->
```java
SokletRequestResult<OAuthAuthorizationResult> authorization =
    SokletOAuthAuthorizationServer.beginAuthorizationResultFor(server, request, browserBinding);
SokletRequestResult<OAuthRevocationResult> revocation =
    SokletOAuthAuthorizationServer.revocationResultFor(server, request);
SokletRequestResult<OAuthIntrospectionResult> introspection =
    SokletOAuthAuthorizationServer.introspectionResultFor(server, request);
```

Use each helper on its configured route. Render interactions in the app and call core directly to resume/complete consent. Metadata/JWKS use `responseFor(server.metadataResponse(method))` and `responseFor(server.jwksResponse(method))`. Expected failures remain core results; typed infrastructure failures propagate for mapping with `server.responseForFailure(failure)`.

`responseFor` preserves prepared bytes/status/headers and optional credential-bearing Location, bypassing JSON marshalling. Prepared HEAD metadata/JWKS responses have no Soklet body object, retaining the core GET representation `Content-Length`, ETag and public cache headers through Soklet 4.2.0's default HEAD handling. Pass the actual request method to core, including when Soklet dispatches HEAD to a GET route; do not attach an empty byte array or regenerate the response body. GET still emits the exact prepared representation. Bodyless method rejections and redirects remain bodyless. Add app cookies separately and keep credential-bearing responses out of diagnostics. Soklet 4's header lists retain materialized multiplicity, including identical values and differently cased names; core rejects ambiguous protocol fields. Reject incomplete or oversized requests and enforce physical framing limits at the trusted edge. See the [self-issued MCP example](https://github.com/revetsec/revetsec/tree/main/examples/self-issued) for application-owned authentication and explicit in-memory storage configuration.

SCIM schema/resource/query/response transport helpers are available through `SokletScim`. They preserve raw query/body data, physical header occurrences and prepared response bytes. The PATCH helper binds ordered operations through the core parser. See the core [SCIM server guide](https://github.com/revetsec/revetsec/blob/main/docs/scim-server-primitives.md).

On the create route, map a discarded body to a SCIM 413 response. Configure body, request and header limits at the edge. After authenticating the caller and resolving the tenant, pass the completed parse result to the application handler:

<!-- compile-example: scim -->
```java
var read = SokletScim.resourceResultFor(provider, users, request);
if (!(read instanceof SokletRequestResult.Completed<ScimResourceParseResult> completed)) {
    return SokletScim.responseFor(provider.errorResponse(ScimError.requestTooLargeInstance()));
}
return handleParsedResource(completed.getResult());
```

The application composes its authentication challenge and target-specific allowed methods with the prepared transport response. Keep the existing prepared headers and body when adding a bounded host header:

```java
MarshaledResponse denied = SokletScim.responseFor(provider.errorResponse(ScimError.unauthenticatedInstance()));
return denied.copy().headers(headers ->
    headers.put("WWW-Authenticate", List.of("Bearer realm=\"scim\""))).finish();
```

A 405 response needs an `Allow` header for the actual target route, using the same copier pattern. Add only methods that route implements. Host-added headers and actual HTTP framing remain subject to the application's transport limits.

Standalone public-key publication without an OAuth authorization server is available through `JwksMarshaledResponse` and `JwksResponse`; see the [JWKS usage guide](docs/jwks.md) for prod/nonprod RS384 certificate chains and other supported algorithms. The `JwksMarshaledResponse.from(...)` factory returns prepared bytes for the default marshaler; `JwksResponse.from(...)` returns a typed `Response` body for application-owned JSON serialization, with a weak ETag.
