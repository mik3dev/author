# author v1 design

- **Date:** 2026-12-26
- **Status:** Approved by the owner on 2026-12-26
- **Scope:** the `author` repository, plus the list of changes it is expected to cause in [`mik3dev/nestjs-authentication-module`](https://github.com/mik3dev/nestjs-authentication-module) ("the library")

Marks used below: **[owner]** is something the owner said or approved in conversation. **[call]** is a decision made while writing this, open to correction.

## 1. Intent

`author` is a small self-hosted identity server. You register your apps in it, and they delegate login to it. It behaves like Zitadel with a single organization [owner].

It exists for two reasons, in this order [owner]:

1. **Exercise the library for real.** Building an identity server on it should expose missing features, wrong assumptions and rough edges, so that they are fixed in the library when they are the library's responsibility.
2. **Be an open-source portfolio project.** A visitor should be able to try it in minutes.

### Success looks like

- From a clean clone, with only Docker installed: `docker compose up`, register an app, log in through it [owner]. Target: under 5 minutes, no file to edit first.
- `docs/library-gaps.md` lists every gap found, with evidence and an outcome (fixed in the library, planned, or "not the library's job" with the reason).
- The library's 1.0.0 API freeze ([#39](https://github.com/mik3dev/nestjs-authentication-module/issues/39)) is decided with what `author` taught, not before.

## 2. Goals, non-goals, anti-goals

**Goals (v1)**

- OAuth 2.1 authorization server, following `draft-ietf-oauth-v2-1-18` (it is still a draft, and the README must say which revision is followed).
- The minimum of OpenID Connect that makes it an identity server: `id_token`, discovery, userinfo, logout.
- Three app types, each fixing its flow [owner]: web, SPA/native, service.
- One login shared by all apps (SSO).
- An admin console for apps, users and signing keys.
- A demo app that is both a client and a protected API, so both halves of the library are used.

**Non-goals (v1)**

- Multiple organizations [owner].
- Public sign-up, email delivery, self-service password reset [owner].
- MFA, passkeys, social login [owner]. Each is a later round, and each is a candidate library package.
- Consent screen: every app belongs to the operator [owner].
- Login methods chosen per app. They are global [owner].
- Roles or permissions per app [call]. Only "is this user a console admin" exists, and it never appears in tokens.
- Token introspection, dynamic client registration, PAR, DPoP, device flow, `private_key_jwt`, front/back-channel logout [call].
- More than one server instance at a time [call]. Rate limiting is in memory.

**Anti-goals** (failure even if it "works")

- Reimplementing in `author` something the library already does, just because it is easier.
- A workaround for a library gap that nobody wrote down.
- Default passwords, keys or secrets committed to the repository.
- A security shortcut in the demo path that a visitor could copy into production without noticing.

## 3. Constraints

- NestJS 12 (ESM), Node >= 24.7.0, pnpm [owner].
- `@mik3dev/nestjs-auth`, `@mik3dev/auth-crypto`, `@mik3dev/auth-password` and `@mik3dev/auth-envelope`, **installed from npm like any external user** (`1.0.0-alpha.3` when this was written). No `link:` or workspace link to the library's checkout [call].
- Code, UI, README and docs in English, MIT license, matching the library [call].
- Issues, pull requests and releases in the library repository are made only with the owner's explicit go-ahead, following that repository's rules.

## 4. Approaches

The question was where the OAuth/OIDC protocol code lives.

| | Approach | Trade-off |
|---|---|---|
| A | Inside `author`, on top of the published library | Finds gaps from day one, the way an external user would. Security-sensitive protocol code is ours to maintain |
| B | First a new OAuth server package in the library, with a thin `author` on top | Most reusable. The API gets designed before it has a real consumer, and 1.0.0 is delayed |
| C | Mount `oidc-provider` in Nest | Fastest and mature. It issues tokens and manages keys and sessions itself, so the library would hardly be exercised. Rejected: it defeats the main reason |

**Picked [owner]: start as A, and grow the library along the way.** Growing it, including with a new package, is part of the work and not a later phase, as long as it is necessary and justified. Section 5 says how that is judged.

## 5. What moves into the library

**Rule [call, shown to the owner].** Something belongs in the library when all three hold:

1. Another app, without `author`'s database or screens, would need it too.
2. It is security or protocol behaviour that is easy to get wrong.
3. It works without knowing how users or apps are stored.

It becomes a **new package** only if, in addition, it does not fit the purpose of the four existing ones and `author` already uses it.

**Process for each gap**

1. Record it in `docs/library-gaps.md`: what is missing, the evidence (a spec section or a failing test), where it belongs.
2. With the owner's go-ahead, open an issue in the library. The change ships in a new alpha, and `author` upgrades.
3. Until then `author` may use a workaround. It is marked in code with `// GAP(Gn)` and linked from the log. Upgrading means deleting the workaround.

### Gaps already known

Found by reading the library's source and the published `alpha.3` types, before anything was built. What became of each one is in [the table of gaps](../../library-gaps.md).

| Id | Gap | Evidence | Goes to | Workaround in `author` |
|---|---|---|---|---|
| G1 | Guards answer 401 without `WWW-Authenticate` | OAuth 2.1 §5.3.1 (MUST) | `nestjs-auth` | An exception filter in the server and the demo |
| G2 | One fixed `aud` per issuer | RFC 9068 §5: distinct resources need distinct `aud` | `nestjs-auth` | One `AuthenticationService` built per audience (§8.2) |
| G3 | `refreshSession` takes no client and consumes the token before anyone can check it | OAuth 2.1 §4.3 (MUST bind to the client) | `nestjs-auth` | `client_id` column, checked before calling it |
| G4 | Access tokens are `at+jwt` without `client_id` | RFC 9068 §2.2 (REQUIRED) | `nestjs-auth` | Passed through `claims` |
| G5 | A `KeyStore` has a single active key, so Ed25519 and RS256 cannot both sign | OIDC Discovery §3: RS256 MUST be offered for `id_token` | `auth-crypto` | Composite key store (§8.4) |
| G6 | `issueSession` returns neither the family id nor the `jti` | OAuth 2.1 §4.1.3: SHOULD revoke tokens of a replayed code | `nestjs-auth` (the planned `onAuthEvent` exposes the family id, but not in the return value) | Look the family up by token hash; decode our own token |
| G7 | `issueSession` always stores a refresh token and requires `amr` | Does not fit `client_credentials`, nor apps with refresh turned off (§7.1): a live token would be stored that nobody received | `nestjs-auth` | `signJwt` from `auth-crypto` |
| G8 | Verification accepts exactly one expected audience | `/userinfo` must accept tokens issued for any app's API | `auth-crypto`, `nestjs-auth` | §8.3 |
| G9 | The CSRF check only runs for tokens read by the library's cookie extractor | Login and console forms need the same check | `nestjs-auth` | Same rule, reimplemented in a small guard |
| G10 | Postgres stores exist only as example code | Every production user must copy them | **Stays in the app**: already decided in [§14 of the library's design](https://github.com/mik3dev/nestjs-authentication-module/blob/v1.0.0-alpha.5/docs/specs/2026-12-13-revamp-design.md#14-shared-session-stores-belong-to-the-app) | Adapted from `examples/auth-server`, with its contract tests |
| G11 | The sealed, rotating key store exists only as an example, and rotates in memory | A restart brings a rotated-out key back | **Stays in the app** [call], for the same reason as G10: it needs a database schema | Database-backed store (§8.4) |
| G12 | `refreshSession` does not tell the app that a token was reused | Library issue [#37](https://github.com/mik3dev/nestjs-authentication-module/issues/37); `onAuthEvent` is already designed there | `nestjs-auth` | `author`'s own store logs it when `consume` returns `reused` |
| G13 | No OAuth/OIDC server protocol | Not in the library's scope today | New package, strong candidate | `src/oauth/` (§8.1) |

G2, G3, G4, G6 and G7 all touch `issueSession` or `refreshSession`, so they should be looked at together, before the freeze in #39.

Logged without proposing a change:

- Not needed by v1: token lifetimes per session, narrowing the scope on refresh, tolerance for two concurrent refreshes with the same token, verifying an expired `id_token_hint`.
- Not the library's job: its global guard authenticates tokens only, so a server with browser sessions needs its own default-deny guard (§8.2).

## 6. The first five minutes

```
$ docker compose up
  author    http://localhost:3000   server + console
  demo      http://localhost:3001   test app + protected API
  postgres  (not published on the host)

1. The author log prints a one-time setup code.
   http://localhost:3000/setup asks for the code, a name, an email and a
   password, and creates the first admin.

2. Console > Apps > New
     Name             [ Demo                           ]
     Type             (•) Web  ( ) SPA / native  ( ) Service
     Redirect URI     [ http://localhost:3001/callback ]
     Post-logout URI  [ http://localhost:3001/         ]
     API audience     [ http://localhost:3001/api      ]
     [ Create ]       client_id 8f2c...   client_secret (shown once)

3. The demo's home page shows the three values to paste above, and asks for
   the client_id and client_secret.          [ Test login ]

4. author asks for email and password (or not, if there is already a session).

5. The demo shows "Hello, Ada", the decoded tokens, and
     [ Call API ]   [ Refresh token ]   [ Log out ]
```

Two fields were not in the sketch the owner approved [call]. Without "API audience", the demo API could not tell a token meant for it from one meant for another app, which is the point of G2. Without "Post-logout URI", logging out could not return to the demo.

## 7. Behaviour

### 7.1 Apps

| Type | Grants | Client authentication | Redirect URIs |
|---|---|---|---|
| Web | `authorization_code`, `refresh_token` | Secret, by `client_secret_basic` or `client_secret_post` | Required, exact match |
| SPA / native | `authorization_code`, `refresh_token` | None (public client) | Required, exact match, except that the port may vary for `127.0.0.1` and `[::1]` |
| Service | `client_credentials` | Same as web | None |

- PKCE with `S256` is required for every authorization request, web apps included. `plain` is rejected.
- Redirect URIs: `https`, or `http` on a loopback host only, or a private-use scheme containing a period (SPA/native only). No fragments, no wildcards.
- `client_id` is a random identifier. A secret is 32 random bytes, stored as SHA-256, shown once. Regenerating it invalidates the previous one at once.
- **API audience:** an absolute URI, optional for web and SPA/native, required for service. It becomes the `aud` of the app's access tokens. When it is empty, `aud` is the issuer, and the token is only useful for `/userinfo`. A `resource` parameter is accepted only if it equals this value; otherwise the error is `invalid_target`.
- **Scopes:** `openid`, `profile`, `email`, `offline_access`, plus a list of extra scopes per app. Unknown scopes are dropped, and the token response always states the granted `scope`. When none of those asked for is left, the error is `invalid_scope`. `openid` is needed to get an `id_token`. Service apps get only their extra scopes, and all of them when they send no `scope`.
- **Refresh tokens:** a per-app switch, on by default, independent of `offline_access`.
- **Post-logout redirect URIs:** optional list, exact match.
- An app can be disabled (every endpoint then refuses it) or deleted.
- **Edits that take something away apply at once:** removing a scope, changing the API audience, turning refresh tokens off, or disabling the app revokes that app's refresh tokens. Its users go through `/authorize` again, usually without typing a password because of SSO. The library keeps the scopes granted at login for the life of a session, so without this a removed scope would keep being issued for up to 30 days.

### 7.2 Endpoints

| Path | Notes |
|---|---|
| `GET, POST /authorize` | `response_type=code` only. No CORS |
| `POST /token` | The three grants. Form-encoded. `Cache-Control: no-store` |
| `GET, POST /userinfo` | Bearer access token with scope `openid` |
| `POST /revoke` | RFC 7009, for refresh and access tokens |
| `GET, POST /end-session` | OIDC RP-initiated logout |
| `GET /.well-known/openid-configuration` | The same document is served at `/.well-known/oauth-authorization-server` |
| `GET /.well-known/jwks.json` | Served by the library's controller |
| `/login`, `/logout`, `/setup`, `/console/*` | HTML |

CORS is enabled on `/token`, `/userinfo`, `/revoke`, discovery and JWKS, without credentials, for the origins of the redirect URIs registered by SPA/native apps.

### 7.3 Authorization and login

1. `/authorize` validates the request. If the client or the redirect URI is invalid it shows an error page with status 400 and never redirects. Any other error goes back to the redirect URI. A repeated parameter is an error.
2. The validated request is stored for 10 minutes, and the browser is sent with `303` to `/login?request=<id>`. The session cookie is looked at only there, never in `/authorize`: a `POST` coming from another site does not carry a `SameSite=Lax` cookie.
3. With a valid SSO session the login page is skipped. `prompt=login`, or a session older than `max_age`, forces it; a login made after the request was created satisfies both, so a small `max_age` does not ask again. `prompt=none` without a usable session returns `login_required`; it works as a full-page navigation, not inside a hidden iframe. `login_hint` prefills the email. The `sub` of an `id_token_hint` is read without verifying the token, because it can only make the answer stricter: the session of another user counts as none, and when somebody else then signs in for this request, the app gets `login_required`. A signed-in user is still asked "Continue to {app} as {email}?" when the app is an SPA/native one and the redirect URI is not `https`, unless they signed in with the form of this very request: any program on their computer can pass for such an app (draft-18 §7.3.1, RFC 8252 §8.6). That is recorded on the request with the `sid` of the session, and is good for the two together only. That the login is newer than the request is not enough: a program can make a request, and open it after a login for another app. With `prompt=none` the app gets `interaction_required` instead. `display`, `ui_locales`, `claims_locales` and `acr_values` are accepted and ignored. So is `prompt=consent`, because there is no consent screen: OIDC Core asks for `consent_required`, which would keep out clients that always send it.
4. Login checks email and password with the library's `PasswordService`: `verifyDummy` for unknown emails, `verifyAndRehash` otherwise. Every failure shows the same message. A user marked "must change password" does so before continuing. A temporary password is good for 7 days; after that it is answered like a wrong one.
5. A successful login always issues a new cookie value. If the same user was already logged in, the session keeps its `sid` and its 12 hours start again, so a later logout still reaches the tokens issued before. When the form is sent twice in a browser that already has a session of that user, the second login finds the cookie already replaced and makes another session for the same browser, with its own `sid`: nobody knows which of the two cookies the browser keeps, so both work. If it is a different user, the sessions of that browser are ended first, exactly as a logout.
6. The login form (and the change-password form, and the question of step 3) answers with a page of our own that continues to `/login?request=<id>`, by itself and through a "Continue" link, without JavaScript. That `GET` finds the session and answers `303` to the redirect URI with `code`, `state` and `iss`. The request is used up only there, so a form sent twice still ends at the app, with one code. Section 9 explains why the form does not redirect to the app. The `iss` parameter is REQUIRED by draft-18 §4.1.2.

**Authorization codes** are 32 random bytes, stored as SHA-256, valid for 60 seconds and usable once. They are bound to the client, redirect URI, PKCE challenge, nonce, user and SSO session. Consuming one is atomic. If a used code is presented again **in an otherwise valid request**, the tokens it produced are revoked. If anything else in the request is wrong, nothing is revoked (draft-18 §7.5.3 explains the denial of service this avoids).

### 7.4 Tokens

| Token | Format | Lifetime (default) |
|---|---|---|
| Access | JWT `at+jwt`, Ed25519 | 5 minutes |
| ID | JWT, RS256 | 12 hours |
| Refresh | Opaque, rotated on every use | 7 days sliding, 30 days in total |

- Access token claims: the library's own, plus `client_id` and `sid`. For a service app, `sub` is the `client_id`.
- ID token claims: `iss`, `sub`, `aud` (the `client_id`), `exp`, `iat`, `auth_time`, `amr`, `sid`, and `nonce` when it was sent. Profile data comes from `/userinfo`, not from the ID token.
- `/userinfo` returns `sub`, plus `name` with scope `profile`, and `email` with `email_verified: false` with scope `email` (v1 verifies no emails).
- A refresh returns a new access token and refresh token, and no ID token. A requested scope wider than the original is `invalid_scope`. A narrower one is accepted but not applied, and the response says so through `scope`.
- A refresh token presented by the wrong client gets `invalid_grant` and is **not** consumed, so another client cannot burn it.
- `sid` is a public identifier of the SSO session. It is not the cookie value.

### 7.5 Logout and revocation

- `POST /end-session` answers `303` to the same request as a `GET`, for the cookie reason in 7.3. The address has the parameters sealed in one, good for 5 minutes, so that the ID token does not get into logs and browser histories.
- `/end-session` with a valid `id_token_hint` for a session of this browser logs out directly. Otherwise (no hint, expired hint, other session) it asks the user to confirm. It redirects only to a post-logout URI registered for the app. The app is the one of a valid hint, or else the one of `client_id`, or else the one that the `aud` of a hint that does not verify names. The last two prove nothing, so a session is never ended on their word alone; when nobody is signed in there is nothing to end, and the browser goes to the URI at once.
- When the session in the cookie has expired, or a login has just replaced that cookie, the question is another one: the session has expired, but apps may still have access; sign out of them? It does not show whose session it was, and the cookie stays until the user confirms. Clearing it on a `GET`, which any site can cause, would leave those refresh tokens out of reach of every later logout.
- Logging out deletes every SSO session of that browser (more than one only after a login form sent twice) and revokes every refresh token issued under them, in all apps. The cookie that a login has just replaced still leads to them, but signs nobody in.
- Refresh tokens may outlive the SSO session (30 days against 12 hours), so that apps do not ask for a login every day. Once the session has expired, a logout still reaches them from the same browser, with a hint for that session or once the user confirms. From anywhere else, or after the browser has closed and forgotten the cookie, it does not: an app that logs a user out should call `/revoke` with its own refresh token first, and the demo does.
- An expired `id_token_hint` never ends a session: OIDC recommends accepting it for recent sessions; asking the user to confirm is the simpler, safe choice. It is only good for naming the app when there is no `client_id`, because a refresh returns no ID token (7.4) and some clients send a `client_id` only when they have no hint, so without this their logout would stop working once the ID token expires. The same holds for any hint that does not verify, and nothing else of it is read. If its `aud` is not an app that people can sign in to, it counts as no hint.
- Disabling a user or resetting their password deletes their SSO sessions and revokes all their refresh tokens. Administrators who reset their own keep the session they do it in, with a new `sid` and a new cookie. The old cookie opens it until the new one is used or they sign in again, and for 5 minutes at most: if the answer is lost, it is what they can reset again with.
- Access tokens already issued stay valid at the APIs until they expire (5 minutes at most). `/revoke` on an access token takes effect only in `author` itself. The README states this limit.
- `/revoke` answers 200 for unknown tokens, and refuses a token that belongs to another client.

### 7.6 Console

- **Apps:** list, create, edit, regenerate secret, disable, delete.
- **Users:** list, create (the server generates a temporary password, shown once, good for 7 days, to be changed at first login), disable, reset password, close sessions, grant or remove admin. The last admin who can sign in cannot be disabled or demoted; one whose temporary password has expired does not count.
- **Keys:** current, next and retiring keys, and a rotate button.

Only users with the admin flag can enter. The flag is stored on the user and never emitted in any token, so an app's API cannot mistake it for a role of its own.

### 7.7 First start

- With no admin in the database, the server generates a setup code on every start, keeps it in memory and prints it to the log. `/setup` needs it. Once an admin exists, `/setup` answers 404, and a form that is still sent to it leads to `/login`.
- Signing keys and the password pepper are generated on the first start, sealed with the master key (KEK) and stored in Postgres.

## 8. Structure

```
apps/
  server/
    src/
      oauth/      protocol rules: no Nest, no database, no HTTP objects
      http/       controllers for the endpoints in 7.2
      login/  setup/  console/
      apps/  users/  sso/  tokens/  keys/  db/
    views/  public/  migrations/
  demo/
docs/
  library-gaps.md
compose.yaml
```

### 8.1 `src/oauth/`

Holds the rules that will probably become a library package (G13): validating an authorization request against a client, redirect URI matching, PKCE, parsing client authentication, scope resolution, OAuth error shapes, discovery metadata. Pure functions over plain data. It imports neither Nest nor `pg`, and a lint rule enforces that, so moving it later is a move and not a rewrite. It must not grow abstractions for hypothetical users: the package's API is designed when it is extracted.

### 8.2 Issuing tokens

The library issues sessions and rotates refresh tokens. `author` never writes its own rotation.

- `AuthenticationModule` is registered with the issuer as `audience` and `globalGuard: false`. It provides the JWKS route and the session service.
- The server has its own global guard: every route requires the SSO session of an active admin, unless it is marked with the library's `@Public()` (G25). The library's guard reads tokens and not browser sessions, so with it every console route would have had to be public. The library's guards are exercised in the demo's API.
- Since `1.0.0-alpha.6` of the library, one `AuthenticationService` issues everything but ID tokens. The app's audience, its `client_id` and the `sid` go in the options `audience`, `clientId` and `loginId`, and a refresh keeps them. The refresh token store copies the last two into columns, used to end sessions by app and by login (G16, which stays in the app). With `1.0.0-alpha.3` there was one service per audience (G2), and both travelled in the session's `claims` (G4).
- The library refuses a refresh token of another client. `author` refuses a wider scope itself, before the token is used up.
- ID tokens are signed with `signJwt` from `auth-crypto`, with the active RS256 key.

### 8.3 `/userinfo`

The route is outside the library's guard, because the guard takes one fixed audience, and here they are looked up in the database (G8: that look-up stays in the app). It calls `verifyJwt` with the `at+jwt` type and whatever `aud` the token claims, and then checks that the token is not revoked, that its app is enabled and that `aud` is the audience which that app has now: its API, or the issuer when it has none. So looking at a token that we did not sign costs no query, and changing the audience of an app ends its live tokens here. Nothing else from the token is used before `verifyJwt` succeeds.

### 8.4 Keys

Two independent key lines, stored sealed in Postgres: Ed25519 for access tokens and RS256 (3072 bits) for ID tokens. Each has active, next and retiring keys. Since `1.0.0-alpha.7` of the library, one key store has both lines: it signs with the Ed25519 line unless it is asked for RS256, and publishes both. Before that, a second key store signed ID tokens (G5).

Rotation promotes `next`, creates a new `next`, and keeps the old key for verification for at least the longest lifetime of the tokens it signed. It is one database transaction, survives restarts, and is refused within 15 minutes of the previous one, so clients caching the JWKS always know the new key.

### 8.5 SSO session

A random opaque value in a cookie, stored as SHA-256 on the server, with an absolute lifetime of 12 hours. The cookie is `HttpOnly`, `SameSite=Lax` (the login starts with a navigation from another site), `Secure` and `__Host-` prefixed. When the issuer is `http` on a loopback host, the last two are dropped, because not every browser accepts them there.

This is `author`'s own code. Server-side browser sessions are an explicit non-goal of the library.

### 8.6 Database

Postgres through `pg` with plain SQL, no ORM [call, shown to the owner]. The atomic consume of refresh tokens already exists as SQL in the library's example. Migrations are numbered `.sql` files, applied at startup under an advisory lock. The server prunes old rows every hour, and expired authorization requests every 5 minutes, because anybody can make those. There are some exceptions. An expired SSO session is kept while refresh tokens issued under it, or under another session of the same browser, exist, because a later login in the same browser still has to find them (§7.3, step 5). The others keep replay detection working: a used authorization code is kept until its access token has expired and no refresh token of the family it produced is stored any more; a used refresh token is kept as long as the last one of its family, so that it ends the family also when it comes back after its own 7 days; and the rule in the comments of the library's example `schema.sql` applies to `revoked_families` (which therefore needs a timestamp column).

Tables: `users`, `apps`, `sso_sessions`, `authorization_requests`, `authorization_codes`, `refresh_tokens`, `revoked_families`, `revoked_jtis`, `signing_keys`, `sealed_secrets`.

### 8.7 Pages

Handlebars templates rendered by Nest, which escape by default. Login, setup and logout are plain HTML forms and work without JavaScript. The console uses htmx, served by the server itself, on top of normal forms.

### 8.8 Demo app

A separate Nest app, and the second consumer of the library:

- **Client side:** uses `openid-client`, an independent implementation, so `author` is checked by code we did not write.
- **API side:** `/api/hello`, protected by the library's `AuthenticationClientModule` with the audience `http://localhost:3001/api`.
- From inside Docker, `localhost:3000` is not `author`. The browser uses the public issuer URL, and the demo's own requests are redirected to `http://author:3000` by a custom `fetch` given to `openid-client`, while the `iss` it validates is still the public one.
- Both that `fetch` and the API side's `jwksUrl` use plain `http` between containers, which needs `allowInsecureRequests` and `allowInsecureJwksUrl`. They are enabled only by an explicit variable, `DEMO_INSECURE_HTTP=1`, set in `compose.yaml` with a comment saying it must not be copied to production.
- App credentials pasted in the form are kept in memory only.
- If the token has another audience, "Call API" shows the 401 and explains which field to fix.

## 9. Security requirements

- **Secrets in Compose:** a one-shot service generates the database password and the KEK into a volume if they are missing, and never overwrites them. Postgres and `author` read them from files. In production the operator provides the KEK file. If the database has sealed data and the KEK does not open it, startup fails with a clear message and regenerates nothing.
- **Rate limits:** login by IP and by account (as in the library's `auth-server` example), and between them by the two together, so that one IP cannot lock an account; setup and `/token` by IP; `/authorize` by IP too, with a budget of its own for what another page embeds or prefetches (`Sec-Fetch-Dest` other than `document`, or any `Sec-Purpose`), and one more each for navigations that another site starts (`Sec-Fetch-Site: cross-site`) or another host of the same domain (`same-site`), because a page can start them in a loop. Those include the ones of apps, so such a page can hold up a login or a logout that starts in an app, but not one that starts here. The pages that take no password (login, setup and logout) have 600 requests a minute for each IP, with the same four budgets. `/token`, `/revoke` and `/userinfo` have 1200, and one more budget for each IP too, for requests that a page sent (with an `Origin`, or a `Sec-Fetch-Site` of `cross-site` or `same-site`) and no public app. `/healthz` has none: the proxy should not publish it. Neither have the `/.well-known` documents and the console, and each may cost one small query without a login: whether an `Origin` is that of a public app, and whose session a cookie is. The first comes before the limit of `/token`, `/revoke` and `/userinfo` too. An IPv6 address counts by its /56. At most 50 logins hash a password or wait for it; one more gets a 503 before the user is looked up, and counts for its IP only.
- **Locking somebody out always works:** a query may take 10 seconds, but ending sessions, tokens and codes may take 5 minutes for each table, because there is no limit on how many a user collects. Waiting for somebody else's lock still ends after 10 seconds, so that logouts cannot take every connection meanwhile.
- **CSRF:** every state-changing form requires `Sec-Fetch-Site: same-origin` or a matching `Origin`.
- **Headers:** a Content-Security-Policy without inline scripts or `eval`, `frame-ancestors 'none'`, `Referrer-Policy: same-origin` (with `no-referrer` browsers send `Origin: null` on form posts, and the CSRF check above would lose its fallback). `form-action` is `'self'` on every page. Browsers may apply it to every redirect that follows a form, including those the app makes from its callback, whose targets we cannot know. So a form that leads to another site never redirects there: it answers with a page of our own, and that page continues.
- **Issuer:** `https`, or `http` only on a loopback host. Anything else fails at startup.
- **Input:** bodies capped at 10 KB, validated at the boundary, with errors that do not echo the input.
- **Logs:** never tokens, codes, secrets, passwords or cookies. The setup code is the only exception. Login success and failure, refresh reuse, code replay, key rotation and admin actions are logged as structured events. Those of a login have the IP, and never what was typed as the email, because people type passwords there.

## 10. Verification

- **Unit:** all of `src/oauth/`, including each rejection in 7.1 and 7.3.
- **Integration, against a real Postgres:** each grant, code replay (both variants), refresh by the wrong client, concurrent use of one code and of one refresh token, rotation followed by a restart, logout revoking other apps' refresh tokens, startup with the wrong KEK.
- **End to end:** the walkthrough in section 6, in a browser, against `docker compose up`. It runs in CI.
- **Coverage:** 80% or more.
- **Interoperability:** `openid-client`, an independent implementation, drives the demo and the integration tests.
- **OpenID conformance suite: not in v1, and PKCE is always mandatory** [owner]. The suite's Basic OP plan does not send PKCE in its default request, so with PKCE mandatory nearly every test would stop at `/authorize`. It also requires `https`. The alternative, a per-app switch to stop requiring PKCE from web apps that use `nonce`, was considered and declined.

## 11. Suggested order

1. Repository, Compose with generated secrets, database, keys, setup.
2. Walking skeleton: one web app inserted by a script, `/authorize`, login, `/token`, `id_token`, and the demo logging in.
3. Console: apps, users, keys.
4. Refresh, revocation, logout, service apps, and the demo's API.
5. README, end-to-end test in CI.

After steps 2 and 4: review `docs/library-gaps.md` with the owner and decide which changes go to the library, and whether `src/oauth/` is ready to be extracted.

Later rounds, one at a time: TOTP, passkeys, social login, email with sign-up and password reset.

## 12. Left to the builder

- Exact column types, indexes, file names, module boundaries inside `apps/server`, and visual style (sober, accessible, light and dark).
- Environment variable names and validation, as long as errors name the variable and never its value.
- Linter, formatter and CI details. The library's setup is a good default.
- htmx version, and how partial responses are organized.
