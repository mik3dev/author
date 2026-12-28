# author

`author` is a small identity server that you host yourself. You register your apps in it, and they
send people there to sign in. It speaks OAuth 2.1 and the core of OpenID Connect, for one
organization.

It was built to find the gaps in [`@mik3dev/nestjs-auth`](https://github.com/mik3dev/nestjs-authentication-module), an
authentication library for NestJS by the same person. It found 22, all written down in
[docs/library-gaps.md](docs/library-gaps.md), and the library has [fixed most of them](#why-it-exists).

It is not a finished product: nobody has audited it, certified it or used it in production.

To see it work you need Docker and [five minutes](#try-it-in-five-minutes).

<img src="docs/images/demo.png" width="760" alt="The demo app after a login. It says: Hello, Ada Lovelace. Under it are the buttons Call API, Refresh token and Log out, and the answer of the API with status 200.">

## Try it in five minutes

You need Docker with Compose, and the ports 3000 and 3001 free. There is nothing to configure.

```sh
git clone https://github.com/mik3dev/author.git
cd author
docker compose up
```

The first start downloads two images and builds two more. `author` is ready when the log says
`Setup code:`, and the demo app a few seconds later.

1. Open <http://localhost:3000> and create the administrator. The page asks for the setup code. To
   find it again, run this in the same folder, in another terminal:

   ```sh
   docker compose logs author | grep 'Setup code' | tail -1
   ```

   For this test you can be `Ada Lovelace`, with the email `ada@example.com` and the password
   `correct horse battery staple`. Everybody knows that password: never use it for anything real.
   Your own needs 15 to 64 characters.

2. Sign in with that email and password. You are in the console.

3. Open the demo app, <http://localhost:3001>, and follow its link to “New app” in the console. Fill
   in these fields, leave the others as they are, and press **Create app**:

   | Field | Value |
   |---|---|
   | Name | `Demo` |
   | Type | Web |
   | Redirect URIs | `http://localhost:3001/callback` |
   | Post-logout redirect URIs | `http://localhost:3001/` |
   | API audience | `http://localhost:3001/api` |

4. The console shows the `client_id` and, only this once, the client secret. Go back to
   <http://localhost:3001>, paste both and press **Test login**. The demo says “Hello, Ada Lovelace”
   and shows what is inside the tokens. You typed no password: you were already signed in to
   `author`, and one login is good for every app.

5. Try the three buttons:
   - **Call API** sends the access token to an API that checks it. It answers 200.
   - **Refresh token** replaces the access token and the refresh token.
   - **Log out** ends the session in the demo and in `author`. The next login asks for the password.

To stop it, and keep your data for the next `docker compose up`:

```sh
docker compose down
```

To **delete everything**, with no way back (users, apps, keys and the generated secrets):

```sh
docker compose down -v
```

## Why it exists

The library signs, checks and rotates tokens, hashes passwords and seals keys. An OAuth server is
something it was not designed for, so it is a good way to find what is missing or wrong. `author`
installs the library from npm, like any other user.

[The table of gaps](docs/library-gaps.md) has 22 rows, each with its evidence and its outcome. 18 were
reported to the library, in the issues [#48](https://github.com/mik3dev/nestjs-authentication-module/issues/48) to [#55](https://github.com/mik3dev/nestjs-authentication-module/issues/55). By
version `1.0.0-alpha.5`, on 28 December 2026, the library had fixed 13 of the 22, 2 more in part, and
4 not. The other 3 are not its job, or would be a new package. Three examples:

- **G3**, fixed: a refresh token was used up before anybody could check which app sent it.
- **G18**, fixed: a token check without an audience accepted the tokens of any audience, with no error.
- **G5**, not fixed: one key store cannot sign with Ed25519 and RS256, and OpenID Connect needs RS256.

`author` itself still runs on `1.0.0-alpha.3`, with its workarounds. The next step is to upgrade it, and
the tests will say what can go: for 18 of the rows, [a test](apps/server/test/library-gaps.spec.ts)
pins what the code of the installed version does. When that changes, the test fails. The other four
have no such code: G10, G11 and G13 are not in the library's scope, and G15 was in its examples.

## What it does

| Type of app | How it gets tokens | How it proves who it is |
|---|---|---|
| Web | Authorization code with PKCE, refresh token | Client secret |
| SPA / native | Authorization code with PKCE, refresh token | No secret, only PKCE |
| Service | Client credentials | Client secret |

It follows [`draft-ietf-oauth-v2-1-18`](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-18). That is a draft and not an RFC, and it can still
change. PKCE with `S256` is mandatory for every app that signs people in.

| Address | What it is |
|---|---|
| `/authorize`, `/token` | OAuth 2.1 |
| `/userinfo` | OpenID Connect: the name and the email, if the app may see them |
| `/revoke` | Token revocation (RFC 7009) |
| `/end-session` | OpenID Connect RP-Initiated Logout 1.0 |
| `/.well-known/` | `openid-configuration` and `oauth-authorization-server` (the same document), and the public keys in `jwks.json` |

| Token | Format | Lifetime |
|---|---|---|
| Access token | JWT (`at+jwt`), signed with `Ed25519` | 5 minutes |
| ID token | JWT, signed with `RS256` | 12 hours |
| Refresh token | Opaque, replaced at every use | 7 days without use, 30 days in total |
| Session in `author` | Cookie | 12 hours |

When a refresh token is used twice, it may have been stolen: every refresh token that came from the
same login of that app stops working. The console manages apps, users and signing keys:

<img src="docs/images/keys.png" width="760" alt="The page Signing keys of the console: an active and a next key for access tokens (Ed25519) and for ID tokens (RS256), and the button Rotate keys.">

## How it is built

NestJS 12 on Node 24, Postgres with plain SQL, and pages rendered on the server. The console uses
htmx on top of normal forms; setup, the console and a login also work without JavaScript.

```
apps/server/src/
  oauth/                protocol rules as pure functions; a lint rule keeps Nest and the database out
  http/                 the endpoints above
  setup/ login/ sso/    the first administrator, the login, the browser session
  tokens/               issue, refresh and revoke: most of the library's work, and most of the gaps
  keys/                 signing keys, sealed in Postgres, and their rotation
  console/              the pages for apps, users and keys
apps/demo/              a client (with openid-client) and an API (with the library's guard)
e2e/                    the walkthrough above, in Chromium and Firefox
```

The [design document](docs/superpowers/specs/2026-12-26-author-v1-design.md) has the reasons. Worth reading first:

- [What moves into the library](docs/superpowers/specs/2026-12-26-author-v1-design.md#5-what-moves-into-the-library), and what stays in the app
- [Issuing tokens](docs/superpowers/specs/2026-12-26-author-v1-design.md#82-issuing-tokens) for several APIs, with a library that knows only one
- [Two lines of keys](docs/superpowers/specs/2026-12-26-author-v1-design.md#84-keys), and a rotation that survives a restart
- [Security requirements](docs/superpowers/specs/2026-12-26-author-v1-design.md#9-security-requirements), and why a login form never redirects to an app

## Production notes

The comments at the top of [compose.yaml](compose.yaml) say what to change. In short:

- **HTTPS.** Put a reverse proxy in front, and set `AUTHOR_ISSUER` to the public `https://` address.
  The server does not start with an `http` issuer, except on localhost.
- **HSTS and health.** `author` does not send the HSTS header, so let the proxy do it. `/healthz`
  answers 200 while Postgres answers, and 503 when it does not.
- **`TRUST_PROXY_HOPS`** is the number of proxies in front. With 0 behind a proxy, all visitors share
  one address, and one limit of 10 logins a minute. With a number too high, a visitor can choose the
  address that the limits see.
- **Your own KEK** (key encryption key). It seals the signing keys and the secret behind the password
  hashes. Make it before the first start, because it cannot be changed later, and keep it outside of
  this folder. The command below never overwrites a key that is there. Then mount the file and
  point `KEK_FILE` to it:

  ```sh
  (umask 077; set -C; openssl rand -base64 32 | tr '+/' '-_' | tr -d '=' > ~/author-kek)
  ```

  Only on Linux, give the file to the user with id 1000, which the server runs as. Do not do this with
  Docker Desktop on a Mac: the server can read the file as it is, and you would lose access to it.

  ```sh
  sudo chown 1000 ~/author-kek
  ```

- **Back up the KEK and the database together.** Neither is of use alone, and the server does not start
  on a database without its KEK. Back up your own KEK, not the one that the `secrets` service still
  makes. Keep the two copies apart, because whoever has both can sign tokens.
- **Remove the `demo` service, and run one instance only.** The rate limits are in memory, and a second
  instance would not notice that the keys were rotated.
- **Passwords** have 15 to 64 characters. No digits or symbols are asked for.
- **PgBouncer** refuses the connection, because it does not know the parameter `statement_timeout`
  that the server sends. Add it to `ignore_startup_parameters`. Then nobody applies that time limit,
  so set it in Postgres: `ALTER ROLE author SET statement_timeout = '10s'`. The migrations and the
  locks of the server were never tried behind PgBouncer.

| Variable | Default | |
|---|---|---|
| `AUTHOR_ISSUER` | required | The public address, without a path or a slash at the end |
| `DATABASE_URL` | required | `postgres://user@host:5432/database`. The password can also come from a file, named in `DATABASE_PASSWORD_FILE` |
| `KEK_FILE` | required | A file with the KEK: 43 base64url characters |
| `PORT` | 3000 | |
| `TRUST_PROXY_HOPS` | 0 | See above |
| `HIBP` | 0 | With 1, new passwords are checked against Have I Been Pwned, which gets the first 5 characters of a hash. If it does not answer, the password is accepted |
| `ACCESS_TTL_SEC`, `ID_TTL_SEC`, `SSO_TTL_SEC` | 300, 43200, 43200 | Seconds that an access token, an ID token and a session in `author` live |
| `REFRESH_TTL_SEC`, `REFRESH_MAX_SEC` | 604800, 2592000 | The same for refresh tokens: without use, and in total |

## Known limits

- There is no MFA, sign-up, password reset by email or consent screen, and only one organization.
- APIs still accept an access token for up to 5 minutes after a logout or a revocation.
- An app must send one refresh at a time per session. Two at once with the same token look like a
  stolen token, and the person has to go through the login again.
- An account takes 10 login attempts in 15 minutes. So somebody else can keep you from signing in for
  that time. Sessions that are open go on.
- Everybody behind one address, such as an office, shares 10 logins a minute, right or wrong, and 60
  requests a minute to `/authorize`: one for each time that an app asks for a login.
- If the connection to Postgres is lost just when a key rotation is saved, the server signs nothing
  until it has read the keys again: up to 60 seconds after Postgres can be reached.
- A temporary password does not expire. It has to be changed at the first login.
- There is no OpenID conformance certification. The basic plan of the test suite sends no PKCE, and
  here PKCE is always mandatory ([more](docs/superpowers/specs/2026-12-26-author-v1-design.md#10-verification)).
- Nobody has tried the pages with a screen reader.

## Recover the only administrator

**Another user can sign in.** Make them an administrator. It works at once, without a restart:

```sh
docker compose exec postgres psql -U author -d author \
  -c "UPDATE users SET is_admin = true WHERE email = 'grace@example.com' AND NOT disabled"
```

It has to say `UPDATE 1`; emails are stored in lower case. The new administrator can then reset the
password of the old one, in **Users**.

**Nobody can sign in.** With no administrator left, the next start opens the setup page again:

```sh
docker compose exec postgres psql -U author -d author \
  -c "UPDATE users SET is_admin = false WHERE is_admin"
docker compose restart author
docker compose up -d --wait author
docker compose logs author | grep 'Setup code' | tail -1
```

1. Open <http://localhost:3000/setup> with that code. Use **another email**: the old account keeps its
   own, and the page refuses it with “Another user has this email”.
2. In **Users**, open the old account. Press **Make administrator** and then **Reset password…**, which
   gives you a temporary password. The old account is back, and for your apps it is the same user. If
   somebody stole it, disable it instead.

## Development

You need Node 24 (`.nvmrc`) and Docker. Corepack, which comes with Node, brings pnpm.

```sh
corepack enable && pnpm install
pnpm lint && pnpm typecheck && pnpm build
pnpm test:unit
```

The unit tests need no database. For all the tests, the first command here starts a Postgres in the
container `author-test-pg`. In place of the last one, `pnpm test:coverage` also fails when less than
80% is covered:

```sh
pnpm db:test
export TEST_DATABASE_URL=postgres://postgres@127.0.0.1:55433/postgres
pnpm test
```

The end-to-end tests are the walkthrough above. They need the ports 3000 and 3001 free, and use a
stack of their own that they remove:

```sh
pnpm exec playwright install chromium firefox
pnpm e2e
```

To run the code as you have changed it, use `docker compose up --build`.

## Report a vulnerability

Please do not open a public issue. Use **Report a vulnerability** in the **Security** tab.

## License

[MIT](LICENSE)
