# author

`author` is a small identity server that you host yourself. You register your apps in it, and they
send people there to sign in. It speaks OAuth 2.1 and the core of OpenID Connect, for one
organization.

It was built to find the gaps in [`@mik3dev/nestjs-auth`](https://github.com/mik3dev/nestjs-authentication-module), an
authentication library for NestJS by the same person. It found 24, all written down in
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

[The table of gaps](docs/library-gaps.md) has 25 rows, each with its evidence and its outcome. 21 were
reported to the library, in the issues [#48](https://github.com/mik3dev/nestjs-authentication-module/issues/48) to [#55](https://github.com/mik3dev/nestjs-authentication-module/issues/55), [#65](https://github.com/mik3dev/nestjs-authentication-module/issues/65), [#66](https://github.com/mik3dev/nestjs-authentication-module/issues/66), [#70](https://github.com/mik3dev/nestjs-authentication-module/issues/70) and [#77](https://github.com/mik3dev/nestjs-authentication-module/issues/77).
By version `1.0.0-alpha.10`, on 31 December 2026, the library had fixed 19 of the 25 and 1 more in
part. 1 is planned for after `1.0.0`. The other 4 are not its job, or would be a new package. Three examples:

- **G3**, fixed: a refresh token was used up before anybody could check which app sent it.
- **G18**, fixed: a token check without an audience accepted the tokens of any audience, with no error.
- **G5**, fixed: one key store could not sign with Ed25519 and RS256, and OpenID Connect needs RS256.

`author` was built on `1.0.0-alpha.3`, with a workaround for each gap that touched it. It now runs on
`1.0.0-alpha.10`, and most of them are gone. For the 2 gaps that are still open, fully or in part,
[a test](apps/server/test/library-gaps.spec.ts) pins what the installed version does. When the library
changes that, the test fails, and says which gap to look at again.

## What it does

| Type of app | How it gets tokens | How it proves who it is |
|---|---|---|
| Web | Authorization code with PKCE, refresh token | Client secret |
| SPA / native | Authorization code with PKCE, refresh token | No secret, only PKCE |
| Service | Client credentials | Client secret |

A native app gets its answer on a private scheme or on a loopback address, which any program on the
same computer can use. So `author` asks a person who is already signed in, “Continue to … as …?”,
before it answers such an app. With `prompt=none` the app gets `interaction_required`. A SPA in
development on `http://localhost` sees the same page; with `https` there is no question.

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
same login of that app stops working. That also holds when it comes back after it has expired, for as
long as that login can still be refreshed.

The console manages apps, users and signing keys:

<img src="docs/images/keys.png" width="760" alt="The page Signing keys of the console: an active and a next key for access tokens (Ed25519) and for ID tokens (RS256), and the button Rotate keys.">

It also keeps an audit log: who signed in, and to which app, which sign-ins failed, and what an
administrator changed, each with its time and its address. An administrator can search it by user,
app, action and day, and export what they find to a CSV file. So can an **auditor**, a role that an
administrator gives: they read the audit log, the apps and the users, and change nothing. Under **My
activity**, all users see what happened to their own account.

<img src="docs/images/audit.png" width="760" alt="The page Audit of the console, with filters by user, app, action and day, the button Export CSV, and four events: a changed app, a sign-in to an app, a sign-in that failed with a wrong password, and a sign-in.">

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
  audit/                the events: written together with what they say, searched, exported, deleted
  console/              the pages for apps, users, keys and the audit log
  account/              the page of one's own activity
apps/demo/              a client (with openid-client) and an API (with the library's guard)
e2e/                    the walkthrough above, in Chromium and Firefox
```

The [design document](docs/superpowers/specs/2026-12-26-author-v1-design.md) has the reasons. Worth reading first:

- [What moves into the library](docs/superpowers/specs/2026-12-26-author-v1-design.md#5-what-moves-into-the-library), and what stays in the app
- [Issuing tokens](docs/superpowers/specs/2026-12-26-author-v1-design.md#82-issuing-tokens) for several APIs, with a library that knows only one
- [Two lines of keys](docs/superpowers/specs/2026-12-26-author-v1-design.md#84-keys), and a rotation that survives a restart
- [Security requirements](docs/superpowers/specs/2026-12-26-author-v1-design.md#9-security-requirements), and why a login form never redirects to an app

## Production notes

**Start from an empty database.** If you tried it here first, `docker compose down -v` deletes the
trial: its users, apps, keys and secrets. Everybody knows the password of its administrator, and the
issuer and the KEK change.

The comments at the top of [compose.yaml](compose.yaml) say what to change. In short:

- **HTTPS.** Put a reverse proxy in front, and set `AUTHOR_ISSUER` to the public `https://` address.
  The server does not start with an `http` issuer, except on localhost.
- **HSTS and health.** `author` does not send the HSTS header, so let the proxy do it. `/healthz`
  answers 200 while Postgres answers, and 503 when it does not. It has no rate limit and asks Postgres
  every time, so do not let the proxy pass it on to the internet.
- **`TRUST_PROXY_HOPS`** is the number of proxies in front. With 0 behind a proxy, all visitors share
  one address, and one limit of 30 logins a minute. With a number too high, a visitor can choose the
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

- **Back up the KEK and the database**, and keep the two copies apart: [how](#back-up-and-restore).
- **Remove the `demo` service, and run one instance only.** The rate limits are in memory, and a second
  instance would not notice that the keys were rotated.
- **Passwords** have 15 to 64 characters. No digits or symbols are asked for.
- **The log holds personal data**, and so does the table `audit_events`. An event has the address
  that its request came from and, when they are known, the ids of the users. For `refresh.reused` and
  `code.replayed`, which say why in `reason`, it is the address of whoever asked `/token`: of a web
  app, its server. Neither place ever has an email, not even one that was only typed. The log of
  Postgres is another one, and gets the email when somebody creates a user who exists already.
- **Collect the log lines somewhere else**, where the people who run the database cannot change them.
  `author` changes no event, and a trigger in the database refuses it, but whoever controls the
  database can remove the trigger. Look for a line whose `auditId` has no event although it is not due
  yet, or has one that says something else. Two things do not show. One is a change to what the line
  does not have, such as what an app was before (in `details`), the session or the name of the app.
  The other, after you restore a backup, is anything about the lines written since that backup. The
  ids go on from its day, so they do not match.
- **Events are deleted after 550 days**, or those of `AUDIT_RETENTION_DAYS`, so the addresses go too.
  An event that is due is gone within an hour, and its line in the log is yours to delete. All that
  is due goes at once, in 5 minutes at most. We estimate, and have not tried, that this is enough for
  100 million events, or 9 million on a slow disk. Past that the log says `Pruning audit_events failed
  (57014)` every hour: raise the variable until a run succeeds, and then lower it in steps.
  Events younger than 90 days cannot be deleted, so the disk needs room for them, and
  `AUDIT_RETENTION_DAYS` is the way to keep fewer of the older ones.
- **Exports need HTTP/1.1** between the proxy and `author`: in nginx, `proxy_http_version 1.1`. With
  HTTP/1.0 a file that was cut off would look whole, so there is an error instead.
- **The exported file is separated by commas.** If your spreadsheet expects semicolons, import the
  file and choose the comma, and do not just open it. That also keeps it from running a formula that
  somebody has put inside a name.
- **TLS to Postgres.** The connection is not encrypted unless `DATABASE_URL` asks for it. If Postgres
  is on another machine, add `?sslmode=verify-full`, and `&sslrootcert=/path/to/ca.pem` when its
  certificate is from a private CA.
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
| `LOGIN_LIMIT_PER_MINUTE` | 30 | Logins a minute from one address, right or wrong. Raise it when many people share an address |
| `HIBP` | 0 | With 1, new passwords are checked against Have I Been Pwned, which gets the first 5 characters of a hash. If it does not answer, the password is accepted |
| `ACCESS_TTL_SEC`, `ID_TTL_SEC`, `SSO_TTL_SEC` | 300, 43200, 43200 | Seconds that an access token, an ID token and a session in `author` live |
| `REFRESH_TTL_SEC`, `REFRESH_MAX_SEC` | 604800, 2592000 | The same for refresh tokens: without use, and in total |
| `AUDIT_RETENTION_DAYS` | 550 | Days that an event stays in the audit log, from 90 to 36500. See above |

An optional variable reaches the server only when you add it to `environment` of the service
`author` in `compose.yaml`.

### Upgrade

[Back up](#back-up-and-restore) first. The upgrade replaces the container, and its log goes with it.
This saves the log to a file that only you can read:

```sh
(umask 077; docker compose logs --no-color author > ~/author-log-$(date +%F).txt)
```

Then:

```sh
git pull
docker compose up -d --build
```

The server updates the database when it starts, and nobody has to sign in again. If you run it some
other way, stop the old version before you start the new one: the sessions that the old one stores
after the update do not work in the new one. To go back to an older version, restore the backup: the
old code does not understand the new sessions.

The audit log starts with the version that brings it. What happened before is only in the log that you
saved.

Without `--build` the old code goes on running, with no error. If `git pull` stops because
`compose.yaml` has changed on both sides, run `git stash`, `git pull` and `git stash pop`.

### Back up and restore

This writes the database to a file with the date in its name. The server can go on running:

```sh
(umask 077; docker compose exec -T postgres pg_dump -U author -Fc author > ~/author-$(date +%F).dump)
```

The KEK never changes, so one copy is enough. If you made your own, copy that file, and not the KEK
that the `secrets` service still makes. If you use the one from `secrets`, this writes it to a file:

```sh
(umask 077; set -C; docker compose exec -T author cat /run/server-secret/kek > ~/author-generated-kek)
```

Keep the two copies apart:

- **The database** has the names and emails of your users, the settings of your apps, and the audit
  log, in clear text. Without the KEK nobody can sign tokens with it, or guess passwords from its
  hashes.
- **The KEK** gives nothing alone, but it opens every copy of the database, old ones too. Without it
  the server does not start on a backup.
- **Whoever has both** can sign tokens as any user, and try to guess the passwords.

To restore, take a computer without the volumes of `author`, or **delete them and all that they
hold** with `docker compose down -v`. Use the same `compose.yaml` as before, and build the images
first:

```sh
docker compose build
```

A KEK of your own only has to be where `compose.yaml` mounts it. One from `secrets` goes back to its
place before anything starts:

```sh
docker compose run --rm -T secrets sh -c 'umask 077; set -C; cat > /run/server-secret/kek' < ~/author-generated-kek
```

Then restore your file with only `postgres` running, and start the rest after that:

```sh
docker compose up -d --wait postgres
docker compose exec -T postgres pg_restore -U author -d author --single-transaction < ~/author-2026-12-29.dump
docker compose up -d
```

If `author` was started before, `pg_restore` says “already exists” and changes nothing. The password
of the database is not in the backup, because the new stack makes another one. Everything is again
as it was that day: a user whom you disabled later can sign in. The audit log too ends on that day,
and what came after is only in the log lines, if you have collected them.

### If the database and the KEK have leaked

1. Close the leak. New keys go to the same database, sealed with the same KEK: whoever can still
   read it gets them too.
2. In **Keys**, press **Rotate keys**, wait 15 minutes, and press it again. Once is not enough: it
   starts to use the next key, which was in the database too.
3. From then on `author` signs with keys that did not leak. What somebody signs with a leaked one is
   accepted until that key leaves `jwks.json`: after 10 minutes for access tokens, and after 12
   hours and 5 minutes for ID tokens. That is the lifetime of the token and 5 minutes. Apps may
   cache the file a little longer.
4. In **Users**, reset every password. The leaked hashes are then of no use in `author`.

`author` has no way to change the KEK or the secret behind the password hashes, so one more copy of
the database is enough to do all this again. The clean way out is a new installation, with an empty
database and a new KEK, where you create the users and the apps again.

## Known limits

- There is no MFA, sign-up, password reset by email or consent screen, and only one organization.
- `prompt=consent` is ignored: there is nothing to ask. OpenID Connect wants the error
  `consent_required` then, but some clients always send that value, and they could not sign in.
- Nobody can change their own password, except a temporary one: an administrator has to reset it.
- The name and email of a user cannot be changed. Users cannot be deleted, only disabled.
- Every user can sign in to every app.
- APIs still accept an access token for up to 5 minutes after a logout or a revocation.
- An app must send one refresh at a time per session. Two at once with the same token look like a
  stolen token, and the person has to go through the login again.
- An account takes 10 login attempts in 15 minutes from one address, and 200 from all together. So
  somebody at your own address, or at some 20 others, can keep you from signing in for as long as
  they go on. Sessions that are open go on.
- Everybody behind one address, such as an office, shares 30 logins a minute, right or wrong, and 60
  requests a minute to `/authorize`: one for each time that an app asks for a login. The pages to sign
  in, to sign out and to set up take 600 requests a minute each, and `/token`, `/revoke` and
  `/userinfo` 1200 each. An IPv6 address counts by its /56.
- A web page that somebody at your address has open can use up what other sites may ask for, and hold
  up the logins and logouts that start in an app, until a minute after it is closed. The pages of
  `author` itself, opened directly, go on.
- At most 50 logins are checked or wait at a time, and the next one gets “The server is busy”. About
  70 networks at once (more on a faster computer), or one customer with an IPv6 /48, can keep all the
  places taken.
- Only the requests of one address are limited, not how many tokens one user collects. A user with a
  script can add about 1 GB a day to the database from one address, and it stays there for up to 30
  days, or, for the events of their sign-ins to apps, as long as the audit log keeps them. Disabling
  them works even then, but may take a while: 21 seconds after signing in to apps 1.5 million times, on
  a laptop. Until it is done, other changes to users can fail, and also for up to 5 minutes if the
  server is killed in the middle, which undoes it. Try them again.
- If the connection to Postgres is lost just when a key rotation is saved, the server signs nothing
  until it has read the keys again: up to 60 seconds after Postgres can be reached.
- A temporary password is good for 7 days, and has to be changed at the first login. After that, an
  administrator has to reset it again. An only administrator who resets their own password, and does
  not sign in with the new one in time, needs [the recovery](#recover-the-only-administrator).
- Some things are in no log: a refresh, a token of a service, an app that fails to authenticate, a
  page that an administrator looks at, and a sign-in to the same app and in the same session within a
  minute of the one before.
- Some are only in the log and not in the audit page: of the sign-ins that fail for an unknown
  account, for a limit or because the server is busy, those after the first 1,000 of an hour; and of
  `refresh.reused`, `code.replayed` and `console.refused`, those within a minute of the one before by
  the same user and app.
- In the filters of the audit page, the lists of users and apps have no search.
- There is no OpenID conformance certification. The basic plan of the test suite sends no PKCE, and
  here PKCE is always mandatory ([more](docs/superpowers/specs/2026-12-26-author-v1-design.md#10-verification)).
- Nobody has tried the pages with a screen reader.

## Recover the only administrator

**Another user can sign in.** Make them an administrator. It works at once, without a restart:

```sh
docker compose exec postgres psql -U author -d author -c "
  WITH changed AS (
    UPDATE users SET is_admin = true
    WHERE email = 'grace@example.com' AND NOT disabled AND NOT is_admin RETURNING id)
  INSERT INTO audit_events (action, outcome, user_id, details)
  SELECT 'user.grant-admin', 'ok', id, jsonb_build_object('recovery', true) FROM changed"
```

It has to say `INSERT 0 1`. With `INSERT 0 0` nothing has changed: no user who is enabled has that
email, which is stored in lower case, or they are an administrator already. The new administrator can
then reset the password of the old one, in **Users**.

**Nobody can sign in.** With no administrator left, the next start opens the setup page again:

```sh
docker compose exec postgres psql -U author -d author -c "
  WITH changed AS (UPDATE users SET is_admin = false WHERE is_admin RETURNING id)
  INSERT INTO audit_events (action, outcome, user_id, details)
  SELECT 'user.revoke-admin', 'ok', id, jsonb_build_object('recovery', true) FROM changed"
docker compose restart author
docker compose up -d --wait author
docker compose logs author | grep 'Setup code' | tail -1
```

1. Open <http://localhost:3000/setup> with that code. Use **another email**: the old account keeps its
   own, and the page refuses it with “Another user has this email”.
2. In **Users**, open the old account. Press **Make administrator** and then **Reset password…**, which
   gives you a temporary password. The old account is back, and for your apps it is the same user. If
   somebody stole it, disable it instead.

Both commands write the event of what they change, for the audit log. They do not go through the
server, so the log has no line for it. Whoever leaves the `INSERT` out leaves no trace at all.

## Development

You need Node 24 (`.nvmrc`) and Docker. Corepack, which comes with Node, brings pnpm.

```sh
corepack enable && pnpm install
pnpm lint && pnpm format:check && pnpm typecheck && pnpm build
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
stack of their own that they remove. They build images of their own (`author-e2e:local`), and leave
those of your stack alone:

```sh
pnpm exec playwright install chromium firefox
pnpm e2e
```

To run the code as you have changed it, use `docker compose up --build`.

## Report a vulnerability

Please do not open a public issue. Use **Report a vulnerability** in the **Security** tab.

`pnpm audit` reports [GHSA-7f5c-rpf4-86p8](https://github.com/advisories/GHSA-7f5c-rpf4-86p8) in `hbs`, which has no fixed version. It needs a
request that chooses the names of the render options (such as `layout`); in `author` and in the demo
every name is fixed in the code, and what users send is only ever a value, so it does not apply.

## License

[MIT](LICENSE)
