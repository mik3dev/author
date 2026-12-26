# Library gaps

Gaps found in `@mik3dev/*` while building `author`. The criteria and the process are in section 5 of the [design](superpowers/specs/2026-12-26-author-v1-design.md).

Found by reading the library's source and the published `1.0.0-alpha.3` types. **Evidence test** stays empty until a failing test reproduces the gap; **Outcome** until it is fixed in the library, planned, or declared not the library's job (with the reason).

| Id | Gap | Evidence | Goes to | Workaround in `author` | Evidence test | Outcome |
|---|---|---|---|---|---|---|
| G1 | Guards answer 401 without `WWW-Authenticate` | OAuth 2.1 §5.3.1 (MUST) | `nestjs-auth` | An exception filter in the server and the demo | | |
| G2 | One fixed `aud` per issuer | RFC 9068 §5: distinct resources need distinct `aud` | `nestjs-auth` | One `AuthenticationService` built per audience (spec §8.2) | | |
| G3 | `refreshSession` takes no client and consumes the token before anyone can check it | OAuth 2.1 §4.3 (MUST bind to the client) | `nestjs-auth` | `client_id` column, checked before calling it | | |
| G4 | Access tokens are `at+jwt` without `client_id` | RFC 9068 §2.2 (REQUIRED) | `nestjs-auth` | Passed through `claims` | | |
| G5 | A `KeyStore` has a single active key, so Ed25519 and RS256 cannot both sign | OIDC Discovery §3: RS256 MUST be offered for `id_token` | `auth-crypto` | Composite key store (spec §8.4): `src/keys/db-key-store.ts` | `test/library-gaps.spec.ts` | |
| G6 | `issueSession` returns neither the family id nor the `jti` | OAuth 2.1 §4.1.3: SHOULD revoke tokens of a replayed code | `nestjs-auth` (the planned `onAuthEvent` exposes the family id, but not in the return value) | Look the family up by token hash; decode our own token | | |
| G7 | `issueSession` always stores a refresh token and requires `amr` | Does not fit `client_credentials`, nor apps with refresh turned off (spec §7.1): a live token would be stored that nobody received | `nestjs-auth` | `signJwt` from `auth-crypto` | | |
| G8 | Verification accepts exactly one expected audience | `/userinfo` must accept tokens issued for any app's API | `auth-crypto`, `nestjs-auth` | spec §8.3 | | |
| G9 | The CSRF check only runs for tokens read by the library's cookie extractor | Login and console forms need the same check | `nestjs-auth` | Same rule, reimplemented in a small guard: `src/http/csrf.guard.ts` | `test/library-gaps.spec.ts` | |
| G10 | Postgres stores exist only as example code | Every production user must copy them | **Stays in the app**: already decided in the library's spec §14 (branch `docs/spec-v1-gaps`) | Adapted from `examples/auth-server`, with its contract tests | | |
| G11 | The sealed, rotating key store exists only as an example, and rotates in memory | A restart brings a rotated-out key back | **Stays in the app** [call], for the same reason as G10: it needs a database schema | Database-backed store (spec §8.4): `src/keys/db-key-store.ts` | | |
| G12 | `refreshSession` does not tell the app that a token was reused | Library issue [#37](https://github.com/mik3dev/nestjs-authentication-module/issues/37); `onAuthEvent` is already designed there | `nestjs-auth` | `author`'s own store logs it when `consume` returns `reused` | | |
| G13 | No OAuth/OIDC server protocol | Not in the library's scope today | New package, strong candidate | `src/oauth/` (spec §8.1) | | |
| G14 | `importKey` accepts key material only as strings, so an opened private key cannot be zeroed after import | `src/keys/db-key-store.ts` (`importRow`) | `auth-crypto` | None: only the opened bytes are zeroed | | |
| G15 | The login pattern that the library shows stores the upgraded hash unconditionally. In an app that can also change a password, a login that verified the old one can write its hash back over the new one | `examples/auth-server/src/auth/auth.service.ts:38` with `PgUsersRepository.updatePasswordHash` (`UPDATE users SET password_hash = $2 WHERE id = $1`); same pattern in `packages/nestjs-auth/README.md` and `skills/nestjs-auth/references/passwords.md`. **The example as shipped is not affected**: no route changes a password and that login is the only caller, so two racing logins only store two hashes of the same password. **A trap for who copies it** and adds a password change or reset: when the hash needs an upgrade, the old password works again and the new one does not | The library's examples and the `verifyAndRehash` docs, which only say "a fresh hash for the app to store" | `upgradeHash` writes only over the hash that was verified, and says whether it did: `src/users/users.repository.ts` | | |

Gaps that stay in the app have no pinning test, because there is no library behaviour to wait for.
