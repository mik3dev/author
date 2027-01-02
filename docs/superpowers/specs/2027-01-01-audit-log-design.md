# Audit log design

- **Date:** 2027-01-01
- **Status:** Approved by the owner on 2027-01-01
- **Scope:** the `author` repository. Nothing changes in the `@mik3dev/*` libraries.
- **Part 1 of 6.** The others, in the order the owner approved, each with its own design: replacing the KEK, access and roles per app, MFA, public sign-up, operation and compliance.

Marks: **[owner]** is something the owner said or approved. **[proposed]** was shown to the owner in the conversation, who did not object. **[call]** was decided while writing this, and is open to correction.

## 1. Intent

`author` is to be used in two ways: one instance for each SaaS of the owner, or one for an organization with several internal apps [owner]. Either way, security comes first, it stays simple to run, and it makes what ISO 27001 and SOC 2 ask for easy to show [owner]. Software is not certified: the organization that runs it is. What `author` can give is controls and evidence.

Today it has 9 kinds of event, and all of them go only to the log of the container. Nobody can look them up in the console. An admin action is logged after it is done and not together with it, without an IP, and the edit of an app does not say what changed. Nothing says which app a user signed in to.

### Success looks like

- An administrator or an auditor answers these in the console, without a shell: who did what, who signed in to which app and when, and what an administrator changed [proposed]. The first reader is the owner or an internal auditor [proposed].
- The same events can be exported to CSV from the console [owner].
- Every user can see their own activity [owner].
- No change made by an administrator is saved without its event.

## 2. Goals, non-goals, anti-goals

**Goals**

- One table of events in the Postgres that is there already, plus the log lines of today.
- A page to search it and export it, for administrators and for a new read-only role, *auditor*.
- A page of one's own activity, for every user.
- Retention that the operator can set.

**Non-goals**

- A hash chain, or any other proof against somebody who controls the database. It can be added later (§4).
- Sending events to other systems. The log lines are there to be collected.
- Alerts, charts, and notifications by email.
- Recording each refresh, each `client_credentials` token and each failed authentication of an app [call]. There are many, a caller can make them in a loop, and the sign-in they come from is recorded.
- Recording what an administrator looks at, other than exports [call].
- Importing old log lines.
- The browser's user agent [call]. It can be added as one more column.

**Anti-goals**

- A secret, a token, a cookie, a password, or what was typed as an email, in an event.
- A page that says something happened when it did not, or the other way round.
- A way for an anonymous visitor to fill the database, for a signed-in one to do it with a script, or for anybody to learn from an answer or its timing whether an account exists.

## 3. Constraints

- NestJS 12, Postgres with plain SQL, pages rendered on the server that work without JavaScript, UI and docs in English: as in the [v1 design](2026-12-26-author-v1-design.md).
- One instance at a time, as today. State in memory is allowed where this document says so.
- No new dependency.
- `docker compose up` stays the whole installation.

## 4. Approaches

| | Approach | Trade-off |
|---|---|---|
| A | A table in Postgres, written in the transaction of the change, and a copy in the log | One more table, and nothing else to run. Who controls the database can still change it: only a copy kept elsewhere shows that |
| B | A, and each event has the hash of the one before | Shows a changed event. Events are written one at a time, which holds up logins, and retention has to cut the chain. Who controls the database can compute the chain again, unless a reference is kept outside |
| C | Only log lines, collected by another system | Least code. Every installation needs that other system, the console has nothing to show, and an event can be lost although its change was saved |

**Picked [owner]: A.** It gives evidence from the first day with the same single `docker compose up`. B can be added without doing A again.

## 5. Events

### 5.1 What one holds

Table `audit_events`:

| Column | |
|---|---|
| `id` | `bigint`, generated. The order of the events. Gaps are normal: a transaction that was undone leaves one |
| `at` | `timestamptz`, the clock of Postgres when the row is written |
| `action` | One of §5.2 |
| `outcome` | `ok` or `failed` |
| `reason` | Why it failed, as a word of ours. Null for `ok` |
| `actor_id` | The user who did it. Null when nobody was signed in, as in a failed login |
| `user_id` | The user it is about. For a sign-in, the same as the actor |
| `client_id`, `app_name` | The app it is about, with its name at that moment: apps can be deleted |
| `sid` | The session in `author`, to find what happened in it. Not exactly one login: who signs in again in the same browser keeps it, and an administrator who resets their own password gets another |
| `ip` | The address of the request, as `req.ip` gives it, so `TRUST_PROXY_HOPS` applies |
| `details` | `jsonb`, only where §5.2 says so |

- No foreign keys: an event outlives its user and its app.
- Names of users are not stored: the pages look them up. Emails are not stored [proposed]. Names can repeat, so the audit page looks up the email too, to tell two people apart; whoever can open it sees the emails in Users already [call]. The CSV has the ids for that, and no emails.
- On `/token`, the address is the one of whoever called it. For a web app that is its server. For a public one it is whoever holds the token or the code: the device of the user, or a thief. The event does not tell which, so the audit page says "Who asked /token" there, and one's own activity leaves the address out.

### 5.2 Which there are

**Administration.** In the transaction of the change: if the event cannot be written, the change is not made, and the administrator gets the error page of today.

| Action | `details` |
|---|---|
| `setup.completed` | |
| `user.create`, `user.disable`, `user.enable`, `user.reset-password`, `user.end-sessions` | |
| `user.grant-admin`, `user.revoke-admin`, `user.grant-auditor`, `user.revoke-auditor` | |
| `app.create`, `app.update`, `app.delete` | `changes`: for each field that differs, `before` and `after`. Only `after` for a new app, only `before` for a deleted one. The fields are those of the form and the type |
| `app.secret`, `app.enable`, `app.disable` | |
| `keys.rotated` | The two `kid`s that sign from then on |
| `audit.exported` | The filters, which the audit page shows, and the last event included. Written before the first byte is sent |

An attempt that changes nothing because it is refused (a wrong field, the only administrator) is not recorded [call].

A change that finds everything as it should be is recorded, because somebody did press the button, and it says so: `details.unchanged` for disabling, enabling and the roles, an empty `changes` for `app.update`, and "Nothing changed" on the pages [call].

**People.** Also in the transaction of what they describe.

| Action | When |
|---|---|
| `login.succeeded` | With every session that starts. `details.temporary` when the password was a temporary one: that session only replaces it. `details.afterPasswordChange` for the full session that follows, which has no event today [call] |
| `app.sign-in` | With the code that is made for the app, when the browser goes back to it. It says that `author` let the user in, not that the app finished the exchange. Once a minute for the same user, app and `sid`: a repeat within it is the same sign-in [call] |
| `password.changed` | With the new password |
| `logout` | With the end of the sessions, one event for all those of the browser, with their `sid`s in `details`. It names the app when one asked for it. Also when somebody else signs in on that browser, which ends the sessions of the one before: then `details.replaced`, and no actor [call] |

**Warnings.** Nothing else depends on them, so they are written on their own, and the answer does not wait for them. When that fails, the log line is still there, and an error line says that the table does not have it.

| Action | Limit |
|---|---|
| `login.failed` | `reason` is the one of today: `unknown_user`, `wrong_password`, `disabled`, `temporary_expired`, `account_changed`, `throttled`, `busy`. With `user_id` when the account is known. `busy` never knows it: that refusal comes before the account is looked up |
| `refresh.reused`, `code.replayed` | One a minute for the same user and app |
| `console.refused` | A signed-in user without the role opened a page of the console. One a minute for the same user |

An anonymous visitor can make three of those reasons in quantity: `unknown_user`, `busy` and `throttled`, the last one also with the email of an account that exists. The limits for each address stay as they are, and do not prevent it: at 30 logins a minute, one address reaches 1,000 in about 34 minutes. On top of them, the table takes 1,000 of the three together an hour [call], counted in memory. The rest of that hour goes to the log only, also the `throttled` ones of an account, and one event `login.failures-skipped` says from when. It has no address: whoever came next may have nothing to do with the others. The other reasons are always stored: they come after the limits of the account, which hold them down.

Not waiting matters for more than speed. If the answer waited, then past that limit an unknown email would be answered sooner than a known one.

### 5.3 The log lines

They stay, with the event names and the fields of today, so whatever reads them goes on working. Each one gains `at` and `ip`, and `auditId` when the table has the event. Those of §5.2 that are new get a line too. The line of an event that has a transaction is written after the commit. So if the process dies in between, the table has it and the log does not: the table is the one to trust.

A key rotation whose commit got no answer is the special case that `DbKeyStore` has today. The event is in the same transaction, so the table is right either way. The line comes when the keys have been read again, with `unconfirmed`, as now.

### 5.4 Nobody edits them

A trigger refuses `UPDATE` and `TRUNCATE` on the table, and `DELETE` unless two things hold: the transaction has set `author.audit_prune`, which only the pruning does, and the event is at least 90 days old. It stops a mistake, a bug and an injected query. It does not stop the owner of the database, who can drop the trigger. The README says so, and that the way to notice is to collect the log lines somewhere else, where the same people cannot change them.

### 5.5 Retention

`AUDIT_RETENTION_DAYS`, 550 by default: 18 months [proposed]. ISO 27001 sets no number, and this covers a SOC 2 Type II period of 12 months with time to spare. The least is 90, like in the trigger. The hourly pruning deletes what is older, IPs included, and logs how many rows went.

## 6. Who sees what

| | Administrator | Auditor | Any user |
|---|---|---|---|
| Audit page and its export | Yes | Yes | No |
| Apps and Users | Yes | Reads | No |
| Keys | Yes | No | No |
| Own activity | Yes | Yes | Yes |

- Auditor is one more flag on the user, next to the one of administrators. A user can have both. Like that one, it never appears in a token, and losing it takes effect on the next request.
- An administrator grants and removes it in the page of the user. It does not count for "the only administrator".
- For an auditor the pages of apps and users have no forms and no "New" buttons. What keeps them out is the guard and not the page: a route is for administrators unless it is marked, and the only marked routes that are not a `GET` are the two exports (§7.2 and §7.3). A test goes through all the routes and checks that.
- After a login without an app, an auditor lands on the audit page. An administrator lands on Apps, as now.
- Administrators can read the audit log but not change it. They can also make somebody an auditor, themselves included: that is an event.

## 7. Pages

### 7.1 `/console/audit`

```
author console    Apps  Users  Keys  Audit                      My activity  [Sign out]

Audit                                                                     [Export CSV]

User [ Everybody      v]  App [ All apps  v]  Action [ All         v]
From [ 2026-12-01 ]  To [ 2027-01-01 ]  (UTC)                                  [Filter]

Time (UTC)            Who             What               App          Address     Result
2027-01-01 15:04:11   Ada Lovelace    Changed the app    Facturación  10.0.0.8    OK
                      > Redirect URIs: added https://fact.example.com/cb
2027-01-01 15:03:02   Ada Lovelace    Reset a password   -            10.0.0.8    OK
                      > of Grace Hopper
2027-01-01 15:02:40   Grace Hopper    Signed in to app   Facturación  10.0.0.9    OK
2027-01-01 15:01:07   -               Sign-in failed     -            10.0.0.9    Unknown account

                                                                               [Older]
```

- Newest first, 50 on a page, and "Older" goes on from the last `id`, so new events do not shift the pages.
- The filters are a `GET` form, so a search has an address. Both dates are included. "User" finds what a user did and what was done to them, and its list says the name and the email. The address of the page has the id. A value that is not valid is an error on the form, never a search without that filter.
- "User" and "App" are lists of all there are, like the pages of users and apps today [call]. Public sign-up (part 5) will need a search there, and in the page of users.
- The page of a user and the page of an app link to their events. That is also how to get to those of a deleted app, from any row that has it.
- Each action has a sentence in English. The word of §5.2 is shown too, because it is what the log and the CSV have.

### 7.2 Export

- A button that sends the filters of the page, as a `POST`: it writes an event, so a link on another site must not be able to start it. The CSRF guard of every form covers it.
- All the events of the search, and not only the page, from the newest to the oldest, up to the last one there was when it started. It is read and sent in parts, so its size does not matter to the memory. If it fails half way the connection is cut, so that the browser reports a failed download and not a short file.
- CSV as in RFC 4180, in UTF-8 with a byte order mark, because Excel needs it for accents. Columns: those of §5.1, and the names of the actor and the user. `details` is JSON in one cell.
- A cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return gets a `'` in front: a spreadsheet would run it as a formula.
- 10 exports of this page a minute for each address [call].

### 7.3 `/account/activity`

```
Your activity                                                             [Export CSV]
ada@example.com                                                             [Sign out]

Time (UTC)            What                                     Address
2027-01-01 15:02:40   Signed in to Facturación                 10.0.0.9
2027-01-01 15:02:38   Signed in                                10.0.0.9
2027-01-01 14:58:10   Failed sign-in: wrong password           203.0.113.7
2026-12-30 09:12:00   An administrator reset your password     -

Something you do not recognize? Tell your administrator.
```

- For every user with a full session. A session that only replaces a temporary password does not open it, and neither does a disabled user. Without a session it leads to the login and back to this page.
- Shows the events whose `user_id` is theirs, so never what they did as an administrator to others: that is in the audit page, and must not stay within reach of somebody who loses the role [call]. Nor does it show `details`, other than what the sentences need. What an administrator did to them does not say which one, nor their address, here and in its export [call].
- There is no parameter with a user in it: the user is the one of the session, so there is none to change.
- The same paging, and an export like the one of §7.2, which is recorded too. No filters.
- One's own exports are 10 a minute for each user, and not for each address, because everybody has this page: with the budget of §7.2, one user could keep the auditors at their address from exporting [call].
- The page "You are signed in", where a user without an app lands, and the top bar of the console link to it.

## 8. What it helps to show

For the guide of part 6. `author` gives the evidence: reviewing it, and having a policy for it, is up to the organization.

| Control | What this part adds |
|---|---|
| ISO 27001:2022 A.8.15 Logging, A.5.28 Evidence, A.5.33 Records | The table, its protection, retention and export |
| A.8.16 Monitoring | Events to review. No alerts |
| A.8.17 Clocks | One clock, that of Postgres, in UTC. The operator keeps it in sync |
| A.5.3 Segregation of duties, A.8.2 Privileged access | The auditor role, and a record of every admin action |
| A.5.34 Privacy | Ids and not emails, and IPs that are deleted in time |
| SOC 2 CC6.1 to CC6.3, CC7.2, CC7.3 | Who was given which access, and events to investigate |

## 9. Verification

- **Transactions, against a real Postgres:** for every action of the first two tables of §5.2, make the insert of the event fail and check that the change was not made.
- **Coverage of routes:** a test lists every route of the console that is not a `GET` and fails when one leaves no event, so that a new one cannot be forgotten.
- **No secrets:** run through setup, login, reset, a new app, a new secret and a code exchange, and look for each secret, and each email, in all the rows and log lines.
- **Trigger:** `UPDATE`, `TRUNCATE`, and `DELETE` of a new and of an old event, with and without the setting.
- **Roles:** every route of the console, as administrator, auditor, user and nobody.
- **Own activity:** never an event of somebody else, and never the name or address of an administrator. Also for a former administrator, who sees nothing of what they did to others.
- **CSV:** quotes, line breaks, accents and formulas, and an export larger than one part.
- **Floods:** more than 1,000 failures of the three reasons of §5.2, with known and unknown emails, store 1,000 and one that says so. The answers stay alike for both. A sign-in to the same app in a loop leaves one event a minute.
- **Migration:** a database of today, with data, opens and works.
- **End to end:** the walkthrough, then the audit page shows the login and the new app, and the export downloads. In both browsers, and without JavaScript.

## 10. README

- The role, the two pages, the variable, and the limit of §5.4 with what to do about it.
- The production note "The log holds personal data" covers the table too.
- "Upgrade": events start with this version.
- "Recover the only administrator": its commands change `is_admin` in `psql`, past the server. They get an `INSERT` of the event in the same transaction, with `details.recovery` and no actor. Somebody who leaves it out leaves no trace, and the README says so [call].
- "Back up and restore": a restored database has the events of its day, and the log has the later ones.

## 11. Left to the builder

- Names of files and functions, indexes, and how the address of the request gets to where events are written, as long as no caller can forget it.
- How the writes that have no transaction today get one. `users.repository.ts` already passes work into its transactions (`WithChange`).
- The sentences for the actions, and the look of the pages, within the style there is.
- The order of work. Suggested: table, trigger and administration; people and warnings; the auditor and the audit page; export; own activity; retention and README.
