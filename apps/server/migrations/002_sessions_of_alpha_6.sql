-- Until `@mik3dev/nestjs-auth` 1.0.0-alpha.3, `author` kept the client and the login of a session
-- inside its claims, and took the audience from the app at each refresh. The library now has a field
-- for each, and refuses a session without them: everybody would have to sign in again.
-- An edit of the audience ends the sessions of the app, so what the app has now is what they had.
UPDATE refresh_tokens t
   SET session = (
         (session::jsonb - 'claims')
         || jsonb_strip_nulls(jsonb_build_object(
              'clientId', t.client_id,
              'loginId', t.sid,
              'audience', (SELECT a.audience FROM apps a WHERE a.client_id = t.client_id)))
         || jsonb_build_object('claims', session::jsonb -> 'claims' #- '{client_id}' #- '{sid}')
       )::json
 WHERE session IS NOT NULL AND client_id IS NOT NULL;
