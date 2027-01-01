-- Who did what. No foreign keys: an event outlives its user and its app.
CREATE TABLE audit_events (
  id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, -- a transaction that is undone leaves a gap
  at        timestamptz NOT NULL DEFAULT clock_timestamp(), -- of the row, not of its transaction
  action    text NOT NULL,
  outcome   text NOT NULL CHECK (outcome IN ('ok', 'failed')),
  reason    text,
  actor_id  uuid, -- null: nobody was signed in
  user_id   uuid, -- the user it is about
  client_id text,
  app_name  text, -- at that moment: an app can be renamed or deleted
  sid       uuid,
  ip        text,
  details   jsonb,
  CONSTRAINT audit_events_failure_has_reason CHECK ((outcome = 'ok') = (reason IS NULL))
);
CREATE INDEX audit_events_at_idx ON audit_events (at);
CREATE INDEX audit_events_action_idx ON audit_events (action, id);
CREATE INDEX audit_events_actor_idx ON audit_events (actor_id, id);
CREATE INDEX audit_events_user_idx ON audit_events (user_id, id);
CREATE INDEX audit_events_client_idx ON audit_events (client_id, id);
-- For "has this session signed in to this app within the last minute?".
CREATE INDEX audit_events_sign_in_idx ON audit_events (sid, client_id, at)
  WHERE action = 'app.sign-in';

-- Against a mistake, a bug or an injected query. Not against the owner of the database, who can drop
-- it. Only the pruning sets `author.audit_prune`, and even then a recent event stays.
CREATE FUNCTION audit_events_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF current_setting('author.audit_prune', true) = 'on' AND OLD.at <= now() - interval '90 days' THEN
      RETURN OLD;
    END IF;
  END IF;
  RAISE EXCEPTION 'audit events are not changed' USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER audit_events_rows BEFORE UPDATE OR DELETE ON audit_events
  FOR EACH ROW EXECUTE FUNCTION audit_events_guard();
CREATE TRIGGER audit_events_truncate BEFORE TRUNCATE ON audit_events
  FOR EACH STATEMENT EXECUTE FUNCTION audit_events_guard();
